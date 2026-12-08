resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-\${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  # D-07: 30 dias era pouco para investigar um incidente descoberto tarde (comum em projeto que não é
  # monitorado todo dia). 90 dias dá mais margem sem mudar de SKU.
  retention_in_days   = 90
  tags                = var.tags
}

resource "azurerm_service_plan" "main" {
  name                = "asp-\${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  os_type             = "Linux"
  sku_name            = var.app_sku
  tags                = var.tags
}

resource "azurerm_linux_web_app" "main" {
  name                = "app-\${local.name}-\${local.suffix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  service_plan_id     = azurerm_service_plan.main.id
  tags                = var.tags

  https_only                                     = true
  client_affinity_enabled                        = false
  virtual_network_subnet_id                      = azurerm_subnet.app.id
  key_vault_reference_identity_id                = azurerm_user_assigned_identity.app.id
  ftp_publish_basic_authentication_enabled       = false
  webdeploy_publish_basic_authentication_enabled = false

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app.id]
  }

  site_config {
    always_on                         = true
    ftps_state                        = "Disabled"
    http2_enabled                     = true
    minimum_tls_version               = "1.2"
    scm_minimum_tls_version           = "1.2"
    health_check_path                 = "/healthz"
    health_check_eviction_time_in_min = 5

    container_registry_use_managed_identity        = true
    container_registry_managed_identity_client_id = azurerm_user_assigned_identity.app.client_id

    application_stack {
      docker_registry_url = "https://\${azurerm_container_registry.main.login_server}"
      docker_image_name   = "\${local.name}:\${local.image_tag}"
    }
  }

  app_settings = merge({
    WEBSITES_PORT                       = "8080"
    WEBSITES_ENABLE_APP_SERVICE_STORAGE = "false"
    WEBSITE_DNS_SERVER                  = "168.63.129.16" # resolve o DNS privado do banco
    NODE_ENV                            = "production"
    PGSSLMODE                           = "require"
    DB_SSL_VERIFY                       = var.db_ssl_verify # ca = valida o certificado do banco

    # Criptografia de campo (nome/e-mail/IP/detalhes de log). Sem estas chaves o app não sobe.
    DATA_ENC_KEYS = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.data_enc_keys.versionless_id})"
    DATA_HMAC_KEY = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.data_hmac_key.versionless_id})"

    # Banco da aplicação
    APP_DB_HOST = azurerm_postgresql_flexible_server.main.fqdn
    APP_DB_PORT = "5432"
    APP_DB_NAME = azurerm_postgresql_flexible_server_database.app.name
    # Em runtime o app usa roles de privilégio mínimo (fs_app / fs_audit), NÃO o administrador
    # do servidor. O administrador (db-password) só aparece em DB_OWNER_* mais abaixo.
    APP_DB_USER     = local.db_app_role
    APP_DB_PASSWORD = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.db_app_password.versionless_id})"

    # Banco de administração (logs + contas de admin)
    ADMIN_DB_HOST     = azurerm_postgresql_flexible_server.main.fqdn
    ADMIN_DB_PORT     = "5432"
    ADMIN_DB_NAME     = azurerm_postgresql_flexible_server_database.admin.name
    ADMIN_DB_USER     = local.db_audit_role
    ADMIN_DB_PASSWORD = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.db_audit_password.versionless_id})"

    # Sessões
    SESSION_SECRET       = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.session_secret.versionless_id})"
    ADMIN_SESSION_SECRET = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.admin_session_secret.versionless_id})"

    # Conta do painel administrativo — usuário e senha são sorteados de novo
    # a cada "terraform apply" (ver security.tf). Usamos o ID "versionless"
    # (igual aos outros segredos) porque colocar o ID versionado aqui deixa
    # o provider do Terraform inconsistente durante o apply. Em vez disso, o
    # null_resource.restart_for_admin_rotation logo abaixo força o restart
    # do App Service a cada apply, para ele reler o valor novo do Key Vault
    # imediatamente. No boot, o servidor apaga a conta de admin antiga e cria
    # só esta; a senha em texto puro só existe aqui (via Key Vault).
    ADMIN_SEED_USERNAME = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.admin_seed_username.versionless_id})"
    ADMIN_SEED_PASSWORD = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.admin_seed_password.versionless_id})"

    # Muda a cada apply -> mudança de configuração -> o App Service RELÊ os segredos do Key Vault
    # na hora (sem isso ficaria até 24 h com os valores antigos em cache). Não é segredo.
    SECRETS_ROTATION_MARKER = random_id.secrets_rotation_marker.hex
    },

    # Credencial DONA do banco: só para o bootstrap (criar roles/tabelas/grants) na subida do container.
    # Com db_bootstrap_in_app = false ela NÃO é entregue ao App Service (veja hardening.tf e o README).
    var.db_bootstrap_in_app ? {
      DB_OWNER_USER     = var.db_admin_login
      DB_OWNER_PASSWORD = "@Microsoft.KeyVault(SecretUri=\${azurerm_key_vault_secret.db_password.versionless_id})"
    } : {}
  )

  logs {
    http_logs {
      file_system {
        retention_in_days = 7
        retention_in_mb   = 35
      }
    }
  }

  depends_on = [
    time_sleep.rbac,
    null_resource.build_push,
    azurerm_postgresql_flexible_server_database.app,
    azurerm_postgresql_flexible_server_database.admin,
    null_resource.restart_db_for_preload, # pgaudit só carrega depois do restart do banco
    azurerm_key_vault_secret.data_enc_keys,
    azurerm_key_vault_secret.data_hmac_key,
    azurerm_key_vault_secret.db_app_password,
    azurerm_key_vault_secret.db_audit_password,
  ]
}

# Como ADMIN_SEED_USERNAME/PASSWORD usam o ID "versionless" do Key Vault, o
# App Service não percebe sozinho que o valor por trás mudou. Quem garante a
# releitura é o SECRETS_ROTATION_MARKER (mudança de configuração). Este
# restart extra fica como reforço, a cada apply.
resource "null_resource" "restart_for_admin_rotation" {
  triggers = {
    admin_user = random_string.admin_seed_username.result
    marker     = random_id.secrets_rotation_marker.hex # (random_password.id é sempre "none"; não servia de gatilho)
  }

  provisioner "local-exec" {
    command = "az webapp restart --name \${azurerm_linux_web_app.main.name} --resource-group \${azurerm_resource_group.main.name}"
  }

  depends_on = [
    azurerm_linux_web_app.main,
    azurerm_key_vault_secret.admin_seed_username,
    azurerm_key_vault_secret.admin_seed_password,
    azurerm_key_vault_secret.db_password, # troca de senha do banco já gravada antes do restart
  ]
}

resource "azurerm_monitor_diagnostic_setting" "app" {
  name                       = "diag-app"
  target_resource_id         = azurerm_linux_web_app.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category = "AppServiceHTTPLogs"
  }
  enabled_log {
    category = "AppServiceConsoleLogs"
  }
  enabled_log {
    category = "AppServiceAuditLogs"
  }
}
