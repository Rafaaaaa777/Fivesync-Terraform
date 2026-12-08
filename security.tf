resource "azurerm_user_assigned_identity" "app" {
  name                = "id-${local.name}-app"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = var.tags
}

# Senha do administrador do servidor PostgreSQL (nunca fica em .tf nem em variável)
resource "random_password" "db" {
  length      = 32
  special     = false
  min_upper   = 2
  min_lower   = 2
  min_numeric = 2
}

# Chaves de assinatura dos cookies de sessão (clientes e administradores)
resource "random_password" "session_secret" {
  length  = 48
  special = false
}

resource "random_password" "admin_session_secret" {
  length  = 48
  special = false
}

# Usuário e senha do painel administrativo (/admin) — gerados de novo a cada
# "terraform apply" (o "keepers" com timestamp() força a troca sempre), para
# que nenhuma credencial de admin sobreviva entre implantações. O servidor
# apaga qualquer conta de admin antiga e recria só esta a cada subida do
# container; só o hash da senha fica salvo no banco.
resource "random_string" "admin_seed_username" {
  length  = 10
  upper   = true
  lower   = true
  numeric = true
  special = false
  keepers = {
    rotate_on_every_apply = timestamp()
  }
}

resource "random_password" "admin_seed_password" {
  length      = 20
  special     = true
  min_upper   = 2
  min_lower   = 2
  min_numeric = 2
  min_special = 2
  keepers = {
    rotate_on_every_apply = timestamp()
  }
}

resource "azurerm_key_vault" "main" {
  name                = "kv-${local.name}-${local.suffix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"
  tags                = var.tags

  rbac_authorization_enabled = true
  purge_protection_enabled   = true
  soft_delete_retention_days = 7
}

# Quem roda o terraform precisa poder gravar os segredos
resource "azurerm_role_assignment" "kv_deployer" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "azurerm_role_assignment" "kv_app" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

resource "azurerm_role_assignment" "acr_pull" {
  scope                = azurerm_container_registry.main.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

# RBAC leva alguns segundos para propagar; sem a espera o 1º start pode falhar
resource "time_sleep" "rbac" {
  create_duration = "60s"
  depends_on = [
    azurerm_role_assignment.kv_deployer,
    azurerm_role_assignment.kv_app,
    azurerm_role_assignment.acr_pull,
  ]
}

resource "azurerm_key_vault_secret" "db_password" {
  name         = "db-password"
  value        = random_password.db.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

resource "azurerm_key_vault_secret" "session_secret" {
  name         = "session-secret"
  value        = random_password.session_secret.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

resource "azurerm_key_vault_secret" "admin_session_secret" {
  name         = "admin-session-secret"
  value        = random_password.admin_session_secret.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

resource "azurerm_key_vault_secret" "admin_seed_username" {
  name         = "admin-seed-username"
  value        = random_string.admin_seed_username.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

resource "azurerm_key_vault_secret" "admin_seed_password" {
  name         = "admin-seed-password"
  value        = random_password.admin_seed_password.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}
