# ---------------------------------------------------------------------------
# Endurecimento (hardening) do FiveSync
#
#  - Roles de banco de privilégio mínimo (fs_app / fs_audit) com senha própria
#  - Chaves de criptografia de campo (AES-256-GCM) e de índice cego (HMAC)
#  - Marcador de rotação que força o App Service a reler o Key Vault a cada apply
#  - pgaudit no PostgreSQL (auditoria de DDL e de mudanças em roles)
#
# Tudo é gerado pelo Terraform e guardado só no Key Vault (e no tfstate).
# Nenhum valor secreto fica escrito em arquivo .tf.
# ---------------------------------------------------------------------------

variable "db_ssl_verify" {
  description = "Como o app valida o TLS do PostgreSQL: \"ca\" (padrão: cifra e valida a cadeia do certificado), \"full\" (ca + nome do host) ou \"require\" (só cifra; uso excepcional)."
  type        = string
  default     = "ca"

  validation {
    condition     = contains(["require", "ca", "full"], var.db_ssl_verify)
    error_message = "db_ssl_verify deve ser \"require\", \"ca\" ou \"full\"."
  }
}

variable "db_bootstrap_in_app" {
  description = "true (padrão) = o container recebe a credencial dona do banco (fsadmin) e cria roles, tabelas e permissões ao subir. false = o bootstrap é feito por fora e o App Service só recebe os roles de privilégio mínimo."
  type        = bool
  default     = true
}

variable "db_enable_pgaudit" {
  description = "true = carrega a extensão pgaudit no PostgreSQL (exige um restart do servidor, feito automaticamente pelo apply)."
  type        = bool
  default     = true
}

locals {
  db_app_role   = "fs_app"   # acessa só o banco fivesyncapp
  db_audit_role = "fs_audit" # acessa só o banco fivesyncadmin

  # Valor padrão do Azure (pg_cron, pg_stat_statements) + pgaudit
  db_preload_libraries = var.db_enable_pgaudit ? "pg_cron,pg_stat_statements,pgaudit" : "pg_cron,pg_stat_statements"
}

# ------------------------------- senhas dos roles -------------------------------
resource "random_password" "db_app" {
  length      = 32
  special     = false
  min_upper   = 2
  min_lower   = 2
  min_numeric = 2
}

resource "random_password" "db_audit" {
  length      = 32
  special     = false
  min_upper   = 2
  min_lower   = 2
  min_numeric = 2
}

resource "azurerm_key_vault_secret" "db_app_password" {
  name         = "db-app-password"
  value        = random_password.db_app.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

resource "azurerm_key_vault_secret" "db_audit_password" {
  name         = "db-audit-password"
  value        = random_password.db_audit.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

# ------------------------- chaves de criptografia de campo -------------------------
# DATA_ENC_KEYS = lista "id:chave_base64" separada por vírgula. A PRIMEIRA é a chave
# atual (cifra os dados novos); as demais só decifram dados antigos. Para rotacionar,
# acrescente uma chave nova no início sem remover as antigas.
resource "random_bytes" "data_enc_key_v1" {
  length = 32 # AES-256
}

resource "random_bytes" "data_hmac_key" {
  length = 32 # HMAC-SHA256 (índice cego, pseudônimos e pepper das senhas)
}

resource "azurerm_key_vault_secret" "data_enc_keys" {
  name         = "data-enc-keys"
  value        = "v1:${random_bytes.data_enc_key_v1.base64}"
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

resource "azurerm_key_vault_secret" "data_hmac_key" {
  name         = "data-hmac-key"
  value        = random_bytes.data_hmac_key.base64
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

# -------------------------------- marcador de rotação --------------------------------
# Muda a cada apply. Vai para as app settings (SECRETS_ROTATION_MARKER), o que é uma
# mudança de configuração: o App Service reinicia e relê na hora as referências ao Key Vault.
resource "random_id" "secrets_rotation_marker" {
  byte_length = 8
  keepers = {
    rotate_on_every_apply = timestamp()
  }
}

# ------------------------------------ pgaudit ------------------------------------
resource "azurerm_postgresql_flexible_server_configuration" "shared_preload_libraries" {
  name      = "shared_preload_libraries"
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = local.db_preload_libraries

  # O Azure recusa duas mudanças de parâmetro ao mesmo tempo no mesmo servidor
  depends_on = [
    azurerm_postgresql_flexible_server_configuration.require_ssl,
    azurerm_postgresql_flexible_server_configuration.log_connections,
  ]
}

# Libera o CREATE EXTENSION pgaudit (feito pelo bootstrap do app)
resource "azurerm_postgresql_flexible_server_configuration" "azure_extensions" {
  count     = var.db_enable_pgaudit ? 1 : 0
  name      = "azure.extensions"
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = "PGAUDIT"

  depends_on = [azurerm_postgresql_flexible_server_configuration.shared_preload_libraries]
}

# DDL e mudanças em roles/permissões. Não registra SELECT/INSERT (isso logaria dados de clientes).
resource "azurerm_postgresql_flexible_server_configuration" "pgaudit_log" {
  count     = var.db_enable_pgaudit ? 1 : 0
  name      = "pgaudit.log"
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = "DDL,ROLE"

  depends_on = [azurerm_postgresql_flexible_server_configuration.azure_extensions]
}

# shared_preload_libraries só vale depois de reiniciar o servidor.
resource "null_resource" "restart_db_for_preload" {
  triggers = {
    libraries = local.db_preload_libraries
    server    = azurerm_postgresql_flexible_server.main.id
  }

  provisioner "local-exec" {
    command = "az postgres flexible-server restart --name ${azurerm_postgresql_flexible_server.main.name} --resource-group ${azurerm_resource_group.main.name}"
  }

  depends_on = [
    azurerm_postgresql_flexible_server_configuration.shared_preload_libraries,
    azurerm_postgresql_flexible_server_configuration.azure_extensions,
    azurerm_postgresql_flexible_server_configuration.pgaudit_log,
    azurerm_postgresql_flexible_server_configuration.require_ssl,
    azurerm_postgresql_flexible_server_configuration.log_connections,
  ]
}
