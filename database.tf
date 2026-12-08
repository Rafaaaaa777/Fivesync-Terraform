resource "azurerm_postgresql_flexible_server" "main" {
  name                = "psql-${local.name}-${local.suffix}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = var.tags

  version                = "16"
  administrator_login    = var.db_admin_login
  administrator_password = random_password.db.result

  # Só existe dentro da VNet: sem IP público, sem regra de firewall
  delegated_subnet_id           = azurerm_subnet.db.id
  private_dns_zone_id           = azurerm_private_dns_zone.postgres.id
  public_network_access_enabled = false

  sku_name   = var.db_sku
  storage_mb = 32768

  backup_retention_days        = 7
  geo_redundant_backup_enabled = false

  authentication {
    password_auth_enabled         = true
    active_directory_auth_enabled = false
  }

  lifecycle {
    ignore_changes = [zone]
  }

  depends_on = [azurerm_private_dns_zone_virtual_network_link.postgres]
}

# Banco da aplicação: usuários, carrinho, pedidos
resource "azurerm_postgresql_flexible_server_database" "app" {
  name      = var.app_db_name
  server_id = azurerm_postgresql_flexible_server.main.id
  collation = "en_US.utf8"
  charset   = "UTF8"
}

# Banco de administração: log de tudo que acontece + contas de administrador
# (senha sempre com hash). Fica separado do banco da aplicação — mesmo que a
# aplicação seja comprometida, quem a atacar não enxerga logs nem credenciais
# de administrador, porque está em outro banco de dados.
resource "azurerm_postgresql_flexible_server_database" "admin" {
  name      = var.admin_db_name
  server_id = azurerm_postgresql_flexible_server.main.id
  collation = "en_US.utf8"
  charset   = "UTF8"
}

# Conexão sempre criptografada
resource "azurerm_postgresql_flexible_server_configuration" "require_ssl" {
  name      = "require_secure_transport"
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = "on"
}

resource "azurerm_postgresql_flexible_server_configuration" "log_connections" {
  name      = "log_connections"
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = "on"

  # uma mudança de parâmetro por vez (o Azure recusa alterações simultâneas)
  depends_on = [azurerm_postgresql_flexible_server_configuration.require_ssl]
}
