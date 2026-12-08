output "url_acesso_app" {
  description = "URL pública da loja — é esta que você passa para os outros times testarem"
  value       = "https://${azurerm_linux_web_app.main.default_hostname}"
}

output "url_painel_admin" {
  description = "URL do painel administrativo (logs)"
  value       = "https://${azurerm_linux_web_app.main.default_hostname}/admin"
}

output "acr_login_server" {
  value = azurerm_container_registry.main.login_server
}

output "imagem_publicada" {
  value = local.image
}

output "postgres_fqdn" {
  description = "Endereço privado do servidor PostgreSQL (só resolve dentro da VNet)"
  value       = azurerm_postgresql_flexible_server.main.fqdn
}

output "app_db_name" {
  value = azurerm_postgresql_flexible_server_database.app.name
}

output "admin_db_name" {
  value = azurerm_postgresql_flexible_server_database.admin.name
}

output "key_vault" {
  value = azurerm_key_vault.main.name
}

output "admin_username" {
  description = "Usuário do painel administrativo — sorteado de novo a cada apply, guarde-o (não pode ser recuperado depois)"
  value       = random_string.admin_seed_username.result
  sensitive   = true
}

output "admin_seed_password" {
  description = "Senha do painel administrativo — sorteada de novo a cada apply, guarde-a (só o hash fica salvo no banco)"
  value       = random_password.admin_seed_password.result
  sensitive   = true
}

output "jumpbox_tunnel_comando" {
  description = "Rode este comando (em outro terminal, deixe aberto) para abrir o túnel até o Postgres. Só existe se db_debug_my_ip foi definido."
  value = local.create_jumpbox ? "ssh ${local.jump_ssh_opts} -N -L ${local.jump_tunnel_port}:${azurerm_postgresql_flexible_server.main.fqdn}:5432 ${local.jump_user}@${azurerm_public_ip.jump[0].ip_address}" : "Defina db_debug_my_ip em terraform.tfvars e rode terraform apply para criar o jump host."
}

output "jumpbox_depois_do_tunel" {
  description = "Com o túnel acima aberto, conecte seu cliente (psql/DBeaver/pgAdmin) em localhost:5432 com estas infos"
  value = local.create_jumpbox ? "host=localhost porta=${local.jump_tunnel_port} usuário=${local.db_viewer_role} (somente leitura) senha=(Key Vault, segredo db-leitura-password) bancos=${azurerm_postgresql_flexible_server_database.app.name} e ${azurerm_postgresql_flexible_server_database.admin.name} — sslmode=require" : null
}
