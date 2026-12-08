# ---------------------------------------------------------------------------
# Jump host OPCIONAL, só para visualizar/exportar o PostgreSQL (que não tem
# acesso público nenhum) com DBeaver, pgAdmin ou psql via túnel SSH.
#
# Só existe se db_debug_my_ip estiver preenchido. Em branco (padrão), nada
# aqui é criado e o banco continua 100% privado.
#
# Por que uma VNet SEPARADA (vnet-jump) com peering?
#   Assinaturas Azure for Students costumam NÃO ter nenhum tamanho de VM
#   liberado em brazilsouth (erro SkuNotAvailable). Com a VM numa VNet própria,
#   ela pode ficar em OUTRA região (jumpbox_location, ex.: "eastus") e falar com
#   o banco em brazilsouth por peering global — o banco não muda de lugar e
#   continua sem IP público.
# ---------------------------------------------------------------------------
locals {
  create_jumpbox = var.db_debug_my_ip != ""
  jump_location  = var.jumpbox_location != "" ? var.jumpbox_location : var.location
  jump_vnet_cidr = "10.1.0.0/24" # não pode sobrepor 10.0.0.0/16 da VNet principal
  jump_subnet    = "10.1.0.0/28"

  # Terraform rodando no Windows? Decide a sintaxe dos comandos local-exec (cmd.exe x sh).
  is_windows = !startswith(pathexpand("~"), "/")

  jump_user         = "azureuser"
  db_viewer_role    = "fs_leitura" # role SOMENTE LEITURA para visualizar o banco (DBeaver/pgAdmin)
  jump_tunnel_port  = 15432        # porta local do túnel (15432 não briga com um Postgres instalado no PC)
  jump_ssh_opts     = "-i jumpbox_key.pem -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=jumpbox_known_hosts"
  jump_public_ip    = local.create_jumpbox ? azurerm_public_ip.jump[0].ip_address : ""
  jump_host_pub_key = local.create_jumpbox ? trimspace(tls_private_key.jump_host[0].public_key_openssh) : ""
}

# ----------------------------- rede do jump host -----------------------------
resource "azurerm_virtual_network" "jump" {
  count               = local.create_jumpbox ? 1 : 0
  name                = "vnet-jump-${local.name}"
  address_space       = [local.jump_vnet_cidr]
  location            = local.jump_location
  resource_group_name = azurerm_resource_group.main.name
  tags                = var.tags
}

resource "azurerm_subnet" "jump" {
  count                = local.create_jumpbox ? 1 : 0
  name                 = "snet-jump"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.jump[0].name
  address_prefixes     = [local.jump_subnet]
}

# Peering nos dois sentidos (funciona na mesma região ou entre regiões)
resource "azurerm_virtual_network_peering" "main_to_jump" {
  count                        = local.create_jumpbox ? 1 : 0
  name                         = "peer-main-to-jump"
  resource_group_name          = azurerm_resource_group.main.name
  virtual_network_name         = azurerm_virtual_network.main.name
  remote_virtual_network_id    = azurerm_virtual_network.jump[0].id
  allow_virtual_network_access = true
  allow_forwarded_traffic      = false
  allow_gateway_transit        = false
}

resource "azurerm_virtual_network_peering" "jump_to_main" {
  count                        = local.create_jumpbox ? 1 : 0
  name                         = "peer-jump-to-main"
  resource_group_name          = azurerm_resource_group.main.name
  virtual_network_name         = azurerm_virtual_network.jump[0].name
  remote_virtual_network_id    = azurerm_virtual_network.main.id
  allow_virtual_network_access = true
  allow_forwarded_traffic      = false
  allow_gateway_transit        = false
}

# O nome privado do banco precisa resolver também dentro da VNet do jump host
resource "azurerm_private_dns_zone_virtual_network_link" "postgres_jump" {
  count                 = local.create_jumpbox ? 1 : 0
  name                  = "link-postgres-jump"
  private_dns_zone_name = azurerm_private_dns_zone.postgres.name
  virtual_network_id    = azurerm_virtual_network.jump[0].id
  resource_group_name   = azurerm_resource_group.main.name
  registration_enabled  = false
  tags                  = var.tags
}

resource "azurerm_network_security_group" "jump" {
  count               = local.create_jumpbox ? 1 : 0
  name                = "nsg-jump-${local.name}"
  location            = local.jump_location
  resource_group_name = azurerm_resource_group.main.name
  tags                = var.tags

  # SSH só do SEU IP
  security_rule {
    name                       = "AllowSshFromMyIp"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "${var.db_debug_my_ip}/32"
    destination_address_prefix = "*"
  }

  # Sem esta regra, a regra padrão AllowVnetInBound deixaria a VNet do app
  # (via peering) abrir conexões NO jump host. Aqui nada mais entra.
  security_rule {
    name                       = "DenyAllOtherInbound"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "jump" {
  count                     = local.create_jumpbox ? 1 : 0
  subnet_id                 = azurerm_subnet.jump[0].id
  network_security_group_id = azurerm_network_security_group.jump[0].id
}

# Libera o jump host a falar com o Postgres na NSG do banco
resource "azurerm_network_security_rule" "db_from_jump" {
  count                       = local.create_jumpbox ? 1 : 0
  name                        = "AllowPostgresFromJump"
  priority                    = 110
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "5432"
  source_address_prefix       = local.jump_subnet
  destination_address_prefix  = "*"
  resource_group_name         = azurerm_resource_group.main.name
  network_security_group_name = azurerm_network_security_group.db.name
}

# ------------------------------- chaves SSH ----------------------------------
# Sua chave de login (arquivo jumpbox_key.pem, fica só na sua máquina e no state)
resource "tls_private_key" "jump" {
  count     = local.create_jumpbox ? 1 : 0
  algorithm = "ED25519"
}

# Chave de HOST da VM, gerada aqui e entregue à VM pelo cloud-init. Assim o seu
# ssh/scp/Terraform sabem de antemão qual é a "impressão digital" verdadeira do
# servidor (StrictHostKeyChecking=yes) — sem o "Are you sure you want to
# continue connecting (yes/no)?" e sem risco de man-in-the-middle.
resource "tls_private_key" "jump_host" {
  count     = local.create_jumpbox ? 1 : 0
  algorithm = "ED25519"
}

resource "local_sensitive_file" "jump_key" {
  count           = local.create_jumpbox ? 1 : 0
  filename        = "${path.module}/jumpbox_key.pem"
  content         = tls_private_key.jump[0].private_key_openssh
  file_permission = "0600"
}

resource "local_file" "jump_known_hosts" {
  count           = local.create_jumpbox ? 1 : 0
  filename        = "${path.module}/jumpbox_known_hosts"
  content         = "${local.jump_public_ip} ${local.jump_host_pub_key}\n"
  file_permission = "0644"
}

# --------------------------------- a VM --------------------------------------
resource "azurerm_public_ip" "jump" {
  count               = local.create_jumpbox ? 1 : 0
  name                = "pip-jump-${local.name}"
  location            = local.jump_location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = var.tags
}

resource "azurerm_network_interface" "jump" {
  count               = local.create_jumpbox ? 1 : 0
  name                = "nic-jump-${local.name}"
  location            = local.jump_location
  resource_group_name = azurerm_resource_group.main.name
  tags                = var.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.jump[0].id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.jump[0].id
  }
}

locals {
  # cloud-init: chave de host fixa, SSH endurecido e cliente PostgreSQL 16
  # (o pacote "postgresql-client" padrão do Ubuntu 22.04 é a versão 14, e o
  # pg_dump 14 RECUSA exportar um servidor 16 — por isso o repositório oficial PGDG).
  jump_cloud_init = local.create_jumpbox ? join("\n", [
    "#cloud-config",
    yamlencode({
      ssh_deletekeys  = true
      ssh_genkeytypes = []
      ssh_keys = {
        ed25519_private = tls_private_key.jump_host[0].private_key_openssh
        ed25519_public  = local.jump_host_pub_key
      }
      disable_root   = true
      ssh_pwauth     = false
      package_update = true
      packages       = ["ca-certificates", "curl", "gnupg", "python3", "unattended-upgrades"]
      write_files = [{
        path        = "/etc/ssh/sshd_config.d/99-fivesync.conf"
        permissions = "0644"
        content     = <<-EOT
          # Endurecimento do jump host FiveSync
          PasswordAuthentication no
          KbdInteractiveAuthentication no
          PermitRootLogin no
          AllowUsers ${local.jump_user}
          MaxAuthTries 3
          LoginGraceTime 30
          X11Forwarding no
          AllowAgentForwarding no
          PermitTunnel no
          GatewayPorts no
          # Túnel só "local" (-L) e só para o Postgres — a VM não vira proxy para mais nada
          AllowTcpForwarding local
          PermitOpen ${azurerm_postgresql_flexible_server.main.fqdn}:5432
        EOT
      }]
      runcmd = [
        ["bash", "-c", "install -d /usr/share/postgresql-common/pgdg && curl -fsSL --retry 5 -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc && echo \"deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(. /etc/os-release && echo $VERSION_CODENAME)-pgdg main\" > /etc/apt/sources.list.d/pgdg.list && apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql-client-16"],
        ["systemctl", "restart", "ssh"],
      ]
    })
  ]) : ""
}

resource "azurerm_linux_virtual_machine" "jump" {
  count                 = local.create_jumpbox ? 1 : 0
  name                  = "vm-jump-${local.name}"
  location              = local.jump_location
  resource_group_name   = azurerm_resource_group.main.name
  size                  = var.jumpbox_vm_size
  admin_username        = local.jump_user
  network_interface_ids = [azurerm_network_interface.jump[0].id]
  tags                  = var.tags

  disable_password_authentication = true
  admin_ssh_key {
    username   = local.jump_user
    public_key = tls_private_key.jump[0].public_key_openssh
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = "latest"
  }

  custom_data = base64encode(local.jump_cloud_init)

  depends_on = [azurerm_subnet_network_security_group_association.jump]
}

# Desliga a VM sozinha todo dia (economiza crédito do Azure for Students).
# Opcional: exige o provider Microsoft.DevTestLab registrado (veja o README).
resource "azurerm_dev_test_global_vm_shutdown_schedule" "jump" {
  count                 = local.create_jumpbox && var.jumpbox_auto_shutdown_time != "" ? 1 : 0
  virtual_machine_id    = azurerm_linux_virtual_machine.jump[0].id
  location              = local.jump_location
  enabled               = true
  daily_recurrence_time = var.jumpbox_auto_shutdown_time
  timezone              = "E. South America Standard Time"
  tags                  = var.tags

  notification_settings {
    enabled = false
  }
}

# ------------------- role SOMENTE LEITURA para visualização -------------------
# Para mostrar o banco (DBeaver/pgAdmin) você NÃO usa mais o administrador do
# servidor: usa "fs_leitura", que só consegue fazer SELECT (e nem isso nas
# tabelas de sessão). Senha gerada aqui e guardada no Key Vault.
resource "random_password" "db_viewer" {
  count   = local.create_jumpbox ? 1 : 0
  length  = 32
  special = false
}

resource "azurerm_key_vault_secret" "db_viewer_password" {
  count        = local.create_jumpbox ? 1 : 0
  name         = "db-leitura-password"
  value        = random_password.db_viewer[0].result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.rbac]
}

locals {
  # Arquivo de ambiente enviado à VM só durante o provisionamento e apagado em seguida.
  jump_env = local.create_jumpbox ? join("\n", [
    "PGHOST=${azurerm_postgresql_flexible_server.main.fqdn}",
    "PGPORT=5432",
    "PGUSER=${var.db_admin_login}",
    "PGPASSWORD=${random_password.db.result}",
    "APP_DB=${azurerm_postgresql_flexible_server_database.app.name}",
    "ADMIN_DB=${azurerm_postgresql_flexible_server_database.admin.name}",
    "VIEWER_ROLE=${local.db_viewer_role}",
    "VIEWER_PASSWORD=${random_password.db_viewer[0].result}",
    "",
  ]) : ""

  jump_remote_dir = "/home/${local.jump_user}"

  # Download dos .sql da VM para ./exports (cmd.exe no Windows, sh no Linux/Mac).
  # No Windows, o icacls deixa a chave legível só por você (senão o OpenSSH recusa o arquivo).
  jump_download_cmd = local.is_windows ? (
    "icacls jumpbox_key.pem /inheritance:r /grant:r \"%USERNAME%:F\" >NUL 2>&1 & scp ${local.jump_ssh_opts} ${local.jump_user}@${local.jump_public_ip}:exports/* exports/"
    ) : (
    "chmod 600 jumpbox_key.pem && scp ${local.jump_ssh_opts} '${local.jump_user}@${local.jump_public_ip}:exports/*' exports/"
  )
}

# Cria/atualiza o role fs_leitura (roda uma vez por VM / troca de senha).
resource "null_resource" "jump_db_setup" {
  count = local.create_jumpbox ? 1 : 0

  triggers = {
    vm           = azurerm_linux_virtual_machine.jump[0].id
    admin_pw_ver = var.db_admin_password_version
    viewer_pw    = sha256(random_password.db_viewer[0].result)
    script       = filesha256("${path.module}/scripts/jumpbox/fivesync-db.sh")
  }

  connection {
    type        = "ssh"
    host        = local.jump_public_ip
    user        = local.jump_user
    private_key = tls_private_key.jump[0].private_key_openssh
    host_key    = local.jump_host_pub_key
    timeout     = "10m"
  }

  provisioner "file" {
    content     = local.jump_env
    destination = "${local.jump_remote_dir}/.fivesync.env"
  }

  provisioner "file" {
    source      = "${path.module}/scripts/jumpbox/fivesync-db.sh"
    destination = "${local.jump_remote_dir}/fivesync-db.sh"
  }

  provisioner "remote-exec" {
    inline = [
      "set -e",
      "chmod 600 ~/.fivesync.env",
      "sed -i 's/\\r$//' ~/fivesync-db.sh ~/.fivesync.env",
      "rc=0; bash ~/fivesync-db.sh setup || rc=$?; rm -f ~/.fivesync.env; exit $rc",
    ]
  }

  depends_on = [
    azurerm_virtual_network_peering.main_to_jump,
    azurerm_virtual_network_peering.jump_to_main,
    azurerm_private_dns_zone_virtual_network_link.postgres_jump,
    azurerm_network_security_rule.db_from_jump,
    null_resource.restart_db_for_preload,
    null_resource.restart_for_admin_rotation, # o app já subiu e criou as tabelas
  ]
}

# Pasta local que recebe os .sql (criada junto com as instruções de entrega)
resource "local_file" "exports_readme" {
  count    = local.create_jumpbox && var.db_export_sql ? 1 : 0
  filename = "${path.module}/exports/COMO-ENTREGAR.txt"
  content  = file("${path.module}/scripts/jumpbox/COMO-ENTREGAR.txt")
}

# Exporta os dois bancos em .sql quando db_export_sql = true, e baixa para ./exports.
# D-06: roda só quando db_export_trigger muda (sob demanda) — não mais a cada apply.
resource "null_resource" "db_export" {
  count = local.create_jumpbox && var.db_export_sql ? 1 : 0

  triggers = {
    gatilho = var.db_export_trigger
  }

  connection {
    type        = "ssh"
    host        = local.jump_public_ip
    user        = local.jump_user
    private_key = tls_private_key.jump[0].private_key_openssh
    host_key    = local.jump_host_pub_key
    timeout     = "10m"
  }

  provisioner "file" {
    content     = local.jump_env
    destination = "${local.jump_remote_dir}/.fivesync.env"
  }

  provisioner "file" {
    source      = "${path.module}/scripts/jumpbox/fivesync-db.sh"
    destination = "${local.jump_remote_dir}/fivesync-db.sh"
  }

  provisioner "file" {
    source      = "${path.module}/scripts/verify-db-security.sql"
    destination = "${local.jump_remote_dir}/verify-db-security.sql"
  }

  provisioner "remote-exec" {
    inline = [
      "set -e",
      "chmod 600 ~/.fivesync.env",
      "sed -i 's/\\r$//' ~/fivesync-db.sh ~/.fivesync.env ~/verify-db-security.sql",
      "rc=0; bash ~/fivesync-db.sh export || rc=$?; rm -f ~/.fivesync.env; exit $rc",
    ]
  }

  provisioner "local-exec" {
    command = local.jump_download_cmd
  }

  # Não deixa cópia do dump na VM
  provisioner "remote-exec" {
    inline = ["rm -rf ~/exports ~/.fivesync.env"]
  }

  depends_on = [
    null_resource.jump_db_setup,
    local_file.exports_readme,
    local_sensitive_file.jump_key,
    local_file.jump_known_hosts,
  ]
}
