variable "subscription_id" {
  description = "ID da subscription Azure (az account show --query id -o tsv)"
  type        = string

  # Evita o erro de antes (subscription_id = "yes"): só aceita um GUID de verdade
  validation {
    condition     = can(regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", var.subscription_id))
    error_message = "subscription_id precisa ser o ID (GUID) da assinatura, ex.: 1a2b3c4d-1111-2222-3333-444455556666. Pegue com: az account show --query id -o tsv"
  }
}

variable "location" {
  description = "Região Azure. Se der erro de região restrita, troque (ex.: eastus2, brazilsouth)"
  type        = string
  default     = "brazilsouth"
}

variable "project" {
  description = "Prefixo usado nos nomes dos recursos (minúsculas, sem espaços)"
  type        = string
  default     = "fivesync"
}

variable "db_admin_login" {
  description = "Login do administrador do servidor PostgreSQL (a senha é gerada automaticamente)"
  type        = string
  default     = "fsadmin"
}

variable "app_db_name" {
  description = "Nome do banco de dados da aplicação (clientes, carrinho, pedidos)"
  type        = string
  default     = "fivesyncapp"
}

variable "admin_db_name" {
  description = "Nome do banco de dados de administração (logs + contas de admin)"
  type        = string
  default     = "fivesyncadmin"
}

variable "app_sku" {
  description = "SKU do App Service Plan (B1 é o menor com VNet Integration)"
  type        = string
  default     = "B1"
}

variable "db_sku" {
  description = "SKU do servidor PostgreSQL Flexible Server"
  type        = string
  default     = "B_Standard_B1ms"
}

variable "build_and_push_image" {
  description = "true = o terraform apply faz docker build + push para o ACR (exige Docker e Azure CLI na sua máquina)"
  type        = bool
  default     = true
}

variable "db_debug_my_ip" {
  description = "Seu IP público IPv4 (só o IP, sem /32). Preenchido = cria o jump host para visualizar/exportar o Postgres; em branco (padrão) = nada é criado e o banco continua 100% privado. Descubra com: (Invoke-RestMethod https://api.ipify.org)  ou  curl -s https://api.ipify.org"
  type        = string
  default     = ""

  validation {
    condition     = var.db_debug_my_ip == "" || (can(regex("^(\\d{1,3}\\.){3}\\d{1,3}$", var.db_debug_my_ip)) && can(cidrhost("${var.db_debug_my_ip}/32", 0)))
    error_message = "db_debug_my_ip precisa ser um IPv4 simples (ex.: 189.10.20.30), sem /32 e sem espaços — ou vazio."
  }
}

variable "tags" {
  description = "Tags aplicadas a todos os recursos"
  type        = map(string)
  default = {
    projeto  = "fivesync"
    ambiente = "simulacao"
  }
}
variable "jumpbox_vm_size" {
  description = "Tamanho da VM do jump host. Se der SkuNotAvailable, NÃO fique chutando: rode scripts/descobrir-vm-disponivel.ps1, que lista os tamanhos liberados para a SUA assinatura em cada região."
  type        = string
  default     = "Standard_B1s"
}

variable "jumpbox_location" {
  description = "Região da VM do jump host. Vazio = mesma região do resto (var.location). Se nenhum tamanho de VM estiver liberado em brazilsouth (comum no Azure for Students), use outra, ex.: \"eastus\" — a VM fala com o banco por peering global e o banco continua em brazilsouth, privado."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[a-z0-9]*$", var.jumpbox_location))
    error_message = "jumpbox_location é o nome curto da região, em minúsculas e sem espaços (ex.: eastus, eastus2, brazilsouth)."
  }
}

variable "jumpbox_auto_shutdown_time" {
  description = "Hora (HHMM, horário de Brasília) para desligar a VM do jump host todo dia, ex.: \"2300\". Vazio = não agenda. Exige o provider Microsoft.DevTestLab registrado."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^$|^([01][0-9]|2[0-3])[0-5][0-9]$", var.jumpbox_auto_shutdown_time))
    error_message = "jumpbox_auto_shutdown_time deve ser HHMM (ex.: 2300) ou vazio."
  }
}

variable "db_export_sql" {
  description = "true = liga a exportação dos dois bancos para a pasta ./exports da sua máquina (ver db_export_trigger para controlar QUANDO ela roda)."
  type        = bool
  default     = true
}

# D-06: antes, com db_export_sql = true, a exportação rodava a CADA terraform apply (trigger =
# timestamp()), mesmo sem o conteúdo do banco ter mudado — mais cópias dos dados pessoais espalhadas
# sem necessidade. Agora só roda quando você muda este valor de propósito (ex.: "1" -> "2"), do mesmo
# jeito que db_admin_password_version.
variable "db_export_trigger" {
  description = "Mude este valor (ex.: \"2\", \"3\"...) e rode terraform apply para gerar uma exportação NOVA. Deixar igual não gera export de novo."
  type        = string
  default     = "1"
}

variable "db_admin_password_version" {
  description = "Troque este valor (ex.: \"2\", \"3\"...) e rode terraform apply para gerar uma senha NOVA para o administrador do PostgreSQL (fsadmin). Use sempre que a senha vazar."
  type        = string
  default     = "1"
}
