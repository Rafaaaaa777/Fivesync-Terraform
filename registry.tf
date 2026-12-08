resource "azurerm_container_registry" "main" {
  name                = "acr\${local.name}\${local.suffix}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  tags                = var.tags

  sku                            = "Basic"
  admin_enabled                  = false # sem usuário/senha de admin
  anonymous_pull_enabled         = false
  public_network_access_enabled  = true
}

# A tag da imagem é o hash do conteúdo de ./app: mudou o código -> nova tag
# -> novo build/push -> o App Service troca a imagem sozinho.
locals {
  app_files = fileset("\${path.module}/app", "**")
  image_tag = substr(sha1(join("", [for f in sort(tolist(local.app_files)) : filesha1("\${path.module}/app/\${f}")])), 0, 12)
  image     = "\${azurerm_container_registry.main.login_server}/\${local.name}:\${local.image_tag}"
}

resource "null_resource" "build_push" {
  count = var.build_and_push_image ? 1 : 0

  triggers = {
    image = local.image
  }

  # Um comando só, com && (funciona em bash, cmd e PowerShell 7).
  # --platform linux/amd64 evita imagem ARM quando o build é num Mac M1/M2.
  provisioner "local-exec" {
    command = "az acr login --name \${azurerm_container_registry.main.name} && docker build --platform linux/amd64 -t \${local.image} \${path.module}/app && docker push \${local.image}"
  }

  depends_on = [azurerm_container_registry.main]
}
