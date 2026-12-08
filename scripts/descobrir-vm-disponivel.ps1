<#
  FiveSync — descobre quais tamanhos de VM a SUA assinatura pode usar para o
  jump host, em cada região. Útil quando o apply falha com SkuNotAvailable
  (comum no Azure for Students em brazilsouth).

  Uso (PowerShell, depois de "az login"):
    .\scripts\descobrir-vm-disponivel.ps1
    .\scripts\descobrir-vm-disponivel.ps1 -Regioes eastus,eastus2 -Tamanhos Standard_B1s,Standard_B2s

  Escolha uma linha "LIBERADO" e coloque no terraform.tfvars:
    jumpbox_location = "<regiao>"
    jumpbox_vm_size  = "<tamanho>"
#>
param(
  [string[]]$Regioes  = @("brazilsouth", "eastus", "eastus2", "southcentralus", "westus2", "westeurope"),
  [string[]]$Tamanhos = @("Standard_B1s", "Standard_B1ms", "Standard_B2s", "Standard_B2ats_v2", "Standard_B1ls")
)

$ErrorActionPreference = "Stop"
if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw "Azure CLI (az) não encontrado. Instale e rode 'az login'." }

foreach ($regiao in $Regioes) {
  Write-Host "`n== $regiao" -ForegroundColor Cyan
  $skus = az vm list-skus --location $regiao --resource-type virtualMachines --all --output json | ConvertFrom-Json
  foreach ($tamanho in $Tamanhos) {
    $sku = $skus | Where-Object { $_.name -eq $tamanho } | Select-Object -First 1
    if (-not $sku) { Write-Host ("  {0,-20} não existe nesta região" -f $tamanho) -ForegroundColor DarkGray; continue }
    $bloqueio = $sku.restrictions | Where-Object { $_.reasonCode -eq "NotAvailableForSubscription" -and $_.type -eq "Location" }
    if ($bloqueio) { Write-Host ("  {0,-20} bloqueado para a sua assinatura" -f $tamanho) -ForegroundColor Red }
    else           { Write-Host ("  {0,-20} LIBERADO" -f $tamanho) -ForegroundColor Green }
  }
}
