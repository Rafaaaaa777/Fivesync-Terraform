# FiveSync — Terraform (Azure)

Sobe o marketplace FiveSync na Azure: **App Service (container Docker)** + **dois bancos PostgreSQL** (aplicação e administração) + **painel administrativo com log de tudo que acontece**.



> **Importante antes de executar o Terraform:** esta publicação contém os arquivos de infraestrutura `.tf`, o exemplo de variáveis, o `.gitignore` e esta documentação. Os diretórios `app/` e `scripts/` ainda precisam ser copiados da distribuição original `fivesync-terraform.zip` para a raiz do repositório. O `registry.tf` usa `app/` como contexto do build Docker e o `jumpbox.tf` referencia arquivos em `scripts/`; sem esses diretórios, o `terraform plan/apply` não estará pronto para execução. Extraia o ZIP original na raiz antes de continuar.

## Arquitetura

```
Internet ──HTTPS──> App Service (container Node/Express, usuário não-root)
                       │ VNet Integration (snet-app)
                       ▼
            Servidor PostgreSQL Flexible (privado, sem IP público, TLS obrigatório)
              ├── banco "fivesyncapp"   → usuários, carrinho, pedidos      (role fs_app)
              └── banco "fivesyncadmin" → logs + contas de admin (hash)    (role fs_audit)

ACR (imagem)  ──AcrPull (identidade gerenciada)──> App Service
Key Vault (senhas e segredos) ──Secrets User (identidade gerenciada)──> App Service
Log Analytics <── logs do App Service
```

Os dois bancos ficam no **mesmo servidor PostgreSQL** (mais barato e simples de administrar), mas são bancos de dados separados, cada um acessado por um usuário de banco próprio: `fs_app` só conecta no `fivesyncapp` e `fs_audit` só no `fivesyncadmin`. Se a parte pública da loja for comprometida num teste, quem a atacar não chega aos logs nem às credenciais de administrador.

## Estrutura do repositório

| Caminho | Conteúdo |
|---|---|
| `provider.tf`, `variables.tf`, `outputs.tf` | providers, entradas e saídas |
| `network.tf` | resource group, VNet, subnets, NSG do banco, DNS privado |
| `database.tf` | PostgreSQL Flexible Server e os dois bancos |
| `security.tf` | identidade gerenciada, Key Vault, RBAC e segredos |
| `hardening.tf` | roles `fs_app`/`fs_audit`, chaves de criptografia, rotação de segredos, pgaudit |
| `registry.tf` | Container Registry e build/push da imagem |
| `compute.tf` | App Service, Log Analytics e diagnóstico |
| `jumpbox.tf` | jump host opcional para ver/exportar o banco |
| `app/server.js` | backend Node.js/Express |
| `app/db-bootstrap.js` | cria roles, tabelas e permissões na subida do container |
| `app/field-crypto.js` | criptografia de campo (AES-256-GCM), índice cego e pepper das senhas |
| `app/security-utils.js` | IP do cliente, checagem de origem, caminhos bloqueados, bloqueio de login |
| `app/public/` | front-end da loja e do painel `/admin` (única pasta servida pela web) |
| `scripts/jumpbox/fivesync-db.sh` | role somente leitura e exportação dos bancos (roda na VM) |
| `scripts/verify-db-security.sql` | relatório de segurança gerado junto com a exportação |
| `scripts/descobrir-vm-disponivel.ps1` | lista os tamanhos de VM liberados para a sua assinatura |

## Pré-requisitos

- Terraform >= 1.5, Azure CLI, **Docker** (rodando)
- Permissão de *Owner* (ou Contributor + User Access Administrator) na subscription — o projeto cria role assignments

```bash
az login
az account set --subscription "<ID>"

# uma vez só, por subscription
for p in Microsoft.Web Microsoft.DBforPostgreSQL Microsoft.Network Microsoft.ContainerRegistry \
         Microsoft.KeyVault Microsoft.Storage Microsoft.ManagedIdentity \
         Microsoft.OperationalInsights Microsoft.Insights Microsoft.Authorization \
         Microsoft.Compute; do
  az provider register --namespace $p
done
```
No PowerShell, rode um `az provider register --namespace <nome>` por linha em vez do `for`.

## Subir

```bash
cp terraform.tfvars.example terraform.tfvars   # preencha subscription_id
terraform init
terraform validate
terraform plan
terraform apply
```

O `apply` cria a infraestrutura, faz `docker build` + `docker push` da pasta `app/` para o ACR e aponta o App Service para a imagem. Leva de 10 a 15 minutos — o PostgreSQL é a parte mais lenta.

## Depois do apply: pegue a URL e a senha do admin

```bash
terraform output url_acesso_app        # endpoint para passar aos outros times
terraform output url_painel_admin      # endpoint do painel de logs
terraform output admin_username
terraform output -raw admin_seed_password   # só funciona uma vez; anote a senha
```

A senha do painel administrativo só existe em texto puro neste output do Terraform (e no Key Vault). Assim que o servidor sobe, ele já salva apenas o **hash bcrypt** dela no banco `fivesyncadmin` — não tem como recuperar a senha depois, só trocar a conta (veja "Trocar a senha do admin" abaixo).

## Testar localmente antes de publicar (opcional)

```bash
cd app
cp .env.example .env
docker compose up --build
```
Preencha todos os valores do `.env` antes de subir. As chaves podem ser geradas assim:

```bash
echo "DATA_ENC_KEYS=v1:$(openssl rand -base64 32)"
echo "DATA_HMAC_KEY=$(openssl rand -base64 32)"
openssl rand -hex 24   # para senhas e SESSION_SECRET / ADMIN_SESSION_SECRET
```

Acesse `http://localhost:8080` (loja) e `http://localhost:8080/admin` (usuário e senha definidos por você em `ADMIN_SEED_USERNAME` e `ADMIN_SEED_PASSWORD` no `.env`).

## O que passar para os outros times

- **Endpoint da loja:** `terraform output url_acesso_app` — é nela que eles testam cadastro, login, carrinho e checkout.
- As rotas da API ficam todas sob `/api/*` (lista completa abaixo), então quem for testar pode bater direto nelas também.
- **Não precisa passar o endpoint do `/admin`** nem a senha de administrador para outros times — esse painel é só para a sua equipe acompanhar os logs.

### Rotas da API (para o outro time testar)

| Rota | Método | Autenticação | O que faz |
|---|---|---|---|
| `/api/health` | GET | — | Verifica se o backend está no ar |
| `/api/csrf-token` | GET | — | Retorna o token exigido em todo POST/PATCH/DELETE |
| `/api/auth/register` | POST | — | Cria conta (nome, e-mail, senha 8+ caracteres) |
| `/api/auth/login` | POST | — | Login |
| `/api/auth/me` | GET | sessão | Dados da conta logada |
| `/api/auth/logout` | POST | sessão | Encerra a sessão |
| `/api/cart` | GET | sessão | Carrinho do cliente logado |
| `/api/cart/items` | POST | sessão | Adiciona produto ao carrinho |
| `/api/cart/items/:id` | PATCH | sessão | Muda a quantidade |
| `/api/cart/items/:id` | DELETE | sessão | Remove item |
| `/api/orders` | POST | sessão | Finaliza o pedido simulado (PIX/débito/crédito/boleto) |
| `/api/orders` | GET | sessão | Histórico de pedidos do cliente |

Toda requisição POST/PATCH/DELETE precisa do cabeçalho `X-CSRF-Token` com o valor obtido em `/api/csrf-token` na mesma sessão (cookie), e usa cookies de sessão — então quem for testar via navegador funciona direto; via script, é preciso guardar o cookie e repassar o token.

## Segurança implementada

- **Dois bancos PostgreSQL separados** (aplicação × administração), sem acesso público — só dentro da VNet, com TLS obrigatório e certificado validado pelo app (`DB_SSL_VERIFY=ca`).
- **Usuários de banco de privilégio mínimo**: em runtime o app usa `fs_app` (só `fivesyncapp`) e `fs_audit` (só `fivesyncadmin`), sem permissão de DDL. Pedidos não podem ser alterados nem apagados pelo app, e os logs de auditoria só podem receber linhas novas. A senha dos roles é gravada como verificador SCRAM-SHA-256, nunca em texto puro.
- **Criptografia de campo**: nome, e-mail, IP e detalhes de log são cifrados com AES-256-GCM antes de ir para o banco; o login busca o e-mail por um índice HMAC. As chaves ficam só no Key Vault.
- **Senhas de cliente e de administrador com bcrypt (custo 12) sobre um pré-hash HMAC (pepper)** — nunca gravadas em texto puro.
- **Sessões separadas** para cliente (`fivesync.sid`) e administrador (`fivesync.admin.sid`), com segredos de assinatura distintos, gerados aleatoriamente pelo Terraform e guardados no Key Vault.
- **Proteção CSRF** por token de sessão e checagem de origem em toda rota que muda estado (`/api/*` e `/admin/api/*`).
- **Cabeçalhos de segurança** (Helmet): CSP restrita a `'self'`, HSTS, bloqueio de MIME sniffing, sem iframe.
- **Limite de requisições** por IP e **bloqueio temporário de login guardado no banco**, por IP+conta e por conta (vale para todas as instâncias e sobrevive a reinício).
- **Log de auditoria**: toda requisição de API e todo evento relevante grava uma linha no banco `fivesyncadmin`, visível só no painel. Com `pgaudit`, o servidor também registra DDL e mudanças em roles.
- **Identidades gerenciadas**: o App Service puxa a imagem do ACR e lê segredos do Key Vault sem nenhuma senha fixa em configuração; ACR sem usuário admin.
- **Rotação a cada apply**: usuário e senha do painel `/admin` são sorteados de novo e o App Service relê o Key Vault na hora.
- **HTTPS obrigatório, TLS 1.2, FTP e autenticação básica de deploy desligados**, container roda com usuário não-root e só a pasta `public/` é servida.
- Erros nunca devolvem stack trace para quem está testando a API.

**Limitações conhecidas** (escopo de projeto de simulação):

1. Uma região só, sem redundância de zona nem backup georredundante.
2. O ACR aceita acesso pela internet (protegido por RBAC, sem pull anônimo).
3. O estado do Terraform (`terraform.tfstate`) contém segredos — guarde-o em backend remoto protegido e nunca o suba para o Git (ele já está no `.gitignore`).

## Ver ou exportar o banco (jump host opcional)

O PostgreSQL não tem acesso público. Para abri-lo no DBeaver/pgAdmin:

1. Descubra seu IP público (`curl -s https://api.ipify.org`) e coloque em `terraform.tfvars`: `db_debug_my_ip = "<seu IP>"`.
2. Se o apply der `SkuNotAvailable`, rode `scripts/descobrir-vm-disponivel.ps1` e ajuste `jumpbox_location` / `jumpbox_vm_size`.
3. `terraform apply` cria a VM (SSH liberado só para o seu IP) e o role somente leitura `fs_leitura`.
4. Abra o túnel com o comando de `terraform output jumpbox_tunnel_comando` e conecte conforme `terraform output jumpbox_depois_do_tunel`.
5. Para exportar os bancos em `.sql` para a pasta `./exports`, mude `db_export_trigger` (ex.: `"2"`) e rode `terraform apply`.

Para desligar a VM todo dia, defina `jumpbox_auto_shutdown_time` (ex.: `"2300"`) e registre o provider `Microsoft.DevTestLab`.

## Trocar senhas

- **Painel `/admin`**: rode `terraform apply` — usuário e senha são sorteados de novo e a conta antiga é apagada.
- **Administrador do PostgreSQL (`fsadmin`)**: mude `db_admin_password_version` (ex.: `"2"`) e rode `terraform apply`.

## Destruir

```bash
terraform destroy
```
(O Key Vault fica em soft-delete por 7 dias por causa da proteção contra purge; o nome tem sufixo aleatório, então não conflita num próximo apply.)