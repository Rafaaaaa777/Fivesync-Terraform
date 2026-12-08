#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Roda DENTRO do jump host. O Terraform envia este arquivo + ~/.fivesync.env
# (credenciais, apagado logo depois) e chama:
#
#   fivesync-db.sh setup   -> cria/atualiza o role SOMENTE LEITURA (fs_leitura)
#   fivesync-db.sh export  -> gera ~/exports/*.sql (estrutura + dados) + relatórios
#
# Também dá para rodar à mão, logado na VM, se você recriar o ~/.fivesync.env.
# ---------------------------------------------------------------------------
set -euo pipefail

ENV_FILE="${FIVESYNC_ENV_FILE:-$HOME/.fivesync.env}"
OUT="${FIVESYNC_OUT_DIR:-$HOME/exports}"
SECURITY_SQL="${FIVESYNC_SECURITY_SQL:-$HOME/verify-db-security.sql}"

log() { echo "[fivesync] $*"; }
die() { echo "[fivesync][ERRO] $*" >&2; exit 1; }

[ -r "$ENV_FILE" ] || die "$ENV_FILE não encontrado (o Terraform envia este arquivo antes de chamar o script)."
set -a
# shellcheck disable=SC1090
. "$ENV_FILE"
set +a
: "${PGHOST:?}" "${PGUSER:?}" "${PGPASSWORD:?}" "${APP_DB:?}" "${ADMIN_DB:?}"
export PGPORT="${PGPORT:-5432}" PGCONNECT_TIMEOUT=15 PGAPPNAME=fivesync-jumpbox
export PGSSLMODE="${PGSSLMODE:-require}"

# ----------------------------------------------------------------- utilidades
wait_cloud_init() {
  if command -v cloud-init >/dev/null 2>&1; then
    log "esperando o cloud-init terminar (instala o cliente PostgreSQL 16; leva 1-3 min na 1a vez)..."
    cloud-init status --wait >/dev/null 2>&1 || log "aviso: cloud-init terminou com erro; conferindo o pg_dump mesmo assim."
  fi
}

check_client() {
  command -v pg_dump >/dev/null 2>&1 || die "pg_dump não instalado. Na VM, veja: sudo tail -50 /var/log/cloud-init-output.log"
  local major
  major="$(pg_dump --version | sed -E 's/^[^0-9]*([0-9]+).*/\1/')"
  [ "$major" -ge 16 ] || die "pg_dump $major é antigo demais: o servidor é PostgreSQL 16 (precisa cliente >= 16)."
  log "cliente: $(pg_dump --version)"
}

wait_db() {
  local i err
  for i in $(seq 1 60); do
    if err="$(psql -d "$APP_DB" -Atqc 'select 1' 2>&1 >/dev/null)"; then
      log "banco acessível a partir do jump host ($PGHOST)."
      return 0
    fi
    case "$err" in
      *"password authentication failed"*)
        die "senha do administrador recusada. Se você acabou de trocar db_admin_password_version, rode terraform apply de novo." ;;
    esac
    [ $((i % 6)) -eq 1 ] && log "ainda sem conexão com o banco (tentativa $i/60): ${err%%$'\n'*}"
    sleep 10
  done
  die "não consegui conectar em $PGHOST:5432 depois de 10 min. Confira o peering e o link do DNS privado (terraform apply de novo costuma resolver)."
}

# TLS: tenta validar o certificado do servidor (verify-full + CAs do sistema); se não der, só cifra.
choose_ssl() {
  if PGSSLMODE=verify-full PGSSLROOTCERT=system psql -d "$APP_DB" -Atqc 'select 1' >/dev/null 2>&1; then
    export PGSSLMODE=verify-full PGSSLROOTCERT=system
    log "TLS: verify-full (certificado do servidor validado)."
  else
    export PGSSLMODE=require
    log "aviso: verify-full falhou; usando sslmode=require (conexão cifrada, certificado não validado)."
  fi
}

# Espera o app criar as tabelas (o bootstrap roda na subida do container).
wait_tables() {
  local i
  for i in $(seq 1 60); do
    if [ "$(psql -d "$APP_DB" -Atqc "select to_regclass('public.users') is not null")" = "t" ] &&
       [ "$(psql -d "$ADMIN_DB" -Atqc "select to_regclass('public.request_logs') is not null")" = "t" ]; then
      return 0
    fi
    [ $((i % 6)) -eq 1 ] && log "tabelas ainda não existem (o app está subindo?) — esperando... ($i/60)"
    sleep 10
  done
  log "aviso: as tabelas não apareceram em 10 min; seguindo assim mesmo (o export pode sair vazio)."
}

prepare() {
  wait_cloud_init
  check_client
  wait_db
  choose_ssl
  wait_tables
}

# Verificador SCRAM-SHA-256: a senha do role NUNCA trafega em texto puro (não vaza no pgaudit/logs).
scram_verifier() {
  python3 - <<'PY'
import base64, hashlib, hmac, os
pw = os.environ["VIEWER_PASSWORD"].encode()
salt, it = os.urandom(16), 4096
salted = hashlib.pbkdf2_hmac("sha256", pw, salt, it)
client_key = hmac.new(salted, b"Client Key", "sha256").digest()
stored_key = hashlib.sha256(client_key).digest()
server_key = hmac.new(salted, b"Server Key", "sha256").digest()
b = lambda x: base64.b64encode(x).decode()
print(f"SCRAM-SHA-256${it}:{b(salt)}${b(stored_key)}:{b(server_key)}")
PY
}

# --------------------------------------------------------------------- setup
cmd_setup() {
  : "${VIEWER_ROLE:?}" "${VIEWER_PASSWORD:?}"
  prepare
  local verifier db
  verifier="$(scram_verifier)"

  log "criando/atualizando o role somente leitura \"$VIEWER_ROLE\"..."
  psql -X -q -v ON_ERROR_STOP=1 -d "$APP_DB" -v role="$VIEWER_ROLE" -v verifier="$verifier" <<'SQL'
-- (No PG 16, só superusuário pode mencionar SUPERUSER/REPLICATION/BYPASSRLS no ALTER; no CREATE já nascem desligados.)
SELECT format('CREATE ROLE %I WITH NOSUPERUSER NOREPLICATION NOBYPASSRLS', :'role')
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role')
\gexec
ALTER ROLE :"role" WITH LOGIN NOCREATEDB NOCREATEROLE NOINHERIT CONNECTION LIMIT 5 PASSWORD :'verifier';
SELECT format('DO $x$ BEGIN RAISE EXCEPTION %L; END $x$', 'role ' || rolname || ' tem privilégio elevado (superuser/replication/bypassrls)')
  FROM pg_roles WHERE rolname = :'role' AND (rolsuper OR rolreplication OR rolbypassrls)
\gexec
ALTER ROLE :"role" SET default_transaction_read_only = on;
ALTER ROLE :"role" SET statement_timeout = '30s';
ALTER ROLE :"role" SET idle_in_transaction_session_timeout = '60s';
SQL

  for db in "$APP_DB" "$ADMIN_DB"; do
    psql -X -q -v ON_ERROR_STOP=1 -d "$db" -v role="$VIEWER_ROLE" -v db="$db" -v owner="$PGUSER" <<'SQL'
GRANT CONNECT ON DATABASE :"db" TO :"role";
GRANT USAGE ON SCHEMA public TO :"role";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO :"role";
-- Tabelas criadas no futuro pelo bootstrap também ficam legíveis
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public GRANT SELECT ON TABLES TO :"role";
-- Sessões ativas e contadores de bloqueio não precisam ser vistos por ninguém
SELECT format('REVOKE ALL ON TABLE public.%I FROM %I', tablename, :'role')
  FROM pg_tables
 WHERE schemaname = 'public' AND tablename IN ('user_sessions', 'admin_sessions', 'login_lockouts')
\gexec
-- D-05: fs_leitura via DBeaver/pgAdmin NÃO precisa (e não deve) enxergar hashes de senha — quem
-- tiver essa credencial poderia tentar quebrá-los offline. Atenção: no PostgreSQL, revogar só a
-- coluna NÃO adianta quando existe SELECT na tabela inteira. Por isso tira o SELECT da tabela e
-- devolve SELECT coluna a coluna, em todas as colunas menos password_hash.
SELECT format('REVOKE SELECT ON public.%I FROM %I', c.relname, :'role')
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind = 'r'
   AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'password_hash' AND NOT a.attisdropped)
\gexec
SELECT format('GRANT SELECT (%s) ON public.%I TO %I',
              string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum), c.relname, :'role')
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
 WHERE n.nspname = 'public' AND c.relkind = 'r' AND a.attname <> 'password_hash'
   AND EXISTS (SELECT 1 FROM pg_attribute p WHERE p.attrelid = c.oid AND p.attname = 'password_hash' AND NOT p.attisdropped)
 GROUP BY c.relname
\gexec
SQL
  done
  log "pronto: \"$VIEWER_ROLE\" só lê (SELECT) os bancos $APP_DB e $ADMIN_DB; sem acesso às sessões."
}

# -------------------------------------------------------------------- export
DUMP_FLAGS=(
  --no-owner --no-privileges   # portátil: restaura em qualquer Postgres, sem os roles do Azure
  --column-inserts             # INSERTs com nome de coluna: roda no psql, DBeaver e pgAdmin (COPY não roda nesses dois)
  --exclude-table-data='public.*_sessions'      # tokens de sessão ativos ficam de fora
  --exclude-table-data='public.login_lockouts'  # contadores temporários de bloqueio de login
)

# D-06: os dumps vão para fora do ambiente (entregues a terceiros), então o hash da senha (mesmo
# com pepper) não deveria viajar junto — quem tiver o arquivo poderia tentar quebrá-lo offline. Troca
# o valor da coluna password_hash por um marcador, em qualquer INSERT --column-inserts que a tenha
# (users, admin_users, e qualquer tabela futura com essa coluna).
redact_password_hash() { # $1=arquivo (editado no lugar)
  python3 - "$1" <<'PY'
import re, sys
path = sys.argv[1]
with open(path, encoding='utf-8') as f:
    text = f.read()

def redact(m):
    cols = [c.strip().strip('"') for c in m.group('cols').split(',')]
    if 'password_hash' not in cols:
        return m.group(0)
    idx = cols.index('password_hash')
    # separa os valores respeitando aspas simples ('' = aspa escapada dentro de string)
    vals, depth, cur, in_str = [], 0, '', False
    s = m.group('vals')
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "'" and in_str and i + 1 < len(s) and s[i + 1] == "'":
            cur += "''"; i += 2; continue
        if ch == "'":
            in_str = not in_str; cur += ch; i += 1; continue
        if ch == ',' and not in_str:
            vals.append(cur); cur = ''; i += 1; continue
        cur += ch; i += 1
    vals.append(cur)
    if idx < len(vals) and vals[idx].strip() != 'NULL':
        vals[idx] = " 'REDACTED-D06'" if vals[idx].startswith(' ') else "'REDACTED-D06'"
    return f"INSERT INTO {m.group('table')} ({m.group('cols')}) VALUES ({','.join(vals)});"

pattern = re.compile(
    r"INSERT INTO (?P<table>\S+) \((?P<cols>[^)]+)\) VALUES \((?P<vals>.*)\);", re.MULTILINE)
text = pattern.sub(redact, text)
with open(path, 'w', encoding='utf-8') as f:
    f.write(text)
PY
}

dump_body() { # $1=db  $2=arquivo de saída (só o corpo, sem cabeçalho)
  pg_dump -d "$1" "${DUMP_FLAGS[@]}" -f "$2.raw"
  # \restrict/\unrestrict: meta-comandos novos do pg_dump (16.10+) que psql antigo, DBeaver e pgAdmin não entendem.
  # pgaudit: extensão que só existe no Azure; num Postgres local o CREATE EXTENSION falharia.
  sed -E \
    -e '/^\\(un)?restrict /d' \
    -e '/^(CREATE EXTENSION IF NOT EXISTS|COMMENT ON EXTENSION) "?pgaudit"?/d' \
    "$2.raw" > "$2"
  rm -f "$2.raw"
  redact_password_hash "$2"
}

header() { # $1=título  $2=instruções de restauração (linhas já comentadas)
  cat <<EOF
-- =============================================================================
-- FiveSync — $1
-- Gerado em: $TS
-- Origem: Azure Database for PostgreSQL $SERVER_VERSION ($PGHOST), servidor privado, via jump host
-- Ferramenta: $(pg_dump --version) ${DUMP_FLAGS[*]}
--
-- Ficou de fora de propósito:
--   * DADOS das tabelas de sessão (user_sessions, admin_sessions) e de bloqueio (login_lockouts):
--     são tokens e contadores temporários; a ESTRUTURA delas está aqui.
--   * Roles (fs_app, fs_audit, fs_leitura), GRANTs e a extensão pgaudit: só existem no Azure
--     (veja relatorio-seguranca.txt).
-- Segurança dos dados:
--   * colunas *_enc = dados pessoais cifrados no app com AES-256-GCM (chave no Azure Key Vault, não aqui)
--   * email_bidx = HMAC-SHA256 do e-mail (busca sem decifrar)
--   * password_hash = bcrypt (custo 12) com "pepper" HMAC — a chave do pepper também não está aqui
--
$2
-- =============================================================================

EOF
}

cmd_export() {
  prepare
  rm -rf "$OUT"
  mkdir -m 700 -p "$OUT"
  TS="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  SERVER_VERSION="$(psql -d "$APP_DB" -Atqc 'show server_version')"

  local db body
  for db in "$APP_DB" "$ADMIN_DB"; do
    log "exportando $db..."
    body="$OUT/.$db.body.sql"
    dump_body "$db" "$body"
    {
      header "banco \"$db\" (estrutura + dados)" "$(cat <<EOF
-- Como restaurar (PostgreSQL 13 ou mais novo):
--   psql:     createdb -U postgres $db   &&   psql -U postgres -d $db -f $db.sql
--   DBeaver:  crie o banco $db > botão direito > SQL Editor > Carregar script SQL > Executar script (Alt+X)
--   pgAdmin:  crie o banco $db > Query Tool > abrir arquivo > Executar (F5)
EOF
)"
      cat "$body"
    } > "$OUT/$db.sql"
  done

  log "montando fivesync_completo.sql (os dois bancos num arquivo só)..."
  {
    header "os DOIS bancos ($APP_DB + $ADMIN_DB) num arquivo só" "$(cat <<EOF
-- Este arquivo CRIA os dois bancos. Rode com o psql (usa \\connect), num Postgres sem eles:
--   psql -U postgres -f fivesync_completo.sql
-- Para rodar de novo, apague antes:  DROP DATABASE IF EXISTS $APP_DB;  DROP DATABASE IF EXISTS $ADMIN_DB;
-- Docker (sem instalar nada além do Docker):
--   docker run -d --name fivesync-db -e POSTGRES_PASSWORD=troque -p 5433:5432 \\
--     -v "\$PWD/fivesync_completo.sql:/docker-entrypoint-initdb.d/fivesync.sql:ro" postgres:16
EOF
)"
    echo '\set ON_ERROR_STOP on'
    for db in "$APP_DB" "$ADMIN_DB"; do
      echo
      echo "-- ############################ banco $db ############################"
      echo "CREATE DATABASE \"$db\" WITH ENCODING 'UTF8' TEMPLATE template0;"
      echo "\\connect $db"
      echo
      cat "$OUT/.$db.body.sql"
    done
  } > "$OUT/fivesync_completo.sql"
  rm -f "$OUT"/.*.body.sql

  log "contando linhas por tabela..."
  {
    echo "FiveSync — resumo do banco exportado em $TS"
    echo "Servidor: PostgreSQL $SERVER_VERSION ($PGHOST)"
    for db in "$APP_DB" "$ADMIN_DB"; do
      echo
      echo "== banco $db (tabela | linhas)"
      psql -X -d "$db" -At -F ' | ' <<'SQL'
SELECT table_name,
       (xpath('/row/c/text()',
              query_to_xml(format('SELECT count(*) AS c FROM public.%I', table_name), false, true, '')))[1]::text
  FROM information_schema.tables
 WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
 ORDER BY table_name;
SQL
    done
  } > "$OUT/resumo.txt"

  if [ -r "$SECURITY_SQL" ]; then
    log "gerando relatorio-seguranca.txt (roles, permissões, TLS, criptografia)..."
    psql -X -d "$APP_DB" -f "$SECURITY_SQL" > "$OUT/relatorio-seguranca.txt" 2>&1 \
      || log "aviso: o relatório de segurança terminou com erros (veja o próprio arquivo)."
  fi

  (cd "$OUT" && sha256sum -- *.sql > SHA256SUMS.txt)
  log "arquivos prontos na VM:"
  ls -l "$OUT"
}

case "${1:-}" in
  setup)  cmd_setup ;;
  export) cmd_export ;;
  *) die "uso: $0 setup|export" ;;
esac
