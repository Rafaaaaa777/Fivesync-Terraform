-- ---------------------------------------------------------------------------
-- FiveSync — relatório de segurança do PostgreSQL
--
-- Rodado pelo jump host durante a exportação (fivesync-db.sh export), com o
-- administrador do servidor, conectado ao banco da aplicação. Gera o arquivo
-- exports/relatorio-seguranca.txt. Não imprime nenhum dado pessoal nem hash:
-- só contagens, configurações e permissões.
--
-- Para rodar à mão:  ADMIN_DB=fivesyncadmin psql -X -d fivesyncapp -f verify-db-security.sql
-- ---------------------------------------------------------------------------
\set QUIET on
\pset footer off
\pset null '-'
\getenv admin_db ADMIN_DB
\if :{?admin_db}
\else
  \set admin_db fivesyncadmin
\endif

\echo '=============================================================='
\echo ' FiveSync — relatório de segurança do PostgreSQL'
\echo '=============================================================='
SELECT now() AS gerado_em, version() AS servidor;

\echo
\echo '--- 1. Conexão e TLS ------------------------------------------'
SELECT s.ssl AS esta_conexao_usa_tls, s.version AS versao_tls, s.cipher AS cifra
  FROM pg_stat_ssl s WHERE s.pid = pg_backend_pid();
SELECT name AS parametro, setting AS valor
  FROM pg_settings
 WHERE name IN ('ssl', 'require_secure_transport', 'ssl_min_protocol_version', 'log_connections',
                'shared_preload_libraries', 'pgaudit.log', 'password_encryption')
 ORDER BY name;

\echo
\echo '--- 2. Roles da aplicação (esperado: tudo f, exceto login = t) ---'
SELECT rolname AS role, rolcanlogin AS login, rolsuper AS superuser, rolcreaterole AS cria_roles,
       rolcreatedb AS cria_bancos, rolreplication AS replicacao, rolbypassrls AS ignora_rls,
       rolconnlimit AS limite_conexoes
  FROM pg_roles
 WHERE rolname LIKE 'fs\_%'
 ORDER BY rolname;

\echo
\echo '--- 3. Quem pode conectar em cada banco ------------------------'
SELECT r.rolname AS role,
       has_database_privilege(r.rolname, current_database(), 'CONNECT') AS conecta_neste_banco,
       has_database_privilege(r.rolname, :'admin_db', 'CONNECT') AS conecta_banco_admin
  FROM pg_roles r
 WHERE r.rolname LIKE 'fs\_%'
 ORDER BY r.rolname;

\echo
\echo '--- 4. Permissões por tabela — banco da aplicação ---------------'
SELECT grantee AS role, table_name AS tabela, string_agg(privilege_type, ', ' ORDER BY privilege_type) AS permissoes
  FROM information_schema.role_table_grants
 WHERE table_schema = 'public' AND grantee LIKE 'fs\_%'
 GROUP BY grantee, table_name
 ORDER BY grantee, table_name;
SELECT grantee AS role, table_name AS tabela, column_name AS coluna, privilege_type AS permissao_so_na_coluna
  FROM information_schema.column_privileges
 WHERE table_schema = 'public' AND grantee LIKE 'fs\_%' AND privilege_type = 'UPDATE'
   AND (grantee, table_name) NOT IN (SELECT grantee, table_name FROM information_schema.role_table_grants
                                      WHERE table_schema = 'public' AND privilege_type = 'UPDATE')
 ORDER BY 1, 2, 3;

\echo
\echo '--- 5. Dados pessoais cifrados (esperado: 0 em texto puro) ------'
SELECT count(*) AS usuarios,
       count(*) FILTER (WHERE name_enc  NOT LIKE 'enc1:%') AS nomes_em_texto_puro,
       count(*) FILTER (WHERE email_enc NOT LIKE 'enc1:%') AS emails_em_texto_puro,
       count(*) FILTER (WHERE email_bidx !~ '^[0-9a-f]{64}$') AS indices_fora_do_padrao,
       count(*) FILTER (WHERE password_hash LIKE 'pp1$%')  AS senhas_bcrypt_com_pepper,
       count(*) FILTER (WHERE password_hash NOT LIKE 'pp1$%') AS senhas_formato_antigo
  FROM users;

\echo
\echo '--- 6. Extensões instaladas ------------------------------------'
SELECT extname AS extensao, extversion AS versao FROM pg_extension ORDER BY 1;

\echo
\echo '=============================================================='
\echo ' Banco de administração (' :admin_db ')'
\echo '=============================================================='
\connect :admin_db

\echo '--- 7. Permissões por tabela — banco de administração ----------'
SELECT grantee AS role, table_name AS tabela, string_agg(privilege_type, ', ' ORDER BY privilege_type) AS permissoes
  FROM information_schema.role_table_grants
 WHERE table_schema = 'public' AND grantee LIKE 'fs\_%'
 GROUP BY grantee, table_name
 ORDER BY grantee, table_name;

SELECT grantee AS role, table_name AS tabela, column_name AS coluna, privilege_type AS permissao_so_na_coluna
  FROM information_schema.column_privileges
 WHERE table_schema = 'public' AND grantee LIKE 'fs\_%' AND privilege_type = 'UPDATE'
   AND (grantee, table_name) NOT IN (SELECT grantee, table_name FROM information_schema.role_table_grants
                                      WHERE table_schema = 'public' AND privilege_type = 'UPDATE')
 ORDER BY 1, 2, 3;

\echo
\echo '--- 8. Logs e contas de administrador ---------------------------'
SELECT count(*) AS linhas_de_log,
       count(*) FILTER (WHERE ip_enc IS NOT NULL AND ip_enc NOT LIKE 'enc1:%') AS ips_em_texto_puro,
       count(*) FILTER (WHERE detail_enc IS NOT NULL AND detail_enc NOT LIKE 'enc1:%') AS detalhes_em_texto_puro,
       min(created_at) AS primeiro_log, max(created_at) AS ultimo_log
  FROM request_logs;
SELECT count(*) AS contas_admin,
       count(*) FILTER (WHERE password_hash LIKE 'pp1$%') AS senhas_bcrypt_com_pepper
  FROM admin_users;

\echo
\echo 'Fim do relatório.'
