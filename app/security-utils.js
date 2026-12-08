'use strict';
/* ---------------------------------------------------------------------------
 * Utilitários de segurança HTTP do FiveSync.
 * ------------------------------------------------------------------------- */

/* IP do cliente SEM a porta. No Azure App Service o X-Forwarded-For traz
 * "ip:porta" e a porta muda a cada conexão; sem remover a porta, cada
 * requisição pareceria vir de um cliente novo e o rate limit nunca disparava. */
function normalizeIp(raw) {
  let ip = String(raw || '').trim();
  if (!ip) return 'desconhecido';
  if (ip.startsWith('[')) {                 // [2001:db8::1]:443
    const end = ip.indexOf(']');
    if (end > 0) ip = ip.slice(1, end);
  } else if (/^\d{1,3}(\.\d{1,3}){3}:\d+$/.test(ip)) { // 203.0.113.7:51234
    ip = ip.slice(0, ip.lastIndexOf(':'));
  }
  if (ip.toLowerCase().startsWith('::ffff:') && ip.includes('.')) ip = ip.slice(7); // IPv4 mapeado em IPv6
  return ip.slice(0, 64);
}

function clientIp(req) {
  // Com app.set('trust proxy', 1) o Express já pega o último IP adicionado pelo proxy do Azure.
  return normalizeIp(req.ip || (req.socket && req.socket.remoteAddress));
}

/* Requisições que mudam estado só podem vir do próprio site. Navegadores
 * mandam Origin (ou ao menos Referer) em POST/PATCH/DELETE; se vier de outro
 * host, recusa. Sem nenhum dos dois (ex.: curl/scripts de teste) a proteção
 * fica por conta do token CSRF da sessão. */
function isSameOrigin(req) {
  const host = String(req.get('x-forwarded-host') || req.get('host') || '').split(',')[0].trim().toLowerCase();
  const source = req.get('origin') || req.get('referer');
  if (!source) return true;
  if (source === 'null') return false;
  try {
    return new URL(source).host.toLowerCase() === host;
  } catch {
    return false;
  }
}

/* Defesa em profundidade: mesmo que algum arquivo de código ou configuração
 * vá parar na pasta pública, ele nunca é servido. */
const BLOCKED = [
  /(^|\/)\./,                                                   // .env, .git, .dockerignore...
  /(^|\/)(node_modules|db)(\/|$)/i,
  /(^|\/)(server|field-crypto|db-bootstrap|security-utils)\.js$/i,
  /(^|\/)package(-lock)?\.json$/i,
  /(^|\/)(dockerfile|docker-compose[^/]*)$/i,
  /\.(env|sql|tf|tfstate|tfvars|pem|key|log|md|sh|bak|map)$/i,
];
function isBlockedPath(p) {
  let decoded = String(p || '');
  try { decoded = decodeURIComponent(decoded); } catch { return true; }
  return BLOCKED.some(rx => rx.test(decoded));
}

/* Bloqueio temporário de login guardado NO BANCO (tabela login_lockouts):
 *  - por IP + conta: maxFails tentativas erradas bloqueiam aquele IP naquela conta;
 *  - por conta: 4 x maxFails erradas, de qualquer IP, bloqueiam a conta (ataque distribuído).
 * As chaves gravadas são HMACs (fieldCrypto.lockoutKey): nada de IP ou e-mail em claro.
 * Qualquer erro de banco sobe para quem chamou, que recusa o login (fail closed). */
function createDbLockout({ query, keyOf, scope, maxFails = 5, lockSeconds = 900, windowSeconds = 900 }) {
  const accountLimit = maxFails * 4;
  const keysFor = (ip, account) => {
    const acct = String(account || '').trim().toLowerCase();
    return {
      pair: 'ia:' + keyOf('ip+account', normalizeIp(ip) + '|' + acct),
      account: 'a:' + keyOf('account', acct),
    };
  };

  async function remaining(ip, account) {
    const k = keysFor(ip, account);
    const { rows } = await query(
      `SELECT COALESCE(MAX(CEIL(EXTRACT(EPOCH FROM (locked_until - now())))), 0)::int AS s
         FROM login_lockouts
        WHERE scope = $1 AND key = ANY($2) AND locked_until > now()`,
      [scope, [k.pair, k.account]]
    );
    return Math.max(0, rows[0] ? rows[0].s : 0);
  }

  async function bump(key, limit) {
    const { rows } = await query(
      `INSERT INTO login_lockouts(scope, key, fails, locked_until, updated_at)
       VALUES ($1, $2, 1, NULL, now())
       ON CONFLICT (scope, key) DO UPDATE SET
         fails = CASE
                   WHEN login_lockouts.updated_at < now() - make_interval(secs => $3)
                     OR (login_lockouts.locked_until IS NOT NULL AND login_lockouts.locked_until <= now())
                   THEN 1 ELSE login_lockouts.fails + 1 END,
         locked_until = CASE WHEN login_lockouts.locked_until <= now() THEN NULL ELSE login_lockouts.locked_until END,
         updated_at = now()
       RETURNING fails`,
      [scope, key, windowSeconds]
    );
    if (rows[0].fails >= limit) {
      await query(
        'UPDATE login_lockouts SET fails = 0, locked_until = now() + make_interval(secs => $3), updated_at = now() WHERE scope = $1 AND key = $2',
        [scope, key, lockSeconds]
      );
    }
  }

  async function fail(ip, account) {
    const k = keysFor(ip, account);
    await bump(k.pair, maxFails);
    await bump(k.account, accountLimit);
    // faxina leve: linhas velhas não servem para nada
    if (Math.random() < 0.05) {
      await query("DELETE FROM login_lockouts WHERE updated_at < now() - interval '1 day' AND (locked_until IS NULL OR locked_until < now())");
    }
  }

  async function clear(ip, account) {
    const k = keysFor(ip, account);
    await query('DELETE FROM login_lockouts WHERE scope = $1 AND key = $2', [scope, k.pair]);
  }

  return { remaining, fail, clear };
}

module.exports = { clientIp, normalizeIp, isSameOrigin, isBlockedPath, createDbLockout };
