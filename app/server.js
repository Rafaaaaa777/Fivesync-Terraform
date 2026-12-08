const express = require('express');
const session = require('express-session');
const { Pool } = require('pg');
const PgSession = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const QRCode = require('qrcode');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const tls = require('tls');
require('dotenv').config({ path: path.join(__dirname, '.env') });
// Estes módulos leem DATA_ENC_KEYS / DATA_HMAC_KEY ao carregar: sem chave, o app não sobe (fail closed).
const fieldCrypto = require('./field-crypto');
const { bootstrapDatabases } = require('./db-bootstrap');
const { clientIp, isSameOrigin, isBlockedPath, createDbLockout } = require('./security-utils');

const app = express();
const PORT = process.env.PORT || 8080;

/* TLS com o PostgreSQL. DB_SSL_VERIFY:
 *   require -> só criptografa (NÃO valida o certificado: aceita MITM dentro da VNet) — uso excepcional
 *   ca      -> criptografa E valida a cadeia do certificado contra as CAs confiáveis (padrão: fail closed)
 *   full    -> ca + valida o nome do host contra DB_SSL_EXPECTED_HOST/APP_DB_HOST
 * DB_SSL_CA_FILE (opcional) aponta para um PEM com as CAs da Microsoft/DigiCert.
 * D-03: o padrão quando a variável não está definida agora é "ca" (fail closed), não "require" — e o
 * modo "ca" não desliga mais a checagem do nome do host por completo: ele compara o certificado contra
 * o host PÚBLICO do servidor (DB_SSL_EXPECTED_HOST, ou o próprio APP_DB_HOST), então um certificado
 * válido mas de OUTRO servidor Azure continua sendo recusado — sem depender do DNS privado bater com o CN. */
function buildDbSsl() {
  if (process.env.PGSSLMODE === 'disable') return false;
  const mode = process.env.DB_SSL_VERIFY || 'ca';
  if (mode === 'require') return { rejectUnauthorized: false };
  const opts = { rejectUnauthorized: true };
  if (process.env.DB_SSL_CA_FILE) opts.ca = fs.readFileSync(process.env.DB_SSL_CA_FILE);
  if (mode === 'ca') {
    const expectedHost = process.env.DB_SSL_EXPECTED_HOST || process.env.APP_DB_HOST;
    opts.checkServerIdentity = (hostname, cert) => tls.checkServerIdentity(expectedHost || hostname, cert);
  }
  return opts;
}
const dbSsl = buildDbSsl();

/* ---------------------------------------------------------------------------
 * Dois bancos PostgreSQL separados, no mesmo servidor:
 *  - "app"   -> dados da loja (usuários, carrinho, pedidos)
 *  - "admin" -> auditoria/log de tudo que acontece + contas dos administradores
 *               da plataforma, com a senha sempre guardada como hash (nunca em
 *               texto puro). O backend nunca mistura os dois: a pool "admin"
 *               não contém nenhuma tabela de cliente, e a pool "app" não
 *               contém nenhuma credencial de administrador.
 * ------------------------------------------------------------------------- */
const appPool = new Pool({
  host: process.env.APP_DB_HOST,
  port: Number(process.env.APP_DB_PORT || 5432),
  database: process.env.APP_DB_NAME || 'fivesyncapp',
  user: process.env.APP_DB_USER,
  password: process.env.APP_DB_PASSWORD,
  max: 10,
  ssl: dbSsl
});

const adminPool = new Pool({
  host: process.env.ADMIN_DB_HOST || process.env.APP_DB_HOST,
  port: Number(process.env.ADMIN_DB_PORT || process.env.APP_DB_PORT || 5432),
  database: process.env.ADMIN_DB_NAME || 'fivesyncadmin',
  user: process.env.ADMIN_DB_USER || process.env.APP_DB_USER,
  password: process.env.ADMIN_DB_PASSWORD || process.env.APP_DB_PASSWORD,
  max: 5,
  ssl: dbSsl
});

const products = [
  { id: 1, name: 'Fone Bluetooth Pulse Pro', price: 189.90 },
  { id: 2, name: 'Smartwatch Active 5', price: 239.90 },
  { id: 3, name: 'Tênis Urban Flex', price: 159.90 },
  { id: 4, name: 'Mochila Everyday', price: 119.90 },
  { id: 5, name: 'Luminária Minimal', price: 89.90 },
  { id: 6, name: 'Garrafa Térmica Flow', price: 59.90 },
  { id: 7, name: 'Kit Skincare Glow', price: 99.90 },
  { id: 8, name: 'Controle Gamer Nova', price: 219.90 },
  { id: 9, name: 'Caixa de Som Boom Mini', price: 139.90 },
  { id: 10, name: 'Óculos Solar Urban', price: 79.90 },
  { id: 11, name: 'Teclado Mecânico RGB', price: 279.90 },
  { id: 12, name: 'Vaso Decorativo Aura', price: 69.90 }
];

/* ---------------------------------------------------------------------------
 * As tabelas, os roles e as permissões são criados por db-bootstrap.js (com a
 * credencial dona do banco). Em runtime o app usa só roles de privilégio
 * mínimo e NÃO executa DDL. Aqui fica apenas a conta inicial do administrador.
 * ------------------------------------------------------------------------- */
async function seedAdminAccount() {
  // Conta do administrador. Usuário e senha vêm de variáveis de ambiente
  // (sorteadas pelo Terraform a cada "apply" e guardadas no Key Vault) — a
  // partir daqui só o hash da senha fica salvo no banco. Para que a troca
  // de credenciais a cada apply realmente invalide a conta anterior, TODA
  // conta de admin existente é apagada e substituída por esta no boot do
  // container — não existe acumulação de contas antigas.
  const seedUser = process.env.ADMIN_SEED_USERNAME;
  const seedPass = process.env.ADMIN_SEED_PASSWORD;
  if (seedUser && seedPass) {
    const hash = await hashPassword(seedPass);
    await adminPool.query('DELETE FROM admin_users WHERE username <> $1', [seedUser]);
    await adminPool.query(
      'INSERT INTO admin_users(username, password_hash, created_at) VALUES ($1,$2, now()) ' +
      'ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash',
      [seedUser, hash]
    );
    console.log(`[admin] conta "${seedUser}" é agora a única conta de administração (credenciais rotacionadas).`);
  }
}

/* ---------------------------------------------------------------------------
 * Log de auditoria: cada requisição de API e cada evento relevante (cadastro,
 * login, pedido) gera uma linha na base de administração, para o time que
 * for testar a plataforma conseguir ver "tudo que está acontecendo" sem ter
 * acesso aos dados de clientes.
 * ------------------------------------------------------------------------- */
// Dado pessoal nunca vai em texto puro para o banco de administração:
//  - IP e detalhes do evento -> AES-256-GCM (o painel decifra na leitura)
//  - usuário -> pseudônimo (HMAC) + e-mail mascarado, só para exibição
function actorOf(req) {
  const s = req.session || {};
  return [s.userRef || null, s.userHint || null];
}

function auditMiddleware(req, res, next) {
  res.on('finish', () => {
    adminPool.query(
      'INSERT INTO request_logs(type, method, path, status_code, ip_enc, user_ref, user_hint, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7, now())',
      ['http', String(req.method).slice(0, 10), req.originalUrl.split('?')[0].slice(0, 255), res.statusCode, fieldCrypto.encrypt(clientIp(req), 'request_logs.ip'), ...actorOf(req)]
    ).catch(e => console.error('[log] falha ao gravar log de requisição:', e.message));
  });
  next();
}

function logEvent(type, detail, req) {
  adminPool.query(
    'INSERT INTO request_logs(type, method, path, status_code, ip_enc, user_ref, user_hint, detail_enc, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now())',
    ['event:' + type, String(req.method).slice(0, 10), req.originalUrl.split('?')[0].slice(0, 255), null, fieldCrypto.encrypt(clientIp(req), 'request_logs.ip'), ...actorOf(req),
      fieldCrypto.encrypt(JSON.stringify(detail), 'request_logs.detail')]
  ).catch(e => console.error('[log] falha ao gravar evento:', e.message));
}

/* ---------------------------------------------------------------------------
 * Segurança de transporte e de cabeçalhos
 * ------------------------------------------------------------------------- */
app.set('trust proxy', 1); // o App Service fica atrás de um proxy HTTPS
app.disable('x-powered-by');

// F-01/F-02: nada do código-fonte/configuração sai pela web, mesmo que um arquivo vá parar na pasta pública.
app.use((req, res, next) => (isBlockedPath(req.path) ? res.status(404).type('text/plain').send('Not found') : next()));

// /Admin e /ADMIN eram aliases (200) do /admin: agora redirecionam para o caminho único.
app.use((req, res, next) => {
  if (/^\/admin(\/|$)/i.test(req.path) && !/^\/admin(\/|$)/.test(req.path)) return res.redirect(308, '/admin' + req.originalUrl.slice(6));
  next();
});

app.use((req, res, next) => {
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  if (req.path.startsWith('/api') || req.path.startsWith('/admin/api')) res.setHeader('Cache-Control', 'no-store');
  next();
});
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"]
    }
  },
  hsts: { maxAge: 31536000, includeSubDomains: true }
}));
app.use(express.json({ limit: '20kb' }));

/* ---------------------------------------------------------------------------
 * Sessão dos CLIENTES (base "app") e sessão dos ADMINISTRADORES (base
 * "admin") são independentes: cookies diferentes, segredos diferentes,
 * tabelas em bancos diferentes. Um cliente autenticado nunca tem acesso às
 * rotas /admin/api, e vice-versa.
 * ------------------------------------------------------------------------- */
const userSession = session({
  name: 'fivesync.sid',
  secret: process.env.SESSION_SECRET || 'troque-esta-chave-antes-de-publicar-fivesync',
  resave: false,
  saveUninitialized: false,
  store: new PgSession({ pool: appPool, tableName: 'user_sessions' }),
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 4 }
});

const adminSession = session({
  name: 'fivesync.admin.sid',
  secret: process.env.ADMIN_SESSION_SECRET || 'troque-esta-outra-chave-antes-de-publicar-fivesync',
  resave: false,
  saveUninitialized: false,
  store: new PgSession({ pool: adminPool, tableName: 'admin_sessions' }),
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 1000 * 60 * 60 * 2 }
});

app.use(userSession);
app.use('/admin', adminSession); // nas rotas /admin*, req.session passa a ser a sessão do administrador

/* ---------------------------------------------------------------------------
 * Limites de requisição
 * ------------------------------------------------------------------------- */
// keyGenerator usa o IP SEM a porta (ver security-utils.js): no Azure o X-Forwarded-For traz "ip:porta" e a
// porta muda a cada conexão, o que fazia o contador nunca passar de 1 (causa provável do F-03: 40+ tentativas, nenhum 429).
const keyGenerator = req => clientIp(req);
const common = { standardHeaders: true, legacyHeaders: false, keyGenerator };
const apiLimiter = rateLimit({ ...common, windowMs: 15 * 60 * 1000, limit: 600 });
const authLimiter = rateLimit({ ...common, windowMs: 15 * 60 * 1000, limit: 20, message: { error: 'Muitas tentativas. Aguarde 15 minutos.' } });
const adminLoginLimiter = rateLimit({ ...common, windowMs: 15 * 60 * 1000, limit: 10, message: { error: 'Muitas tentativas. Aguarde 15 minutos.' } });

// Bloqueio temporário guardado NO BANCO (tabela login_lockouts): vale para todas as instâncias, sobrevive a
// reinício e conta falhas por CONTA (ataque vindo de vários IPs) e por IP+conta. Se o banco falhar, o login é
// recusado (fail closed). Valores ajustáveis por variável de ambiente.
const envInt = (name, def) => { const n = Number(process.env[name]); return Number.isFinite(n) && n > 0 ? n : def; };
const userLockout = createDbLockout({ query: (q, p) => appPool.query(q, p), keyOf: fieldCrypto.lockoutKey, scope: 'user',
  maxFails: envInt('USER_LOCKOUT_FAILS', 6), lockSeconds: envInt('USER_LOCKOUT_SECONDS', 300) });
const adminLockout = createDbLockout({ query: (q, p) => adminPool.query(q, p), keyOf: fieldCrypto.lockoutKey, scope: 'admin',
  maxFails: envInt('ADMIN_LOCKOUT_FAILS', 5), lockSeconds: envInt('ADMIN_LOCKOUT_SECONDS', 900) });
const lockCheck = (lockout, field) => async (req, res, next) => {
  try {
    const wait = await lockout.remaining(clientIp(req), String((req.body && req.body[field]) || ''));
    if (wait > 0) { res.set('Retry-After', String(wait)); return res.status(429).json({ error: `Muitas tentativas. Aguarde ${wait}s.` }); }
    next();
  } catch (e) { console.error('[lockout]', e.message); res.status(503).json({ error: 'Serviço indisponível. Tente novamente em instantes.' }); }
};

app.use('/api', apiLimiter);
app.use('/admin/api', apiLimiter);

/* ---------------------------------------------------------------------------
 * Proteção CSRF (token por sessão, exigido em toda requisição que muda
 * estado). O front-end busca o token em /api/csrf-token (ou /admin/api/...)
 * antes do primeiro POST/PATCH/DELETE.
 * ------------------------------------------------------------------------- */
function csrfProtect(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (!isSameOrigin(req)) return res.status(403).json({ error: 'Origem não permitida.' });
  const token = req.headers['x-csrf-token'];
  if (!token || !req.session.csrfToken || token !== req.session.csrfToken) {
    return res.status(403).json({ error: 'Sessão expirada ou token de segurança inválido. Atualize a página.' });
  }
  next();
}
// CORS: a API é só do próprio site. Não enviamos Access-Control-Allow-*, então navegadores bloqueiam outras origens;
// o preflight recebe uma resposta limpa (204) em vez de 404.
app.options(['/api/*', '/admin/api/*'], (req, res) => res.set('Allow', 'GET, POST, PATCH, DELETE, HEAD, OPTIONS').sendStatus(204));
app.use('/api', csrfProtect);
app.use('/admin/api', csrfProtect);
app.use('/api', auditMiddleware);
app.use('/admin/api', auditMiddleware);

// F-01: só a pasta public/ é servida (antes era a raiz do projeto, com server.js e package.json dentro).
const PUBLIC_DIR = path.join(__dirname, 'public');
app.use(express.static(PUBLIC_DIR, { dotfiles: 'ignore', index: false, redirect: false, maxAge: '1h' }));

const now = () => new Date();
/* Senhas: bcrypt sobre um pré-hash HMAC (pepper). Hashes novos levam o prefixo "pp1$"; hashes antigos (bcrypt puro)
 * continuam válidos e são convertidos no primeiro login bem-sucedido. */
const DUMMY_HASH = bcrypt.hashSync('senha-falsa-para-igualar-o-tempo', 12);
const hashPassword = pw => bcrypt.hash(fieldCrypto.passwordPrehash(pw), 12).then(h => 'pp1$' + h);
async function verifyPassword(pw, stored) {
  if (!stored) { await bcrypt.compare(pw, DUMMY_HASH); return { ok: false }; } // mesmo custo quando o usuário não existe (anti-enumeração por tempo)
  if (stored.startsWith('pp1$')) return { ok: await bcrypt.compare(fieldCrypto.passwordPrehash(pw), stored.slice(4)) };
  return { ok: await bcrypt.compare(pw, stored), legacy: true };
}
const publicUser = u => ({ id: u.id, name: u.name, email: u.email });

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Entre na sua conta para continuar.' });
  next();
}
function requireAdminAuth(req, res, next) {
  if (!req.session.adminId) return res.status(401).json({ error: 'Entre no painel administrativo para continuar.' });
  next();
}

async function getCart(uid) {
  const { rows } = await appPool.query('SELECT product_id AS "productId", quantity AS qty FROM cart_items WHERE user_id = $1 ORDER BY product_id', [uid]);
  return rows.map(i => ({ ...i, product: products.find(p => p.id === i.productId) })).filter(i => i.product);
}

/* ============================== Rotas públicas ========================== */

app.get('/healthz', (req, res) => res.status(200).send('ok'));
app.get('/api/health', (req, res) => res.json({ ok: true, service: 'FiveSync backend', database: 'PostgreSQL (2 bancos)' }));

app.get('/api/csrf-token', (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  res.json({ csrfToken: req.session.csrfToken });
});

app.post('/api/auth/register', authLimiter, async (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (name.length < 2 || name.length > 100) return res.status(400).json({ error: 'Informe um nome válido.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: 'Informe um e-mail válido.' });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ error: 'A senha deve ter de 8 a 128 caracteres.' });
  try {
    const hash = await hashPassword(password);
    const { rows } = await appPool.query(
      'INSERT INTO users(name_enc,email_enc,email_bidx,password_hash,created_at) VALUES ($1,$2,$3,$4,$5) RETURNING id',
      [fieldCrypto.encrypt(name, 'users.name'), fieldCrypto.encrypt(email, 'users.email'), fieldCrypto.blindIndex(email, 'user-email'), hash, now()]);
    req.session.userId = rows[0].id;
    req.session.userRef = fieldCrypto.pseudonym(email);
    req.session.userHint = fieldCrypto.maskEmail(email);
    logEvent('cadastro', { userRef: req.session.userRef }, req); // sem nome nem e-mail no log
    res.status(201).json({ user: { id: rows[0].id, name, email } });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Este e-mail já possui cadastro.' });
    console.error(e);
    res.status(500).json({ error: 'Não foi possível criar a conta.' });
  }
});

app.post('/api/auth/login', authLimiter, lockCheck(userLockout, 'email'), async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const { rows } = await appPool.query('SELECT id, name_enc, email_enc, password_hash FROM users WHERE email_bidx = $1 LIMIT 1', [fieldCrypto.blindIndex(email, 'user-email')]);
    const u = rows[0];
    const check = await verifyPassword(password, u && u.password_hash);
    if (!u || !check.ok) {
      await userLockout.fail(clientIp(req), email);
      logEvent('login_falhou', { userRef: fieldCrypto.pseudonym(email) }, req);
      return res.status(401).json({ error: 'E-mail ou senha incorretos. Se ainda não tem conta, faça o cadastro.' });
    }
    await userLockout.clear(clientIp(req), email);
    if (check.legacy) { // converte o hash antigo para o formato com pepper (única coluna que fs_app pode alterar em users)
      hashPassword(password).then(h => appPool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [h, u.id])).catch(e => console.error('[pw] upgrade falhou:', e.message));
    }
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Falha ao iniciar sessão.' });
      req.session.userId = u.id;
      req.session.userRef = fieldCrypto.pseudonym(email);
      req.session.userHint = fieldCrypto.maskEmail(email);
      logEvent('login', { userRef: req.session.userRef }, req);
      res.json({ user: publicUser({ id: u.id, name: fieldCrypto.decrypt(u.name_enc, 'users.name'), email: fieldCrypto.decrypt(u.email_enc, 'users.email') }) });
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Não foi possível entrar.' });
  }
});

app.get('/api/auth/me', async (req, res) => {
  try {
    if (!req.session.userId) return res.json({ user: null });
    const { rows } = await appPool.query('SELECT id, name_enc, email_enc FROM users WHERE id = $1', [req.session.userId]);
    const u = rows[0];
    if (!u) { req.session.destroy(() => {}); return res.json({ user: null }); }
    res.json({ user: publicUser({ id: u.id, name: fieldCrypto.decrypt(u.name_enc, 'users.name'), email: fieldCrypto.decrypt(u.email_enc, 'users.email') }) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Não foi possível consultar a conta.' });
  }
});

app.post('/api/auth/logout', (req, res) => req.session.destroy(err => {
  res.clearCookie('fivesync.sid');
  if (err) return res.status(500).json({ error: 'Não foi possível sair.' });
  res.json({ ok: true });
}));

app.get('/api/cart', requireAuth, async (req, res) => {
  try { res.json({ items: await getCart(req.session.userId) }); }
  catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível carregar o carrinho.' }); }
});

app.post('/api/cart/items', requireAuth, async (req, res) => {
  try {
    const productId = Number(req.body.productId);
    const quantity = Math.max(1, Math.min(99, Number(req.body.quantity) || 1));
    if (!products.some(p => p.id === productId)) return res.status(404).json({ error: 'Produto não encontrado.' });
    await appPool.query(
      `INSERT INTO cart_items(user_id, product_id, quantity) VALUES ($1,$2,$3)
       ON CONFLICT (user_id, product_id) DO UPDATE SET quantity = LEAST(99, cart_items.quantity + EXCLUDED.quantity)`,
      [req.session.userId, productId, quantity]
    );
    res.json({ items: await getCart(req.session.userId) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível atualizar o carrinho.' }); }
});

app.patch('/api/cart/items/:id', requireAuth, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const change = Math.sign(Number(req.body.change) || 0);
    const { rows } = await appPool.query('SELECT quantity FROM cart_items WHERE user_id = $1 AND product_id = $2', [req.session.userId, id]);
    if (!rows[0]) return res.status(404).json({ error: 'Item não encontrado no seu carrinho.' });
    const q = rows[0].quantity + change;
    if (q <= 0) await appPool.query('DELETE FROM cart_items WHERE user_id = $1 AND product_id = $2', [req.session.userId, id]);
    else await appPool.query('UPDATE cart_items SET quantity = $1 WHERE user_id = $2 AND product_id = $3', [Math.min(99, q), req.session.userId, id]);
    res.json({ items: await getCart(req.session.userId) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível atualizar o item.' }); }
});

app.delete('/api/cart/items/:id', requireAuth, async (req, res) => {
  try {
    await appPool.query('DELETE FROM cart_items WHERE user_id = $1 AND product_id = $2', [req.session.userId, Number(req.params.id)]);
    res.json({ items: await getCart(req.session.userId) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível remover o item.' }); }
});

app.post('/api/orders', requireAuth, async (req, res) => {
  const client = await appPool.connect();
  try {
    const uid = req.session.userId;
    const items = await getCart(uid);
    if (!items.length) return res.status(400).json({ error: 'Seu carrinho está vazio.' });
    const method = String(req.body.paymentMethod || '');
    const allowed = ['PIX', 'Cartão de débito', 'Cartão de crédito', 'Boleto'];
    if (!allowed.includes(method)) return res.status(400).json({ error: 'Forma de pagamento inválida.' });
    const installments = method === 'Cartão de crédito' ? Number(req.body.installments) || 1 : 1;
    if (!Number.isInteger(installments) || installments < 1 || installments > 12) return res.status(400).json({ error: 'Escolha entre 1 e 12 parcelas.' });
    const total = Math.round(items.reduce((s, i) => s + i.product.price * i.qty, 0) * 100) / 100;
    const orderNumber = 'FS-' + crypto.randomBytes(4).toString('hex').toUpperCase();
    const created = now();

    await client.query('BEGIN');
    const { rows: orderRows } = await client.query(
      `INSERT INTO orders(user_id, order_number, total, payment_method, installments, payment_status, shipping_status, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
      [uid, orderNumber, total, method, installments, 'Simulado — não pago', 'Pedido recebido (simulado)', created]
    );
    const oid = orderRows[0].id;
    for (const i of items) {
      await client.query('INSERT INTO order_items(order_id, product_id, name, unit_price, quantity) VALUES ($1,$2,$3,$4,$5)', [oid, i.productId, i.product.name, i.product.price, i.qty]);
    }
    await client.query('INSERT INTO order_tracking(order_id, status, created_at) VALUES ($1,$2,$3)', [oid, 'Pedido recebido (simulado)', created]);
    await client.query('DELETE FROM cart_items WHERE user_id = $1', [uid]);
    await client.query('COMMIT');

    let payment = {};
    if (method === 'PIX') {
      const payload = `FIVESYNC-DEMO-NAO-PAGAVEL|${orderNumber}|${total.toFixed(2)}|${crypto.randomBytes(6).toString('hex')}`;
      payment = { code: payload, qrDataUrl: await QRCode.toDataURL(payload, { width: 260, margin: 2 }) };
    }
    if (method === 'Boleto') {
      payment = { boleto: true, dueDate: new Date(Date.now() + 7 * 86400000).toLocaleDateString('pt-BR'), digitableLine: `DEMONSTRACAO NAO PAGAVEL ${orderNumber} ${String(total.toFixed(2)).replace('.', '')}` };
    }
    logEvent('pedido', { orderNumber, total, method }, req);
    res.status(201).json({ order: { id: oid, orderNumber, total, createdAt: created }, payment });
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch {}
    console.error(e);
    res.status(500).json({ error: 'Não foi possível registrar o pedido.' });
  } finally {
    client.release();
  }
});

app.get('/api/orders', requireAuth, async (req, res) => {
  try {
    const { rows: orders } = await appPool.query('SELECT id, order_number, total, payment_method, installments, payment_status, shipping_status, created_at FROM orders WHERE user_id = $1 ORDER BY id DESC', [req.session.userId]);
    for (const o of orders) {
      const { rows: items } = await appPool.query('SELECT name, unit_price AS "unitPrice", quantity FROM order_items WHERE order_id = $1', [o.id]);
      const { rows: tracking } = await appPool.query('SELECT status, created_at AS at FROM order_tracking WHERE order_id = $1 ORDER BY id', [o.id]);
      o.items = items; o.tracking = tracking;
      o.orderNumber = o.order_number; o.paymentMethod = o.payment_method;
      o.paymentStatus = o.payment_status; o.shippingStatus = o.shipping_status; o.createdAt = o.created_at;
      delete o.order_number; delete o.payment_method; delete o.payment_status; delete o.shipping_status; delete o.created_at;
    }
    res.json({ orders });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível consultar os pedidos.' }); }
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Rota da API não encontrada.' }));

/* ============================== Painel administrativo =================== */

app.get('/admin/api/csrf-token', (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  res.json({ csrfToken: req.session.csrfToken });
});

app.post('/admin/api/login', adminLoginLimiter, lockCheck(adminLockout, 'username'), async (req, res) => {
  try {
    const username = String(req.body.username || '').trim().slice(0, 60);
    const password = String(req.body.password || '');
    const { rows } = await adminPool.query('SELECT id, username, password_hash FROM admin_users WHERE username = $1 LIMIT 1', [username]);
    const a = rows[0];
    const check = await verifyPassword(password, a && a.password_hash);
    if (!a || !check.ok) {
      await adminLockout.fail(clientIp(req), username);
      logEvent('admin_login_falhou', { username }, req);
      return res.status(401).json({ error: 'Usuário ou senha incorretos.' });
    }
    await adminLockout.clear(clientIp(req), username);
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Falha ao iniciar sessão.' });
      req.session.adminId = a.id;
      req.session.adminUsername = a.username;
      logEvent('admin_login', { username: a.username }, req);
      res.json({ admin: { id: a.id, username: a.username } });
    });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível entrar.' }); }
});

app.get('/admin/api/me', (req, res) => {
  if (!req.session.adminId) return res.json({ admin: null });
  res.json({ admin: { id: req.session.adminId, username: req.session.adminUsername } });
});

app.post('/admin/api/logout', (req, res) => req.session.destroy(err => {
  res.clearCookie('fivesync.admin.sid');
  if (err) return res.status(500).json({ error: 'Não foi possível sair.' });
  res.json({ ok: true });
}));

app.get('/admin/api/stats', requireAdminAuth, async (req, res) => {
  try {
    const [{ rows: totalReq }, { rows: totalEvents }, { rows: last24 }] = await Promise.all([
      adminPool.query("SELECT COUNT(*)::int AS n FROM request_logs WHERE type = 'http'"),
      adminPool.query("SELECT COUNT(*)::int AS n FROM request_logs WHERE type LIKE 'event:%'"),
      adminPool.query("SELECT COUNT(*)::int AS n FROM request_logs WHERE created_at > now() - interval '24 hours'")
    ]);
    res.json({ totalRequests: totalReq[0].n, totalEvents: totalEvents[0].n, last24h: last24[0].n });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível consultar as estatísticas.' }); }
});

app.get('/admin/api/logs', requireAdminAuth, async (req, res) => {
  try {
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const { rows } = await adminPool.query(
      'SELECT id, type, method, path, status_code AS "statusCode", ip_enc, user_hint, detail_enc, created_at AS "createdAt" FROM request_logs ORDER BY id DESC LIMIT $1 OFFSET $2',
      [limit, offset]
    );
    res.json({ logs: rows.map(r => ({
      id: r.id, type: r.type, method: r.method, path: r.path, statusCode: r.statusCode,
      ip: fieldCrypto.safeDecrypt(r.ip_enc, 'request_logs.ip'),
      userEmail: r.user_hint,                                   // e-mail mascarado
      detail: fieldCrypto.safeDecrypt(r.detail_enc, 'request_logs.detail'),
      createdAt: r.createdAt
    })) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Não foi possível consultar os logs.' }); }
});

app.use('/admin/api', (req, res) => res.status(404).json({ error: 'Rota administrativa não encontrada.' }));
app.get('/admin', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'admin', 'index.html')));

app.get(['/', '/index.html'], (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'index.html')));

/* ---------------------------------------------------------------------------
 * Tratamento de erro central: nunca devolve stack trace para quem está
 * testando a API.
 * ------------------------------------------------------------------------- */
app.use((err, req, res, next) => {
  if (err && (err.type === 'entity.parse.failed' || err.type === 'entity.too.large')) {
    return res.status(err.type === 'entity.too.large' ? 413 : 400).json({ error: 'Requisição inválida.' });
  }
  console.error(err);
  res.status(500).json({ error: 'Erro interno. Tente novamente.' });
});

async function start() {
  try {
    if (process.env.DB_OWNER_PASSWORD) {
      const host = process.env.APP_DB_HOST;
      const port = Number(process.env.APP_DB_PORT || 5432);
      await bootstrapDatabases({
        owner: { user: process.env.DB_OWNER_USER, password: process.env.DB_OWNER_PASSWORD },
        ssl: dbSsl,
        app: { host, port, database: process.env.APP_DB_NAME || 'fivesyncapp', role: { name: process.env.APP_DB_USER, password: process.env.APP_DB_PASSWORD } },
        admin: {
          host: process.env.ADMIN_DB_HOST || host,
          port: Number(process.env.ADMIN_DB_PORT || port),
          database: process.env.ADMIN_DB_NAME || 'fivesyncadmin',
          role: { name: process.env.ADMIN_DB_USER, password: process.env.ADMIN_DB_PASSWORD }
        }
      });
    } else {
      console.log('[db] DB_OWNER_PASSWORD ausente: pulando bootstrap (tabelas e permissões já devem existir).');
    }
    await appPool.query('SELECT 1');
    await adminPool.query('SELECT 1');
    await seedAdminAccount();
    app.listen(PORT, () => console.log(`FiveSync rodando na porta ${PORT} (PostgreSQL — 2 bancos)`));
  } catch (e) {
    console.error('Falha ao conectar/criar tabelas no PostgreSQL. Confira as variáveis de ambiente.', e.message);
    process.exit(1);
  }
}
start();
