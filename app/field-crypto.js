'use strict';
/* ---------------------------------------------------------------------------
 * Criptografia de campo do FiveSync.
 *
 *  - encrypt/decrypt: AES-256-GCM com contexto (AAD). Um valor cifrado para
 *    "users.email" não decifra se for copiado para outra coluna.
 *  - blindIndex: HMAC-SHA256 determinístico, para buscar (ex.: e-mail no login)
 *    sem guardar o valor em texto puro.
 *  - pseudonym / maskEmail: identificam o usuário nos logs sem expor o e-mail.
 *  - passwordPrehash: "pepper" das senhas (HMAC antes do bcrypt).
 *  - lockoutKey: chave das linhas de bloqueio de login (sem IP/e-mail em claro).
 *
 * Variáveis de ambiente (obrigatórias — sem elas o app NÃO sobe, "fail closed"):
 *   DATA_ENC_KEYS = "v1:<32 bytes em base64>[,v0:<chave antiga>...]"
 *                   A PRIMEIRA chave cifra os dados novos; todas decifram.
 *   DATA_HMAC_KEY = 32+ bytes em base64
 * No Azure as duas vêm do Key Vault (geradas pelo Terraform em hardening.tf).
 * ------------------------------------------------------------------------- */
const crypto = require('crypto');

const PREFIX = 'enc1';

function loadEncKeys(raw) {
  if (!raw || !String(raw).trim()) throw new Error('DATA_ENC_KEYS não definida (formato: v1:<32 bytes base64>).');
  const keys = new Map();
  let current = null;
  for (const part of String(raw).split(',').map(s => s.trim()).filter(Boolean)) {
    const idx = part.indexOf(':');
    if (idx <= 0) throw new Error('DATA_ENC_KEYS inválida: cada item deve ser "id:chave_base64".');
    const id = part.slice(0, idx);
    if (!/^[A-Za-z0-9_-]{1,16}$/.test(id)) throw new Error(`DATA_ENC_KEYS: id de chave inválido "${id}".`);
    const key = Buffer.from(part.slice(idx + 1), 'base64');
    if (key.length !== 32) throw new Error(`DATA_ENC_KEYS: a chave "${id}" precisa ter exatamente 32 bytes (tem ${key.length}).`);
    if (keys.has(id)) throw new Error(`DATA_ENC_KEYS: id de chave repetido "${id}".`);
    keys.set(id, key);
    if (!current) current = id;
  }
  if (!current) throw new Error('DATA_ENC_KEYS vazia.');
  return { keys, current };
}

function loadHmacKey(raw) {
  if (!raw || !String(raw).trim()) throw new Error('DATA_HMAC_KEY não definida (32+ bytes em base64).');
  const key = Buffer.from(String(raw).trim(), 'base64');
  if (key.length < 32) throw new Error(`DATA_HMAC_KEY curta demais: ${key.length} bytes (mínimo 32).`);
  return key;
}

const ENC = loadEncKeys(process.env.DATA_ENC_KEYS);
const HMAC_ROOT = loadHmacKey(process.env.DATA_HMAC_KEY);

// Subchaves independentes por finalidade, derivadas da chave HMAC raiz
const subkey = label => crypto.createHmac('sha256', HMAC_ROOT).update('fivesync/' + label).digest();
const K_INDEX = subkey('blind-index');
const K_PSEUDO = subkey('pseudonym');
const K_PEPPER = subkey('password-pepper');
const K_LOCKOUT = subkey('lockout');

const b64url = buf => buf.toString('base64url');

function encrypt(plaintext, context) {
  if (plaintext === null || plaintext === undefined) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC.keys.get(ENC.current), iv);
  cipher.setAAD(Buffer.from(String(context || ''), 'utf8'));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return [PREFIX, ENC.current, b64url(iv), b64url(cipher.getAuthTag()), b64url(ct)].join(':');
}

function decrypt(value, context) {
  if (value === null || value === undefined) return null;
  const parts = String(value).split(':');
  if (parts.length !== 5 || parts[0] !== PREFIX) throw new Error('valor cifrado em formato desconhecido');
  const [, kid, iv, tag, ct] = parts;
  const key = ENC.keys.get(kid);
  if (!key) throw new Error(`chave "${kid}" não está em DATA_ENC_KEYS`);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
  decipher.setAAD(Buffer.from(String(context || ''), 'utf8'));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(ct, 'base64url')), decipher.final()]).toString('utf8');
}

// Para telas de leitura (painel): nunca derruba a página por um valor ilegível
function safeDecrypt(value, context) {
  try { return decrypt(value, context); } catch { return value == null ? null : '[ilegível]'; }
}

function blindIndex(value, context) {
  return crypto.createHmac('sha256', K_INDEX).update(String(context || '') + '\u0000' + String(value ?? '')).digest('hex');
}

function pseudonym(email) {
  return 'u_' + crypto.createHmac('sha256', K_PSEUDO).update(String(email || '').trim().toLowerCase()).digest('hex').slice(0, 16);
}

function maskEmail(email) {
  const e = String(email || '').trim().toLowerCase();
  const at = e.lastIndexOf('@');
  if (at < 1) return '***';
  const user = e.slice(0, at);
  const domain = e.slice(at + 1);
  const dot = domain.lastIndexOf('.');
  const dName = dot > 0 ? domain.slice(0, dot) : domain;
  const tld = dot > 0 ? domain.slice(dot) : '';
  return `${user[0]}***@${dName[0] || '*'}***${tld}`;
}

// 44 caracteres: cabe com folga no limite de 72 bytes do bcrypt
function passwordPrehash(password) {
  return crypto.createHmac('sha256', K_PEPPER).update(String(password), 'utf8').digest('base64');
}

function lockoutKey(kind, value) {
  return crypto.createHmac('sha256', K_LOCKOUT).update(String(kind) + '\u0000' + String(value ?? '')).digest('hex');
}

module.exports = { encrypt, decrypt, safeDecrypt, blindIndex, pseudonym, maskEmail, passwordPrehash, lockoutKey };
