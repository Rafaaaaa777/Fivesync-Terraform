const $ = s => document.querySelector(s);
let adminCsrf = null;
let currentAdmin = null;

async function ensureAdminCsrf() {
  if (adminCsrf) return adminCsrf;
  const r = await fetch('/admin/api/csrf-token', { credentials: 'same-origin' });
  const d = await r.json();
  adminCsrf = d.csrfToken;
  return adminCsrf;
}

async function adminApi(url, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (method !== 'GET') headers['X-CSRF-Token'] = await ensureAdminCsrf();
  const r = await fetch('/admin/api' + url, { credentials: 'same-origin', headers, ...opts });
  let d = {};
  try { d = await r.json(); } catch {}
  if (!r.ok) throw Error(d.error || 'Não foi possível concluir a operação.');
  return d;
}

function safeText(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

function renderLogin(error = '') {
  $('#adminWho').innerHTML = '';
  $('#adminMain').innerHTML = `
    <div class="login-card">
      <h1>Painel administrativo</h1>
      <p>Entre com a conta de administrador da plataforma para ver os logs.</p>
      <form id="loginForm">
        <label class="field-label">Usuário</label>
        <input class="field" id="loginUser" required autocomplete="username">
        <label class="field-label">Senha</label>
        <input class="field" id="loginPass" type="password" required autocomplete="current-password">
        ${error ? `<p class="error-message">${safeText(error)}</p>` : ''}
        <button class="full-button">Entrar</button>
      </form>
    </div>`;
  $('#loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const d = await adminApi('/login', { method: 'POST', body: JSON.stringify({ username: $('#loginUser').value.trim(), password: $('#loginPass').value }) });
      currentAdmin = d.admin;
      adminCsrf = null;
      await renderDashboard();
    } catch (err) { renderLogin(err.message); }
  });
}

async function renderDashboard() {
  $('#adminWho').innerHTML = `${safeText(currentAdmin.username)} · <button class="logout-button" id="logoutButton">Sair</button>`;
  $('#logoutButton').addEventListener('click', async () => {
    try { await adminApi('/logout', { method: 'POST' }); } catch {}
    currentAdmin = null; adminCsrf = null; renderLogin();
  });

  const [stats, logsResp] = await Promise.all([
    adminApi('/stats'),
    adminApi('/logs?limit=50')
  ]);

  $('#adminMain').innerHTML = `
    <div class="stats-row">
      <div class="stat-card"><b>${stats.totalRequests}</b><span>requisições de API registradas</span></div>
      <div class="stat-card"><b>${stats.totalEvents}</b><span>eventos (cadastro, login, pedido...)</span></div>
      <div class="stat-card"><b>${stats.last24h}</b><span>linhas de log nas últimas 24h</span></div>
    </div>
    <div class="panel">
      <div class="toolbar">
        <h2 style="margin:0">Atividade recente</h2>
        <button class="ghost-button" id="refreshButton">Atualizar</button>
      </div>
      <table>
        <thead><tr><th>Quando</th><th>Tipo</th><th>Método</th><th>Rota</th><th>Status</th><th>IP</th><th>Usuário</th></tr></thead>
        <tbody>${logsResp.logs.map(rowHtml).join('')}</tbody>
      </table>
    </div>`;
  $('#refreshButton').addEventListener('click', renderDashboard);
}

function rowHtml(l) {
  const when = new Date(l.createdAt).toLocaleString('pt-BR');
  const isEvent = l.type.startsWith('event:');
  const tag = isEvent
    ? `<span class="tag-event">${safeText(l.type.replace('event:', ''))}</span>`
    : `<span class="tag-http">http</span>`;
  const status = l.statusCode
    ? `<span class="${l.statusCode < 400 ? 'status-ok' : 'status-err'}">${l.statusCode}</span>`
    : '—';
  return `<tr><td>${when}</td><td>${tag}</td><td>${safeText(l.method || '')}</td><td>${safeText(l.path || '')}</td><td>${status}</td><td>${safeText(l.ip || '')}</td><td>${safeText(l.userEmail || '')}</td></tr>`;
}

(async () => {
  try {
    const d = await fetch('/admin/api/me', { credentials: 'same-origin' }).then(r => r.json());
    if (d.admin) { currentAdmin = d.admin; await renderDashboard(); return; }
  } catch {}
  renderLogin();
})();
