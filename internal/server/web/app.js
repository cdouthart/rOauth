const state = {
  environments: [],
  activeEnvId: '',
  activeClientId: '',
  editingClientId: '',
  keys: [],
  jwks: null,
  vault: { access_token: '', id_token: '', refresh_token: '' },
  lastTrace: null,
  traceTab: 'response',
  activeSection: 'authcode',
  lastAuthResult: null,
  pendingPollTimer: null,
  lastDCRClient: null,
};

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const text = await res.text();
  try { return JSON.parse(text); } catch { return { raw: text }; }
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function activeEnv() {
  return state.environments.find(e => e.id === state.activeEnvId) || state.environments[0] || null;
}

function activeClient() {
  const env = activeEnv();
  if (!env) return null;
  const clients = env.clients || [];
  return clients.find(c => c.id === state.activeClientId)
    || clients.find(c => c.id === env.active_client_id)
    || clients[0]
    || null;
}

function renderClientSelect() {
  const env = activeEnv();
  const sel = document.getElementById('clientSelect');
  if (!sel) return;
  const clients = env?.clients || [];
  if (clients.length === 0) {
    sel.innerHTML = `<option value="">(Legacy / Default Client)</option>`;
    state.activeClientId = '';
    return;
  }
  if (!clients.some(c => c.id === state.activeClientId)) {
    state.activeClientId = env.active_client_id || clients[0].id;
  }
  sel.innerHTML = clients.map(c => {
    const tag = c.client_type === 'public' ? 'public' : (c.auth_method || 'confidential');
    return `<option value="${esc(c.id)}">${esc(c.name || c.client_id)} [${esc(tag)}]</option>`;
  }).join('');
  sel.value = state.activeClientId;
  sel.onchange = () => {
    state.activeClientId = sel.value;
    openSection(state.activeSection);
  };
}

async function init() {
  await loadEnvironments();
  await loadKeys();
  window.addEventListener('message', onPopupMessage);
  openSection('authcode');
}

async function loadEnvironments() {
  state.environments = await api('/api/environments') || [];
  const sel = document.getElementById('envSelect');
  sel.innerHTML = state.environments.map(e =>
    `<option value="${esc(e.id)}">${esc(e.name)}</option>`
  ).join('');
  if (!state.activeEnvId && state.environments.length > 0) {
    state.activeEnvId = state.environments[0].id;
  }
  sel.value = state.activeEnvId;
  renderClientSelect();
  sel.onchange = () => {
    state.activeEnvId = sel.value;
    state.activeClientId = '';
    state.editingClientId = '';
    renderClientSelect();
    openSection(state.activeSection);
  };
}

async function loadKeys() {
  const data = await api('/api/keys');
  state.keys = data.keys || [];
  state.jwks = data.jwks || { keys: [] };
}

function keyOptions(includeNone = false) {
  const opts = includeNone ? '<option value="">(Auto / First Key)</option>' : '';
  return opts + state.keys.map(k => `<option value="${esc(k.kid)}">${esc(k.kid)} (${esc(k.alg)})</option>`).join('');
}

function openSection(section, btn) {
  state.activeSection = section;
  document.querySelectorAll('nav .nav-item').forEach(el => {
    el.classList.toggle('active', el.dataset.section === section);
  });
  if (btn) btn.classList.add('active');

  const main = document.getElementById('mainContent');
  const env = activeEnv() || {};
  const renders = {
    authcode: () => renderInteractiveFlow('Authorization Code Flow', 'code', true),
    implicit: () => renderInteractiveFlow('Implicit Flow (Legacy)', 'id_token token', false),
    hybrid: () => renderInteractiveFlow('Hybrid Flow (OIDC)', 'code id_token', true),
    client_credentials: renderClientCredentials,
    device: renderDeviceFlow,
    ropc: renderROPC,
    ciba: renderCIBA,
    refresh: renderRefresh,
    token_exchange: renderTokenExchange,
    jwt_bearer: renderJWTBearer,
    userinfo: renderUserInfo,
    introspect: renderIntrospect,
    revoke: renderRevoke,
    logout: renderLogout,
    discovery: renderDiscovery,
    jwt_tool: renderJWTTool,
    keys: renderKeys,
    clients: renderClients,
    environments: renderEnvironments,
    history: renderHistory,
  };
  main.innerHTML = (renders[section] || renders.authcode)(env);
  if (section === 'clients') {
    const c = activeClient();
    const editingId = state.editingClientId;
    const target = editingId === '__new__' ? null : ((env.clients || []).find(x => x.id === editingId) || c);
    if (target && document.getElementById('c_key')) {
      document.getElementById('c_key').value = target.assertion_key_id || '';
    }
    updateClientAuthFields();
  }
}

// --- Interactive Browser Flows (Auth Code, Implicit, Hybrid) ---
function renderInteractiveFlow(title, defaultRespType, allowExchange) {
  const env = activeEnv() || {};
  const client = activeClient() || {};
  const defaultScope = client.default_scopes || env.default_scopes || 'openid profile email';
  const defaultRedirect = (client.redirect_uris && client.redirect_uris[0]) || env.redirect_uri || (location.origin + '/callback');
  const pkceChecked = client.use_pkce !== undefined ? client.use_pkce : true;
  const dpopChecked = !!client.dpop_bound;
  const isAuthCode = defaultRespType === 'code';
  const respTypeOptions = isAuthCode
    ? `<option value="code" selected>code</option>`
    : defaultRespType === 'id_token token'
      ? `<option value="id_token token">id_token token</option><option value="token">token</option><option value="id_token">id_token</option>`
      : `<option value="code id_token">code id_token</option><option value="code token">code token</option><option value="code id_token token">code id_token token</option>`;

  return `
  <div class="card">
    <h2>${esc(title)}</h2>
    <div class="grid-2">
      <div class="field"><label>Response Type</label>
        <select id="f_resp_type">${respTypeOptions}</select>
      </div>
      <div class="field"><label>Response Mode</label>
        <select id="f_resp_mode">
          <option value="">(Default)</option>
          <option value="query">query</option>
          <option value="fragment">fragment</option>
          <option value="form_post">form_post</option>
        </select>
      </div>
      <div class="field"><label>Scope</label><input id="f_scope" value="${esc(defaultScope)}" /></div>
      <div class="field"><label>Redirect URI</label><input id="f_redirect" value="${esc(defaultRedirect)}" /></div>
      <div class="field"><label>State (auto if blank)</label><input id="f_state" placeholder="auto-generated" /></div>
      <div class="field"><label>Nonce (auto for OIDC)</label><input id="f_nonce" placeholder="auto-generated" /></div>
      <div class="field"><label>Prompt</label>
        <select id="f_prompt"><option value="">(none)</option><option value="login">login</option><option value="consent">consent</option><option value="none">none</option><option value="select_account">select_account</option></select>
      </div>
      <div class="field"><label>Login Hint / ACR Values</label>
        <div class="row"><input id="f_login_hint" placeholder="login_hint" style="flex:1" /><input id="f_acr" placeholder="acr_values" style="flex:1" /></div>
      </div>
    </div>

    <div class="row" style="margin:8px 0 12px">
      ${allowExchange ? `<label class="check-row"><input type="checkbox" id="f_pkce" ${pkceChecked ? 'checked' : ''} /> PKCE (S256)</label>` : `<input type="checkbox" id="f_pkce" class="hidden" />`}
      <label class="check-row"><input type="checkbox" id="f_par" /> PAR (RFC 9126)</label>
      <label class="check-row"><input type="checkbox" id="f_jar" /> JAR Signed Request (RFC 9101)</label>
      <label class="check-row"><input type="checkbox" id="f_dpop" ${dpopChecked ? 'checked' : ''} /> DPoP on Token Exchange</label>
      <select id="f_jar_key" title="JAR / DPoP Signing Key">${keyOptions(true)}</select>
    </div>

    <div class="grid-2">
      <div class="field"><label>Claims Parameter (OIDC JSON, optional)</label>
        <textarea id="f_claims" rows="2" placeholder='{"id_token":{"email":{"essential":true}}}'></textarea>
      </div>
      <div class="field"><label>RAR authorization_details (RFC 9396 JSON, optional)</label>
        <textarea id="f_rar" rows="2" placeholder='[{"type":"payment_initiation","instructedAmount":{"currency":"USD","amount":"10.00"}}]'></textarea>
      </div>
    </div>

    <div class="row">
      <button class="primary" onclick="startInteractiveFlow(${allowExchange})">Build URL &amp; Authorize</button>
      <button onclick="buildURLOnly()">Preview Auth URL Only</button>
    </div>
  </div>

  <div id="interactiveResult" class="card hidden"></div>`;
}

async function buildAuthURLPayload() {
  const env = activeEnv();
  if (!env) return alert('Select an environment first');
  const body = {
    env_id: env.id,
    client_record_id: activeClient()?.id || '',
    response_type: document.getElementById('f_resp_type').value,
    response_mode: document.getElementById('f_resp_mode').value,
    scope: document.getElementById('f_scope').value,
    redirect_uri: document.getElementById('f_redirect').value,
    state: document.getElementById('f_state').value,
    nonce: document.getElementById('f_nonce').value,
    prompt: document.getElementById('f_prompt').value,
    login_hint: document.getElementById('f_login_hint').value,
    acr_values: document.getElementById('f_acr').value,
    use_pkce: document.getElementById('f_pkce').checked,
    code_challenge_method: 'S256',
    use_par: document.getElementById('f_par').checked,
    use_jar: document.getElementById('f_jar').checked,
    jar_key_id: document.getElementById('f_jar_key').value,
    claims_json: document.getElementById('f_claims').value,
    authorization_details: document.getElementById('f_rar').value,
  };
  return await api('/api/flows/authorize-url', { method: 'POST', body: JSON.stringify(body) });
}

async function buildURLOnly() {
  const res = await buildAuthURLPayload();
  if (!res) return;
  if (res.par_trace) setTrace(res.par_trace);
  const box = document.getElementById('interactiveResult');
  box.classList.remove('hidden');
  if (res.error) {
    box.innerHTML = `<span class="pill err">Error</span> <pre>${esc(res.error)}</pre>`;
    return;
  }
  state.lastAuthResult = res;
  box.innerHTML = `
    <h3>Authorization Request</h3>
    <div class="field"><label>Authorization URL</label><pre>${esc(res.authorization_url)}</pre></div>
    ${res.code_verifier ? `<div class="field"><label>PKCE code_verifier</label><pre>${esc(res.code_verifier)}</pre></div>` : ''}
    ${res.request_jwt ? `<div class="field"><label>JAR Request JWT</label><pre>${esc(res.request_jwt)}</pre></div>` : ''}
    <button class="primary" onclick="window.open('${esc(res.authorization_url)}', 'roauth_auth', 'width=640,height=720')">Open in Popup</button>
  `;
}

async function startInteractiveFlow(allowExchange) {
  const res = await buildAuthURLPayload();
  if (!res) return;
  if (res.par_trace) setTrace(res.par_trace);
  const box = document.getElementById('interactiveResult');
  box.classList.remove('hidden');
  if (res.error) {
    box.innerHTML = `<span class="pill err">Error</span> <pre>${esc(res.error)}</pre>`;
    return;
  }
  state.lastAuthResult = res;
  state.lastAuthResult._allowExchange = allowExchange;
  state.lastAuthResult._useDPoP = document.getElementById('f_dpop').checked;
  state.lastAuthResult._dpopKeyId = document.getElementById('f_jar_key').value;
  state.lastAuthResult._redirectURI = document.getElementById('f_redirect').value;

  box.innerHTML = `
    <h3>Waiting for Callback (state: <code>${esc(res.state)}</code>)</h3>
    <p class="muted">A popup window has been opened. If blocked, <a href="${esc(res.authorization_url)}" target="_blank" style="color:var(--accent)">click here to open</a>.</p>
    <pre>${esc(res.authorization_url)}</pre>
  `;
  window.open(res.authorization_url, 'roauth_auth', 'width=660,height=740');
  pollCallback(res.state);
}

function pollCallback(authState) {
  if (state.pendingPollTimer) clearInterval(state.pendingPollTimer);
  let attempts = 0;
  state.pendingPollTimer = setInterval(async () => {
    attempts++;
    if (attempts > 120) { clearInterval(state.pendingPollTimer); return; }
    const res = await api('/api/callbacks/' + encodeURIComponent(authState));
    if (res.ready && res.callback) {
      clearInterval(state.pendingPollTimer);
      handleCapturedCallback(res.callback);
    }
  }, 1000);
}

function onPopupMessage(ev) {
  if (ev.data && ev.data.type === 'roauth_callback') {
    const p = ev.data.payload;
    if (state.pendingPollTimer) clearInterval(state.pendingPollTimer);
    handleCapturedCallback(p);
  }
}

async function handleCapturedCallback(cb) {
  if (cb.access_token || cb.id_token) {
    captureTokens({ access_token: cb.access_token, id_token: cb.id_token });
  }
  const box = document.getElementById('interactiveResult');
  if (!box) return;
  box.classList.remove('hidden');
  box.innerHTML = `
    <h3>Callback Captured</h3>
    ${cb.error ? `<span class="pill err">${esc(cb.error)}</span> <span class="muted">${esc(cb.error_description || '')}</span>` : `<span class="pill ok">Success</span>`}
    <pre>${esc(JSON.stringify(cb.raw_params || cb, null, 2))}</pre>
    ${cb.code && state.lastAuthResult?._allowExchange ? `<button class="primary" onclick="exchangeCapturedCode('${esc(cb.code)}')">Exchange Code for Tokens</button>` : ''}
  `;
  if (cb.code && state.lastAuthResult?._allowExchange) {
    await exchangeCapturedCode(cb.code);
  }
}

async function exchangeCapturedCode(code) {
  const env = activeEnv();
  const client = activeClient();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: client?.id || '',
      grant_type: 'authorization_code',
      code,
      redirect_uri: state.lastAuthResult?._redirectURI || client?.redirect_uris?.[0] || env.redirect_uri,
      code_verifier: state.lastAuthResult?.code_verifier || '',
      use_dpop: !!state.lastAuthResult?._useDPoP,
      dpop_key_id: state.lastAuthResult?._dpopKeyId || '',
    }),
  });
  handleTokenResponse(res);
}

// --- Client Credentials ---
function renderClientCredentials(env) {
  const client = activeClient() || {};
  return `
  <div class="card">
    <h2>Client Credentials Flow</h2>
    <div class="grid-2">
      <div class="field"><label>Scope</label><input id="cc_scope" value="${esc(client.default_scopes || 'api:read api:write')}" /></div>
      <div class="field"><label>Audience / Resource (optional)</label><input id="cc_audience" value="${esc(client.audience || '')}" placeholder="https://api.example.com" /></div>
    </div>
    <div class="row" style="margin-bottom:12px">
      <label class="check-row"><input type="checkbox" id="cc_dpop" ${client.dpop_bound ? 'checked' : ''} /> Use DPoP Proof</label>
      <select id="cc_dpop_key">${keyOptions(true)}</select>
    </div>
    <button class="primary" onclick="runClientCredentials()">Request Token</button>
  </div>`;
}

async function runClientCredentials() {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'client_credentials',
      scope: document.getElementById('cc_scope').value,
      audience: document.getElementById('cc_audience').value,
      use_dpop: document.getElementById('cc_dpop').checked,
      dpop_key_id: document.getElementById('cc_dpop_key').value,
    }),
  });
  handleTokenResponse(res);
}

// --- Device Authorization Grant ---
function renderDeviceFlow(env) {
  const client = activeClient() || {};
  return `
  <div class="card">
    <h2>Device Authorization Grant (RFC 8628)</h2>
    <div class="field"><label>Scope</label><input id="dev_scope" value="${esc(client.default_scopes || env.default_scopes || 'openid profile')}" /></div>
    <button class="primary" onclick="startDeviceFlow()">Initiate Device Authorization</button>
  </div>
  <div id="deviceResult" class="card hidden"></div>`;
}

async function startDeviceFlow() {
  const env = activeEnv();
  const res = await api('/api/flows/device-auth', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      scope: document.getElementById('dev_scope').value,
    }),
  });
  if (res.trace) setTrace(res.trace);
  const d = res.data || {};
  const box = document.getElementById('deviceResult');
  box.classList.remove('hidden');
  if (!d.device_code) {
    box.innerHTML = `<span class="pill err">Failed</span><pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    return;
  }
  const verifyLink = d.verification_uri_complete || d.verification_uri;
  box.innerHTML = `
    <h3>Device Code Issued</h3>
    <p>User Code: <strong style="font-size:18px;color:var(--accent)">${esc(d.user_code)}</strong></p>
    <p>Verification URI: <a href="${esc(verifyLink)}" target="_blank" style="color:var(--accent)">${esc(verifyLink)}</a></p>
    <div class="row">
      <button class="primary" onclick="pollDeviceToken('${esc(d.device_code)}')">Poll Token Endpoint</button>
      <button onclick="window.open('${esc(verifyLink)}', '_blank')">Open Verification Page</button>
    </div>
    <div id="devicePollStatus" class="muted" style="margin-top:8px"></div>
  `;
}

async function pollDeviceToken(deviceCode) {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      device_code: deviceCode,
    }),
  });
  handleTokenResponse(res);
}

// --- ROPC ---
function renderROPC(env) {
  const client = activeClient() || {};
  return `
  <div class="card">
    <h2>Resource Owner Password Credentials (ROPC)</h2>
    <div class="grid-2">
      <div class="field"><label>Username</label><input id="ropc_user" value="alice" /></div>
      <div class="field"><label>Password</label><input id="ropc_pass" type="password" value="password" /></div>
    </div>
    <div class="field"><label>Scope</label><input id="ropc_scope" value="${esc(client.default_scopes || env.default_scopes || 'openid profile email')}" /></div>
    <button class="primary" onclick="runROPC()">Request Token</button>
  </div>`;
}

async function runROPC() {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'password',
      username: document.getElementById('ropc_user').value,
      password: document.getElementById('ropc_pass').value,
      scope: document.getElementById('ropc_scope').value,
    }),
  });
  handleTokenResponse(res);
}

// --- CIBA ---
function renderCIBA(env) {
  return `
  <div class="card">
    <h2>CIBA (Client-Initiated Backchannel Authentication)</h2>
    <div class="grid-2">
      <div class="field"><label>Login Hint</label><input id="ciba_hint" value="alice@sandbox.local" /></div>
      <div class="field"><label>Scope</label><input id="ciba_scope" value="openid profile" /></div>
      <div class="field"><label>Binding Message (optional)</label><input id="ciba_bind" placeholder="Confirm login #42" /></div>
      <div class="field"><label>ACR Values (optional)</label><input id="ciba_acr" /></div>
    </div>
    <button class="primary" onclick="startCIBA()">Send Backchannel Auth Request</button>
  </div>
  <div id="cibaResult" class="card hidden"></div>`;
}

async function startCIBA() {
  const env = activeEnv();
  const res = await api('/api/flows/ciba', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      login_hint: document.getElementById('ciba_hint').value,
      scope: document.getElementById('ciba_scope').value,
      binding_message: document.getElementById('ciba_bind').value,
      acr_values: document.getElementById('ciba_acr').value,
    }),
  });
  if (res.trace) setTrace(res.trace);
  const d = res.data || {};
  const box = document.getElementById('cibaResult');
  box.classList.remove('hidden');
  if (!d.auth_req_id) {
    box.innerHTML = `<span class="pill err">Failed</span><pre>${esc(JSON.stringify(res, null, 2))}</pre>`;
    return;
  }
  box.innerHTML = `
    <h3>CIBA Request Accepted</h3>
    <p><code>auth_req_id</code>: <code>${esc(d.auth_req_id)}</code></p>
    <button class="primary" onclick="pollCIBA('${esc(d.auth_req_id)}')">Poll Token Endpoint</button>
  `;
}

async function pollCIBA(reqId) {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'urn:ietf:params:oauth:grant-type:ciba',
      auth_req_id: reqId,
    }),
  });
  handleTokenResponse(res);
}

// --- Refresh Token ---
function renderRefresh() {
  return `
  <div class="card">
    <h2>Refresh Token Flow</h2>
    <div class="field"><label>Refresh Token</label><textarea id="rf_token" rows="3">${esc(state.vault.refresh_token)}</textarea></div>
    <div class="field"><label>Scope (optional, downscope)</label><input id="rf_scope" /></div>
    <button class="primary" onclick="runRefresh()">Refresh Tokens</button>
  </div>`;
}

async function runRefresh() {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'refresh_token',
      refresh_token: document.getElementById('rf_token').value.trim(),
      scope: document.getElementById('rf_scope').value.trim(),
    }),
  });
  handleTokenResponse(res);
}

// --- Token Exchange (RFC 8693) ---
function renderTokenExchange() {
  const client = activeClient() || {};
  return `
  <div class="card">
    <h2>OAuth 2.0 Token Exchange (RFC 8693)</h2>
    <div class="field"><label>subject_token</label><textarea id="te_subj" rows="3">${esc(state.vault.access_token || state.vault.id_token)}</textarea></div>
    <div class="grid-2">
      <div class="field"><label>subject_token_type</label><input id="te_subj_type" value="urn:ietf:params:oauth:token-type:access_token" /></div>
      <div class="field"><label>requested_token_type</label><input id="te_req_type" value="urn:ietf:params:oauth:token-type:access_token" /></div>
      <div class="field"><label>audience (optional)</label><input id="te_aud" value="${esc(client.audience || '')}" /></div>
      <div class="field"><label>scope (optional)</label><input id="te_scope" value="openid profile" /></div>
    </div>
    <button class="primary" onclick="runTokenExchange()">Exchange Token</button>
  </div>`;
}

async function runTokenExchange() {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: document.getElementById('te_subj').value.trim(),
      subject_token_type: document.getElementById('te_subj_type').value.trim(),
      requested_token_type: document.getElementById('te_req_type').value.trim(),
      audience: document.getElementById('te_aud').value.trim(),
      scope: document.getElementById('te_scope').value.trim(),
    }),
  });
  handleTokenResponse(res);
}

// --- JWT Bearer Grant (RFC 7523) ---
function renderJWTBearer() {
  const env = activeEnv() || {};
  const client = activeClient() || {};
  return `
  <div class="card">
    <h2>JWT Bearer Grant (RFC 7523)</h2>
    <div class="grid-2">
      <div class="field"><label>Signing Key (to auto-generate assertion)</label><select id="jb_key">${keyOptions(false)}</select></div>
      <div class="field"><label>Subject (sub)</label><input id="jb_sub" value="service-account-1" /></div>
    </div>
    <div class="field"><label>Assertion JWT (click Sign Assertion or paste)</label><textarea id="jb_assertion" rows="3"></textarea></div>
    <div class="field"><label>Scope</label><input id="jb_scope" value="api:read" /></div>
    <div class="row">
      <button onclick="signBearerAssertion('${esc(client.client_id || env.client_id || '')}', '${esc(env.token_endpoint || '')}')">Sign Assertion JWT</button>
      <button class="primary" onclick="runJWTBearer()">Exchange Assertion</button>
    </div>
  </div>`;
}

async function signBearerAssertion(iss, aud) {
  const now = Math.floor(Date.now() / 1000);
  const res = await api('/api/jwt/sign', {
    method: 'POST',
    body: JSON.stringify({
      kid: document.getElementById('jb_key').value,
      header: { typ: 'JWT' },
      payload: {
        iss: iss || 'roauth-client',
        sub: document.getElementById('jb_sub').value || 'user',
        aud: aud || 'https://auth.example.com/token',
        iat: now,
        exp: now + 300,
        jti: Math.random().toString(36).slice(2),
      },
    }),
  });
  if (res.token) document.getElementById('jb_assertion').value = res.token;
}

async function runJWTBearer() {
  const env = activeEnv();
  const res = await api('/api/flows/token', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: document.getElementById('jb_assertion').value.trim(),
      scope: document.getElementById('jb_scope').value.trim(),
    }),
  });
  handleTokenResponse(res);
}

// --- UserInfo, Introspect, Revoke, Logout ---
function renderUserInfo() {
  return `
  <div class="card">
    <h2>OIDC UserInfo Endpoint</h2>
    <div class="field"><label>Access Token</label><textarea id="ui_token" rows="3">${esc(state.vault.access_token)}</textarea></div>
    <div class="row" style="margin-bottom:12px">
      <select id="ui_method"><option value="GET">GET</option><option value="POST">POST</option></select>
      <label class="check-row"><input type="checkbox" id="ui_dpop" /> Use DPoP</label>
      <select id="ui_dpop_key">${keyOptions(true)}</select>
    </div>
    <button class="primary" onclick="runUserInfo()">Call UserInfo</button>
  </div>`;
}

async function runUserInfo() {
  const env = activeEnv();
  const res = await api('/api/flows/userinfo', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      access_token: document.getElementById('ui_token').value.trim(),
      method: document.getElementById('ui_method').value,
      use_dpop: document.getElementById('ui_dpop').checked,
      dpop_key_id: document.getElementById('ui_dpop_key').value,
    }),
  });
  if (res.trace) setTrace(res.trace);
}

function renderIntrospect() {
  return `
  <div class="card">
    <h2>Token Introspection (RFC 7662)</h2>
    <div class="field"><label>Token</label><textarea id="in_token" rows="3">${esc(state.vault.access_token || state.vault.refresh_token)}</textarea></div>
    <div class="field"><label>token_type_hint</label>
      <select id="in_hint"><option value="">(none)</option><option value="access_token">access_token</option><option value="refresh_token">refresh_token</option></select>
    </div>
    <button class="primary" onclick="runIntrospect()">Introspect Token</button>
  </div>`;
}

async function runIntrospect() {
  const env = activeEnv();
  const res = await api('/api/flows/introspect', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      token: document.getElementById('in_token').value.trim(),
      token_type_hint: document.getElementById('in_hint').value,
    }),
  });
  if (res.trace) setTrace(res.trace);
}

function renderRevoke() {
  return `
  <div class="card">
    <h2>Token Revocation (RFC 7009)</h2>
    <div class="field"><label>Token</label><textarea id="rv_token" rows="3">${esc(state.vault.refresh_token || state.vault.access_token)}</textarea></div>
    <div class="field"><label>token_type_hint</label>
      <select id="rv_hint"><option value="">(none)</option><option value="refresh_token">refresh_token</option><option value="access_token">access_token</option></select>
    </div>
    <button class="primary" onclick="runRevoke()">Revoke Token</button>
  </div>`;
}

async function runRevoke() {
  const env = activeEnv();
  const res = await api('/api/flows/revoke', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      token: document.getElementById('rv_token').value.trim(),
      token_type_hint: document.getElementById('rv_hint').value,
    }),
  });
  if (res.trace) setTrace(res.trace);
}

function renderLogout(env) {
  const client = activeClient() || {};
  const postLogout = (client.post_logout_redirect_uris && client.post_logout_redirect_uris[0]) || env.post_logout_redirect_uri || (location.origin + '/logout-callback');
  return `
  <div class="card">
    <h2>RP-Initiated Logout</h2>
    <div class="field"><label>id_token_hint</label><textarea id="lo_idtoken" rows="3">${esc(state.vault.id_token)}</textarea></div>
    <div class="field"><label>post_logout_redirect_uri</label><input id="lo_redirect" value="${esc(postLogout)}" /></div>
    <button class="primary" onclick="runLogout()">Build &amp; Open Logout URL</button>
    <div id="logoutResult" style="margin-top:10px"></div>
  </div>`;
}

async function runLogout() {
  const env = activeEnv();
  const res = await api('/api/flows/logout-url', {
    method: 'POST',
    body: JSON.stringify({
      env_id: env.id,
      client_record_id: activeClient()?.id || '',
      id_token_hint: document.getElementById('lo_idtoken').value.trim(),
      post_logout_redirect_uri: document.getElementById('lo_redirect').value.trim(),
    }),
  });
  if (res.error) {
    document.getElementById('logoutResult').innerHTML = `<span class="pill err">${esc(res.error)}</span>`;
    return;
  }
  document.getElementById('logoutResult').innerHTML = `<pre>${esc(res.logout_url)}</pre>`;
  window.open(res.logout_url, 'roauth_logout', 'width=600,height=640');
}

// --- Discovery / WebFinger / DCR ---
function renderDiscovery(env) {
  return `
  <div class="card">
    <h2>OIDC Discovery &amp; OAuth Metadata</h2>
    <div class="row">
      <input id="disc_issuer" style="flex:1" value="${esc(env.issuer || '')}" placeholder="https://accounts.example.com" />
      <label class="check-row"><input type="checkbox" id="disc_insecure" /> Skip TLS Verify</label>
      <button class="primary" onclick="runDiscover(false)">Fetch Metadata</button>
      <button onclick="runDiscover(true)">Fetch &amp; Create Environment</button>
    </div>
    <div id="discResult"></div>
  </div>

  <div class="card">
    <h2>WebFinger (RFC 7033)</h2>
    <div class="row">
      <input id="wf_res" style="flex:1" placeholder="acct:alice@example.com or https://example.com" />
      <button class="primary" onclick="runWebFinger()">Lookup</button>
    </div>
    <div id="wfResult"></div>
  </div>

  <div class="card">
    <h2>Dynamic Client Registration (RFC 7591)</h2>
    <div class="field"><label>Registration Endpoint</label><input id="dcr_ep" value="${esc(env.registration_endpoint || '')}" /></div>
    <div class="field"><label>Initial Access Token (optional)</label><input id="dcr_tok" /></div>
    <div class="field"><label>Metadata JSON</label>
      <textarea id="dcr_body" rows="4">{"client_name":"rOauth Local Client","redirect_uris":["${esc(location.origin)}/callback"],"grant_types":["authorization_code","refresh_token","client_credentials"],"response_types":["code"]}</textarea>
    </div>
    <button class="primary" onclick="runDCR()">Register Client</button>
    <div id="dcrResult"></div>
  </div>`;
}

async function runDiscover(createEnv) {
  const issuer = document.getElementById('disc_issuer').value.trim();
  const insecure = document.getElementById('disc_insecure').checked;
  const res = await api('/api/discover', { method: 'POST', body: JSON.stringify({ issuer, insecure }) });
  if (res.trace) setTrace(res.trace);
  if (!res.metadata) {
    document.getElementById('discResult').innerHTML = `<span class="pill err">${esc(res.error || 'Discovery failed')}</span>`;
    return;
  }
  const m = res.metadata;
  document.getElementById('discResult').innerHTML = `<pre>${esc(JSON.stringify(m, null, 2))}</pre>`;
  if (createEnv) {
    const newEnv = {
      name: m.issuer || issuer,
      issuer: m.issuer || issuer,
      authorization_endpoint: m.authorization_endpoint || '',
      token_endpoint: m.token_endpoint || '',
      userinfo_endpoint: m.userinfo_endpoint || '',
      introspection_endpoint: m.introspection_endpoint || '',
      revocation_endpoint: m.revocation_endpoint || '',
      device_authorization_endpoint: m.device_authorization_endpoint || '',
      backchannel_authentication_endpoint: m.backchannel_authentication_endpoint || '',
      pushed_authorization_request_endpoint: m.pushed_authorization_request_endpoint || '',
      registration_endpoint: m.registration_endpoint || '',
      end_session_endpoint: m.end_session_endpoint || '',
      jwks_uri: m.jwks_uri || '',
      redirect_uri: location.origin + '/callback',
      post_logout_redirect_uri: location.origin + '/logout-callback',
      client_auth_method: 'client_secret_basic',
      default_scopes: 'openid profile email',
      insecure_skip_tls_verify: insecure,
      discovery_metadata: m,
    };
    const saved = await api('/api/environments', { method: 'POST', body: JSON.stringify(newEnv) });
    state.activeEnvId = saved.id;
    await loadEnvironments();
    alert('Environment created from discovery!');
  }
}

async function runWebFinger() {
  const res = await api('/api/webfinger', {
    method: 'POST',
    body: JSON.stringify({ resource: document.getElementById('wf_res').value.trim() }),
  });
  if (res.trace) setTrace(res.trace);
  document.getElementById('wfResult').innerHTML = `<pre>${esc(JSON.stringify(res.data || res.error, null, 2))}</pre>`;
}

async function runDCR() {
  let payload;
  try { payload = JSON.parse(document.getElementById('dcr_body').value); }
  catch (e) { return alert('Invalid JSON: ' + e.message); }
  const res = await api('/api/dcr', {
    method: 'POST',
    body: JSON.stringify({
      registration_endpoint: document.getElementById('dcr_ep').value.trim(),
      bearer_token: document.getElementById('dcr_tok').value.trim(),
      payload,
    }),
  });
  if (res.trace) setTrace(res.trace);
  state.lastDCRClient = res.client || null;
  document.getElementById('dcrResult').innerHTML = `
    <pre>${esc(JSON.stringify(res.client || res.error, null, 2))}</pre>
    ${res.client?.client_id ? `<button class="primary" onclick="saveDCRClientToEnv()">Save Registered Client to Active Environment</button>` : ''}
  `;
}

async function saveDCRClientToEnv() {
  const env = activeEnv();
  const c = state.lastDCRClient;
  if (!env || !c) return;
  const authMethod = c.token_endpoint_auth_method || (c.client_secret ? 'client_secret_basic' : 'none');
  const saved = await api('/api/environments/' + encodeURIComponent(env.id) + '/clients', {
    method: 'POST',
    body: JSON.stringify({
      name: c.client_name || c.client_id,
      client_type: authMethod === 'none' ? 'public' : 'confidential',
      client_id: c.client_id,
      client_secret: c.client_secret || '',
      auth_method: authMethod,
      redirect_uris: c.redirect_uris || [location.origin + '/callback'],
      grant_types: c.grant_types || ['authorization_code', 'refresh_token'],
      response_types: c.response_types || ['code'],
      use_pkce: true,
    }),
  });
  state.activeClientId = saved.id;
  await loadEnvironments();
  openSection('clients');
}

// --- JWT Inspector, Verifier & Builder ---
function renderJWTTool(env) {
  const sample = state.vault.id_token || state.vault.access_token || '';
  return `
  <div class="card">
    <h2>JWT Inspector &amp; Signature Verifier</h2>
    <div class="field"><label>JWT String</label><textarea id="jwt_in" rows="4" oninput="decodeJWTUI()">${esc(sample)}</textarea></div>
    <div class="grid-2">
      <div><label class="muted">Header</label><pre id="jwt_hdr"></pre></div>
      <div><label class="muted">Payload</label><pre id="jwt_pay"></pre></div>
    </div>
    <div id="jwt_times" class="muted" style="margin:6px 0 12px"></div>
    <div class="grid-2">
      <div class="field"><label>Verify with JWKS URI</label><input id="jwt_jwks_uri" value="${esc(env.jwks_uri || '')}" /></div>
      <div class="field"><label>Or Local Key</label><select id="jwt_local_key">${keyOptions(true)}</select></div>
      <div class="field"><label>Or Public PEM / JWK JSON</label><textarea id="jwt_pub_raw" rows="2" placeholder="-----BEGIN PUBLIC KEY----- or {&quot;keys&quot;:...}"></textarea></div>
      <div class="field"><label>Or HMAC Secret</label><input id="jwt_hmac" placeholder="raw secret string" /></div>
    </div>
    <div class="row">
      <button class="primary" onclick="verifyJWTUI()">Verify Signature</button>
      <span id="jwt_verify_res"></span>
    </div>
  </div>

  <div class="card">
    <h2>Create &amp; Sign Custom JWT</h2>
    <div class="grid-2">
      <div class="field"><label>Signing Key</label><select id="jwt_sign_key">${keyOptions(false)}</select></div>
      <div class="field"><label>Header JSON</label><input id="jwt_sign_hdr" value='{"typ":"JWT"}' /></div>
    </div>
    <div class="field"><label>Payload Claims JSON</label>
      <textarea id="jwt_sign_pay" rows="4">{"sub":"user-123","iss":"roauth","aud":"api","exp":${Math.floor(Date.now()/1000)+3600}}</textarea>
    </div>
    <button class="primary" onclick="signJWTUI()">Sign JWT</button>
    <pre id="jwt_signed_out" class="hidden"></pre>
  </div>`;
}

async function decodeJWTUI() {
  const tok = document.getElementById('jwt_in')?.value.trim();
  if (!tok) return;
  const d = await api('/api/jwt/decode', { method: 'POST', body: JSON.stringify({ token: tok }) });
  if (d.valid_format) {
    document.getElementById('jwt_hdr').textContent = JSON.stringify(d.header, null, 2);
    document.getElementById('jwt_pay').textContent = JSON.stringify(d.payload, null, 2);
    const times = ['iat', 'nbf', 'exp', 'auth_time']
      .filter(k => typeof d.payload?.[k] === 'number')
      .map(k => `${k}: ${new Date(d.payload[k] * 1000).toISOString()}`);
    document.getElementById('jwt_times').textContent = times.join(' | ');
  } else {
    document.getElementById('jwt_hdr').textContent = d.error || 'Invalid JWT';
    document.getElementById('jwt_pay').textContent = '';
  }
}

async function verifyJWTUI() {
  const rawPub = document.getElementById('jwt_pub_raw').value.trim();
  const body = {
    token: document.getElementById('jwt_in').value.trim(),
    jwks_uri: document.getElementById('jwt_jwks_uri').value.trim(),
    kid: document.getElementById('jwt_local_key').value,
    hmac_secret: document.getElementById('jwt_hmac').value,
  };
  if (rawPub.startsWith('{')) body.jwks_json = rawPub;
  else if (rawPub) body.public_pem = rawPub;
  if (body.jwks_uri && (body.jwks_json || body.public_pem || body.hmac_secret)) {
    // prefer explicit override if user pasted one
    if (rawPub || body.hmac_secret) body.jwks_uri = '';
  }
  const res = await api('/api/jwt/verify', { method: 'POST', body: JSON.stringify(body) });
  const el = document.getElementById('jwt_verify_res');
  el.innerHTML = res.valid
    ? `<span class="pill ok">Signature Valid (${esc(res.alg)})</span>`
    : `<span class="pill err">Invalid: ${esc(res.error || 'verification failed')}</span>`;
}

async function signJWTUI() {
  let header, payload;
  try {
    header = JSON.parse(document.getElementById('jwt_sign_hdr').value);
    payload = JSON.parse(document.getElementById('jwt_sign_pay').value);
  } catch (e) { return alert('Invalid JSON: ' + e.message); }
  const res = await api('/api/jwt/sign', {
    method: 'POST',
    body: JSON.stringify({ kid: document.getElementById('jwt_sign_key').value, header, payload }),
  });
  const out = document.getElementById('jwt_signed_out');
  out.classList.remove('hidden');
  out.textContent = res.token || res.error;
  if (res.token) {
    document.getElementById('jwt_in').value = res.token;
    decodeJWTUI();
  }
}

// --- Key Manager ---
function renderKeys() {
  return `
  <div class="card">
    <h2>Generate Local Key</h2>
    <div class="row">
      <input id="k_kid" placeholder="kid (auto if blank)" />
      <select id="k_alg">
        <option value="ES256">ES256 (ECDSA P-256)</option>
        <option value="ES384">ES384 (ECDSA P-384)</option>
        <option value="RS256">RS256 (RSA 2048)</option>
        <option value="PS256">PS256 (RSA-PSS)</option>
        <option value="EdDSA">EdDSA (Ed25519)</option>
        <option value="HS256">HS256 (HMAC)</option>
      </select>
      <button class="primary" onclick="generateKeyUI()">Generate Key</button>
    </div>
  </div>

  <div class="card">
    <h2>Managed Keys (${state.keys.length})</h2>
    ${state.keys.map(k => `
      <div class="token-box">
        <div class="label"><span>${esc(k.kid)} — ${esc(k.alg)} (${esc(k.kty)})</span>
          <button class="sm danger" onclick="deleteKeyUI('${esc(k.kid)}')">Delete</button>
        </div>
        ${k.public_pem ? `<pre>${esc(k.public_pem)}</pre>` : `<pre>HMAC Secret (b64url): ${esc(k.secret_b64)}</pre>`}
      </div>
    `).join('')}
  </div>

  <div class="card">
    <h2>Public JWKS</h2>
    <pre>${esc(JSON.stringify(state.jwks, null, 2))}</pre>
  </div>`;
}

async function generateKeyUI() {
  await api('/api/keys', {
    method: 'POST',
    body: JSON.stringify({
      kid: document.getElementById('k_kid').value.trim(),
      alg: document.getElementById('k_alg').value,
    }),
  });
  await loadKeys();
  openSection('keys');
}

async function deleteKeyUI(kid) {
  await api('/api/keys/' + encodeURIComponent(kid), { method: 'DELETE' });
  await loadKeys();
  openSection('keys');
}

// --- OAuth Clients Manager ---
const ALL_GRANT_TYPES = [
  'authorization_code',
  'implicit',
  'client_credentials',
  'password',
  'refresh_token',
  'urn:ietf:params:oauth:grant-type:device_code',
  'urn:ietf:params:oauth:grant-type:ciba',
  'urn:ietf:params:oauth:grant-type:token-exchange',
  'urn:ietf:params:oauth:grant-type:jwt-bearer',
];

function renderClients() {
  const env = activeEnv();
  if (!env) return '<div class="card">No environment selected.</div>';
  const clients = env.clients || [];
  let editing = clients.find(c => c.id === state.editingClientId) || activeClient() || {
    id: '',
    name: '',
    client_type: 'confidential',
    client_id: '',
    client_secret: '',
    auth_method: 'client_secret_basic',
    redirect_uris: [location.origin + '/callback'],
    post_logout_redirect_uris: [location.origin + '/logout-callback'],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    default_scopes: env.default_scopes || 'openid profile email',
    use_pkce: true,
  };
  if (state.editingClientId === '__new__') {
    editing = {
      id: '',
      name: 'New Client',
      client_type: 'confidential',
      client_id: '',
      client_secret: '',
      auth_method: 'client_secret_basic',
      redirect_uris: [location.origin + '/callback'],
      post_logout_redirect_uris: [location.origin + '/logout-callback'],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      default_scopes: env.default_scopes || 'openid profile email',
      use_pkce: true,
    };
  }

  const isPublic = editing.client_type === 'public';
  const selectedGrants = new Set(editing.grant_types || []);

  return `
  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h2 style="margin:0">Clients in "${esc(env.name)}" (${clients.length})</h2>
      <button class="primary sm" onclick="newBlankClientUI()">+ New Client</button>
    </div>
    ${clients.length === 0 ? '<div class="muted">No clients yet. Click + New Client to add one.</div>' : clients.map(c => {
      const isAct = c.id === activeClient()?.id;
      const badge = c.client_type === 'public' ? 'warn' : 'ok';
      return `
      <div class="token-box">
        <div class="label">
          <span><strong>${esc(c.name || c.client_id)}</strong> &nbsp;<span class="pill ${badge}">${esc(c.client_type || 'confidential')}</span> &nbsp;<code>${esc(c.auth_method)}</code></span>
          <span class="row">
            ${isAct ? '<span class="pill ok">Active</span>' : `<button class="sm" onclick="useClientUI('${esc(c.id)}')">Use</button>`}
            <button class="sm" onclick="editClientUI('${esc(c.id)}')">Edit</button>
            ${c.auth_method === 'private_key_jwt' ? `<button class="sm" onclick="showClientJWKSUI('${esc(c.id)}')">Public JWKS</button>` : ''}
            <button class="sm danger" onclick="deleteClientUI('${esc(c.id)}')">Delete</button>
          </span>
        </div>
        <div class="muted">client_id: <code>${esc(c.client_id)}</code> | PKCE: ${c.use_pkce ? 'on' : 'off'} | DPoP: ${c.dpop_bound ? 'on' : 'off'}</div>
      </div>`;
    }).join('')}
  </div>

  <div class="card">
    <h3>${editing.id ? 'Edit Client: ' + esc(editing.name || editing.client_id) : 'Create New Client'}</h3>
    <input type="hidden" id="c_id" value="${esc(editing.id || '')}" />
    <div class="grid-2">
      <div class="field"><label>Client Name</label><input id="c_name" value="${esc(editing.name || '')}" /></div>
      <div class="field"><label>Client Type</label>
        <select id="c_type" onchange="onClientTypeChange()">
          <option value="confidential" ${!isPublic ? 'selected' : ''}>Confidential</option>
          <option value="public" ${isPublic ? 'selected' : ''}>Public (SPA / Mobile / Native)</option>
        </select>
      </div>
      <div class="field"><label>Client ID</label><input id="c_cid" value="${esc(editing.client_id || '')}" /></div>
      <div class="field"><label>Authentication Method</label>
        <select id="c_auth" onchange="onClientAuthChange()">
          <option value="none" ${editing.auth_method === 'none' ? 'selected' : ''}>none (Public Client)</option>
          <option value="client_secret_basic" ${editing.auth_method === 'client_secret_basic' ? 'selected' : ''}>client_secret_basic</option>
          <option value="client_secret_post" ${editing.auth_method === 'client_secret_post' ? 'selected' : ''}>client_secret_post</option>
          <option value="client_secret_jwt" ${editing.auth_method === 'client_secret_jwt' ? 'selected' : ''}>client_secret_jwt (HMAC)</option>
          <option value="private_key_jwt" ${editing.auth_method === 'private_key_jwt' ? 'selected' : ''}>private_key_jwt (Asymmetric JWK/PEM)</option>
        </select>
      </div>
      <div class="field" id="c_secret_wrap"><label>Client Secret</label><input id="c_csec" value="${esc(editing.client_secret || '')}" /></div>
      <div class="field"><label>Default Scopes</label><input id="c_scopes" value="${esc(editing.default_scopes || '')}" /></div>
      <div class="field"><label>Default Audience / Resource (optional)</label><input id="c_aud" value="${esc(editing.audience || '')}" /></div>
      <div class="field"><label>Default Response Types (comma-separated)</label><input id="c_resps" value="${esc((editing.response_types || ['code']).join(', '))}" /></div>
    </div>

    <div id="c_jwt_auth_section" class="token-box" style="margin:8px 0 12px">
      <div class="label">
        <span>private_key_jwt Key Configuration</span>
        <span class="row">
          <select id="c_gen_alg" class="sm">
            <option value="ES256">ES256 (P-256)</option>
            <option value="ES384">ES384 (P-384)</option>
            <option value="RS256">RS256 (RSA 2048)</option>
            <option value="PS256">PS256 (RSA-PSS)</option>
            <option value="EdDSA">EdDSA (Ed25519)</option>
          </select>
          <button type="button" class="sm primary" onclick="generateClientKeypairUI()">Generate Keypair</button>
        </span>
      </div>
      <div class="grid-2" style="margin-top:8px">
        <div class="field"><label>Assertion Signing Key (Key Manager)</label>
          <select id="c_key">${keyOptions(true)}</select>
        </div>
        <div class="field"><label>Signing Algorithm (optional override)</label>
          <select id="c_alg">
            <option value="">(From Key)</option>
            <option value="ES256" ${editing.signing_alg === 'ES256' ? 'selected' : ''}>ES256</option>
            <option value="ES384" ${editing.signing_alg === 'ES384' ? 'selected' : ''}>ES384</option>
            <option value="RS256" ${editing.signing_alg === 'RS256' ? 'selected' : ''}>RS256</option>
            <option value="PS256" ${editing.signing_alg === 'PS256' ? 'selected' : ''}>PS256</option>
            <option value="EdDSA" ${editing.signing_alg === 'EdDSA' ? 'selected' : ''}>EdDSA</option>
          </select>
        </div>
      </div>
      <div class="grid-2">
        <div class="field"><label>Client Private Key PEM (optional, overrides Key Manager)</label>
          <textarea id="c_priv_pem" rows="3" placeholder="-----BEGIN PRIVATE KEY-----">${esc(editing.private_key_pem || '')}</textarea>
        </div>
        <div class="field"><label>Client Public JWKS JSON (optional, for reference/export)</label>
          <textarea id="c_pub_jwks" rows="3" placeholder='{"keys":[...]}'>${esc(editing.public_jwks || '')}</textarea>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="field"><label>Redirect URIs (one per line)</label>
        <textarea id="c_redirs" rows="2">${esc((editing.redirect_uris || []).join('\n'))}</textarea>
      </div>
      <div class="field"><label>Post-Logout Redirect URIs (one per line)</label>
        <textarea id="c_post_redirs" rows="2">${esc((editing.post_logout_redirect_uris || []).join('\n'))}</textarea>
      </div>
    </div>

    <div class="field">
      <label>Allowed Grant Types</label>
      <div class="row" style="gap:12px">
        ${ALL_GRANT_TYPES.map(g => `
          <label class="check-row"><input type="checkbox" class="c_grant" value="${esc(g)}" ${selectedGrants.has(g) ? 'checked' : ''} /> <span class="mono">${esc(g.replace('urn:ietf:params:oauth:grant-type:', ''))}</span></label>
        `).join('')}
      </div>
    </div>

    <div class="row" style="margin:10px 0 14px">
      <label class="check-row"><input type="checkbox" id="c_pkce" ${editing.use_pkce ? 'checked' : ''} /> Enable PKCE by default</label>
      <label class="check-row"><input type="checkbox" id="c_dpop" ${editing.dpop_bound ? 'checked' : ''} /> Enable DPoP by default</label>
    </div>

    <button class="primary" onclick="saveClientUI()">Save Client</button>
    <div id="clientJWKSBox" class="hidden" style="margin-top:12px"></div>
  </div>`;
}

function useClientUI(id) {
  state.activeClientId = id;
  renderClientSelect();
  openSection('clients');
}

function editClientUI(id) {
  state.editingClientId = id;
  openSection('clients');
  setTimeout(() => {
    const env = activeEnv();
    const c = (env?.clients || []).find(x => x.id === id);
    if (c && document.getElementById('c_key')) {
      document.getElementById('c_key').value = c.assertion_key_id || '';
    }
  }, 10);
}

function newBlankClientUI() {
  state.editingClientId = '__new__';
  openSection('clients');
}

function updateClientAuthFields() {
  const auth = document.getElementById('c_auth')?.value || 'none';
  const secretWrap = document.getElementById('c_secret_wrap');
  const jwtSection = document.getElementById('c_jwt_auth_section');
  const usesSecret = auth === 'client_secret_basic' || auth === 'client_secret_post' || auth === 'client_secret_jwt';
  const usesKey = auth === 'private_key_jwt';
  if (secretWrap) secretWrap.classList.toggle('hidden', !usesSecret);
  if (jwtSection) jwtSection.classList.toggle('hidden', !usesKey);
}

function onClientTypeChange() {
  const t = document.getElementById('c_type').value;
  if (t === 'public') {
    document.getElementById('c_auth').value = 'none';
    document.getElementById('c_pkce').checked = true;
  } else if (document.getElementById('c_auth').value === 'none') {
    document.getElementById('c_auth').value = 'client_secret_basic';
  }
  updateClientAuthFields();
}

function onClientAuthChange() {
  const a = document.getElementById('c_auth').value;
  if (a === 'none') {
    document.getElementById('c_type').value = 'public';
  } else {
    document.getElementById('c_type').value = 'confidential';
  }
  updateClientAuthFields();
}

async function generateClientKeypairUI() {
  const alg = document.getElementById('c_gen_alg')?.value || 'ES256';
  const cid = (document.getElementById('c_cid')?.value || 'client').trim().replace(/[^a-zA-Z0-9_-]/g, '');
  const kid = `${cid || 'client'}-${alg.toLowerCase()}-${Math.random().toString(36).slice(2, 6)}`;
  const created = await api('/api/keys', {
    method: 'POST',
    body: JSON.stringify({ kid, alg }),
  });
  if (created.error) return alert(created.error);
  await loadKeys();
  const keySel = document.getElementById('c_key');
  if (keySel) {
    keySel.innerHTML = keyOptions(true);
    keySel.value = created.kid;
  }
  const privPem = document.getElementById('c_priv_pem');
  if (privPem) privPem.value = '';
  const pubJwksBox = document.getElementById('c_pub_jwks');
  if (pubJwksBox && state.jwks?.keys) {
    const matching = state.jwks.keys.find(k => k.kid === created.kid);
    if (matching) {
      pubJwksBox.value = JSON.stringify({ keys: [matching] }, null, 2);
    }
  }
}

async function saveClientUI() {
  const env = activeEnv();
  if (!env) return;
  const id = document.getElementById('c_id').value;
  const grants = Array.from(document.querySelectorAll('.c_grant:checked')).map(el => el.value);
  const redirs = document.getElementById('c_redirs').value.split('\n').map(s => s.trim()).filter(Boolean);
  const postRedirs = document.getElementById('c_post_redirs').value.split('\n').map(s => s.trim()).filter(Boolean);
  const resps = document.getElementById('c_resps').value.split(',').map(s => s.trim()).filter(Boolean);

  const payload = {
    id,
    name: document.getElementById('c_name').value.trim(),
    client_type: document.getElementById('c_type').value,
    client_id: document.getElementById('c_cid').value.trim(),
    client_secret: document.getElementById('c_csec').value,
    auth_method: document.getElementById('c_auth').value,
    assertion_key_id: document.getElementById('c_key').value,
    signing_alg: document.getElementById('c_alg').value,
    private_key_pem: document.getElementById('c_priv_pem').value.trim(),
    public_jwks: document.getElementById('c_pub_jwks').value.trim(),
    default_scopes: document.getElementById('c_scopes').value.trim(),
    audience: document.getElementById('c_aud').value.trim(),
    redirect_uris: redirs,
    post_logout_redirect_uris: postRedirs,
    grant_types: grants,
    response_types: resps,
    use_pkce: document.getElementById('c_pkce').checked,
    dpop_bound: document.getElementById('c_dpop').checked,
  };

  const url = id
    ? `/api/environments/${encodeURIComponent(env.id)}/clients/${encodeURIComponent(id)}`
    : `/api/environments/${encodeURIComponent(env.id)}/clients`;
  const saved = await api(url, { method: id ? 'PUT' : 'POST', body: JSON.stringify(payload) });
  if (saved.error) return alert(saved.error);
  state.activeClientId = saved.id;
  state.editingClientId = saved.id;
  await loadEnvironments();
  openSection('clients');
}

async function deleteClientUI(id) {
  const env = activeEnv();
  if (!env) return;
  await api(`/api/environments/${encodeURIComponent(env.id)}/clients/${encodeURIComponent(id)}`, { method: 'DELETE' });
  if (state.activeClientId === id) state.activeClientId = '';
  if (state.editingClientId === id) state.editingClientId = '';
  await loadEnvironments();
  openSection('clients');
}

async function showClientJWKSUI(id) {
  const env = activeEnv();
  if (!env) return;
  const jwks = await api(`/api/environments/${encodeURIComponent(env.id)}/clients/${encodeURIComponent(id)}/jwks`);
  const box = document.getElementById('clientJWKSBox');
  if (!box) return;
  box.classList.remove('hidden');
  box.innerHTML = `<label class="muted">Client Public JWKS (register with IdP)</label><pre>${esc(JSON.stringify(jwks, null, 2))}</pre>`;
}

// --- Environments Manager ---
function renderEnvironments() {
  const env = activeEnv() || {};
  return `
  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h2 style="margin:0">Edit Environment</h2>
      <div class="row">
        <button onclick="newBlankEnv()">+ New Environment</button>
        ${env.id && !env.is_built_in_sandbox ? `<button class="danger" onclick="deleteEnvUI('${esc(env.id)}')">Delete</button>` : ''}
      </div>
    </div>
    <input type="hidden" id="e_id" value="${esc(env.id || '')}" />
    <div class="grid-2">
      <div class="field"><label>Name</label><input id="e_name" value="${esc(env.name || '')}" /></div>
      <div class="field"><label>Issuer</label><input id="e_issuer" value="${esc(env.issuer || '')}" /></div>
      <div class="field"><label>Client ID</label><input id="e_cid" value="${esc(env.client_id || '')}" /></div>
      <div class="field"><label>Client Secret</label><input id="e_csec" value="${esc(env.client_secret || '')}" /></div>
      <div class="field"><label>Client Auth Method</label>
        <select id="e_auth">
          ${['client_secret_basic', 'client_secret_post', 'private_key_jwt', 'client_secret_jwt', 'none'].map(m =>
            `<option value="${m}" ${env.client_auth_method === m ? 'selected' : ''}>${m}</option>`
          ).join('')}
        </select>
      </div>
      <div class="field"><label>Client Assertion Key (for private_key_jwt)</label><select id="e_ckey">${keyOptions(true)}</select></div>
      <div class="field"><label>Redirect URI</label><input id="e_redir" value="${esc(env.redirect_uri || location.origin + '/callback')}" /></div>
      <div class="field"><label>Default Scopes</label><input id="e_scopes" value="${esc(env.default_scopes || 'openid profile email')}" /></div>
      <div class="field"><label>Authorization Endpoint</label><input id="e_authz" value="${esc(env.authorization_endpoint || '')}" /></div>
      <div class="field"><label>Token Endpoint</label><input id="e_tok" value="${esc(env.token_endpoint || '')}" /></div>
      <div class="field"><label>UserInfo Endpoint</label><input id="e_ui" value="${esc(env.userinfo_endpoint || '')}" /></div>
      <div class="field"><label>Introspection Endpoint</label><input id="e_intro" value="${esc(env.introspection_endpoint || '')}" /></div>
      <div class="field"><label>Revocation Endpoint</label><input id="e_rev" value="${esc(env.revocation_endpoint || '')}" /></div>
      <div class="field"><label>JWKS URI</label><input id="e_jwks" value="${esc(env.jwks_uri || '')}" /></div>
      <div class="field"><label>Device Auth Endpoint</label><input id="e_dev" value="${esc(env.device_authorization_endpoint || '')}" /></div>
      <div class="field"><label>CIBA Endpoint</label><input id="e_ciba" value="${esc(env.backchannel_authentication_endpoint || '')}" /></div>
      <div class="field"><label>PAR Endpoint</label><input id="e_par" value="${esc(env.pushed_authorization_request_endpoint || '')}" /></div>
      <div class="field"><label>End Session (Logout) Endpoint</label><input id="e_end" value="${esc(env.end_session_endpoint || '')}" /></div>
    </div>
    <label class="check-row" style="margin:8px 0 12px">
      <input type="checkbox" id="e_insecure" ${env.insecure_skip_tls_verify ? 'checked' : ''} /> Skip TLS Certificate Verification (for local self-signed certs)
    </label>
    <button class="primary" onclick="saveEnvUI()">Save Environment</button>
  </div>`;
}

function newBlankEnv() {
  document.getElementById('e_id').value = '';
  document.getElementById('e_name').value = 'New Provider';
  ['e_issuer','e_cid','e_csec','e_authz','e_tok','e_ui','e_intro','e_rev','e_jwks','e_dev','e_ciba','e_par','e_end'].forEach(id => {
    document.getElementById(id).value = '';
  });
}

async function saveEnvUI() {
  const id = document.getElementById('e_id').value;
  const payload = {
    id,
    name: document.getElementById('e_name').value,
    issuer: document.getElementById('e_issuer').value,
    client_id: document.getElementById('e_cid').value,
    client_secret: document.getElementById('e_csec').value,
    client_auth_method: document.getElementById('e_auth').value,
    client_assertion_key_id: document.getElementById('e_ckey').value,
    redirect_uri: document.getElementById('e_redir').value,
    default_scopes: document.getElementById('e_scopes').value,
    authorization_endpoint: document.getElementById('e_authz').value,
    token_endpoint: document.getElementById('e_tok').value,
    userinfo_endpoint: document.getElementById('e_ui').value,
    introspection_endpoint: document.getElementById('e_intro').value,
    revocation_endpoint: document.getElementById('e_rev').value,
    jwks_uri: document.getElementById('e_jwks').value,
    device_authorization_endpoint: document.getElementById('e_dev').value,
    backchannel_authentication_endpoint: document.getElementById('e_ciba').value,
    pushed_authorization_request_endpoint: document.getElementById('e_par').value,
    end_session_endpoint: document.getElementById('e_end').value,
    insecure_skip_tls_verify: document.getElementById('e_insecure').checked,
  };
  const saved = await api(id ? '/api/environments/' + encodeURIComponent(id) : '/api/environments', {
    method: id ? 'PUT' : 'POST',
    body: JSON.stringify(payload),
  });
  state.activeEnvId = saved.id;
  await loadEnvironments();
  openSection('environments');
}

async function deleteEnvUI(id) {
  await api('/api/environments/' + encodeURIComponent(id), { method: 'DELETE' });
  state.activeEnvId = '';
  await loadEnvironments();
  openSection('environments');
}

// --- History ---
function renderHistory() {
  api('/api/history').then(list => {
    const el = document.getElementById('historyList');
    if (!el) return;
    if (!list || list.length === 0) {
      el.innerHTML = '<div class="muted">No history recorded yet.</div>';
      return;
    }
    el.innerHTML = list.map(h => `
      <div class="token-box">
        <div class="label">
          <span>${esc(h.flow)} — ${esc(h.env_name)}</span>
          <span class="pill ${h.success ? 'ok' : 'err'}">${esc(h.timestamp)}</span>
        </div>
        <div>${esc(h.summary)}</div>
      </div>
    `).join('');
  });
  return `
  <div class="card">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <h2 style="margin:0">Flow Execution History</h2>
      <button class="sm danger" onclick="api('/api/history',{method:'DELETE'}).then(()=>openSection('history'))">Clear History</button>
    </div>
    <div id="historyList" class="muted">Loading...</div>
  </div>`;
}

// --- Token Vault & Wire Inspector ---
function handleTokenResponse(res) {
  const tr = res?.trace || res?.result?.trace;
  if (tr) setTrace(tr);
  captureTokens(res);
}

function captureTokens(res) {
  if (!res) return;
  if (res.access_token) state.vault.access_token = res.access_token;
  if (res.id_token) state.vault.id_token = res.id_token;
  if (res.refresh_token) state.vault.refresh_token = res.refresh_token;
  renderVault();
}

function clearVault() {
  state.vault = { access_token: '', id_token: '', refresh_token: '' };
  renderVault();
}

function renderVault() {
  const el = document.getElementById('tokenVault');
  const items = [
    ['access_token', 'Access Token'],
    ['id_token', 'ID Token'],
    ['refresh_token', 'Refresh Token'],
  ].filter(([k]) => state.vault[k]);

  if (items.length === 0) {
    el.innerHTML = '<div class="muted">No tokens captured yet. Run a flow to populate tokens.</div>';
    return;
  }
  el.innerHTML = items.map(([k, label]) => `
    <div class="token-box">
      <div class="label"><span>${label}</span>
        <button class="sm" onclick="navigator.clipboard?.writeText(state.vault['${k}'])">Copy</button>
      </div>
      <div class="token-val">${esc(state.vault[k])}</div>
      <div class="row">
        ${k !== 'refresh_token' ? `<button class="sm" onclick="inspectVaultToken('${k}')">Decode JWT</button>` : ''}
        ${k === 'access_token' ? `<button class="sm" onclick="openSection('userinfo')">UserInfo</button>` : ''}
        <button class="sm" onclick="openSection('introspect')">Introspect</button>
        <button class="sm" onclick="openSection('revoke')">Revoke</button>
      </div>
    </div>
  `).join('');
}

function inspectVaultToken(k) {
  openSection('jwt_tool');
  setTimeout(() => {
    const inp = document.getElementById('jwt_in');
    if (inp) { inp.value = state.vault[k]; decodeJWTUI(); }
  }, 20);
}

function setTrace(trace) {
  state.lastTrace = trace;
  const badge = document.getElementById('traceBadge');
  if (trace) {
    const ok = trace.status_code >= 200 && trace.status_code < 300;
    badge.innerHTML = `<span class="pill ${ok ? 'ok' : 'err'}">${esc(trace.method)} ${esc(trace.status_code)} (${trace.duration_ms}ms)</span>`;
  }
  renderTrace();
}

function setTraceTab(tab, btn) {
  state.traceTab = tab;
  document.querySelectorAll('.inspector .tab-btn').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderTrace();
}

function renderTrace() {
  const el = document.getElementById('traceView');
  const t = state.lastTrace;
  if (!t) return;
  if (state.traceTab === 'response') {
    const body = t.response_json ? JSON.stringify(t.response_json, null, 2) : (t.response_body || '(empty)');
    el.innerHTML = `
      <div class="muted">${esc(t.method)} ${esc(t.url)}</div>
      <pre>${esc(body)}</pre>
      <details><summary class="muted" style="cursor:pointer">Response Headers</summary>
        <pre>${esc(JSON.stringify(t.response_headers, null, 2))}</pre>
      </details>`;
  } else if (state.traceTab === 'request') {
    el.innerHTML = `
      <div class="muted">${esc(t.method)} ${esc(t.url)}</div>
      <div class="muted" style="margin-top:6px">Headers</div>
      <pre>${esc(JSON.stringify(t.request_headers, null, 2))}</pre>
      <div class="muted" style="margin-top:6px">Body</div>
      <pre>${esc(t.request_body || '(empty)')}</pre>`;
  } else {
    el.innerHTML = `
      <button class="sm" style="margin-bottom:6px" onclick="navigator.clipboard?.writeText(state.lastTrace.curl)">Copy cURL</button>
      <pre>${esc(t.curl)}</pre>`;
  }
}

init();
