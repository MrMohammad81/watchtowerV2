/* Watchtower web interface. Plain JavaScript, no build step.
   Everything that comes from the scanned sites is inserted as text, never as HTML. */
(() => {
'use strict';

/* ------------------------------ helpers ------------------------------ */
const root = document.getElementById('root');

function add(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k.nodeType ? k : document.createTextNode(String(k)));
  }
}
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  add(el, kids);
  return el;
}
const SVG = 'http://www.w3.org/2000/svg';
const ICONS = {
  shield: ['M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z', 'M9 12l2 2 4-4'],
  menu: ['M4 6h16', 'M4 12h16', 'M4 18h16'],
  down: ['M6 9l6 6 6-6'],
  right: ['M9 6l6 6-6 6'],
  close: ['M6 6l12 12', 'M18 6L6 18'],
  up: ['M6 15l6-6 6 6'],
};
function icon(name, size = 16, color) {
  const s = document.createElementNS(SVG, 'svg');
  for (const [k, v] of Object.entries({ width: size, height: size, viewBox: '0 0 24 24', fill: 'none',
    stroke: color || 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) s.setAttribute(k, v);
  for (const d of ICONS[name]) { const p = document.createElementNS(SVG, 'path'); p.setAttribute('d', d); s.append(p); }
  return s;
}
const brand = () => h('div', { class: 'brand' }, icon('shield', 28, '#2dd4bf'), h('span', { text: 'Watchtower' }));
const safeHref = (u) => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);
const num = (n) => Number(n || 0).toLocaleString();

function size(bytes) {
  if (bytes == null) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(1)} MB`;
}
function rel(iso) {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
const absTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
function duration(sec) {
  if (sec == null) return '';
  if (sec < 90) return `${sec}s`;
  if (sec < 5400) return `${Math.round(sec / 60)} min`;
  return `${(sec / 3600).toFixed(1)} h`;
}
function statusChip(s) {
  const c = String(s || '');
  const cls = c === '404' ? 'c404' : /^2/.test(c) ? 'c2' : /^3/.test(c) ? 'c3' : /^4/.test(c) ? 'c4' : /^5/.test(c) ? 'c5' : 'c0';
  return h('span', { class: `chip ${cls}`, text: c || '—' });
}
const techTags = (t) => (t && t.length ? t.map((x) => h('span', { class: 'tag', text: x })) : '—');
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

/* ------------------------------ API ------------------------------ */
const FRIENDLY = { database_unavailable: 'Cannot reach the database. Check that MongoDB is running.', not_found: 'That does not exist.',
  too_many_attempts: 'Too many attempts. Try again in a few minutes.', session_expired: 'Your session expired.', not_authenticated: 'You are signed out.' };
class ApiError extends Error {
  constructor(status, data) { super((data && (data.message || FRIENDLY[data.detail] || (typeof data.detail === 'string' ? data.detail : 'Invalid input.'))) || `HTTP ${status}`); this.status = status; this.data = data || {}; }
}
async function rawApi(path, { method = 'GET', body } = {}) {
  const res = await fetch(path, {
    method, credentials: 'same-origin',
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch (e) { /* no body */ }
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}
async function api(path, opts) {
  try { return await rawApi(path, opts); }
  catch (e) {
    if (e instanceof ApiError && e.status === 401 && S.authed && ['session_expired', 'not_authenticated'].includes(e.data.detail)) {
      S.authed = false;
      S.expired = e.data.detail === 'session_expired';
      S.returnTo = location.hash;
      stopPolling();
      go('/login');
      e.handled = true;
    }
    throw e;
  }
}

/* ------------------------------ state + routing ------------------------------ */
const S = { authed: false, expired: false, tree: null, scan: null, token: 0, returnTo: '', refresh: null, drawer: false, busy: false, onb: null };

function route() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [p, qs] = raw.split('?');
  return { parts: p.split('/').filter(Boolean).map(decodeURIComponent), query: new URLSearchParams(qs || '') };
}
const href = (parts, query) => {
  const qs = query ? new URLSearchParams(query).toString() : '';
  return '#/' + parts.map(encodeURIComponent).join('/') + (qs ? '?' + qs : '');
};
function go(path) { location.hash = '#' + path; }

/* ------------------------------ auth pages ------------------------------ */
function authPage(title, subtitle, ...children) {
  root.replaceChildren(h('main', { class: 'auth' }, h('div', { class: 'card auth-card' },
    brand(),
    h('div', {}, h('h1', { text: title }), subtitle ? h('p', { class: 'muted', text: subtitle }) : null),
    ...children)));
}
function field(label, type, props = {}) {
  const input = h('input', { class: 'fld', type, ...props });
  return { input, el: h('label', { class: 'lbl' }, label, input) };
}
function message() { return h('div', { role: 'alert', 'aria-live': 'polite' }); }
function show(box, kind, text) { box.replaceChildren(text ? h('div', { class: `alert ${kind}`, text }) : ''); }
function authError(e) {
  const d = e.data || {};
  if (e.status === 429) return `Too many attempts. Try again in ${d.retry_after || 60} seconds.`;
  if (d.detail === 'invalid_credentials') return 'Wrong username or password.';
  if (d.detail === 'bad_setup_code') return 'That setup code is not right. After several wrong codes a new one is printed in the server terminal.';
  if (d.detail === 'bad_code') return 'That code is wrong or has expired.';
  if (d.detail === 'channel_not_configured') return 'That channel is not set up. Reset the password from the server command line instead.';
  if (d.detail === 'send_failed') return 'The code could not be sent. Check the channel settings.';
  return e.message || 'Something went wrong.';
}
async function loadOnboarding(force) {
  if (!S.onb || force) {
    try { S.onb = await api('/api/onboarding'); }
    catch (e) { if (e.handled) throw e; S.onb = { complete: true, keys: true, notifications: true }; }
  }
  return S.onb;
}
const nextStep = () => (!S.onb.keys ? '/settings?step=keys' : !S.onb.notifications ? '/notifications?step=notifications' : '/targets');

async function enter() {
  S.authed = true; S.expired = false;
  let back = S.returnTo && !/^#\/(login|setup|reset)/.test(S.returnTo) ? S.returnTo : '#/';
  S.returnTo = '';
  S.tree = null; S.onb = null;
  try { await loadOnboarding(true); if (!S.onb.complete && back === '#/') back = '#' + nextStep(); } catch (e) { /* signed out again */ }
  location.hash = back;
  render();
}

function loginView() {
  const msg = message();
  const user = field('Username', 'text', { autocomplete: 'username', required: true });
  const pass = field('Password', 'password', { autocomplete: 'current-password', required: true });
  const btn = h('button', { class: 'btn pri', type: 'submit', text: 'Sign in' });
  const form = h('form', { class: 'form', onsubmit: async (ev) => {
    ev.preventDefault(); btn.disabled = true; show(msg, '', '');
    try { await rawApi('/api/auth/login', { method: 'POST', body: { username: user.input.value, password: pass.input.value } }); await enter(); }
    catch (e) { show(msg, 'err', authError(e)); btn.disabled = false; }
  } },
    S.expired ? h('div', { class: 'alert warn', role: 'alert', text: 'Your session expired. Sign in again to continue.' }) : null,
    user.el, pass.el, msg, btn,
    h('a', { class: 'linkbtn', href: '#/reset', text: 'Forgot password?' }));
  authPage('Sign in', 'Enter your credentials to continue.', form);
  user.input.focus();
}

function setupView() {
  const msg = message();
  const code = field('Setup code', 'text', { autocomplete: 'off', placeholder: 'XXXX-XXXX', required: true });
  code.input.classList.add('mono');
  const user = field('Username', 'text', { autocomplete: 'username', required: true });
  const pass = field('Password (at least 10 characters)', 'password', { autocomplete: 'new-password', required: true, minlength: 10 });
  const pass2 = field('Confirm password', 'password', { autocomplete: 'new-password', required: true });
  const btn = h('button', { class: 'btn pri', type: 'submit', text: 'Create account' });
  const form = h('form', { class: 'form', onsubmit: async (ev) => {
    ev.preventDefault(); show(msg, '', '');
    if (pass.input.value !== pass2.input.value) return show(msg, 'err', 'The passwords do not match.');
    btn.disabled = true;
    try { await rawApi('/api/auth/setup', { method: 'POST', body: { code: code.input.value, username: user.input.value, password: pass.input.value } }); await enter(); }
    catch (e) { show(msg, 'err', authError(e)); btn.disabled = false; }
  } }, code.el, user.el, pass.el, pass2.el, msg, btn,
    h('p', { class: 'muted', text: 'This page disappears as soon as an account exists.' }));
  authPage('Create your account', 'First run. Enter the setup code printed in the server terminal.', form);
  code.input.focus();
}

function resetView() {
  const msg = message();
  const sel = h('select', { class: 'fld', 'aria-label': 'Channel' }, h('option', { value: 'telegram', text: 'Telegram' }), h('option', { value: 'discord', text: 'Discord' }));
  const send = h('button', { class: 'btn', type: 'button', text: 'Send code', onclick: async () => {
    show(msg, '', ''); send.disabled = true;
    try { await rawApi('/api/auth/reset/request', { method: 'POST', body: { channel: sel.value } }); show(msg, 'ok', 'Code sent. It is valid for 10 minutes.'); code.input.focus(); }
    catch (e) { show(msg, 'err', authError(e)); }
    send.disabled = false;
  } });
  const code = field('Code', 'text', { inputmode: 'numeric', maxlength: 6, autocomplete: 'one-time-code', placeholder: '6 digits' });
  const pass = field('New password (at least 10 characters)', 'password', { autocomplete: 'new-password', minlength: 10 });
  const pass2 = field('Confirm new password', 'password', { autocomplete: 'new-password' });
  const btn = h('button', { class: 'btn pri', type: 'submit', text: 'Reset password' });
  const form = h('form', { class: 'form', onsubmit: async (ev) => {
    ev.preventDefault(); show(msg, '', '');
    if (pass.input.value !== pass2.input.value) return show(msg, 'err', 'The passwords do not match.');
    btn.disabled = true;
    try { await rawApi('/api/auth/reset/confirm', { method: 'POST', body: { code: code.input.value, new_password: pass.input.value } }); S.expired = false; go('/login'); }
    catch (e) { show(msg, 'err', authError(e)); btn.disabled = false; }
  } },
    h('div', { class: 'row-actions' }, h('label', { class: 'lbl' }, 'Send code to', sel), send),
    code.el, pass.el, pass2.el, msg, btn,
    h('a', { class: 'linkbtn', href: '#/login', text: 'Back to sign in' }),
    h('p', { class: 'muted', text: 'No channel set up, or cannot receive the code? Reset the password from the server command line.' }));
  authPage('Reset password', 'We send a one-time code to a channel you already set up. It expires in 10 minutes.', form);
}

/* ------------------------------ shell ------------------------------ */
function scanSummary(s) {
  if (!s) return { run: false, text: 'Status unknown', sub: '' };
  if (s.running) {
    const by = s.trigger === 'cron' ? 'by schedule' : 'manually';
    return { run: true, text: 'Scanning', sub: `Started ${rel(s.started_at)} ${by} · ${duration(s.elapsed_sec)}`.trim() };
  }
  if (s.last_result === 'failed') return { run: false, bad: true, text: 'Last scan failed', sub: rel(s.last_finished_at) + (s.last_error ? ' · ' + s.last_error : '') };
  if (s.last_result === 'stopped') return { run: false, text: 'Last scan stopped', sub: rel(s.last_finished_at) };
  if (s.last_finished_at) return { run: false, text: 'Idle', sub: `Last scan ${rel(s.last_finished_at)}${s.last_duration_sec != null ? ' · took ' + duration(s.last_duration_sec) : ''}` };
  return { run: false, text: 'Idle', sub: 'No scan has run yet' };
}
function statusDot(sum) { return h('span', { class: 'dot' + (sum.run ? ' run' : sum.bad ? ' bad' : '') }); }

function buildShell() {
  const app = h('div', { class: 'app' + (S.drawer ? ' drawer' : '') },
    h('aside', { class: 'side', id: 'side', 'aria-label': 'Main' }),
    h('div', { class: 'scrim', onclick: () => setDrawer(false) }),
    h('div', { class: 'main' },
      h('div', { class: 'topbar', id: 'topbar' }),
      h('div', { id: 'onboard' }),
      h('main', { class: 'view', id: 'view', tabindex: '-1' })));
  root.replaceChildren(app);
}
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { setDrawer(false); closeDetail(); } });
function renderOnboard() {
  const box = document.getElementById('onboard');
  if (!box) return;
  const o = S.onb;
  if (!o || o.complete) return box.replaceChildren();
  const cur = !o.keys ? 1 : !o.notifications ? 2 : 3;
  const item = (n, label, done, to) => h('a', { class: 'stepi' + (done ? ' done' : '') + (cur === n ? ' now' : ''), href: '#' + to, 'aria-current': cur === n ? 'step' : null },
    h('span', { class: 'stepn', text: done ? '✓' : String(n) }), label);
  box.replaceChildren(h('nav', { class: 'steps', 'aria-label': 'First-run setup' }, h('strong', { text: 'First-run setup' }),
    item(1, 'API keys', o.keys, '/settings?step=keys'), item(2, 'Notifications', o.notifications, '/notifications?step=notifications'), item(3, 'Add a company', false, '/targets')));
}
function stepCard(kind) {
  const o = S.onb;
  if (!o || o.complete || route().query.get('step') !== kind) return null;
  const copy = kind === 'keys'
    ? { t: 'Step 1 of 3 · API keys', p: 'Add the API keys you have. Each one unlocks more subdomain sources. Every key is optional and you can add or change them later.', b: 'Continue to notifications', next: '/notifications?step=notifications' }
    : { t: 'Step 2 of 3 · Notifications', p: 'Add Telegram and/or Discord so Watchtower can tell you about new subdomains and changes. Both are optional.', b: 'Continue to adding companies', next: '/targets' };
  const btn = h('button', { class: 'btn pri', type: 'button', text: copy.b, onclick: async () => {
    btn.disabled = true;
    try { S.onb = await api(`/api/onboarding/${kind}`, { method: 'POST' }); renderOnboard(); go(copy.next); }
    catch (e) { btn.disabled = false; if (!e.handled) toast(e.message, 'err'); }
  } });
  return h('div', { class: 'card panel guide' }, h('h2', { text: copy.t }), h('p', { class: 'muted', text: copy.p }), btn);
}
function setDrawer(on) {
  S.drawer = on;
  const app = document.querySelector('.app');
  if (app) app.classList.toggle('drawer', on);
  const b = document.getElementById('menu-btn');
  if (b) b.setAttribute('aria-expanded', String(on));
}
function renderTopbar() {
  const sum = scanSummary(S.scan);
  const problems = (S.scan && S.scan.problems) || [];
  document.getElementById('topbar').replaceChildren(
    h('button', { class: 'btn menu-btn', id: 'menu-btn', type: 'button', 'aria-label': 'Open menu', 'aria-expanded': String(S.drawer), onclick: () => setDrawer(!S.drawer) }, icon('menu', 20)),
    h('span', { class: 'spacer' }),
    h('span', { class: 'stt', role: 'status' }, statusDot(sum), `${sum.text}${sum.sub ? ' · ' + sum.sub : ''}`),
    h('button', { class: 'btn ' + (sum.run ? 'dan' : 'pri'), type: 'button', disabled: S.busy || (!sum.run && problems.length > 0),
      title: !sum.run && problems.length ? problems.join(' ') : null, text: sum.run ? 'Stop scan' : 'Run scan',
      onclick: () => scanAction(sum.run ? 'stop' : 'start') }));
}
function renderSide() {
  const r = route(); const p = r.parts;
  const side = document.getElementById('side');
  const sum = scanSummary(S.scan);
  const nav = (label, to, on, badge) => h('a', { class: 'nav' + (on ? ' on' : ''), href: to, 'aria-current': on ? 'page' : null, onclick: () => setDrawer(false) }, label, badge != null ? h('b', { text: num(badge) }) : null);
  const items = [];
  for (const c of (S.tree || [])) {
    const open = S.open.has(c.name) || (p[0] === 'c' && p[1] === c.name);
    const onCompany = p[0] === 'c' && p[1] === c.name && p[2] !== 'd';
    items.push(h('div', { class: 'nav' + (onCompany ? ' on' : '') },
      h('button', { class: 'treebtn', type: 'button', 'aria-label': `${open ? 'Collapse' : 'Expand'} ${c.name}`, 'aria-expanded': String(open),
        onclick: () => { open ? S.open.delete(c.name) : S.open.add(c.name); renderSide(); } }, icon(open ? 'down' : 'right', 14)),
      h('a', { href: href(['c', c.name]), class: 'lnk grow', onclick: () => setDrawer(false), text: c.name }),
      h('b', { text: num(c.subdomains) })));
    if (open) for (const d of c.domains) {
      const on = p[0] === 'c' && p[1] === c.name && p[2] === 'd' && p[3] === d.name;
      const a = nav(d.name, href(['c', c.name, 'd', d.name]), on, d.subdomains);
      a.classList.add('sub');
      items.push(a);
    }
  }
  side.replaceChildren(
    brand(),
    nav('Overview', '#/', p.length === 0),
    nav('Targets', '#/targets', p[0] === 'targets'),
    h('div', { class: 'grp', text: 'COMPANIES' }),
    ...(items.length ? items : [h('p', { class: 'muted', text: S.tree ? 'No targets yet' : 'Loading…' })]),
    h('div', { class: 'grp', text: 'SYSTEM' }),
    nav('Notifications', '#/notifications', p[0] === 'notifications'),
    nav('Settings', '#/settings', p[0] === 'settings'),
    h('button', { class: 'nav', type: 'button', text: 'Sign out', onclick: signOut }),
    h('div', { class: 'side-foot', role: 'status' }, h('strong', {}, statusDot(sum), sum.text), h('span', { text: sum.sub })));
}
async function signOut() {
  try { await rawApi('/api/auth/logout', { method: 'POST' }); } catch (e) { /* already signed out */ }
  S.authed = false; S.expired = false; S.tree = null; stopPolling(); go('/login'); render();
}
S.open = new Set();

async function loadTree(force) {
  if (!S.tree || force) { S.tree = (await api('/api/tree')).companies; }
  return S.tree;
}

/* scan status polling */
let pollTimer = null;
async function pollScan() {
  if (!S.authed || document.hidden) return;
  try {
    const was = S.scan && S.scan.running;
    S.scan = await api('/api/scan/status');
    if (document.getElementById('topbar')) { renderTopbar(); renderSide(); }
    if (was && !S.scan.running) { S.tree = null; if (S.refresh) S.refresh(); else render(); }
  } catch (e) { /* the next poll tries again */ }
}
function startPolling() { stopPolling(); pollTimer = setInterval(pollScan, 5000); }
function stopPolling() { if (pollTimer) clearInterval(pollTimer); pollTimer = null; }
document.addEventListener('visibilitychange', () => { if (!document.hidden) pollScan(); });

/* ------------------------------ dialogs, messages, scan actions ------------------------------ */
function confirmDialog({ title, body, confirm, danger }) {
  return new Promise((resolve) => {
    const previous = document.activeElement;
    const cancelBtn = h('button', { class: 'btn', type: 'button', text: 'Cancel' });
    const okBtn = h('button', { class: 'btn ' + (danger ? 'dan' : 'pri'), type: 'button', text: confirm });
    const scrim = h('div', { class: 'modal-scrim' },
      h('div', { class: 'card modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlg-title' },
        h('h2', { id: 'dlg-title', text: title }), h('p', { text: body }),
        h('div', { class: 'modal-actions' }, cancelBtn, okBtn)));
    const done = (value) => {
      document.removeEventListener('keydown', onKey, true);
      scrim.remove();
      if (previous && document.contains(previous)) previous.focus();
      resolve(value);
    };
    const onKey = (e) => {
      if (e.key === 'Escape') { e.stopPropagation(); done(false); }
      else if (e.key === 'Tab') {
        e.preventDefault();
        const order = [cancelBtn, okBtn]; const i = order.indexOf(document.activeElement);
        order[(i + (e.shiftKey ? order.length - 1 : 1)) % order.length].focus();
      }
    };
    cancelBtn.addEventListener('click', () => done(false));
    okBtn.addEventListener('click', () => done(true));
    scrim.addEventListener('click', (e) => { if (e.target === scrim) done(false); });
    document.addEventListener('keydown', onKey, true);
    document.body.append(scrim);
    cancelBtn.focus();
  });
}
let toastTimer;
function toast(text, kind = 'ok') {
  document.querySelectorAll('.toast').forEach((t) => t.remove());
  const t = h('div', { class: `toast ${kind}`, role: kind === 'err' ? 'alert' : 'status', text });
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), 6000);
}
function burstPoll() { [1000, 2500, 5000, 9000].forEach((ms) => setTimeout(pollScan, ms)); }
async function scanAction(kind) {
  if (S.busy) return;
  if (kind === 'stop') {
    const ok = await confirmDialog({ title: 'Stop the running scan?', confirm: 'Stop scan', danger: true,
      body: 'Domains that already finished are saved. Domains still in progress are discarded and will be scanned again at the next run. The daily schedule stays active.' });
    if (!ok) return;
  }
  S.busy = true; renderTopbar();
  try {
    if (kind === 'start') { S.scan = await api('/api/scan/start', { method: 'POST' }); toast('Scan started.'); }
    else { await api('/api/scan/stop', { method: 'POST' }); S.scan = await api('/api/scan/status'); toast('Stopping the scan…'); }
  } catch (e) { if (!e.handled) toast(e.message || 'That did not work.', 'err'); }
  S.busy = false; renderTopbar(); renderSide(); burstPoll();
}
async function submitTo(msg, btn, work, okText) {
  show(msg, '', ''); btn.disabled = true;
  try { await work(); if (okText) show(msg, 'ok', okText); return true; }
  catch (e) { if (!e.handled) show(msg, 'err', e.message || 'That did not work.'); return false; }
  finally { btn.disabled = false; }
}
const typed = (input) => (input.value.trim() ? input.value.trim() : null);
const secretField = (label, isSet) => field(label, 'password', { autocomplete: 'off', placeholder: isSet ? 'Saved. Type a new value to replace it' : 'Not set' });
const plain = (v) => (typeof v === 'string' && !v.startsWith('your_') ? v : '');
const putSettings = (values) => api('/api/settings', { method: 'PUT', body: { values } });
function reloadTo(path) { S.tree = null; const target = '#' + path; if (location.hash === target) render(); else go(path); }

/* ------------------------------ shared pieces ------------------------------ */
function pageHead(title, crumbs, ...actions) {
  return h('div', { class: 'page-head' }, h('div', { class: 'titles' }, crumbs, h('h1', { text: title })), ...actions);
}
function stateBox(kind, text, retry) {
  return h('div', { class: 'state' + (kind === 'err' ? ' err' : ''), role: kind === 'err' ? 'alert' : 'status' },
    h('p', { text }), retry ? h('button', { class: 'btn', type: 'button', text: 'Try again', onclick: retry }) : null);
}
function errText(e) {
  if (e && e.data && e.data.detail === 'database_unavailable') return 'Cannot reach the database. Check that MongoDB is running.';
  if (e && e.data && e.data.detail === 'bad_search') return e.data.message || 'That search is not valid.';
  if (e && e.data && e.data.detail === 'not_found') return 'That company or domain does not exist.';
  return 'Something went wrong while loading this page.';
}
function pageWindow(page, pages) {
  const set = new Set([1, pages, page - 1, page, page + 1].filter((n) => n >= 1 && n <= pages));
  const list = [...set].sort((a, b) => a - b); const out = [];
  list.forEach((n, i) => { if (i && n - list[i - 1] > 1) out.push('…'); out.push(n); });
  return out;
}
function pager({ page, per, total, onPage, onPer }) {
  const pages = Math.max(1, Math.ceil(total / per));
  const from = total ? (page - 1) * per + 1 : 0; const to = Math.min(total, page * per);
  const btn = (label, target, extra = {}) => h('button', { class: 'pg', type: 'button', text: label, onclick: () => onPage(target), ...extra });
  return h('nav', { class: 'pager', 'aria-label': 'Pagination' },
    h('span', { class: 'muted', text: `${num(from)}–${num(to)} of ${num(total)}` }),
    h('label', { class: 'per' }, 'Rows per page',
      h('select', { class: 'fld', onchange: (e) => onPer(Number(e.target.value)) },
        ...[10, 25, 50, 100].map((n) => h('option', { value: n, text: n, selected: n === per })))),
    h('div', { class: 'pages' },
      btn('Previous', page - 1, { disabled: page <= 1 }),
      ...pageWindow(page, pages).map((n) => n === '…' ? h('span', { class: 'gap', text: '…' }) : btn(String(n), n, n === page ? { 'aria-current': 'page', 'aria-label': `Page ${n}` } : { 'aria-label': `Page ${n}` })),
      btn('Next', page + 1, { disabled: page >= pages })));
}
function urlCell(item) {
  const link = safeHref(item.url);
  return h('div', { class: 'urlcell' },
    link ? h('a', { class: 'lnk mono', href: link, target: '_blank', rel: 'noopener noreferrer', text: item.url, onclick: (e) => e.stopPropagation() }) : h('span', { class: 'mono', text: item.url || '—' }),
    item.bruteforce ? h('span', { class: 'chip bf', text: 'BruteForce' }) : null);
}
function describeDiff(diff) {
  const out = [];
  for (const [f, v] of Object.entries(diff || {})) {
    if (f === 'tech') {
      const o = new Set(v.old || []), n = new Set(v.new || []);
      const plus = [...n].filter((x) => !o.has(x)), minus = [...o].filter((x) => !n.has(x));
      out.push('Tech: ' + [...plus.map((x) => '+' + x), ...minus.map((x) => '−' + x)].join(' '));
    } else out.push(`${f === 'bruteforce' ? 'BruteForce' : f[0].toUpperCase() + f.slice(1)}: ${v.old} → ${v.new}`);
  }
  return out;
}
const fmtVal = (f, v) => (Array.isArray(v) ? v.join(', ') || '—' : v === true ? 'yes' : v === false ? 'no' : v === '' || v == null ? '—' : String(v));

/* detail panel */
let detailEl = null, detailReturn = null;
function closeDetail() {
  if (!detailEl) return;
  detailEl.remove(); detailEl = null;
  document.querySelectorAll('tr.sel').forEach((r) => r.classList.remove('sel'));
  if (detailReturn && document.contains(detailReturn)) detailReturn.focus();
  detailReturn = null;
}
function openDetail(item, row, host) {
  closeDetail();
  detailReturn = row; row.classList.add('sel');
  const link = safeHref(item.url);
  const kv = (k, v) => h('div', { class: 'kv' }, h('span', { text: k }), h('span', {}, v));
  detailEl = h('aside', { class: 'card detail', role: 'complementary', 'aria-label': 'Subdomain details' },
    h('button', { class: 'btn close', type: 'button', 'aria-label': 'Close details', onclick: closeDetail }, icon('close', 18)),
    h('h2', {}, link ? h('a', { class: 'lnk mono', href: link, target: '_blank', rel: 'noopener noreferrer', text: item.url }) : h('span', { class: 'mono', text: item.url })),
    h('p', { class: 'muted', text: 'Click the address to open it' }),
    kv('Status', statusChip(item.status)), kv('Title', item.title || '—'), kv('Tech', techTags(item.tech)),
    kv('DNS BruteForce', item.bruteforce ? 'Yes' : 'No'),
    kv('Size', item.content_length == null ? '—' : `${size(item.content_length)} (${num(item.content_length)} bytes)`),
    kv('First seen', absTime(item.created_at)), kv('Last change', absTime(item.updated_at)),
    kv('Company', item.company), kv('Domain', item.domain));
  host.append(detailEl);
  detailEl.querySelector('.close').focus();
}

/* ------------------------------ Overview ------------------------------ */
async function overviewView(token) {
  const view = document.getElementById('view');
  view.replaceChildren(pageHead('Overview', h('span', { class: 'crumbs', text: 'All companies' })), stateBox('', 'Loading…'));
  let data;
  try { [data] = await Promise.all([api('/api/overview'), loadTree(true)]); }
  catch (e) { if (e.handled || token !== S.token) return; return view.replaceChildren(pageHead('Overview'), stateBox('err', errText(e), () => render())); }
  if (token !== S.token) return;
  S.scan = data.scan; renderTopbar(); renderSide();
  const kpi = (label, value, sub, color) => h('div', { class: 'card kpi' }, h('span', { text: label }), h('strong', { text: num(value) }), h('em', { text: sub }));
  const feed = data.recent_changes.length ? h('ul', { class: 'feed' }, ...data.recent_changes.map((c) => {
    const lines = c.type === 'new' ? ['New subdomain'] : describeDiff(c.diff);
    return h('li', {}, h('span', { class: 'dot' }), h('div', {}, h('strong', { text: lines.join(' · ') }), h('small', { class: 'mono', text: c.url }), h('small', { text: rel(c.at) })));
  })) : h('p', { class: 'muted', text: 'No changes yet.' });
  const notif = (label, on) => h('li', {}, h('span', { class: 'dot' + (on ? '' : ' bad') }), h('div', {}, h('strong', { text: label }), h('small', { text: on ? 'Configured' : 'Not configured' })));
  const latest = data.latest_subdomains;
  const notReady = (data.scan.problems || []).length && !data.scan.running
    ? h('div', { class: 'alert warn', role: 'status' }, h('strong', { text: 'Scanning is not ready yet' }),
      h('ul', { class: 'changes' }, ...data.scan.problems.map((t) => h('li', { text: t })))) : null;
  view.replaceChildren(
    pageHead('Overview', h('span', { class: 'crumbs', text: 'All companies' })),
    notReady,
    h('div', { class: 'kpis' },
      kpi('Live subdomains', data.subdomains, 'responding to httpx'),
      kpi('Domains monitored', data.domains, `across ${num(data.companies)} ${data.companies === 1 ? 'company' : 'companies'}`),
      kpi('New in 24h', data.new_24h, `${num(data.updated_24h)} updated in 24h`),
      kpi('BruteForce finds', data.bruteforce, 'found by DNS bruteforce')),
    h('div', { class: 'cols' },
      h('div', { class: 'card grow' },
        h('div', { class: 'toolbar' }, h('h2', { text: 'Latest subdomains', class: 'grow' })),
        latest.length ? subdomainTable(latest, { sortable: false, onPick: null }) : stateBox('', 'No subdomains yet. Run a scan to fill this in.'),
        h('div', { class: 'pager' }, h('span', { class: 'muted', text: `Showing the latest ${latest.length}` }), h('a', { class: 'btn', href: '#/all', text: `View all ${num(data.subdomains)}` }))),
      h('div', { class: 'rail' },
        h('div', { class: 'card panel' }, h('h2', { text: 'Recent changes' }), feed),
        h('div', { class: 'card panel' }, h('h2', { text: 'Notifications' }), h('ul', { class: 'feed' }, notif('Telegram', data.notifications.telegram), notif('Discord', data.notifications.discord))))));
  S.refresh = () => render();
}

/* ------------------------------ tables ------------------------------ */
const SUB_COLS = [
  { key: 'url', label: 'URL', sort: 'url' }, { key: 'status', label: 'Status', sort: 'status' },
  { key: 'size', label: 'Size', sort: 'size' }, { key: 'title', label: 'Title', sort: 'title' },
  { key: 'tech', label: 'Tech' }, { key: 'first_seen', label: 'First seen', sort: 'first_seen' },
  { key: 'last_change', label: 'Last change', sort: 'last_change' },
];
function subdomainTable(items, { sortable, sort, order, onSort, onPick }) {
  const cols = sortable === false ? SUB_COLS.filter((c) => c.key !== 'last_change') : SUB_COLS;
  const head = h('tr', {}, ...cols.map((c) => {
    const active = sortable !== false && c.sort === sort;
    return h('th', { scope: 'col', 'aria-sort': active ? (order === 'asc' ? 'ascending' : 'descending') : (c.sort && sortable !== false ? 'none' : null) },
      c.sort && sortable !== false
        ? h('button', { class: 'ths', type: 'button', onclick: () => onSort(c.sort) }, c.label, active ? icon(order === 'asc' ? 'up' : 'down', 12) : null)
        : c.label);
  }));
  const body = items.map((it) => {
    const cells = {
      status: statusChip(it.status), size: size(it.content_length), title: it.title || '—', tech: techTags(it.tech),
      first_seen: h('span', { title: absTime(it.created_at), text: rel(it.created_at) }), last_change: h('span', { title: absTime(it.updated_at), text: rel(it.updated_at) }),
    };
    const tr = h('tr', { class: onPick ? 'pick' : null, tabindex: onPick ? '0' : null },
      h('th', { scope: 'row', 'data-label': 'URL' }, urlCell(it)),
      ...cols.slice(1).map((c) => h('td', { 'data-label': c.label, class: c.key === 'title' || c.key === 'tech' ? 'wide' : null }, cells[c.key])));
    if (onPick) {
      tr.addEventListener('click', () => onPick(it, tr));
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target === tr) onPick(it, tr); });
    }
    return tr;
  });
  return h('div', { class: 'tw' }, h('table', { class: 't' }, h('thead', {}, head), h('tbody', {}, ...body)));
}
function updatesTable(items) {
  const rows = [];
  for (const it of items) {
    const fields = Object.entries(it.diff || {});
    for (const [f, v] of (fields.length ? fields : [['', {}]])) {
      rows.push(h('tr', {},
        h('th', { scope: 'row', 'data-label': 'URL' }, urlCell({ url: it.url })),
        h('td', { 'data-label': 'Change' }, f ? f[0].toUpperCase() + f.slice(1) : '—'),
        h('td', { 'data-label': 'Before' }, f === 'status' ? statusChip(v.old) : fmtVal(f, v.old)),
        h('td', { 'data-label': 'After' }, f === 'status' ? statusChip(v.new) : fmtVal(f, v.new)),
        h('td', { 'data-label': 'When' }, h('span', { title: absTime(it.updated_at), text: rel(it.updated_at) }))));
    }
  }
  return h('div', { class: 'tw' }, h('table', { class: 't' },
    h('thead', {}, h('tr', {}, ...['URL', 'Change', 'Before', 'After', 'When'].map((l) => h('th', { scope: 'col', text: l })))), h('tbody', {}, ...rows)));
}

/* ------------------------------ domain / company / all ------------------------------ */
const SORTS = { url: 'URL', status: 'Status', size: 'Size', title: 'Title', first_seen: 'First seen', last_change: 'Last change' };
const HELP = [
  ['status:403', 'exact status (status:4xx for a class)'], ['tech:nginx', 'technology contains'], ['title:"admin panel"', 'title contains'],
  ['url:api', 'address contains'], ['size:>10kb', 'size: >N, <N, N or A-B (kb, mb)'], ['bruteforce:true', 'found by DNS bruteforce'],
  ['-status:404', 'a minus negates a filter'], ['admin', 'plain words match URL, title, tech and status'],
];

async function listView(token) {
  const view = document.getElementById('view');
  const { parts, query } = route();
  const company = parts[0] === 'c' ? parts[1] : null;
  const domain = parts[2] === 'd' ? parts[3] : null;
  const tab = ['new', 'updates'].includes(query.get('tab')) ? query.get('tab') : 'subdomains';
  const st = {
    q: query.get('q') || '', page: Math.max(1, parseInt(query.get('page'), 10) || 1),
    per: [10, 25, 50, 100].includes(parseInt(query.get('per'), 10)) ? parseInt(query.get('per'), 10) : 25,
    sort: SORTS[query.get('sort')] ? query.get('sort') : 'first_seen', order: query.get('order') === 'asc' ? 'asc' : 'desc',
  };
  try { await loadTree(); } catch (e) { if (e.handled || token !== S.token) return; return view.replaceChildren(pageHead('Subdomains'), stateBox('err', errText(e), () => render())); }
  if (token !== S.token) return;
  renderSide();

  const co = company ? S.tree.find((c) => c.name === company) : null;
  const dom = co && domain ? co.domains.find((d) => d.name === domain) : null;
  if ((company && !co) || (domain && !dom)) return view.replaceChildren(pageHead('Not found'), stateBox('err', 'That company or domain does not exist.'));
  const scope = dom || co || { subdomains: S.tree.reduce((a, c) => a + c.subdomains, 0), new_24h: S.tree.reduce((a, c) => a + c.new_24h, 0) };
  const title = domain || company || 'All subdomains';
  const base = company ? (domain ? ['c', company, 'd', domain] : ['c', company]) : ['all'];
  const scopeParams = () => { const p = new URLSearchParams(); if (company) p.set('company', company); if (domain) p.set('domain', domain); return p; };

  const crumbs = h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' },
    h('a', { href: '#/', text: 'Overview' }), ' / ', company ? (domain ? [h('a', { href: href(['c', company]), text: company }), ' / ', h('span', { text: domain })] : h('span', { text: company })) : h('span', { text: 'All subdomains' }));
  const tabLink = (key, label, count) => h('a', { class: 'tab', href: href(base, key === 'subdomains' ? null : { tab: key }), 'aria-current': tab === key ? 'page' : null },
    label, count != null ? h('i', { text: num(count) }) : null);
  const exportLink = h('a', { class: 'btn', text: 'Export CSV', download: '' });

  const listBox = h('div', { id: 'listbox' });
  const search = h('input', { class: 'fld search', type: 'search', 'aria-label': 'Search', placeholder: tab === 'updates' ? 'Search URL, status:403, tech:nginx…' : 'Search domain, status, title, tech, size…', value: st.q });
  const helpBtn = h('button', { class: 'btn', type: 'button', 'aria-expanded': 'false', text: 'Search help' });
  const help = h('div', { class: 'help', hidden: true }, h('strong', { text: 'Search' }), h('ul', {}, ...HELP.map(([c, d]) => h('li', {}, h('code', { text: c }), ' — ' + d))));
  helpBtn.addEventListener('click', () => { help.hidden = !help.hidden; helpBtn.setAttribute('aria-expanded', String(!help.hidden)); });
  const sortSel = h('select', { class: 'fld sortsel', 'aria-label': 'Sort by' }, ...Object.entries(SORTS).map(([k, l]) => h('option', { value: k, text: `Sort: ${l}`, selected: k === st.sort })));
  const orderBtn = h('button', { class: 'btn sortsel', type: 'button' });

  const split = h('div', { class: 'split' });
  const listCard = h('div', { class: 'card listcard' },
    h('div', { class: 'toolbar' }, search, helpBtn, tab === 'updates' ? null : [sortSel, orderBtn], tab === 'updates' ? null : exportLink),
    help, listBox);
  split.append(listCard);

  view.replaceChildren(
    pageHead(title, crumbs),
    h('div', { class: 'tabs', role: 'navigation', 'aria-label': 'Views' }, tabLink('subdomains', 'Subdomains', scope.subdomains), tabLink('new', 'New (24h)', scope.new_24h), tabLink('updates', 'Updates')),
    split);

  let reqId = 0;
  const sync = () => {
    const p = new URLSearchParams();
    if (tab !== 'subdomains') p.set('tab', tab);
    if (st.q) p.set('q', st.q);
    if (st.page > 1) p.set('page', st.page);
    if (st.per !== 25) p.set('per', st.per);
    if (tab !== 'updates' && (st.sort !== 'first_seen' || st.order !== 'desc')) { p.set('sort', st.sort); p.set('order', st.order); }
    history.replaceState(null, '', href(base, p));
    const ep = scopeParams(); if (st.q) ep.set('q', st.q); if (tab === 'new') ep.set('new_only', 'true');
    exportLink.setAttribute('href', '/api/export.csv?' + ep);
    orderBtn.textContent = st.order === 'asc' ? 'Ascending' : 'Descending';
  };
  async function load(first) {
    const id = ++reqId; sync(); closeDetail();
    listBox.classList.add('loading'); listBox.setAttribute('aria-busy', 'true');
    const p = scopeParams(); p.set('page', st.page); p.set('per_page', st.per);
    if (st.q) p.set('q', st.q);
    if (tab !== 'updates') { p.set('sort', st.sort); p.set('order', st.order); }
    let data;
    try { data = await api(`/api/${tab === 'subdomains' ? 'subdomains' : tab}?` + p); }
    catch (e) {
      if (e.handled || id !== reqId || token !== S.token) return;
      listBox.classList.remove('loading'); listBox.removeAttribute('aria-busy');
      return listBox.replaceChildren(stateBox('err', errText(e), () => load()));
    }
    if (id !== reqId || token !== S.token) return;
    const pages = Math.max(1, Math.ceil(data.total / st.per));
    if (st.page > pages) { st.page = pages; return load(); }
    listBox.classList.remove('loading'); listBox.removeAttribute('aria-busy');
    const onPage = (n) => { st.page = n; load(); listCard.scrollIntoView(); };
    const table = !data.items.length
      ? stateBox('', st.q ? 'Nothing matches this search.' : tab === 'new' ? 'No new subdomains in the last 24 hours.' : tab === 'updates' ? 'No changes recorded yet.' : 'No subdomains yet.')
      : tab === 'updates' ? updatesTable(data.items)
        : subdomainTable(data.items, { sort: st.sort, order: st.order,
          onSort: (k) => { if (st.sort === k) st.order = st.order === 'asc' ? 'desc' : 'asc'; else { st.sort = k; st.order = k === 'first_seen' || k === 'last_change' || k === 'size' ? 'desc' : 'asc'; } st.page = 1; sortSel.value = st.sort; load(); },
          onPick: (it, row) => openDetail(it, row, split) });
    listBox.replaceChildren(table, pager({ page: st.page, per: st.per, total: data.total, onPage, onPer: (n) => { st.per = n; st.page = 1; load(); } }));
    if (first) S.refresh = () => { S.tree = null; render(); };
  }
  const run = debounce(() => { st.q = search.value.trim(); st.page = 1; load(); }, 300);
  search.addEventListener('input', run);
  search.addEventListener('keydown', (e) => { if (e.key === 'Enter') { st.q = search.value.trim(); st.page = 1; load(); } });
  sortSel.addEventListener('change', () => { st.sort = sortSel.value; st.page = 1; load(); });
  orderBtn.addEventListener('click', () => { st.order = st.order === 'asc' ? 'desc' : 'asc'; st.page = 1; load(); });
  load(true);
}

/* ------------------------------ Targets ------------------------------ */
async function targetsView(token) {
  const view = document.getElementById('view');
  view.replaceChildren(pageHead('Targets'), stateBox('', 'Loading…'));
  try { await loadTree(true); await loadOnboarding(true); } catch (e) { if (e.handled || token !== S.token) return; return view.replaceChildren(pageHead('Targets'), stateBox('err', errText(e), () => render())); }
  if (token !== S.token) return;
  renderSide(); renderOnboard();
  if (!S.onb.complete) {
    return view.replaceChildren(pageHead('Targets', h('span', { class: 'crumbs', text: 'Companies and the domains Watchtower scans' })),
      h('div', { class: 'card panel guide' }, h('h2', { text: 'Finish the first-run setup first' }),
        h('p', { class: 'muted', text: 'Before adding companies, go through the API keys and notifications steps once. Every key and channel is optional, so you can skip what you do not have.' }),
        h('a', { class: 'btn pri', href: '#' + nextStep(), text: 'Continue setup' })));
  }
  const sel = S.tree.find((c) => c.name === route().query.get('c')) || S.tree[0];

  const nameIn = field('Company name', 'text', { placeholder: 'company3', autocomplete: 'off', required: true, maxlength: 64 });
  const domIn = h('textarea', { class: 'fld ta', rows: 4, placeholder: 'example.com\nexample.org', 'aria-label': 'Domains, one per line' });
  const newMsg = message();
  const newBtn = h('button', { class: 'btn pri', type: 'submit', text: 'Add target' });
  const newForm = h('form', { class: 'form full', onsubmit: async (ev) => {
    ev.preventDefault();
    const name = nameIn.input.value.trim();
    const domains = domIn.value.split(/[\s,]+/).filter(Boolean);
    const ok = await submitTo(newMsg, newBtn, () => api('/api/targets', { method: 'POST', body: { name, domains } }));
    if (ok) reloadTo(`/targets?c=${encodeURIComponent(name)}`);
  } }, nameIn.el, h('label', { class: 'lbl' }, 'Domains (one per line)', domIn), newMsg, newBtn);
  const newCard = h('div', { class: 'card panel' }, h('h2', { text: 'New company' }), newForm);

  const list = h('div', { class: 'card colist' }, h('div', { class: 'grp', text: 'COMPANIES' }),
    ...(S.tree.length ? S.tree.map((c) => h('a', { class: 'co' + (c === sel ? ' on' : ''), href: href(['targets'], { c: c.name }) },
      h('span', { class: 'av', text: c.name[0].toUpperCase() }),
      h('span', {}, h('strong', { text: c.name }), h('small', { text: `${c.domains.length} ${c.domains.length === 1 ? 'domain' : 'domains'} · ${num(c.subdomains)} subdomains` })))) : [h('p', { class: 'muted pad', text: 'No companies yet.' })]));

  let detail = stateBox('', 'Add your first company on the left. Watchtower scans every domain you list.');
  if (sel) {
    const bf = sel.domains.reduce((a, d) => a + d.bruteforce, 0);
    const stat = (l, v) => h('div', { class: 'stat' }, h('span', { text: l }), h('strong', { text: num(v) }));
    const addMsg = message();
    const addIn = h('input', { class: 'fld', type: 'text', placeholder: 'Add a domain, e.g. example.net', 'aria-label': 'New domain', autocomplete: 'off', required: true });
    const addBtn = h('button', { class: 'btn pri', type: 'submit', text: 'Add domain' });
    const addForm = h('form', { class: 'toolbar', onsubmit: async (ev) => {
      ev.preventDefault();
      const ok = await submitTo(addMsg, addBtn, () => api(`/api/targets/${encodeURIComponent(sel.name)}/domains`, { method: 'POST', body: { domain: addIn.value } }));
      if (ok) reloadTo(`/targets?c=${encodeURIComponent(sel.name)}`);
    } }, h('h2', { class: 'grow', text: 'Domains' }), addIn, addBtn);
    const removeDomain = async (d) => {
      const ok = await confirmDialog({ title: `Remove ${d.name}?`, confirm: 'Remove', danger: true,
        body: `This deletes its ${num(d.subdomains)} stored subdomains and their change history, and Watchtower stops scanning it.` });
      if (!ok) return;
      try { await api(`/api/targets/${encodeURIComponent(sel.name)}/domains/${encodeURIComponent(d.name)}`, { method: 'DELETE' }); toast(`${d.name} removed.`); reloadTo(`/targets?c=${encodeURIComponent(sel.name)}`); }
      catch (e) { if (!e.handled) toast(e.message, 'err'); }
    };
    const deleteCompany = async () => {
      const ok = await confirmDialog({ title: `Delete ${sel.name}?`, confirm: 'Delete company', danger: true,
        body: `This removes all ${sel.domains.length} domains and ${num(sel.subdomains)} stored subdomains of ${sel.name}. It cannot be undone.` });
      if (!ok) return;
      try { await api(`/api/targets/${encodeURIComponent(sel.name)}`, { method: 'DELETE' }); toast(`${sel.name} deleted.`); reloadTo('/targets'); }
      catch (e) { if (!e.handled) toast(e.message, 'err'); }
    };
    detail = h('div', { class: 'stack' },
      h('div', { class: 'card panel' }, h('h2', { text: sel.name }),
        h('div', { class: 'stats' }, stat('Domains', sel.domains.length), stat('Subdomains', sel.subdomains), stat('New (24h)', sel.new_24h), stat('BruteForce', bf))),
      h('div', { class: 'card listcard' }, addForm, h('div', { class: 'pad-x' }, addMsg),
        sel.domains.length ? h('div', { class: 'tw' }, h('table', { class: 't' },
          h('thead', {}, h('tr', {}, ...['Domain', 'Subdomains', 'New (24h)', 'BruteForce'].map((l) => h('th', { scope: 'col', text: l })), h('th', { scope: 'col' }, h('span', { class: 'sr', text: 'Actions' })))),
          h('tbody', {}, ...sel.domains.map((d) => h('tr', {},
            h('th', { scope: 'row', 'data-label': 'Domain' }, h('a', { class: 'lnk mono', href: href(['c', sel.name, 'd', d.name]), text: d.name })),
            h('td', { 'data-label': 'Subdomains', text: num(d.subdomains) }), h('td', { 'data-label': 'New (24h)', text: num(d.new_24h) }), h('td', { 'data-label': 'BruteForce', text: num(d.bruteforce) }),
            h('td', { class: 'wide' }, h('button', { class: 'btn dan', type: 'button', 'aria-label': `Remove ${d.name}`, text: 'Remove', onclick: () => removeDomain(d) }))))))) : stateBox('', 'No domains yet. Add one above.')),
      h('div', { class: 'card danger-zone' }, h('div', {}, h('strong', { text: `Delete ${sel.name}` }), h('p', { class: 'muted', text: 'Removes all its domains and stored subdomains.' })),
        h('button', { class: 'btn dan', type: 'button', text: 'Delete company', onclick: deleteCompany })));
  }
  view.replaceChildren(pageHead('Targets', h('span', { class: 'crumbs', text: 'Companies and the domains Watchtower scans' })),
    h('div', { class: 'cols' }, h('div', { class: 'rail' }, list, newCard), h('div', { class: 'grow' }, detail)));
}

/* ------------------------------ Notifications ------------------------------ */
async function notificationsView(token) {
  const view = document.getElementById('view');
  view.replaceChildren(pageHead('Notifications'), stateBox('', 'Loading…'));
  let cfg;
  try { cfg = await api('/api/settings'); await loadTree().catch(() => {}); } catch (e) { if (e.handled || token !== S.token) return; return view.replaceChildren(pageHead('Notifications'), stateBox('err', errText(e), () => render())); }
  if (token !== S.token) return;
  renderSide();
  const chat0 = plain(cfg.values.TELEGRAM_CHAT_ID);
  const tgOn = cfg.secrets.TELEGRAM_BOT_TOKEN && !!chat0, dcOn = cfg.secrets.DISCORD_WEBHOOK_URL;
  const head = (name, on) => h('div', { class: 'urlcell' }, h('span', { class: 'dot' + (on ? '' : ' bad') }), h('h2', { text: name }), h('span', { class: 'chip ' + (on ? 'c2' : 'c0'), text: on ? 'Configured' : 'Not configured' }));

  const tok = secretField('Bot token', cfg.secrets.TELEGRAM_BOT_TOKEN);
  const chat = field('Chat ID', 'text', { autocomplete: 'off', value: chat0, placeholder: '-1001234567890' });
  const tgMsg = message(); const tgBtn = h('button', { class: 'btn pri', type: 'submit', text: 'Save' });
  const tgForm = h('form', { class: 'form full', onsubmit: async (ev) => {
    ev.preventDefault();
    const values = {};
    if (typed(tok.input)) values.TELEGRAM_BOT_TOKEN = typed(tok.input);
    if (chat.input.value.trim() !== chat0) values.TELEGRAM_CHAT_ID = chat.input.value.trim();
    if (!Object.keys(values).length) return show(tgMsg, 'warn', 'Nothing to save.');
    if (await submitTo(tgMsg, tgBtn, () => putSettings(values), 'Saved. New values apply from the next scan.')) { tok.input.value = ''; setTimeout(() => render(), 900); }
  } }, tok.el, chat.el, tgMsg, tgBtn);

  const hook = secretField('Webhook URL', dcOn);
  const dcMsg = message(); const dcBtn = h('button', { class: 'btn pri', type: 'submit', text: 'Save' });
  const dcForm = h('form', { class: 'form full', onsubmit: async (ev) => {
    ev.preventDefault();
    if (!typed(hook.input)) return show(dcMsg, 'warn', 'Nothing to save.');
    if (await submitTo(dcMsg, dcBtn, () => putSettings({ DISCORD_WEBHOOK_URL: typed(hook.input) }), 'Saved. New values apply from the next scan.')) { hook.input.value = ''; setTimeout(() => render(), 900); }
  } }, hook.el, dcMsg, dcBtn);

  view.replaceChildren(pageHead('Notifications', h('span', { class: 'crumbs', text: 'Where Watchtower sends alerts' })),
    h('div', { class: 'stack wide-form' }, stepCard('notifications'),
      h('div', { class: 'card panel' }, head('Telegram', tgOn), tgForm),
      h('div', { class: 'card panel' }, head('Discord', dcOn), dcForm),
      h('p', { class: 'muted', text: 'Saved tokens and webhooks are never shown again. Type a new value to replace one.' })));
}

/* ------------------------------ Settings ------------------------------ */
async function settingsView(token) {
  const view = document.getElementById('view');
  view.replaceChildren(pageHead('Settings'), stateBox('', 'Loading…'));
  let cfg, sch, upd;
  try { [cfg, sch, upd] = await Promise.all([api('/api/settings'), api('/api/schedule'), api('/api/update').catch((e) => { if (e.handled) throw e; return { supported: false, reason: 'The update check is not available.' }; })]); await loadTree().catch(() => {}); }
  catch (e) { if (e.handled || token !== S.token) return; return view.replaceChildren(pageHead('Settings'), stateBox('err', errText(e), () => render())); }
  if (token !== S.token) return;
  renderSide();
  const card = (title, ...kids) => h('div', { class: 'card panel' }, h('h2', { text: title }), ...kids);
  const form = (fields, msg, btn, work, okText) => h('form', { class: 'form full', onsubmit: async (ev) => { ev.preventDefault(); await submitTo(msg, btn, work, okText); } }, ...fields, msg, btn);

  /* schedule */
  const en = h('input', { type: 'checkbox', checked: sch.enabled, disabled: !sch.supported, id: 'sch-en' });
  const when = h('input', { class: 'fld', type: 'time', value: sch.time || '03:00', disabled: !sch.supported, 'aria-label': 'Time' });
  const thr = h('input', { class: 'fld', type: 'number', min: 1, max: 20, step: 1, value: sch.threads, 'aria-label': 'Threads' });
  const sMsg = message(); const sBtn = h('button', { class: 'btn pri', type: 'submit', text: 'Save schedule' });
  const info = sch.supported
    ? `Server time zone: ${sch.timezone} (UTC${sch.utc_offset}).${sch.next_run ? ' Next run: ' + sch.next_run.slice(0, 16).replace('T', ' ') + '.' : ''} If a scan is still running at that time, the scheduled run is skipped.`
    : 'Scheduling needs cron (Linux or macOS). You can still run scans by hand and set the thread count.';
  const scheduleCard = card('Schedule', form([
    h('label', { class: 'check' }, en, ' Run Watchtower daily'),
    h('div', { class: 'row2' }, h('label', { class: 'lbl' }, 'Time (server time)', when), h('label', { class: 'lbl' }, 'Threads (1–20)', thr)),
    h('p', { class: 'muted', text: info })], sMsg, sBtn, async () => {
    const threads = Number(thr.value);
    if (!Number.isInteger(threads) || threads < 1 || threads > 20) throw new Error('Threads must be a whole number from 1 to 20.');
    await api('/api/schedule', { method: 'PUT', body: sch.supported ? { enabled: en.checked, time: when.value, threads } : { threads } });
    setTimeout(() => render(), 900);
  }, 'Saved.'));

  /* scanner paths */
  const res = field('Resolvers file', 'text', { value: cfg.values.RESOLVER_PATH, autocomplete: 'off' });
  const wl = field('Wordlist file', 'text', { value: cfg.values.WORDLIST_PATH, autocomplete: 'off' });
  const pMsg = message(); const pBtn = h('button', { class: 'btn', type: 'submit', text: 'Save' });
  const pathsCard = card('Scanner', form([res.el, wl.el], pMsg, pBtn, () => {
    const values = {};
    if (res.input.value.trim() !== cfg.values.RESOLVER_PATH) values.RESOLVER_PATH = res.input.value.trim();
    if (wl.input.value.trim() !== cfg.values.WORDLIST_PATH) values.WORDLIST_PATH = wl.input.value.trim();
    if (!Object.keys(values).length) throw new Error('Nothing to save.');
    return putSettings(values).then(() => { setTimeout(() => render(), 900); });
  }, 'Saved. Applies from the next scan.'));

  /* API keys */
  const keys = [['SHODAN_API_KEY', 'Shodan'], ['CHAOS_API_KEY', 'Chaos'], ['GITHUB_TOKEN', 'GitHub token'], ['DNSDUMPSTER_API_KEY', 'DNSDumpster']]
    .map(([k, l]) => ({ k, f: secretField(l, cfg.secrets[k]) }));
  const kMsg = message(); const kBtn = h('button', { class: 'btn', type: 'submit', text: 'Save' });
  const keysCard = card('API keys', form([...keys.map((x) => x.f.el), h('p', { class: 'muted', text: 'Saved keys are never displayed again. Type a new value to replace one.' })], kMsg, kBtn, async () => {
    const values = {}; keys.forEach((x) => { if (typed(x.f.input)) values[x.k] = typed(x.f.input); });
    if (!Object.keys(values).length) throw new Error('Nothing to save.');
    await putSettings(values); keys.forEach((x) => { x.f.input.value = ''; setTimeout(() => render(), 900); });
  }, 'Saved. Applies from the next scan.'));

  /* updates */
  const upBox = h('div', { class: 'stack' });
  const upMsg = message();
  const waitForRestart = () => {
    upBox.replaceChildren(h('div', { class: 'alert ok', role: 'status', text: 'Updated. Watchtower is restarting; this page reloads when it is back.' }));
    const started = Date.now();
    const tick = async () => {
      try { await rawApi('/api/auth/state'); if (Date.now() - started > 4000) return location.reload(); } catch (e) { /* still restarting */ }
      if (Date.now() - started < 120000) setTimeout(tick, 2000); else upBox.replaceChildren(h('div', { class: 'alert err', text: 'Watchtower did not come back. Check: sudo systemctl status watchtower' }));
    };
    setTimeout(tick, 3000);
  };
  const applyBtn = () => {
    const btn = h('button', { class: 'btn pri', type: 'button', text: 'Update now', onclick: async () => {
      const ok = await confirmDialog({ title: 'Update Watchtower?', confirm: 'Update now',
        body: 'Watchtower downloads the new version from GitHub and restarts itself. Your data and settings are kept. A scan must not be running.' });
      if (!ok) return;
      btn.disabled = true;
      try {
        const r = await api('/api/update/apply', { method: 'POST' });
        if (!r.updated) return show(upMsg, 'ok', r.message);
        if (r.restart === 'automatic') waitForRestart();
        else upBox.replaceChildren(h('div', { class: 'alert warn', text: 'Updated. Restart Watchtower to finish: sudo systemctl restart watchtower' }));
        (r.notes || []).forEach((n) => toast(n, 'err'));
      } catch (e) { btn.disabled = false; if (!e.handled) show(upMsg, 'err', e.message); }
    } });
    return btn;
  };
  const paintUpdate = (u) => {
    if (!u.supported) return upBox.replaceChildren(h('div', { class: 'alert warn', text: u.reason }));
    const kids = [h('div', { class: 'kv' }, h('span', { text: 'Version' }), h('span', { class: 'mono', text: u.current ? `${u.current.short} · ${u.current.subject}` : '—' })),
      h('div', { class: 'kv' }, h('span', { text: 'Source' }), h('span', { class: 'mono', text: `${u.remote} (${u.branch})` }))];
    if (u.error) kids.push(h('div', { class: 'alert err', text: u.error }));
    else if (u.behind === 0) kids.push(h('div', { class: 'alert ok', text: 'You are up to date.' }));
    else if (u.behind > 0) {
      kids.push(h('div', { class: 'alert warn', text: `${u.behind} update${u.behind > 1 ? 's' : ''} available.` }),
        h('ul', { class: 'changes' }, ...(u.changes || []).map((c) => h('li', { class: 'mono', text: c }))), applyBtn());
      if (u.dirty) kids.push(h('p', { class: 'muted', text: 'Your local changes to tracked files are kept during the update.' }));
    }
    upBox.replaceChildren(...kids);
  };
  paintUpdate(upd);
  const checkBtn = h('button', { class: 'btn', type: 'button', text: 'Check for updates' });
  checkBtn.addEventListener('click', () => submitTo(upMsg, checkBtn, async () => paintUpdate(await api('/api/update?check=true'))));
  const updateCard = card('Updates', upBox, upMsg, upd.supported ? checkBtn : null);

  /* tools */
  const toolsCard = card('External tools', ...Object.entries(cfg.tools).map(([n, ok]) => h('div', { class: 'kv' }, h('span', { class: 'mono', text: n }), h('span', {}, h('span', { class: 'chip ' + (ok ? 'c2' : 'c4'), text: ok ? 'Installed' : 'Not found' })))));

  /* security */
  const cur = field('Current password', 'password', { autocomplete: 'current-password', required: true });
  const np = field('New password (at least 10 characters)', 'password', { autocomplete: 'new-password', required: true, minlength: 10 });
  const np2 = field('Confirm new password', 'password', { autocomplete: 'new-password', required: true });
  const wMsg = message(); const wBtn = h('button', { class: 'btn', type: 'submit', text: 'Update password' });
  const secForm = h('form', { class: 'form full', onsubmit: async (ev) => {
    ev.preventDefault();
    if (np.input.value !== np2.input.value) return show(wMsg, 'err', 'The new passwords do not match.');
    const ok = await submitTo(wMsg, wBtn, () => api('/api/auth/change-password', { method: 'POST', body: { current_password: cur.input.value, new_password: np.input.value } })
      .catch((e) => { if (e.status === 401 && e.data.detail === 'invalid_credentials') e.message = 'The current password is wrong.'; if (e.status === 429) e.message = authError(e); throw e; }),
      'Password updated. Other sessions were signed out.');
    if (ok) secForm.reset();
  } }, cur.el, np.el, np2.el, wMsg, wBtn, h('p', { class: 'muted', text: 'Sessions expire automatically after a few hours. Changing the password signs out every other session.' }));
  const securityCard = card('Security', secForm);

  view.replaceChildren(pageHead('Settings', h('span', { class: 'crumbs', text: 'Account and scanner configuration' })),
    h('div', { class: 'cols' }, h('div', { class: 'grow stack' }, stepCard('keys'), keysCard, scheduleCard, pathsCard, securityCard), h('div', { class: 'rail' }, toolsCard, updateCard)));
}

/* ------------------------------ render ------------------------------ */
async function render() {
  const token = ++S.token;
  closeDetail();
  S.refresh = null;
  const { parts } = route();
  const first = parts[0];

  if (!S.authed && !S.checked) {
    try {
      const st = await rawApi('/api/auth/state');
      S.checked = true; S.authed = st.authenticated; S.expired = st.session_expired; S.setup = st.setup_required;
    } catch (e) { return root.replaceChildren(h('main', { class: 'auth' }, h('div', { class: 'card auth-card' }, brand(), stateBox('err', 'Cannot reach the Watchtower server.', () => render())))); }
    if (token !== S.token) return;
  }
  if (!S.authed) {
    if (S.setup === undefined) S.setup = false;
    if (S.setup) { if (first !== 'setup') return go('/setup'); return setupView(); }
    if (first === 'reset') return resetView();
    if (first !== 'login') { S.returnTo = location.hash; return go('/login'); }
    return loginView();
  }
  if (['login', 'setup', 'reset'].includes(first)) return go('/');

  if (!document.querySelector('.app')) { buildShell(); startPolling(); pollScan(); }
  S.setup = false;
  try { await loadOnboarding(); } catch (e) { return; }
  if (token !== S.token) return;
  renderTopbar(); renderSide(); renderOnboard(); setDrawer(false);
  const view = document.getElementById('view');
  if (!first) return overviewView(token);
  if (first === 'all' || first === 'c') return listView(token);
  if (first === 'targets') return targetsView(token);
  if (first === 'notifications') return notificationsView(token);
  if (first === 'settings') return settingsView(token);
  view.replaceChildren(pageHead('Not found'), stateBox('', 'That page does not exist.'));
}

window.addEventListener('hashchange', render);
render();
})();
