/* AuthGuard – Login Attempt Monitor (educational, client-side simulation).
   Real authentication and rate limiting MUST be done on a backend. */

// ---- Settings -------------------------------------------------------------
const MAX_ATTEMPTS = 5;        // consecutive failures before lockout
const LOCK_MS = 30000;         // 30 second lockout
const RAPID_COUNT = 3;         // rule: 3 failures...
const RAPID_MS = 20000;        // ...within 20 seconds
const MAX_HISTORY = 500;
// Demo credentials only (fake). Passwords are never saved to localStorage or logs.
// IMPORTANT: all keys MUST be lowercase — usernames are normalised with toLowerCase() before lookup.
const DEMO_USERS = { admin: 'Admin@123', analyst: 'Analyst@123' };
const KEYS = { accounts: 'authguard_accounts', history: 'authguard_history', alerts: 'authguard_alerts' };
const SESSION_KEY = 'authguard_session';

let accounts = {}, history = [], alerts = [];   // account state is kept apart from history

// ---- Storage ---------------------------------------------------------------
function readKey(key, fallback) {
  try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; }
}
function loadData() {
  accounts = readKey(KEYS.accounts, {});
  Object.keys(DEMO_USERS).forEach(u => {
    if (!accounts[u]) accounts[u] = { failed: 0, lockedUntil: 0, recent: [], blockedAlerted: false };
  });
  history = readKey(KEYS.history, []);
  alerts = readKey(KEYS.alerts, []);
}
function saveData() {
  localStorage.setItem(KEYS.accounts, JSON.stringify(accounts));
  localStorage.setItem(KEYS.history, JSON.stringify(history));
  localStorage.setItem(KEYS.alerts, JSON.stringify(alerts));
}

// ---- Helpers ---------------------------------------------------------------
const $ = id => document.getElementById(id);
function make(tag, text, cls) {                 // textContent only: safe for user-typed text
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
// Normalise before lookup so the check is consistent with handleLogin's toLowerCase() call.
const knownUser = u => Object.prototype.hasOwnProperty.call(DEMO_USERS, u.toLowerCase());

// ---- Authentication --------------------------------------------------------
function validateCredentials(username, password) {
  const u = username.toLowerCase();
  return knownUser(u) && DEMO_USERS[u] === password;
}

function handleLogin(event) {
  event.preventDefault();
  const username = $('username').value.trim().toLowerCase();
  const password = $('password').value;
  $('password').value = '';                     // never keep the password around

  if (!username || !password) return setMsg('Enter both username and password.', 'err');

  // 1. Locked accounts cannot attempt login at all
  if (knownUser(username) && checkAccountLockout(username) > 0) {
    recordLoginAttempt(username, 'Failed', 'Blocked (account locked)');
    const a = accounts[username];
    if (!a.blockedAlerted) {
      a.blockedAlerted = true;
      generateSecurityAlert('Login attempt during lockout', username, a.failed, 'med');
    }
    saveData(); refreshAll();
    return setMsg('Account is locked. Wait for the timer to finish.', 'err');
  }

  // 2. Normal verification
  if (validateCredentials(username, password)) {
    accounts[username].failed = 0;
    accounts[username].recent = [];
    recordLoginAttempt(username, 'Successful', 'Password login');
    sessionStorage.setItem(SESSION_KEY, username);
    saveData(); showDashboard();
  } else {
    recordLoginAttempt(username, 'Failed', knownUser(username) ? 'Wrong password' : 'Unknown username');
    if (knownUser(username)) trackFailedAttempts(username);
    saveData(); refreshAll();
    const left = knownUser(username) ? MAX_ATTEMPTS - accounts[username].failed : null;
    setMsg(left === 0 ? 'Too many failed attempts. Account locked for 30 seconds.'
      : left === null ? 'Invalid username or password.'
      : `Invalid username or password. ${left} attempt(s) left.`, 'err');
  }
}

function recordLoginAttempt(username, status, type) {   // no password is ever stored here
  // Store only the timestamp (ts); date/time strings are derived at render time
  // so they are always formatted consistently regardless of the user's locale.
  history.unshift({ username: username.slice(0, 30), status, type, ts: Date.now() });
  history = history.slice(0, MAX_HISTORY);
}

// ---- Failed attempts + lockout ---------------------------------------------
function trackFailedAttempts(username) {
  const a = accounts[username];
  a.failed += 1;
  a.recent = [...a.recent, Date.now()].slice(-RAPID_COUNT);
  detectSuspiciousActivity(username);
  if (a.failed >= MAX_ATTEMPTS) lockAccount(username);
}
function checkAccountLockout(username) {        // returns remaining ms (0 = not locked)
  const a = accounts[username];
  return a ? Math.max(0, a.lockedUntil - Date.now()) : 0;
}
function lockAccount(username) {
  accounts[username].lockedUntil = Date.now() + LOCK_MS;   // timestamp survives refresh
  accounts[username].blockedAlerted = false;
}
function unlockAccount(username) {
  Object.assign(accounts[username], { lockedUntil: 0, failed: 0, recent: [], blockedAlerted: false });
}
// Resets only the failure counter and recent-window; does NOT clear lockedUntil.
// Used by resetFailedCounters() so locked accounts are not accidentally unlocked.
function resetCounterOnly(username) {
  Object.assign(accounts[username], { failed: 0, recent: [], blockedAlerted: false });
}

// ---- Detection (simple rules, simulated) -----------------------------------
function detectSuspiciousActivity(username) {
  const a = accounts[username];
  const r = a.recent;
  if (a.failed === RAPID_COUNT && r.length === RAPID_COUNT && r[r.length - 1] - r[0] <= RAPID_MS)
    generateSecurityAlert('Rapid repeated failures', username, a.failed, 'med');
  if (a.failed >= MAX_ATTEMPTS)
    generateSecurityAlert('Possible brute-force pattern', username, a.failed, 'high');
}
function generateSecurityAlert(title, username, failed, level) {
  alerts.unshift({ title, username, failed, level, time: new Date().toLocaleString() });
  alerts = alerts.slice(0, 100);
}

// ---- Countdown -------------------------------------------------------------
function updateCountdown() {
  let changed = false;
  Object.keys(accounts).forEach(u => {
    if (accounts[u].lockedUntil && checkAccountLockout(u) === 0) { unlockAccount(u); changed = true; }
  });
  if (changed) { saveData(); refreshAll(); }
  // Always refresh the login-screen counter so the countdown display stays live,
  // but skip the full dashboard re-render when nothing has actually changed.
  else { updateLoginStatus(); }
}

// ---- Login screen UI -------------------------------------------------------
function setMsg(text, kind) { const m = $('formMsg'); m.textContent = text; m.className = 'msg ' + (kind || ''); }
function updateLoginStatus() {
  const u = $('username').value.trim().toLowerCase();
  const remaining = knownUser(u) ? checkAccountLockout(u) : 0;
  $('attemptCounter').textContent = knownUser(u) ? `${accounts[u].failed} / ${MAX_ATTEMPTS}` : '0 / ' + MAX_ATTEMPTS;
  $('lockBanner').classList.toggle('hidden', remaining === 0);
  // Only update textContent while the banner is actually visible (remaining > 0).
  // Avoids spurious aria-live announcements of "0s" on every 500 ms tick.
  if (remaining > 0) {
    $('lockBanner').textContent = `Account locked. Try again in ${Math.ceil(remaining / 1000)}s.`;
  }
  $('loginBtn').disabled = remaining > 0;
}

// ---- Dashboard UI ----------------------------------------------------------
function updateDashboard() {
  const ok = history.filter(h => h.status === 'Successful').length;
  $('statTotal').textContent = history.length;
  $('statOk').textContent = ok;
  $('statFail').textContent = history.length - ok;
  $('statAlerts').textContent = alerts.length;

  const list = $('accountList'); list.replaceChildren();
  Object.keys(accounts).forEach(u => {
    const row = make('div', undefined, 'acct');
    const left = checkAccountLockout(u);
    row.append(make('span', `${u} (${accounts[u].failed}/${MAX_ATTEMPTS} failed)`),
      make('span', left ? `Locked ${Math.ceil(left / 1000)}s` : 'Active', 'tag ' + (left ? 'lock' : 'ok')));
    list.append(row);
  });

  const box = $('alertList'); box.replaceChildren();
  if (!alerts.length) box.append(make('div', 'No alerts yet.', 'empty'));
  alerts.slice(0, 8).forEach(a => {
    const d = make('div', undefined, 'alert ' + a.level);
    d.append(make('strong', a.title), make('small', `Account: ${a.username} · ${a.failed} failed · ${a.time}`));
    box.append(d);
  });
  displayLoginHistory();
}
function displayLoginHistory() {
  const q = $('searchBox').value.trim().toLowerCase(), f = $('statusFilter').value;
  const body = $('historyBody'); body.replaceChildren();
  const rows = history.filter(h => (!f || h.status === f) && h.username.toLowerCase().includes(q)).slice(0, 100);
  if (!rows.length) { const tr = make('tr'), td = make('td', 'No login activity to show.', 'empty'); td.colSpan = 5; tr.append(td); body.append(tr); }
  rows.forEach(h => {
    // Derive display strings from the stored timestamp so formatting is locale-consistent.
    const d = new Date(h.ts);
    const dateStr = d.toLocaleDateString('en-GB', { year: 'numeric', month: '2-digit', day: '2-digit' });
    const timeStr = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const tr = make('tr'), st = make('td');
    st.append(make('span', h.status, 'badge ' + (h.status === 'Successful' ? 'ok' : 'bad')));
    tr.append(st, make('td', h.username), make('td', h.type), make('td', dateStr), make('td', timeStr));
    body.append(tr);
  });
}

// ---- Reset functions (kept separate on purpose) ----------------------------
function clearActivityHistory() {               // history + alerts only; never touches lockouts
  if (!confirm('Clear the activity log and alerts? Account lockouts are not affected.')) return;
  history = []; alerts = []; saveData(); updateDashboard();
}
function resetFailedCounters() {                // resets counters only; locked accounts stay locked
  Object.keys(accounts).forEach(u => { if (checkAccountLockout(u) === 0) resetCounterOnly(u); });
  saveData(); updateDashboard();
}

// ---- Views -----------------------------------------------------------------
function showDashboard() {
  $('loginView').classList.add('hidden'); $('dashView').classList.remove('hidden');
  $('sessionUser').textContent = sessionStorage.getItem(SESSION_KEY); updateDashboard();
}
function logout() {
  sessionStorage.removeItem(SESSION_KEY);
  $('dashView').classList.add('hidden'); $('loginView').classList.remove('hidden');
  setMsg('You have been logged out.', 'ok'); updateLoginStatus();
}
function refreshAll() { updateLoginStatus(); if (!$('dashView').classList.contains('hidden')) updateDashboard(); }

// ---- Start-up --------------------------------------------------------------
document.addEventListener('DOMContentLoaded', () => {
  loadData();
  $('loginForm').addEventListener('submit', handleLogin);
  $('username').addEventListener('input', updateLoginStatus);
  $('togglePw').addEventListener('click', () => {
    const p = $('password'), show = p.type === 'password';
    p.type = show ? 'text' : 'password'; $('togglePw').textContent = show ? 'Hide' : 'Show';
  });
  $('logoutBtn').addEventListener('click', logout);
  $('clearHistoryBtn').addEventListener('click', clearActivityHistory);
  $('resetCountersBtn').addEventListener('click', resetFailedCounters);
  $('searchBox').addEventListener('input', displayLoginHistory);
  $('statusFilter').addEventListener('change', displayLoginHistory);
  updateLoginStatus();
  // Validate the stored session username still exists in accounts before auto-login.
  const storedUser = sessionStorage.getItem(SESSION_KEY);
  if (storedUser && accounts[storedUser]) {
    showDashboard();
  } else if (storedUser) {
    // Stale session (e.g. localStorage was cleared); discard it and stay on login screen.
    sessionStorage.removeItem(SESSION_KEY);
  }
  setInterval(updateCountdown, 500);
});