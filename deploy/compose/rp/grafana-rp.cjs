#!/usr/bin/env node
'use strict';
// Issue 21, CP2 and CP3: pinned Grafana OSS as a real OIDC relying party of hatid over HTTPS, for each store.
// Grafana uses its own generic OAuth (PKCE, refresh token, validate_id_token with jwk_set_url, tls_client_ca,
// role_attribute_path on the groups claim). The admin and a second user sign in to Grafana through the real
// callback with their own passkeys in separate browser contexts. Roles are read from Grafana's own API and UI,
// and a non-admin is checked to be refused operations an Admin may perform.
// Helpers live in ./lib.cjs. Output is stage markers, fixed counts and a final PASS or FAIL line. No secret,
// link, code, token, cookie, email or response body is printed.
//
// Usage (from the repository root):
//   HATID_IMAGE=ghcr.io/openhatos/hatid@sha256:319b8a49a4ad6dc1a67079ea1a2cff607c075a1a3ca7adaac6ae1c4352fee93a \
//   HATID_SMOKE_CHROME=/usr/sbin/google-chrome HATID_SMOKE_TMPDIR=<private dir> NODE_PATH=/path/to/node_modules \
//   node deploy/compose/rp/grafana-rp.cjs [--store sqlite,postgres] [--cp4 | --cp5]
// --cp4 adds the lifecycle stage: Hatid-side disable and family revoke before the natural access-token expiry, then
// refresh, refusal, logout and fresh sign-in checks after it. It waits for the real access lifetime (about 10 minutes).
// --cp5 adds recovery through the RP: restart, quiesced backup of the Hatid volumes, and restore into a new project with
// the same issuer. Real Grafana callbacks for both users follow each step. It does not wait for expiry, and it cannot be
// combined with --cp4. Grafana's own data directory is kept (it is not restored from the archive).

const { chromium } = require('playwright');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const L = require('./lib.cjs');
const { run, need, baseEnv, freePort, get, startProxy, makeTls, isolatedBrowserHome, passkeyContext, Stack,
  createAdmin, assertSecureSession, passkeySignIn, whoami, adminApi, hatidLogs, mark, elapsed, b64url, rand, sleep,
  ADMIN_SCOPE, USER_SCOPE, ADMIN_USER, STORES, PROJECT_LABEL, CLIENT_ID, own, releaseOwned, killLive, leftovers } = L;

// Pinned by digest, as pulled and recorded in CP0 (Grafana OSS 13.0.2).
const GRAFANA_IMAGE = 'docker.io/grafana/grafana-oss@sha256:5dad0df181cb644a14e13617b913b261a54f7d4fd4510721dba420929f35bea2';
const GRAFANA_UID = 472;
// --cp4-diag: diagnostic only. Runs CP2/CP3, takes the read-only Grafana database snapshot right after the admin's
// sign-in, then stops. It does not wait for expiry and is never a checkpoint result (no PASS line is printed).
const CP4_DIAG = process.argv.includes('--cp4-diag');
const CP4 = process.argv.includes('--cp4') || CP4_DIAG;
// --cp5: restart, quiesced backup and restore into a new project, each followed by fresh real Grafana callbacks for both
// users. It does not wait for token expiry, so it runs alone (the CP4 state, a disabled user and a revoked family, would
// break it). Combining --cp5 with --cp4 is refused.
const CP5 = process.argv.includes('--cp5');
// --cp4-logout-only: partial diagnostic. Runs CP2/CP3, then only the admin logout check on the fresh real Grafana session.
// No expiry wait, no refresh checks. It prints LOGOUT-ONLY, never PASS, because it is not a checkpoint result.
const LOGOUT_ONLY = process.argv.includes('--cp4-logout-only');
const RP_NAME = 'grafana-rp';
const ADMIN_GROUP = 'grafana-admins';
const VIEWER_GROUP = 'grafana-viewers';
const SECOND_USER = 'rp-bob';
const SECOND_EMAIL = 'rp-bob@rp-smoke.example.invalid';
const ADMIN_EMAIL = 'rp-admin@rp-smoke.example.invalid';
const UNMAPPED_USER = 'rp-carol';
const UNMAPPED_EMAIL = 'rp-carol@rp-smoke.example.invalid';
const SCOPES = ['openid', 'profile', 'email', 'groups', 'offline_access'];
// Admin when in grafana-admins, Viewer when in grafana-viewers, otherwise None, which falls back to the default role.
const ROLE_PATH = "contains(groups[*], 'grafana-admins') && 'Admin' || contains(groups[*], 'grafana-viewers') && 'Viewer' || 'None'";

async function distinctPort(exclude) {
  let p = exclude[0];
  while (exclude.includes(p)) p = await freePort();
  return p;
}

// Counts requests seen by the hatid TLS proxy, by path and by fixed flags of /authorize. Values are never kept.
const ROUTES = ['/authorize', '/signin', '/token', '/jwks', '/userinfo', '/end_session'];
function newObserver() {
  const seen = { authorize: 0, pkceS256: 0, offlineAccess: 0, groupsScope: 0, jwks: 0, token: 0, userinfo: 0 };
  // Status counts per fixed route, for diagnosis: "GET /authorize 302" style keys. Unknown paths are not kept.
  const routes = {};
  // Token requests by grant type (enum: authorization_code, refresh_token, other, none) and status: "refresh_token:200".
  const grants = {};
  const observe = (method, pathname, search, status, grant = null, hasRefresh = false) => {
    if (ROUTES.includes(pathname)) {
      const key = `${method} ${pathname} ${status}`;
      routes[key] = (routes[key] || 0) + 1;
    }
    if (grant) {
      // Presence only: rt=1 means the JSON response carried a non-empty refresh_token. No value is kept.
      const key = `${grant}:${status}:rt=${hasRefresh ? 1 : 0}`;
      grants[key] = (grants[key] || 0) + 1;
    }
    if (pathname === '/authorize' && method === 'GET') {
      seen.authorize++;
      const q = new URLSearchParams(search);
      const scope = (q.get('scope') || '').split(' ');
      if (q.get('code_challenge') && q.get('code_challenge_method') === 'S256') seen.pkceS256++;
      if (scope.includes('offline_access')) seen.offlineAccess++;
      if (scope.includes('groups')) seen.groupsScope++;
    } else if (pathname === '/jwks') seen.jwks++;
    else if (pathname === '/token') seen.token++;
    else if (pathname === '/userinfo') seen.userinfo++;
  };
  return { seen, routes, grants, observe };
}

function resetObserver(obs) {
  for (const k of Object.keys(obs.seen)) obs.seen[k] = 0;
  for (const k of Object.keys(obs.routes)) delete obs.routes[k];
  for (const k of Object.keys(obs.grants)) delete obs.grants[k];
}

// Grafana's own error log, reduced to counts per fixed category. Line text is never kept or printed.
// Allowlisted categories only. Matching is done in memory on each logfmt line, and no line or value is emitted.
const ERROR_CATEGORIES = [
  ['x509', /x509|certificate|tls:|handshake/i],
  ['network', /no such host|lookup|connection refused|i\/o timeout|timeout|dial tcp|EOF/i],
  ['refresh_no_token', /refresh token is missing|no refresh|refresh.*missing/i],
  ['refresh', /refresh/i],
  ['rotation', /rotat/i],
  ['session_expired', /session.*expired|expired.*session|token.*expired|expired/i],
  ['jwt_validation', /jwk|jws|jwt|id.?token|signature|kid|validat/i],
  ['token_exchange', /token|code exchange|oauth2:/i],
  ['email', /email/i],
  ['role', /role|org_?role|\borg\b/i],
  ['callback', /callback|state|nonce|pkce|code_verifier|redirect/i],
];
async function grafanaErrorCounts(G) {
  const r = await run('podman', ['logs', G.name], { env: baseEnv() });
  const counts = {};
  for (const line of (r.stdout + r.stderr).split('\n')) {
    if (!/level=(error|warn)/.test(line)) continue;
    const hit = ERROR_CATEGORIES.find(([, re]) => re.test(line));
    const key = hit ? hit[0] : 'other';
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

// Counts of Grafana error categories that appeared after a baseline (a window), as "category=n" text.
function errorDelta(base, now) {
  const out = [];
  for (const k of Object.keys(now)) {
    const d = now[k] - (base[k] || 0);
    if (d > 0) out.push(`${k}=${d}`);
  }
  return out.join(' ') || 'none';
}

async function grafanaErrorCategories(G) {
  const counts = await grafanaErrorCounts(G);
  return Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(' ') || 'none';
}

function grafanaIni(o) {
  return [
    '[server]', 'protocol = http', 'http_addr = 127.0.0.1', `http_port = ${o.gHttp}`, `root_url = ${o.url}/`,
    '[security]', `admin_password = ${o.adminPassword}`, 'cookie_secure = true',
    '[auth]', 'disable_login_form = true',
    '[auth.generic_oauth]', 'enabled = true', 'name = Hatid', 'allow_sign_up = true',
    `client_id = ${o.clientId}`, `client_secret = ${o.clientSecret}`,
    `scopes = ${SCOPES.join(' ')}`,
    `auth_url = ${o.issuer}/authorize`, `token_url = ${o.issuer}/token`, `api_url = ${o.issuer}/userinfo`,
    'use_pkce = true', 'use_refresh_token = true',
    'validate_id_token = true', `jwk_set_url = ${o.issuer}/jwks`,
    'tls_client_ca = /etc/grafana-rp/ca.pem', 'tls_skip_verify_insecure = false',
    'login_attribute_path = preferred_username', 'email_attribute_path = email', 'name_attribute_path = name',
    'groups_attribute_path = groups', `role_attribute_path = ${ROLE_PATH}`, 'role_attribute_strict = false',
    'allow_assign_grafana_admin = false', 'skip_org_role_sync = false',
    `signout_redirect_url = ${o.signout}`, '',
  ].join('\n');
}

// Grafana config and the run CA go in a private directory. The config holds the client secret and is 0600.
async function writeGrafanaConfig(G, o) {
  await fsp.mkdir(G.dir, { mode: 0o700 });
  await fsp.writeFile(path.join(G.dir, 'grafana.ini'), grafanaIni(o), { mode: 0o600 });
  await fsp.writeFile(path.join(G.dir, 'ca.pem'), o.caPem, { mode: 0o644 });
  await fsp.mkdir(G.data, { mode: 0o700 });
}

// Test-only: rootless podman, host network so the container reaches the hatid proxy on loopback. Grafana HTTP is
// bound to 127.0.0.1 only. The container runs as Grafana's uid 472 mapped to this user, so the 0600 config is readable.
async function startGrafana(G, project) {
  const args = ['run', '-d', '--pull=never', '--name', G.name, '--label', `${PROJECT_LABEL}=${project}`,
    '--network', 'host', `--userns=keep-id:uid=${GRAFANA_UID},gid=${GRAFANA_UID}`, '--user', `${GRAFANA_UID}:${GRAFANA_UID}`,
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '-e', 'GF_PATHS_CONFIG=/etc/grafana-rp/grafana.ini',
    // Explicit private CA for every outbound TLS client in the container (Go honours SSL_CERT_FILE for roots).
    // Not a secret. Verification stays on; no skip flag is set anywhere.
    '-e', 'SSL_CERT_FILE=/etc/grafana-rp/ca.pem',
    '-v', `${G.dir}:/etc/grafana-rp:ro,Z`, '-v', `${G.data}:/var/lib/grafana:Z`, GRAFANA_IMAGE];
  const r = await run('podman', args, { env: baseEnv() });
  if (r.code !== 0) throw new Error('grafana container did not start');
  G.started = true;
}

// Graceful stop first, so Grafana flushes its SQLite database before the container is removed. The data directory is a
// host bind mount and is not removed.
async function stopGrafana(G) {
  if (!G.started) return;
  await run('podman', ['stop', '-t', '30', G.name], { env: baseEnv() }).catch(() => {});
  await run('podman', ['rm', '-f', G.name], { env: baseEnv() }).catch(() => {});
  G.started = false;
}

async function waitGrafana(G, ca) {
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    try {
      const r = await get(`${G.url}/api/health`, { ca });
      if (r.status === 200) return JSON.parse(r.text).version;
    } catch (_) { /* not up yet */ }
    await sleep(1500);
  }
  throw new Error('grafana did not become healthy');
}

// Grafana sign-in from the Grafana login page. Hatid's passkey page is answered once, in this user's own context.
async function grafanaSignIn(S, G, who, obs) {
  await who.page.goto(`${G.url}/login`);
  await who.page.getByText('Sign in with Hatid', { exact: true }).click();
  const deadline = Date.now() + 90000;
  let clicked = false;
  while (Date.now() < deadline) {
    const u = new URL(who.page.url());
    if (u.origin === G.url && !u.pathname.startsWith('/login')) return;
    if (u.origin === S.issuer && u.pathname === '/signin' && !clicked) {
      clicked = true;
      await who.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    }
    await sleep(500);
  }
  // Diagnostic without values: where the browser was left (origin class and path, no query), Hatid's status
  // counts for fixed routes, and Grafana's error categories. No URL, code, token or log line is kept.
  const end = new URL(who.page.url());
  const where = end.origin === G.url ? 'grafana' : end.origin === S.issuer ? 'hatid' : 'other';
  const routes = Object.entries(obs.routes).map(([k, v]) => `${k}=${v}`).join(', ') || 'none';
  const categories = await grafanaErrorCategories(G).catch(() => 'unavailable');
  throw new Error(`grafana sign-in did not complete (left on ${where} ${end.pathname}; hatid routes: ${routes}; grafana errors: ${categories})`);
}

// Same-origin fetch in the browser, so Grafana's own session cookie and CSRF rules apply. The page must already be on the
// run's exact Grafana origin, and the request goes to that origin, never to a relative path on whatever page is open. On any
// other page nothing is sent and the call throws. Callers pass G.url.
async function grafanaCall(page, origin, pathname, method = 'GET', body = null) {
  return page.evaluate(async ({ origin, pathname, method, body }) => {
    if (window.location.origin !== origin) throw new Error('page is not on the expected grafana origin');
    // redirect: 'manual' so a redirect to a login page is seen, not followed into an HTML 200.
    const r = await fetch(origin + pathname, {
      method, credentials: 'same-origin', redirect: 'manual',
      headers: body ? { accept: 'application/json', 'content-type': 'application/json' } : { accept: 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const contentType = r.headers.get('content-type') || '';
    let json = null;
    if (contentType.includes('application/json')) {
      try { json = await r.json(); } catch (_) { /* malformed JSON */ }
    }
    return { status: r.status, redirected: r.type === 'opaqueredirect', contentType, json };
  }, { origin, pathname, method, body });
}

async function ok(promise, what, codes = [200, 201, 204]) {
  const r = await promise;
  if (!codes.includes(r.status)) throw new Error(`${what} returned ${r.status}`);
  return r;
}

// ---- CP4 (--cp4): refresh after natural expiry, disabled and revoked users, logout. ----
// No time is injected: the script waits for the real access lifetime Hatid reports. Observer counts are reset
// only inside the windows being measured, so the script's own admin calls are never counted as Grafana's.
const ACCESS_TOKEN_MARGIN_MS = 20000;
const OK = s => s === 200;
const REFUSED = s => s >= 400 && s < 500;
const loginOf = r => (r && r.json && r.json.login) || null;

// Where the browser is, as a fixed class. No URL, path value or query is returned.
function classify(url, G, S) {
  const u = new URL(url);
  if (u.origin === G.url) return u.pathname.startsWith('/login') ? 'grafana-login' : 'grafana';
  if (u.origin === S.issuer) {
    if (u.pathname.startsWith('/end_session/confirm/')) return 'hatid-confirm';
    if (u.pathname.startsWith('/end_session')) return 'hatid-end-session';
    return 'hatid-other';
  }
  return 'other';
}

function grantCount(obs, grant, pred = () => true) {
  let n = 0;
  for (const [k, v] of Object.entries(obs.grants)) {
    const [g, st] = k.split(':');
    if (g === grant && pred(Number(st))) n += v;
  }
  return n;
}

// Token responses with the given grant and status that carried a refresh_token (presence check in the proxy).
function grantWithRefresh(obs, grant, status) {
  return obs.grants[`${grant}:${status}:rt=1`] || 0;
}

function grantSummary(obs) {
  return Object.entries(obs.grants).map(([k, v]) => `${k}=${v}`).join(' ') || 'none';
}

// Admin API calls need a live bearer token. It comes from the admin's bootstrap refresh token. Each authorization
// code starts a new refresh family, so this refresh does not rotate the family Grafana holds. Each call rotates
// the token, and the newest one is kept. Called only outside the measured windows.
async function freshAdminToken(S, st) {
  const form = new URLSearchParams({ grant_type: 'refresh_token', client_id: CLIENT_ID, refresh_token: st.adminRefresh });
  const r = await get(`${S.issuer}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString(), ca: S.ca });
  if (r.status !== 200) throw new Error(`admin refresh returned ${r.status}`);
  const body = JSON.parse(r.text);
  st.adminRefresh = body.refresh_token;
  st.expiresIn = body.expires_in;
  return body.access_token;
}

async function activeSessions(S, tok, userId) {
  const listed = await ok(adminApi(S, tok, 'GET', `/api/v1/users/${userId}/sessions`), 'list sessions');
  const sessions = Array.isArray(listed.body) ? listed.body : (listed.body && listed.body.sessions) || [];
  return sessions.filter(x => x.active === true).length;
}

// RP logout through the configured signout URL: Grafana's /logout clears its local session and redirects to Hatid's
// end_session. With a live Hatid session Hatid asks on its same-origin confirmation page, and the button is pressed
// here. Returns where the browser ended, as a class.
async function grafanaLogout(S, G, who) {
  await who.page.goto(`${G.url}/logout`, { waitUntil: 'load' });
  let where = classify(who.page.url(), G, S);
  if (where === 'hatid-confirm') {
    await who.page.getByRole('button', { name: 'Sign out' }).click();
    await who.page.waitForURL(u => !u.pathname.startsWith('/end_session/confirm/'), { timeout: 30000 });
    await who.page.waitForLoadState('load');
    where = classify(who.page.url(), G, S);
  }
  return where;
}

// A fresh Grafana sign-in that Hatid must refuse. The refusal is proven, not inferred from silence: the passkey button
// must really be clicked, and Hatid's own passkey finish request (the trusted issuer, this path, POST) must answer 401.
// Only the status is read. No response body is read or printed. No authorization code may come back to Grafana, and
// the browser must stay on Hatid. Returns the browser's end class.
const SIGNIN_FINISH = '/signin/passkey/finish';
async function grafanaSignInRefused(S, G, who) {
  await who.page.goto(`${G.url}/login`);
  await who.page.getByText('Sign in with Hatid', { exact: true }).click();
  await who.page.waitForURL(u => u.origin === S.issuer && u.pathname === '/signin', { timeout: 30000 });
  const finishSeen = who.page.waitForResponse(r => {
    const u = new URL(r.url());
    return r.request().method() === 'POST' && u.origin === S.issuer && u.pathname === SIGNIN_FINISH;
  }, { timeout: 60000 });
  await who.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  const finish = await finishSeen;
  if (finish.status() !== 401) throw fail(`hatid passkey finish returned ${finish.status()}, expected 401 for a disabled user`);
  // A code, if one were issued, would be redirected to Grafana's callback. Wait for the browser to settle, then look.
  await sleep(1500);
  const u = new URL(who.page.url());
  if (u.origin === G.url && u.pathname.startsWith('/login/generic_oauth')) throw fail('the browser reached the grafana callback for a refused sign-in');
  if (u.origin !== S.issuer) throw fail('the browser left hatid after a refused sign-in');
  return classify(who.page.url(), G, S);
}

// Read-only look at Grafana's own disposable database, for the admin's rows only. It returns booleans, counts, the
// auth_module enum (or "other"), and seconds offsets. No token, id, session or other text value is returned.
function grafanaDbDiag(G, login) {
  const { DatabaseSync } = require('node:sqlite');
  const db = new DatabaseSync(path.join(G.data, 'grafana.db'), { readOnly: true });
  try {
    const now = Math.floor(Date.now() / 1000);
    const user = db.prepare('SELECT id FROM user WHERE login = ?').get(login);
    if (!user) return 'user row not found';
    const extCols = db.prepare('PRAGMA table_info(user_external_session)').all().map(x => x.name);
    const expiryCol = extCols.find(x => /expir/i.test(x));
    const ext = db.prepare(`SELECT auth_module AS m, length(refresh_token) AS rt, ${expiryCol || 'NULL'} AS exp,
      user_auth_id AS ua FROM user_external_session WHERE user_id = ?`).all(user.id);
    const uaIds = new Set(db.prepare('SELECT id FROM user_auth WHERE user_id = ?').all(user.id).map(x => x.id));
    const modules = ext.map(r => (r.m === 'oauth_generic_oauth' ? 'oauth_generic_oauth' : 'other')).join(',') || 'none';
    const rtNonEmpty = ext.filter(r => r.rt > 0).length;
    const linked = ext.filter(r => uaIds.has(r.ua)).length;
    // The expiry column can be stored as epoch seconds or as a text timestamp (UTC). Its storage class is reported, and
    // the offset is computed from either form. An unparsable value is reported as "unparsed", never as a number.
    const expOffset = v => {
      if (v == null) return 'none';
      let t = null;
      if (typeof v === 'number') t = v > 1e11 ? v / 1000 : v;
      else if (typeof v === 'string') {
        const s = v.trim();
        const ms = /^\d+$/.test(s) ? Number(s) : Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : `${s.replace(' ', 'T')}Z`);
        t = Number.isFinite(ms) ? (ms > 1e11 ? ms / 1000 : ms) : null;
      }
      return t == null ? 'unparsed' : `${Math.round(t - now)}s`;
    };
    const expTypes = [...new Set(ext.map(r => (r.exp == null ? 'null' : typeof r.exp)))].join('/') || 'none';
    const expDeltas = ext.map(r => expOffset(r.exp)).join(',') || 'none';
    const tokRows = db.prepare('SELECT rotated_at AS r FROM user_auth_token WHERE user_id = ? ORDER BY id DESC').all(user.id);
    const rotAge = tokRows.length ? `${Math.round(now - Number(tokRows[0].r))}s` : 'none';
    return `external_sessions=${ext.length} refresh_token_nonempty=${rtNonEmpty} auth_module=${modules} linked_to_user_auth=${linked} expiry_offsets=${expDeltas} expiry_storage=${expTypes} expiry_column=${expiryCol ? 'present' : 'absent'} auth_token_rows=${tokRows.length} newest_rotated_age=${rotAge}`;
  } finally {
    db.close();
  }
}

// Admin logout through the configured signout URL, then a replay of the admin's old local cookie. Shared by the CP4
// check and the --cp4-logout-only diagnostic. Hatid must end one live session, and the replayed cookie must not restore
// the Grafana session. Grants seen during the logout are returned as a fixed-form summary. Any failure names its step.
const fail = msg => Object.assign(new Error(msg), { fixed: true });
// Decodes a JWT payload in memory only. Returns null when the token is not a JWT. Nothing from it is logged.
function tokenClaims(token) {
  try {
    const parts = String(token).split('.');
    if (parts.length !== 3) return null;
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch (_) { return null; }
}

// Public ids of the user's active Hatid sessions. Only ids are kept in memory; they are never printed.
async function activeSessionIds(S, tok, userId) {
  const listed = await ok(adminApi(S, tok, 'GET', `/api/v1/users/${userId}/sessions`), 'list sessions');
  const sessions = Array.isArray(listed.body) ? listed.body : (listed.body && listed.body.sessions) || [];
  return sessions.filter(x => x.active === true).map(x => x.id);
}

async function adminLogoutCheck(c) {
  const { S, G, obs, admin, adminId, st } = c;
  let step = 'fresh admin token';
  try {
    const tokA = await freshAdminToken(S, st);
    step = 'list sessions before logout';
    const beforeIds = await activeSessionIds(S, tokA, adminId);
    // The linked token must name, by its sid, one of the admin's listed sessions, and at least one other listed session
    // must exist. Both sets are fixed here, from the listing before logout. The unrelated set is never derived from the
    // sessions that ended.
    const claims = tokenClaims(tokA);
    const sid = claims && typeof claims.sid === 'string' ? claims.sid : null;
    if (!sid || !beforeIds.includes(sid)) throw fail('the linked token sid is absent or not an active session before logout');
    const unrelated = beforeIds.filter(id => id !== sid);
    if (unrelated.length < 1) throw fail('no unrelated active admin session before logout');
    step = 'grafana logout';
    const localCookies = (await admin.context.cookies(G.url)).filter(x => x.name === 'grafana_session');
    if (localCookies.length !== 1) throw fail('admin has no single grafana session cookie to check');
    resetObserver(obs);
    await grafanaLogout(S, G, admin);
    const logoutGrants = grantSummary(obs);
    // The bootstrap-family token shares the Hatid session with the Grafana login, so logout must end it: 401 expected.
    step = 'linked token after logout';
    const linked = await adminApi(S, tokA, 'GET', `/api/v1/users/${adminId}/sessions`);
    if (linked.status !== 401) throw fail(`token from the admin bootstrap family returned ${linked.status} after grafana logout, expected 401`);
    // Replay of the old local cookie comes before any new sign-in, so a fresh sign-in cannot mask it. The page is moved to
    // the exact Grafana origin first, and the replayed cookie is sent with that load. Grafana must answer 401 with no session.
    step = 'replay old cookie';
    await admin.context.addCookies(localCookies);
    await admin.page.goto(`${G.url}/login`, { waitUntil: 'load' });
    const replay = await grafanaCall(admin.page, G.url, '/api/user');
    if (replay.status !== 401 || loginOf(replay)) throw fail(`replayed local cookie returned ${replay.status} on grafana, expected 401 with no session`);
    // A fresh passkey sign-in creates a new Hatid session. The sid-named session must no longer be active, and every
    // unrelated session fixed before logout must still be active.
    step = 'fresh passkey sign-in';
    const fresh = await passkeySignIn(S, admin, ADMIN_SCOPE);
    step = 'list sessions after fresh sign-in';
    const afterIds = await activeSessionIds(S, fresh.access, adminId);
    const endedIds = beforeIds.filter(id => !afterIds.includes(id));
    if (endedIds.length !== 1 || endedIds[0] !== sid) throw fail('logout did not end exactly the session named by the linked token sid');
    if (!unrelated.every(id => afterIds.includes(id))) throw fail('an unrelated admin session was ended by logout');
    const preserved = unrelated.filter(id => afterIds.includes(id)).length;
    return `precondition: token_is_jwt=${claims ? 'yes' : 'no'} sid_listed_before=yes unrelated_before=${unrelated.length}; active before logout=${beforeIds.length}; ended by logout=${endedIds.length}; unrelated preserved=${preserved}/${unrelated.length}; sid-named session ended=yes; linked token status=${linked.status}; replayed local cookie grafana status=${replay.status}; active after fresh sign-in=${afterIds.length}; grants during logout: ${logoutGrants}`;
  } catch (e) {
    const plainMsg = e && !e.fixed && /^[A-Za-z0-9 ()'.,=:-]{1,160}$/.test(String(e.message || '')) ? `: ${e.message}` : '';
    const fixedMsg = e && e.fixed ? ` (${e.message})` : '';
    throw fail(`admin logout failed at step "${step}"${plainMsg}${fixedMsg}`);
  }
}

async function cp4(c, store) {
  const { S, G, obs, admin, bob, carol, adminId, bobId, carolId, issued, st } = c;

  // Early snapshot (no values): Grafana's stored OAuth expiry offset and session rotation age, taken right after the
  // admin's sign-in. Compared with Hatid's access lifetime, this shows whether Grafana's own expiry matches it.
  const dbStart = await Promise.resolve().then(() => grafanaDbDiag(G, ADMIN_USER)).catch(e => `unavailable (${e.code || e.name || 'error'})`);
  mark(`${store} CP4 grafana db after admin sign-in (read-only, admin)`, `hatid_access_lifetime=${st.expiresIn}s ${dbStart}`);
  if (CP4_DIAG) return;

  // Pre-expiry: Bob is disabled, and Carol's one live session is revoked, which ends its refresh family. Admin stays
  // live. Every call below is a real admin API request, made with a token from the admin's own refresh family.
  let tok = await freshAdminToken(S, st);
  const ttlMs = st.expiresIn * 1000;
  if (!(ttlMs > 0)) throw new Error('hatid did not report an access lifetime');
  if (Date.now() >= Math.min(issued.admin, issued.bob, issued.carol) + ttlMs - 60000) throw new Error('pre-expiry actions started too late');
  const dis = await ok(adminApi(S, tok, 'POST', `/api/v1/users/${bobId}/disable`), 'disable bob');
  if (dis.body.enabled !== false) throw new Error('bob still enabled after disable');
  const listed = await ok(adminApi(S, tok, 'GET', `/api/v1/users/${carolId}/sessions`), 'list carol sessions');
  const sessions = Array.isArray(listed.body) ? listed.body : (listed.body && listed.body.sessions) || [];
  const live = sessions.filter(x => x.active === true);
  if (live.length < 1) throw new Error('carol has no active session to revoke');
  let carolEnded = 0;
  for (const x of live) {
    const rv = await ok(adminApi(S, tok, 'DELETE', `/api/v1/users/${carolId}/sessions/${x.id}`), 'revoke carol session');
    carolEnded += Number(rv.body.refresh_tokens) || 0;
  }
  if (carolEnded < 1) throw new Error('carol revoke ended no refresh token');
  mark(`${store} CP4 pre-expiry: bob disabled, carol session revoked`, `carol live sessions revoked=${live.length} refresh tokens ended=${carolEnded} access lifetime=${st.expiresIn}s`);

  // Natural expiry, no time injection (the real access lifetime Hatid reported, plus a margin). Each issue timestamp was
  // taken after its Grafana sign-in returned, so waiting for the latest one covers every Grafana access token.
  const expireAt = Math.max(issued.admin, issued.bob, issued.carol) + ttlMs + ACCESS_TOKEN_MARGIN_MS;
  // Quiet wait: every Grafana page is parked on about:blank (its context, cookies and passkey stay), so no background
  // page traffic can refresh or rotate a session early. The observer is reset once here, and the wait counts are kept.
  for (const who of [admin, bob, carol]) await who.page.goto('about:blank').catch(() => {});
  resetObserver(obs);
  mark(`${store} CP4 waiting for natural access-token expiry`, `about ${Math.ceil((expireAt - Date.now()) / 1000)}s, pages parked`);
  while (Date.now() < expireAt) await sleep(Math.min(5000, expireAt - Date.now()));
  mark(`${store} CP4 natural expiry reached`);
  const waitGrants = grantSummary(obs);
  const waitAuthorize = obs.seen.authorize;
  const waitTokenRequests = Object.entries(obs.grants).filter(([k]) => /^(refresh_token|authorization_code):/.test(k)).reduce((n, [, v]) => n + v, 0);
  mark(`${store} CP4 quiet wait observed`, `grants: ${waitGrants} authorize=${waitAuthorize}`);

  // Each check is independent. A failed check is recorded with a fixed reason and the next check still runs, so a refresh
  // failure does not stop the non-refresh checks. Only errors this script raised with fail() put their text in the log;
  // any other error is reported by its name alone.
  const fail = msg => Object.assign(new Error(msg), { fixed: true });
  const results = [];
  const check = async (name, fn) => {
    try {
      const detail = await fn();
      results.push({ name, ok: true });
      mark(`${store} CP4 ${name}`, detail || '');
    } catch (err) {
      results.push({ name, ok: false });
      // Our own fixed messages, and plain step messages with no URL, path or token, are reported as written.
      const plain = err && /^[A-Za-z0-9 ()'.,=:-]{1,160}$/.test(String(err.message || ''));
      const reason = err && (err.fixed || plain) ? err.message : (err && (err.code || err.name)) || 'error';
      mark(`${store} CP4 FAIL ${name}`, `reason=${reason}`);
    }
  };

  // Presence-only database snapshot right after the wait, before any page activity (no values).
  const dbExpiry = await Promise.resolve().then(() => grafanaDbDiag(G, ADMIN_USER)).catch(e => `unavailable (${e.code || e.name || 'error'})`);
  mark(`${store} CP4 grafana db at expiry (read-only, admin)`, dbExpiry);
  await check('quiet wait: no grafana token or authorization request before expiry', async () => {
    if (waitTokenRequests > 0) throw fail(`grafana sent ${waitTokenRequests} token or authorization request(s) before expiry`);
    return `grants: ${waitGrants}`;
  });
  const errBase = await grafanaErrorCounts(G).catch(() => ({}));

  // Bounded polling of real page loads (first a load of the home page, then reloads), 105 s at most, every 5 s. Grafana
  // rotates the session token on page activity, and its OAuth refresh runs in that post-auth step. A bare fetch of
  // /api/user does not trigger it. The default 10-minute rotation interval is kept.
  const pollWindow = async (page, obsWindow, done) => {
    resetObserver(obsWindow);
    const deadline = Date.now() + 105000;
    let last = null;
    let first = true;
    while (Date.now() < deadline) {
      try {
        if (first) await page.goto(`${G.url}/`, { waitUntil: 'load' });
        else await page.reload({ waitUntil: 'load' });
      } catch (_) { /* a navigation error is counted by the grant checks, not printed */ }
      first = false;
      last = await grafanaCall(page, G.url, '/api/user');
      if (done(last)) break;
      await sleep(5000);
    }
    return last;
  };

  // Refresh window. The admin goes first: natural page loads, then, only if they produced no accepted refresh, one
  // explicit supported session rotate POST as a diagnostic. An explicit rotate resets Grafana's rotation timer, so it
  // is never run before the natural window. Its path is recorded in the check detail.
  let adminRotate = 'not run';
  let adminVia = 'natural';
  await check('admin refresh at expiry: grafana refresh token request accepted', async () => {
    const acceptedNow = () => grantWithRefresh(obs, 'refresh_token', 200) >= 1;
    await pollWindow(admin.page, obs, acceptedNow);
    if (!acceptedNow()) {
      const rot = await grafanaCall(admin.page, G.url, '/api/user/auth-tokens/rotate', 'POST');
      adminRotate = `status=${rot.status} grants: ${grantSummary(obs)}`;
      mark(`${store} CP4 explicit session rotate POST (diagnostic, after the natural window)`, adminRotate);
      await grafanaCall(admin.page, G.url, '/api/user').catch(() => null);
      await sleep(5000);
      adminVia = 'explicit-rotate';
    }
    const aMe = await grafanaCall(admin.page, G.url, '/api/user');
    if (loginOf(aMe) !== ADMIN_USER) throw fail('admin grafana request after expiry was not served');
    if (!acceptedNow()) {
      const errDelta = errorDelta(errBase, await grafanaErrorCounts(G).catch(() => ({})));
      throw fail(`grafana made no accepted refresh token request with a refresh token for admin after expiry (error categories since expiry: ${errDelta})`);
    }
    const aOrgs = await grafanaCall(admin.page, G.url, '/api/user/orgs');
    const aRole = ((aOrgs.json) || []).find(o => o.orgId === aMe.json.orgId);
    if (!aRole || aRole.role !== 'Admin') throw fail('admin org role is not Admin after refresh');
    return `via=${adminVia} grants: ${grantSummary(obs)}`;
  });

  // Bob, disabled: Grafana's refresh must be refused by Hatid, and Grafana must not start a new authorization.
  await check('disabled bob: refresh refused, no new authorization', async () => {
    const bMe = await pollWindow(bob.page, obs, () => grantCount(obs, 'refresh_token', REFUSED) >= 1);
    if (grantCount(obs, 'refresh_token', REFUSED) < 1) throw fail('bob refresh was not refused by hatid after disable');
    if (grantCount(obs, 'refresh_token', OK) > 0) throw fail('bob refresh succeeded after disable');
    if (obs.seen.authorize > 0 || grantCount(obs, 'authorization_code') > 0) throw fail('bob was sent to a new authorization after the refused refresh');
    return `grafana status=${bMe.status} cached local session answers=${loginOf(bMe) === SECOND_USER ? 'yes' : 'no'} authorize=${obs.seen.authorize} grants: ${grantSummary(obs)}`;
  });

  // Carol, family revoked but still enabled: the same refusal, with the same no-authorization check.
  await check('revoked-family carol: refresh refused, no new authorization', async () => {
    const cMe = await pollWindow(carol.page, obs, () => grantCount(obs, 'refresh_token', REFUSED) >= 1);
    if (grantCount(obs, 'refresh_token', REFUSED) < 1) throw fail('carol refresh was not refused by hatid after family revoke');
    if (grantCount(obs, 'refresh_token', OK) > 0) throw fail('carol refresh succeeded after family revoke');
    if (obs.seen.authorize > 0 || grantCount(obs, 'authorization_code') > 0) throw fail('carol was sent to a new authorization after the refused refresh');
    return `grafana status=${cMe.status} cached local session answers=${loginOf(cMe) === UNMAPPED_USER ? 'yes' : 'no'} authorize=${obs.seen.authorize} grants: ${grantSummary(obs)}`;
  });

  // Non-refresh checks. They do not depend on the refresh window passing, and each one records its own result.
  await check('disabled bob: fresh sign-in refused after grafana logout', async () => {
    const bobOut = await grafanaLogout(S, G, bob);
    resetObserver(obs);
    const bobEnd = await grafanaSignInRefused(S, G, bob);
    // The refused sign-in left the page on Hatid. Grafana is asked from its own origin, with no session expected: 401.
    await bob.page.goto(`${G.url}/login`, { waitUntil: 'load' });
    const bobAfter = await grafanaCall(bob.page, G.url, '/api/user');
    if (bobAfter.status !== 401 || loginOf(bobAfter)) throw fail(`disabled bob has a grafana session or an unexpected answer (status ${bobAfter.status})`);
    if (grantCount(obs, 'authorization_code', OK) > 0) throw fail('hatid issued an authorization code to the disabled user');
    return `logout ended at ${bobOut}; sign-in ended at ${bobEnd}; grafana status=${bobAfter.status}; authorize=${obs.seen.authorize}`;
  });

  await check('re-enabled bob: fresh passkey sign-in works, role Viewer', async () => {
    const tokB = await freshAdminToken(S, st);
    const en = await ok(adminApi(S, tokB, 'POST', `/api/v1/users/${bobId}/enable`), 'enable bob');
    if (en.body.enabled !== true) throw fail('bob not enabled after enable');
    resetObserver(obs);
    await grafanaSignIn(S, G, bob, obs);
    const bMe2 = await grafanaCall(bob.page, G.url, '/api/user');
    const bOrgs2 = await grafanaCall(bob.page, G.url, '/api/user/orgs');
    if (loginOf(bMe2) !== SECOND_USER) throw fail('re-enabled bob did not sign in as its identity');
    const bRole2 = ((bOrgs2.json) || []).find(o => o.orgId === bMe2.json.orgId);
    if (!bRole2 || bRole2.role !== 'Viewer') throw fail('re-enabled bob org role is not Viewer');
    if (grantCount(obs, 'authorization_code', OK) < 1) throw fail('re-enabled bob sign-in exchanged no code');
    return `org role Viewer; grants: ${grantSummary(obs)}`;
  });

  await check('revoked-family carol: fresh sign-in works while enabled', async () => {
    const carolOut = await grafanaLogout(S, G, carol);
    resetObserver(obs);
    await grafanaSignIn(S, G, carol, obs);
    const carolBack = await grafanaCall(carol.page, G.url, '/api/user');
    if (loginOf(carolBack) !== UNMAPPED_USER) throw fail('revoked-family carol could not sign in fresh');
    return `logout ended at ${carolOut}; grants: ${grantSummary(obs)}`;
  });

  // Admin logout through the configured signout URL. The grants seen during the logout are recorded, because Grafana's
  // logout reads the current OAuth token and may refresh an expired one. Hatid must end one live session, and the old
  // local cookie must not restore the Grafana session.
  await check('admin logout: hatid ends one session, old local cookie refused', () => adminLogoutCheck({ S, G, obs, admin, adminId, st }));

  const failed = results.filter(r => !r.ok).map(r => r.name);
  mark(`${store} CP4 summary`, `checks=${results.length} passed=${results.length - failed.length} failed=${failed.length}`);
  if (failed.length) throw fail(`cp4 checks failed: ${failed.join('; ')}`);
  mark(`${store} CP4 complete`);
}

// ---- CP5 (--cp5): restart, quiesced backup, restore into a new project, real Grafana callbacks after each step. ----
// Before every sign-in the browser cookies of that user's context are cleared. The passkey authenticator is kept. So
// neither the Hatid session nor the Grafana session carries over, and a sign-in counts only if it goes through the real
// Grafana callback: one authorization code with a refresh token, redeemed by Grafana, then Grafana's own identity and org
// role. The Hatid subject and user id are checked with a direct passkey sign-in as well.
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const VOLUMES = { sqlite: ['hatid-data'], postgres: ['pgdata', 'hatid-data'] };
const SERVICES = { sqlite: ['hatid'], postgres: ['postgres', 'hatid'] };

async function jwksText(S) {
  const r = await get(`${S.issuer}/jwks`, { ca: S.ca });
  if (r.status !== 200) throw new Error(`/jwks returned ${r.status}`);
  return r.text;
}

async function readyz(S) {
  const r = await get(`${S.issuer}/readyz`, { ca: S.ca });
  if (r.status !== 200) throw new Error(`/readyz returned ${r.status}`);
}

// One real Grafana callback for this user. The first call records the Grafana numeric id (the baseline); later calls must match it.
async function freshGrafanaSignIn(S, G, u, obs) {
  await u.who.context.clearCookies();
  resetObserver(obs);
  await grafanaSignIn(S, G, u.who, obs);
  const cb = grantWithRefresh(obs, 'authorization_code', 200);
  if (cb < 1) throw new Error(`${u.login}: the callback issued no authorization code with a refresh token`);
  const me = await grafanaCall(u.who.page, G.url, '/api/user');
  const orgs = await grafanaCall(u.who.page, G.url, '/api/user/orgs');
  if (me.status !== 200 || me.json.login !== u.login) throw new Error(`${u.login}: grafana identity is not this user`);
  if (u.grafanaId === undefined) u.grafanaId = me.json.id;
  if (me.json.id !== u.grafanaId) throw new Error(`${u.login}: grafana user id changed`);
  const role = (orgs.json || []).find(o => o.orgId === me.json.orgId);
  if (!role || role.role !== u.role) throw new Error(`${u.login}: org role is not ${u.role} (got ${role ? role.role : 'none'})`);
  if (me.json.isGrafanaAdmin !== false) throw new Error(`${u.login}: grafana server admin`);
  return { cb, authorize: obs.seen.authorize, pkce: obs.seen.pkceS256 };
}

// The callback sign-in, then a direct Hatid passkey sign-in. The ID token subject (verified against /jwks by passkeySignIn)
// must match the baseline, and /userinfo must return the same subject for the access token. whoami is admin-only (CP1),
// so it is called for the administrator alone; the second user is identified by subject.
async function freshSignIn(S, G, u, obs, when, store) {
  const g = await freshGrafanaSignIn(S, G, u, obs);
  const direct = await passkeySignIn(S, u.who, u.scope);
  if (u.sub === undefined) u.sub = direct.sub;
  if (direct.sub !== u.sub) throw new Error(`${u.login}: id token subject changed after ${when}`);
  const info = await get(`${S.issuer}/userinfo`, { headers: { authorization: `Bearer ${direct.access}` }, ca: S.ca });
  if (info.status !== 200 || JSON.parse(info.text).sub !== u.sub) throw new Error(`${u.login}: /userinfo subject differs after ${when}`);
  if (u.whoamiUser && (await whoami(S, direct.access)) !== u.hatidId) throw new Error(`${u.login}: hatid user id changed after ${when}`);
  mark(`${store} CP5 ${when}: ${u.login} fresh grafana callback`, `role=${u.role} authorize=${g.authorize} pkce_s256=${g.pkce} code_with_refresh=${g.cb}; subject unchanged via id token and userinfo`);
}

async function cp5(c, store) {
  const { S, G, obs, tmp, users } = c;
  const jwksBase = await jwksText(S);
  mark(`${store} CP5 baseline /jwks`, `sha256=${sha256(jwksBase).slice(0, 12)}`);
  for (const u of users) await freshSignIn(S, G, u, obs, 'baseline', store);

  // Restart: the Hatid containers and the Grafana container. The data directories stay the same.
  await S.compose('restart', []);
  await S.waitHealthy('hatid');
  if (store === 'postgres') await S.waitHealthy('postgres');
  await stopGrafana(G);
  await startGrafana(G, S.project);
  await waitGrafana(G, S.ca);
  await readyz(S);
  if ((await jwksText(S)) !== jwksBase) throw new Error('/jwks changed across restart');
  for (const u of users) await freshSignIn(S, G, u, obs, 'after restart', store);

  // Quiesced backup: Grafana, then the Hatid containers and PostgreSQL, stopped and verified before any archive.
  await stopGrafana(G);
  await S.compose('stop', []);
  await S.assertStopped(SERVICES[store]);
  const archives = path.join(tmp, `${store}-cp5-archives`);
  await fsp.mkdir(archives, { mode: 0o700 });
  const owners = {};
  for (const [name, vol] of await S.volumesOf(VOLUMES[store])) {
    owners[name] = await S.ownerOf(vol);
    await S.archiveVolume(vol, path.join(archives, `${name}.tar`));
  }
  mark(`${store} CP5 quiesced backup`, `services-stopped=${SERVICES[store].join(',')} grafana-stopped volumes=${VOLUMES[store].join(',')} owners=${Object.values(owners).join(' ')}`);

  // Restore: a new project with new volumes, the same issuer (same app port and proxy), and the same image.
  // The source stays stopped, so the port is free for the restored project. Its teardown runs even on failure.
  await S.assertStopped(SERVICES[store]);
  const R = new Stack({ store, engine: S.engine, image: S.image, pgPasswordFile: S.pgPasswordFile, tmp, transport: 'https',
    port: S.port, proxyPort: S.proxyPort, ca: S.ca, callbackPort: S.callbackPort, env: S.env });
  const rEntry = own(`${store} restored stack`, () => R.teardown());
  if (R.project === S.project || R.issuer !== S.issuer) throw new Error('restore project must be new with the same issuer');
  await R.assertAbsent();
  R.claimed = true;
  let done = false;
  try {
    await R.compose('up', ['--no-start', '--no-build']);
    for (const [name, vol] of await R.volumesOf(VOLUMES[store])) {
      await R.restoreVolume(vol, path.join(archives, `${name}.tar`));
      if ((await R.ownerOf(vol)) !== owners[name]) throw new Error(`owner of ${name} changed on restore`);
    }
    if (store === 'postgres') {
      const [[, pgVol]] = await R.volumesOf(['pgdata']);
      if ((await R.helperOutput(pgVol, 'cat', ['/data/PG_VERSION'], 'ro')).trim() !== '17') throw new Error('restored PG_VERSION is not 17');
    }
    await R.compose('up', ['-d', '--no-build']);
    await R.waitHealthy('hatid');
    if (store === 'postgres') await R.waitHealthy('postgres');
    await readyz(R);
    if ((await jwksText(R)) !== jwksBase) throw new Error('/jwks differs after restore');
    if ((await hatidLogs(R)).includes('/setup?token=')) throw new Error('restored project printed a setup link');
    mark(`${store} CP5 restored project up`, `new project, same issuer, /jwks byte-identical`);
    await startGrafana(G, S.project);
    await waitGrafana(G, S.ca);
    for (const u of users) await freshSignIn(R, G, u, obs, 'after restore', store);
    done = true;
  } finally {
    // A failed teardown of the restored project is a failure of the run (the release records it), even after a pass.
    const torn = rEntry.run();
    if (done) await torn;
    else await torn.catch(() => {});
  }
  mark(`${store} CP5 restored project removed`);
}

async function runStore(store, ctx, browser) {
  const { tmp, tls, callbackPort } = ctx;
  const port = await freePort();
  const proxyPort = await distinctPort([port]);
  const gHttp = await distinctPort([port, proxyPort]);
  const gTls = await distinctPort([port, proxyPort, gHttp]);
  const pgPasswordFile = path.join(tmp, `${store}-pgpw`);
  if (store === 'postgres') await fsp.writeFile(pgPasswordFile, `${b64url(32)}\n`, { mode: 0o600 });
  const S = new Stack({ store, engine: 'podman-compose', image: ctx.image, pgPasswordFile, tmp, transport: 'https', port, proxyPort, ca: tls.caPem, callbackPort, env: baseEnv() });
  const G = { name: '', dir: path.join(tmp, `${store}-grafana`), data: path.join(tmp, `${store}-grafana-data`), url: `https://localhost:${gTls}`, gHttp, gTls, started: false };
  G.name = `${S.project}-grafana`;
  // Every resource this store creates is registered before it is created, so a signal or a failure releases it. Each
  // release runs once; the explicit calls below and the registry share it.
  const stackEntry = own(`${store} hatid stack`, () => S.teardown());
  const grafanaEntry = own(`${store} grafana container`, () => stopGrafana(G));
  const obs = newObserver();
  // Taken right after each Grafana sign-in returns, so never earlier than the real access-token issue time (CP4 wait).
  const issued = {};
  let proxy = null;
  let gProxy = null;
  const proxyEntry = own(`${store} hatid proxy`, () => (proxy ? proxy.close() : undefined));
  const gProxyEntry = own(`${store} grafana proxy`, () => (gProxy ? gProxy.close() : undefined));
  let admin = null;
  let bob = null;
  let carol = null;
  let stage = `${store}:start`;
  try {
    proxy = await startProxy({ cert: tls.leafCert, key: tls.leafKey, listenPort: proxyPort, upstreamPort: port, observe: obs.observe });
    mark(`${store} hatid https proxy`, 'loopback only');
    await S.assertAbsent();
    S.claimed = true;
    await S.compose('up', ['-d', '--no-build']);
    if (store === 'postgres') await S.waitHealthy('postgres');
    await S.waitHealthy('hatid');
    mark(`${store} hatid first start`);

    admin = await passkeyContext(browser);
    stage = `${store}:admin-setup`;
    await createAdmin(S, admin.page);
    await assertSecureSession(S, admin.context);
    const adminSignIn = await passkeySignIn(S, admin, ADMIN_SCOPE);
    const adminId = await whoami(S, adminSignIn.access);
    const tok = adminSignIn.access;
    mark(`${store} admin bootstrapped and signed in to hatid`);

    // The setup page creates the admin with no email. Grafana requires one, so the admin gets a synthetic
    // address through the admin API, marked verified. The returned user is checked, not assumed.
    stage = `${store}:admin-email`;
    const adminPatched = await ok(adminApi(S, tok, 'PATCH', `/api/v1/users/${adminId}`, { email: ADMIN_EMAIL, email_verified: true }), 'set admin email');
    if (!adminPatched.body || adminPatched.body.email_verified !== true) throw new Error('admin email is not verified after update');
    mark(`${store} admin email set through the admin API`, 'synthetic, verified');

    stage = `${store}:second-user`;
    const created = await adminApi(S, tok, 'POST', '/api/v1/users', { username: SECOND_USER, email: SECOND_EMAIL, display_name: 'RP Bob' });
    if (created.status !== 201 && created.status !== 200) throw new Error(`create user returned ${created.status}`);
    const bobId = created.body && created.body.user && created.body.user.id;
    const enrollUrl = created.body && created.body.enrollment_url;
    if (typeof bobId !== 'string' || typeof enrollUrl !== 'string' || !enrollUrl.startsWith(`${S.issuer}/enroll?token=`)) throw new Error('create user returned no id or enrollment link');
    bob = await passkeyContext(browser);
    await bob.page.goto(enrollUrl);
    await bob.page.getByRole('button', { name: /Register a passkey for/ }).click();
    await bob.page.waitForURL(u => u.origin === S.issuer && u.pathname === '/signin', { timeout: 30000 });
    mark(`${store} second user created and enrolled a passkey`, 'synthetic verified email');

    stage = `${store}:groups`;
    const gAdmin = (await ok(adminApi(S, tok, 'POST', '/api/v1/groups', { name: ADMIN_GROUP }), 'create admin group')).body.id;
    const gViewer = (await ok(adminApi(S, tok, 'POST', '/api/v1/groups', { name: VIEWER_GROUP }), 'create viewer group')).body.id;
    await ok(adminApi(S, tok, 'PUT', `/api/v1/groups/${gAdmin}/members/${adminId}`), 'add admin to group', [200, 201, 204]);
    await ok(adminApi(S, tok, 'PUT', `/api/v1/groups/${gViewer}/members/${bobId}`), 'add second user to group', [200, 201, 204]);
    mark(`${store} groups created and memberships set`, 'one admin group, one viewer group');

    stage = `${store}:rp-client`;
    const client = await ok(adminApi(S, tok, 'POST', '/api/v1/clients', {
      name: RP_NAME, client_type: 'confidential', redirect_uris: [`${G.url}/login/generic_oauth`], scopes: SCOPES,
      skip_consent: true, post_logout_redirect_uris: [`${G.url}/login`],
    }), 'register grafana client');
    // The response nests the client; the secret is returned once, at the top level, and is never printed.
    const clientId = client.body.client && client.body.client.id;
    const clientSecret = client.body.client_secret;
    if (typeof clientId !== 'string' || typeof clientSecret !== 'string') throw new Error('client response lacks id or secret');
    const grantTypes = Array.isArray(client.body.client.grant_types) ? client.body.client.grant_types : [];
    if (!grantTypes.includes('refresh_token')) throw new Error('grafana client lacks the refresh_token grant');
    mark(`${store} grafana client registered`, 'confidential, refresh_token grant asserted');

    stage = `${store}:grafana-start`;
    const signout = `${S.issuer}/end_session?client_id=${encodeURIComponent(clientId)}&post_logout_redirect_uri=${encodeURIComponent(`${G.url}/login`)}`;
    await writeGrafanaConfig(G, {
      gHttp, gTls, url: G.url, issuer: S.issuer, clientId, clientSecret, signout, caPem: tls.caPem,
      adminPassword: b64url(24),
    });
    await startGrafana(G, S.project);
    gProxy = await startProxy({ cert: tls.leafCert, key: tls.leafKey, listenPort: gTls, upstreamPort: gHttp });
    const version = await waitGrafana(G, tls.caPem);
    mark(`${store} grafana up`, `version ${version}, pinned digest, loopback https`);

    // CP2: the admin signs in to Grafana through the real callback, with PKCE and offline_access. The proxy
    // counters are reset here, so the script's own Hatid preflight sign-ins are not counted.
    stage = `${store}:cp2-admin-sign-in`;
    resetObserver(obs);
    await grafanaSignIn(S, G, admin, obs);
    issued.admin = Date.now();
    if (grantWithRefresh(obs, 'authorization_code', 200) < 1) throw new Error('authorization code response carried no refresh token (proxy presence check)');
    const me = await grafanaCall(admin.page, G.url, '/api/user');
    const orgs = await grafanaCall(admin.page, G.url, '/api/user/orgs');
    if (me.status !== 200 || me.json.login !== ADMIN_USER) throw new Error('admin did not sign in as the admin identity');
    mark(`${store} CP2 admin signed in to grafana through the callback`, 'Hatid passkey, PKCE, validated id token');

    // CP3: roles from Grafana's own API and UI, for both users.
    stage = `${store}:cp3-roles`;
    const adminRole = (orgs.json || []).find(o => o.orgId === me.json.orgId);
    if (!adminRole || adminRole.role !== 'Admin') throw new Error(`admin org role is not Admin (got ${adminRole ? adminRole.role : 'none'})`);
    if (me.json.isGrafanaAdmin !== false) throw new Error('admin is a grafana server admin');
    mark(`${store} CP3 admin org role via /api/user/orgs`, 'Admin, not server admin');

    stage = `${store}:cp3-second-user`;
    await grafanaSignIn(S, G, bob, obs);
    issued.bob = Date.now();
    const bobMe = await grafanaCall(bob.page, G.url, '/api/user');
    const bobOrgs = await grafanaCall(bob.page, G.url, '/api/user/orgs');
    if (bobMe.status !== 200 || bobMe.json.login !== SECOND_USER) throw new Error('second user did not sign in as its own identity');
    const bobRole = (bobOrgs.json || []).find(o => o.orgId === bobMe.json.orgId);
    if (!bobRole || bobRole.role !== 'Viewer') throw new Error(`second user org role is not Viewer (got ${bobRole ? bobRole.role : 'none'})`);
    if (bobMe.json.isGrafanaAdmin !== false) throw new Error('second user is a grafana server admin');
    mark(`${store} CP3 second user org role via /api/user/orgs`, 'Viewer, not Admin, not server admin');

    // Unmapped user: in no group, so the role expression yields None and Grafana uses its default (Viewer).
    // Strict mode (role_attribute_strict = true, login denied) is not configured or tested here; see the result.
    stage = `${store}:cp3-unmapped-user`;
    const carolCreated = await adminApi(S, tok, 'POST', '/api/v1/users', { username: UNMAPPED_USER, email: UNMAPPED_EMAIL, display_name: 'RP Carol' });
    if (carolCreated.status !== 201 && carolCreated.status !== 200) throw new Error(`create unmapped user returned ${carolCreated.status}`);
    const carolEnroll = carolCreated.body && carolCreated.body.enrollment_url;
    if (typeof carolEnroll !== 'string' || !carolEnroll.startsWith(`${S.issuer}/enroll?token=`)) throw new Error('unmapped user has no enrollment link');
    carol = await passkeyContext(browser);
    await carol.page.goto(carolEnroll);
    await carol.page.getByRole('button', { name: /Register a passkey for/ }).click();
    await carol.page.waitForURL(u => u.origin === S.issuer && u.pathname === '/signin', { timeout: 30000 });
    await grafanaSignIn(S, G, carol, obs);
    const carolMe = await grafanaCall(carol.page, G.url, '/api/user');
    const carolOrgs = await grafanaCall(carol.page, G.url, '/api/user/orgs');
    if (carolMe.status !== 200 || carolMe.json.login !== UNMAPPED_USER) throw new Error('unmapped user did not sign in as its own identity');
    issued.carol = Date.now();
    if (!carolCreated.body || !carolCreated.body.user || typeof carolCreated.body.user.id !== 'string') throw new Error('unmapped user create returned no id');
    const carolId = carolCreated.body.user.id;
    // Observed behaviour, asserted as observed: the expression's 'None' gives no org role (not the Viewer default),
    // so the unmapped user signs in but holds no role. Strict denial is not configured or tested.
    const carolRole = (carolOrgs.json || []).find(o => o.orgId === carolMe.json.orgId);
    if (!carolRole || carolRole.role !== 'None') throw new Error(`unmapped user org role is not None (got ${carolRole ? carolRole.role : 'none'})`);
    const carolPerms = await grafanaCall(carol.page, G.url, '/api/access-control/user/permissions');
    // Same rule as the other listings: only a real JSON object counts as a permission listing.
    if (!(carolPerms.status === 200 && !carolPerms.redirected && carolPerms.contentType.includes('application/json') && carolPerms.json !== null && typeof carolPerms.json === 'object' && !Array.isArray(carolPerms.json))) throw new Error(`unmapped user permission listing is not a JSON object (status ${carolPerms.status})`);
    if (Object.keys(carolPerms.json).includes('dashboards:create')) throw new Error('unmapped user holds dashboards:create');
    mark(`${store} CP3 unmapped user signs in with no role, no dashboards:create`, 'strict denial not tested');

    // Snapshot of the proxy counters: only Grafana's three real logins, before any Hatid preflight below.
    const grafanaTraffic = { ...obs.seen };

    // Hatid side: the groups claim behind the mapping. Each user's own passkey sign-in with max_age=0.
    stage = `${store}:cp3-groups-claim`;
    const bobSignIn = await passkeySignIn(S, bob, USER_SCOPE);
    const info = await get(`${S.issuer}/userinfo`, { headers: { authorization: `Bearer ${bobSignIn.access}` }, ca: tls.caPem });
    const adminInfo = await get(`${S.issuer}/userinfo`, { headers: { authorization: `Bearer ${tok}` }, ca: tls.caPem });
    const bobGroups = info.status === 200 ? JSON.parse(info.text).groups || [] : [];
    const adminGroups = adminInfo.status === 200 ? JSON.parse(adminInfo.text).groups || [] : [];
    if (!bobGroups.includes(VIEWER_GROUP) || bobGroups.includes(ADMIN_GROUP)) throw new Error('second user groups claim is not the viewer group only');
    if (!adminGroups.includes(ADMIN_GROUP)) throw new Error('admin groups claim lacks the admin group');
    mark(`${store} groups claim matches memberships`, 'admin: admin group; second user: viewer group only');

    // The direct passkey sign-in above left Bob's page on the loopback callback stub, so its relative requests would not
    // reach Grafana. The page goes back to the exact Grafana origin (Bob's Grafana session cookie is still live), and his
    // identity and role are read from Grafana again before any probe.
    await bob.page.goto(`${G.url}/`, { waitUntil: 'load' });
    const bobBack = await grafanaCall(bob.page, G.url, '/api/user');
    const bobBackOrgs = await grafanaCall(bob.page, G.url, '/api/user/orgs');
    if (bobBack.status !== 200 || bobBack.json.login !== SECOND_USER) throw new Error('second user is not signed in to grafana after returning to grafana');
    const bobBackRole = (bobBackOrgs.json || []).find(o => o.orgId === bobBack.json.orgId);
    if (!bobBackRole || bobBackRole.role !== 'Viewer') throw new Error(`second user org role is not Viewer after returning to grafana (got ${bobBackRole ? bobBackRole.role : 'none'})`);
    mark(`${store} second user back on the grafana origin`, 'identity and Viewer role read from grafana again');

    // Operations negative: an Editor-level action succeeds for the Admin and is refused for the Viewer.
    stage = `${store}:operations`;
    // Success needs a real JSON 200. A refusal needs a real JSON 403. A redirect or HTML page is neither.
    const jsonOk = r => r.status === 200 && !r.redirected && r.contentType.includes('application/json');
    const describe = r => `status=${r.status} redirected=${r.redirected} json=${r.contentType.includes('application/json')}`;
    const probe = `rp-probe-${rand()}`;
    const dash = (title) => ({ dashboard: { title, panels: [] }, overwrite: false });
    const adminMake = await grafanaCall(admin.page, G.url, '/api/dashboards/db', 'POST', dash(probe));
    const bobMake = await grafanaCall(bob.page, G.url, '/api/dashboards/db', 'POST', dash(`${probe}-viewer`));
    const adminOrgUsers = await grafanaCall(admin.page, G.url, '/api/org/users');
    const bobOrgUsers = await grafanaCall(bob.page, G.url, '/api/org/users');
    // Descriptors only (status, redirect, content type class). Bodies are never printed.
    mark(`${store} diagnostic responses`, `dashboard admin: ${describe(adminMake)}; dashboard viewer: ${describe(bobMake)}; org users admin: ${describe(adminOrgUsers)}; org users viewer: ${describe(bobOrgUsers)}`);
    if (!jsonOk(adminMake) || !adminMake.json.uid) throw new Error(`admin dashboard create not a JSON success (${describe(adminMake)})`);
    if (!jsonOk(adminOrgUsers) || !Array.isArray(adminOrgUsers.json)) throw new Error(`admin org users read not a JSON list (${describe(adminOrgUsers)})`);
    // The viewer is refused both operations with Grafana's own JSON 403, measured on Grafana 13.0.2 from the real origin.
    const refusedJson = r => r.status === 403 && !r.redirected && r.contentType.includes('application/json');
    if (!refusedJson(bobMake)) throw new Error(`viewer dashboard create not refused with a JSON 403 (${describe(bobMake)})`);
    if (!refusedJson(bobOrgUsers)) throw new Error(`viewer org user list not refused with a JSON 403 (${describe(bobOrgUsers)})`);
    // A permission listing counts only as a real JSON object: a redirect, an HTML page, null or an array is not a listing.
    const permsObject = r => jsonOk(r) && r.json !== null && typeof r.json === 'object' && !Array.isArray(r.json);
    const hasCreate = r => permsObject(r) && Object.keys(r.json).includes('dashboards:create');
    const adminPerms = await grafanaCall(admin.page, G.url, '/api/access-control/user/permissions');
    const bobPerms = await grafanaCall(bob.page, G.url, '/api/access-control/user/permissions');
    if (!permsObject(adminPerms)) throw new Error(`admin permission listing is not a JSON object (${describe(adminPerms)})`);
    if (!permsObject(bobPerms)) throw new Error(`viewer permission listing is not a JSON object (${describe(bobPerms)})`);
    if (!hasCreate(adminPerms)) throw new Error('admin lacks dashboards:create in its own permission listing');
    if (hasCreate(bobPerms)) throw new Error('viewer holds dashboards:create in its own permission listing');
    mark(`${store} operations: admin reads org users as JSON, viewer does not`, `permissions: admin dashboards:create=true viewer=false; admin dashboard ${describe(adminMake)}`);

    stage = `${store}:server-admin-negative`;
    const adminSrv = await grafanaCall(admin.page, G.url, '/api/admin/users');
    const bobSrv = await grafanaCall(bob.page, G.url, '/api/admin/users');
    // Measured on Grafana 13.0.2 from the real origin: the org Admin (not a server admin) and the Viewer both get a JSON 404
    // for the server-admin user list. A refusal must be 403 or 404 with JSON. Anything else, including a list, fails.
    const srvRefused = r => [403, 404].includes(r.status) && !r.redirected && r.contentType.includes('application/json');
    if (!srvRefused(adminSrv) || !srvRefused(bobSrv)) throw new Error(`server-admin user list not refused with a JSON 403/404 (admin ${describe(adminSrv)}; viewer ${describe(bobSrv)})`);
    mark(`${store} server-admin user list not returned as JSON to org admin or viewer`, `admin ${describe(adminSrv)}; viewer ${describe(bobSrv)}`);

    // The admin reads the org user list in the Grafana UI. Each assertion is scoped to the row of one user.
    stage = `${store}:ui-org-users`;
    await admin.page.goto(`${G.url}/org/users`);
    const bobRow = admin.page.locator('tr', { hasText: SECOND_USER });
    const adminRow = admin.page.locator('tr', { hasText: ADMIN_USER });
    await bobRow.first().waitFor({ timeout: 30000 });
    const bobRowText = await bobRow.first().innerText();
    const adminRowText = await adminRow.first().innerText();
    if (!/\bViewer\b/.test(bobRowText) || /\bAdmin\b/.test(bobRowText)) throw new Error('second user row does not show Viewer only');
    if (!/\bAdmin\b/.test(adminRowText)) throw new Error('admin row does not show Admin');
    mark(`${store} org users UI: row-scoped roles`, 'second user Viewer, admin Admin');

    // Evidence from the hatid side: what Grafana requested during its three real logins, by path and flags only.
    const s = grafanaTraffic;
    mark(`${store} hatid saw grafana requests`, `authorize=${s.authorize} pkce_s256=${s.pkceS256} offline_access=${s.offlineAccess} groups_scope=${s.groupsScope} jwks=${s.jwks} token=${s.token} userinfo=${s.userinfo}`);
    if (s.pkceS256 < 3 || s.offlineAccess < 3 || s.jwks < 1 || s.token < 3 || s.userinfo < 3) throw new Error('hatid did not see the expected grafana requests');

    if (ctx.cp5) {
      stage = `${store}:cp5`;
      const users = [
        { who: admin, login: ADMIN_USER, role: 'Admin', scope: ADMIN_SCOPE, hatidId: adminId, whoamiUser: true },
        { who: bob, login: SECOND_USER, role: 'Viewer', scope: USER_SCOPE, hatidId: bobId, whoamiUser: false },
      ];
      await cp5({ S, G, obs, tmp, users }, store);
    }
    if (ctx.cp4) {
      stage = `${store}:cp4`;
      await cp4({ S, G, obs, admin, bob, carol, adminId, bobId, carolId, issued,
        st: { adminRefresh: adminSignIn.refresh, expiresIn: adminSignIn.expiresIn } }, store);
    }
    if (ctx.logoutOnly) {
      stage = `${store}:logout-only`;
      const detail = await adminLogoutCheck({ S, G, obs, admin, adminId, st: { adminRefresh: adminSignIn.refresh, expiresIn: adminSignIn.expiresIn } });
      mark(`${store} LOGOUT-ONLY admin logout: hatid ends one session, old local cookie refused`, detail);
    }
    stage = `${store}:teardown`;
    await carol.context.close();
    await bob.context.close();
    await admin.context.close();
    await grafanaEntry.run();
    await gProxyEntry.run();
    await stackEntry.run();
    mark(`${store} project and grafana removed`);
    return { ok: true };
  } finally {
    if (admin) await admin.context.close().catch(() => {});
    if (bob) await bob.context.close().catch(() => {});
    if (carol) await carol.context.close().catch(() => {});
    await grafanaEntry.run().catch(() => {});
    await gProxyEntry.run().catch(() => {});
    await proxyEntry.run().catch(() => {});
    await stackEntry.run().catch(() => {});
  }
}

// A signal stops the children this run started, releases its own resources, prints one FAIL line and exits 130 (SIGINT)
// or 143 (SIGTERM). A repeated signal changes nothing: the release already running is not stopped. No PASS line is printed.
const EXIT_FOR_SIGNAL = { SIGINT: 130, SIGTERM: 143 };
let interrupted = null;
function onSignal(signal) {
  if (interrupted) return;
  interrupted = signal;
  console.log(`signal ${signal} received: stopping work and removing this run's resources`);
  killLive();
  releaseOwned().then(left => {
    console.log(`FAIL error=interrupted by ${signal}${left.length ? '; cleanup did not complete' : ''}`);
    process.exit(EXIT_FOR_SIGNAL[signal]);
  });
}

async function main() {
  const args = process.argv.slice(2);
  const opt = name => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : null;
  };
  if (CP5 && CP4) throw new Error('--cp5 cannot be combined with --cp4');
  const stores = (opt('--store') || 'sqlite,postgres').split(',');
  for (const s of stores) if (!STORES[s]) throw new Error('unknown store');
  const image = need('HATID_IMAGE');
  const chrome = need('HATID_SMOKE_CHROME');
  await fsp.access(chrome, fs.constants.X_OK).catch(() => {
    throw new Error('HATID_SMOKE_CHROME is not an executable file');
  });
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('NODE_TLS_REJECT_UNAUTHORIZED=0 is refused');

  // Installed before anything is created, so a signal at any later point reaches the release path.
  for (const signal of Object.keys(EXIT_FOR_SIGNAL)) process.on(signal, () => onSignal(signal));

  let failed = null;
  let left = [];
  try {
    const tmpBase = process.env.HATID_SMOKE_TMPDIR || os.tmpdir();
    // Only a missing parent is created, with mode 0700. An existing directory keeps its own mode.
    await fsp.mkdir(tmpBase, { recursive: true, mode: 0o700 });
    const tmp = await fsp.mkdtemp(path.join(tmpBase, 'hatid-rp-g-'));
    own('temporary directory', () => fsp.rm(tmp, { recursive: true, force: true }));
    await fsp.chmod(tmp, 0o700);
    const tls = await makeTls(tmp);
    const homeEnv = await isolatedBrowserHome(tmp, tls.caPem);
    const callbackPort = await freePort();
    const callbackServer = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); });
    await new Promise(r => callbackServer.listen(callbackPort, '127.0.0.1', r));
    own('callback server', () => new Promise((res, rej) => callbackServer.close(e => (e ? rej(e) : res()))));
    const browser = await chromium.launch({ executablePath: chrome, args: ['--no-sandbox'], env: homeEnv });
    own('browser', () => browser.close());
    for (const store of stores) {
      if (interrupted) break;
      await runStore(store, { image, tls, tmp, callbackPort, cp4: CP4, cp5: CP5, logoutOnly: LOGOUT_ONLY }, browser);
      mark(`${store} complete`);
    }
  } catch (err) {
    failed = err;
  } finally {
    left = await releaseOwned();
  }
  if (interrupted) return;
  if (left.length) console.log(`cleanup did not complete: ${left.join(', ')}`);
  if (failed) {
    console.log(`FAIL error=${String(failed.message).split("\n")[0].replace(/https?:\/\/\S+/g, '[URL redacted]')}`);
    process.exit(1);
  }
  if (left.length) {
    console.log('FAIL error=cleanup did not complete');
    process.exit(1);
  }
  if (LOGOUT_ONLY) {
    console.log(`LOGOUT-ONLY result=ok stores=${stores.join(',')} partial admin-logout check, not a CP4 result elapsed=${elapsed()}s`);
    return;
  }
  if (CP4_DIAG) {
    console.log(`DIAG-ONLY stores=${stores.join(',')} not a checkpoint result elapsed=${elapsed()}s`);
    return;
  }
  const scope = CP5 ? 'scope=cp2-cp3-cp5' : CP4 ? ' scope=cp2-cp4' : '';
  console.log(`PASS stores=${stores.join(',')} rp=grafana-oss-13.0.2 transport=https engine=podman-compose ${scope} elapsed=${elapsed()}s`.replace(/ {2,}/g, ' '));
}

main().catch(err => {
  console.log(`FAIL error=${String(err.message).split("\n")[0].replace(/https?:\/\/\S+/g, '[URL redacted]')}`);
  process.exit(1);
});
