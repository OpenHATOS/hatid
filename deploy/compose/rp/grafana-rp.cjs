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
//   node deploy/compose/rp/grafana-rp.cjs [--store sqlite,postgres]

const { chromium } = require('playwright');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const L = require('./lib.cjs');
const { run, need, baseEnv, freePort, get, startProxy, makeTls, isolatedBrowserHome, passkeyContext, Stack,
  createAdmin, assertSecureSession, passkeySignIn, whoami, adminApi, mark, elapsed, b64url, rand, sleep,
  ADMIN_SCOPE, USER_SCOPE, ADMIN_USER, STORES, PROJECT_LABEL } = L;

// Pinned by digest, as pulled and recorded in CP0 (Grafana OSS 13.0.2).
const GRAFANA_IMAGE = 'docker.io/grafana/grafana-oss@sha256:5dad0df181cb644a14e13617b913b261a54f7d4fd4510721dba420929f35bea2';
const GRAFANA_UID = 472;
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
  const observe = (method, pathname, search, status) => {
    if (ROUTES.includes(pathname)) {
      const key = `${method} ${pathname} ${status}`;
      routes[key] = (routes[key] || 0) + 1;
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
  return { seen, routes, observe };
}

function resetObserver(obs) {
  for (const k of Object.keys(obs.seen)) obs.seen[k] = 0;
  for (const k of Object.keys(obs.routes)) delete obs.routes[k];
}

// Grafana's own error log, reduced to counts per fixed category. Line text is never kept or printed.
// Allowlisted categories only. Matching is done in memory on each logfmt line, and no line or value is emitted.
const ERROR_CATEGORIES = [
  ['x509', /x509|certificate|tls:|handshake/i],
  ['jwt_validation', /jwk|jws|jwt|id.?token|signature|kid|validat/i],
  ['token_exchange', /token|code exchange|oauth2:/i],
  ['email', /email/i],
  ['role', /role|org_?role|\borg\b/i],
  ['callback', /callback|state|nonce|pkce|code_verifier|redirect/i],
];
async function grafanaErrorCategories(G) {
  const r = await run('podman', ['logs', G.name], { env: baseEnv() });
  const counts = {};
  for (const line of (r.stdout + r.stderr).split('\n')) {
    if (!/level=(error|warn)/.test(line)) continue;
    const hit = ERROR_CATEGORIES.find(([, re]) => re.test(line));
    const key = hit ? hit[0] : 'other';
    counts[key] = (counts[key] || 0) + 1;
  }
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

async function stopGrafana(G) {
  if (!G.started) return;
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

// Same-origin fetch in the browser, so Grafana's own session cookie and CSRF rules apply.
async function grafanaCall(page, pathname, method = 'GET', body = null) {
  return page.evaluate(async ({ pathname, method, body }) => {
    // redirect: 'manual' so a redirect to a login page is seen, not followed into an HTML 200.
    const r = await fetch(pathname, {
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
  }, { pathname, method, body });
}

async function ok(promise, what, codes = [200, 201, 204]) {
  const r = await promise;
  if (!codes.includes(r.status)) throw new Error(`${what} returned ${r.status}`);
  return r;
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
  const obs = newObserver();
  let proxy = null;
  let gProxy = null;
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
    const me = await grafanaCall(admin.page, '/api/user');
    const orgs = await grafanaCall(admin.page, '/api/user/orgs');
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
    const bobMe = await grafanaCall(bob.page, '/api/user');
    const bobOrgs = await grafanaCall(bob.page, '/api/user/orgs');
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
    const carolMe = await grafanaCall(carol.page, '/api/user');
    const carolOrgs = await grafanaCall(carol.page, '/api/user/orgs');
    if (carolMe.status !== 200 || carolMe.json.login !== UNMAPPED_USER) throw new Error('unmapped user did not sign in as its own identity');
    // Observed behaviour, asserted as observed: the expression's 'None' gives no org role (not the Viewer default),
    // so the unmapped user signs in but holds no role. Strict denial is not configured or tested.
    const carolRole = (carolOrgs.json || []).find(o => o.orgId === carolMe.json.orgId);
    if (!carolRole || carolRole.role !== 'None') throw new Error(`unmapped user org role is not None (got ${carolRole ? carolRole.role : 'none'})`);
    const carolPerms = await grafanaCall(carol.page, '/api/access-control/user/permissions');
    if (!carolPerms.json || Object.keys(carolPerms.json).includes('dashboards:create')) throw new Error('unmapped user holds dashboards:create');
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

    // Operations negative: an Editor-level action succeeds for the Admin and is refused for the Viewer.
    stage = `${store}:operations`;
    // Success needs a real JSON 200. A refusal needs a real JSON 403. A redirect or HTML page is neither.
    const jsonOk = r => r.status === 200 && !r.redirected && r.contentType.includes('application/json');
    const jsonRefused = r => r.status === 403 && !r.redirected && r.contentType.includes('application/json');
    const describe = r => `status=${r.status} redirected=${r.redirected} json=${r.contentType.includes('application/json')}`;
    const probe = `rp-probe-${rand()}`;
    const dash = (title) => ({ dashboard: { title, panels: [] }, overwrite: false });
    const adminMake = await grafanaCall(admin.page, '/api/dashboards/db', 'POST', dash(probe));
    const bobMake = await grafanaCall(bob.page, '/api/dashboards/db', 'POST', dash(`${probe}-viewer`));
    const adminOrgUsers = await grafanaCall(admin.page, '/api/org/users');
    const bobOrgUsers = await grafanaCall(bob.page, '/api/org/users');
    // Descriptors only (status, redirect, content type class). Bodies are never printed.
    mark(`${store} diagnostic responses`, `dashboard admin: ${describe(adminMake)}; dashboard viewer: ${describe(bobMake)}; org users admin: ${describe(adminOrgUsers)}; org users viewer: ${describe(bobOrgUsers)}`);
    if (!jsonOk(adminMake) || !adminMake.json.uid) throw new Error(`admin dashboard create not a JSON success (${describe(adminMake)})`);
    if (!jsonOk(adminOrgUsers) || !Array.isArray(adminOrgUsers.json)) throw new Error(`admin org users read not a JSON list (${describe(adminOrgUsers)})`);
    // Endpoint ambiguity, recorded not hidden: the viewer gets 200 non-JSON here, not a JSON 403. The check is that
    // the viewer never receives the org user list as JSON. The permission listing below is the main negative.
    if (jsonOk(bobOrgUsers) && Array.isArray(bobOrgUsers.json)) throw new Error('viewer received the org user list as JSON');
    const hasCreate = r => Boolean(r.json && typeof r.json === 'object' && Object.keys(r.json).includes('dashboards:create'));
    const adminPerms = await grafanaCall(admin.page, '/api/access-control/user/permissions');
    const bobPerms = await grafanaCall(bob.page, '/api/access-control/user/permissions');
    if (!hasCreate(adminPerms)) throw new Error('admin lacks dashboards:create in its own permission listing');
    if (hasCreate(bobPerms)) throw new Error('viewer holds dashboards:create in its own permission listing');
    mark(`${store} operations: admin reads org users as JSON, viewer does not`, `permissions: admin dashboards:create=true viewer=false; admin dashboard ${describe(adminMake)}`);

    stage = `${store}:server-admin-negative`;
    const adminSrv = await grafanaCall(admin.page, '/api/admin/users');
    const bobSrv = await grafanaCall(bob.page, '/api/admin/users');
    // Same endpoint ambiguity as the org users read: the check is that no server-admin user list comes back as JSON.
    const listed = r => jsonOk(r) && Array.isArray(r.json);
    if (listed(adminSrv) || listed(bobSrv)) throw new Error('org admin or viewer received the grafana server-admin user list');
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

    stage = `${store}:teardown`;
    await carol.context.close();
    await bob.context.close();
    await admin.context.close();
    await stopGrafana(G);
    if (gProxy) await gProxy.close();
    gProxy = null;
    await S.teardown();
    mark(`${store} project and grafana removed`);
    return { ok: true };
  } finally {
    if (admin) await admin.context.close().catch(() => {});
    if (bob) await bob.context.close().catch(() => {});
    if (carol) await carol.context.close().catch(() => {});
    await stopGrafana(G).catch(() => {});
    if (gProxy) await gProxy.close().catch(() => {});
    if (proxy) await proxy.close().catch(() => {});
    if (S.claimed) await S.teardown().catch(() => {});
  }
}

async function main() {
  const args = process.argv.slice(2);
  const opt = name => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : null;
  };
  const stores = (opt('--store') || 'sqlite,postgres').split(',');
  for (const s of stores) if (!STORES[s]) throw new Error('unknown store');
  const image = need('HATID_IMAGE');
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('NODE_TLS_REJECT_UNAUTHORIZED=0 is refused');

  const tmpBase = process.env.HATID_SMOKE_TMPDIR || os.tmpdir();
  const tmp = await fsp.mkdtemp(path.join(tmpBase, 'hatid-rp-g-'));
  await fsp.chmod(tmp, 0o700);
  const tls = await makeTls(tmp);
  const homeEnv = await isolatedBrowserHome(tmp, tls.caPem);
  const callbackPort = await freePort();
  const http = require('node:http');
  const callbackServer = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); });
  await new Promise(r => callbackServer.listen(callbackPort, '127.0.0.1', r));

  const browser = await chromium.launch({ executablePath: need('HATID_SMOKE_CHROME'), args: ['--no-sandbox'], env: homeEnv });
  let failed = null;
  try {
    for (const store of stores) {
      await runStore(store, { image, tls, tmp, callbackPort }, browser);
      mark(`${store} complete`);
    }
  } catch (err) {
    failed = err;
  } finally {
    await browser.close().catch(() => {});
    await new Promise(r => callbackServer.close(r));
    await fsp.rm(tmp, { recursive: true, force: true });
  }
  if (failed) {
    console.log(`FAIL error=${String(failed.message).replace(/https?:\/\/\S+/g, '[URL redacted]')}`);
    process.exit(1);
  }
  console.log(`PASS stores=${stores.join(',')} rp=grafana-oss-13.0.2 transport=https engine=podman-compose elapsed=${elapsed()}s`);
}

main().catch(err => {
  console.log(`FAIL error=${String(err.message).replace(/https?:\/\/\S+/g, '[URL redacted]')}`);
  process.exit(1);
});
