#!/usr/bin/env node
'use strict';
// Issue 21, CP1: production-style HTTPS hatid for each store, with a local CA, the admin bootstrapped
// through the real setup page, and a second user created through the admin API and enrolled through the
// real enrollment page. Both users then sign in through the real /authorize flow with their own passkey in
// separate browser contexts. The second user is checked to be refused the admin API.
//
// Helpers are copied from deploy/compose/smoke/recovery-smoke.cjs so that the existing smoke is not
// changed. Output is stage markers and a final PASS or FAIL line. No link, token, code, password, cookie
// or response body is ever printed.
//
// Usage (from the repository root):
//   HATID_IMAGE=ghcr.io/openhatos/hatid@sha256:319b8a49a4ad6dc1a67079ea1a2cff607c075a1a3ca7adaac6ae1c4352fee93a \
//   HATID_SMOKE_CHROME=/usr/sbin/google-chrome NODE_PATH=/path/to/node_modules \
//   node deploy/compose/rp/hatid-rp-bringup.cjs [--engine podman-compose] [--store sqlite,postgres]

const { chromium } = require('playwright');
const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const COMPOSE_DIR = path.resolve(__dirname, '..');
const STORES = {
  sqlite: { file: 'docker-compose.yml', services: ['hatid'] },
  postgres: { file: 'docker-compose.postgres.yml', services: ['postgres', 'hatid'] },
};
const PROJECT_LABEL = 'com.docker.compose.project';
const CLIENT_ID = 'hatid-cli';
const ADMIN_SCOPE = 'openid profile groups offline_access hatid:admin';
const USER_SCOPE = 'openid profile groups offline_access';
const SESSION_COOKIE = '__Host-hatid_session';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HOP_HEADERS = new Set(['connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
const FORWARD_HEADERS = new Set(['forwarded', 'x-real-ip', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-forwarded-port', 'x-forwarded-prefix']);
const ADMIN_USER = 'rp-admin';
const SECOND_USER = 'rp-bob';
const SECOND_EMAIL = 'rp-bob@rp-smoke.example.invalid';

const t0 = Date.now();
const elapsed = () => ((Date.now() - t0) / 1000).toFixed(1);
const b64url = n => crypto.randomBytes(n).toString('base64url');
const rand = () => crypto.randomBytes(4).toString('hex');
const mark = (label, detail = '') => console.log(`[${elapsed()}s] ${label} ok${detail ? ' ' + detail : ''}`);
const lines = text => text.split('\n').map(s => s.trim()).filter(Boolean);
const sleep = ms => new Promise(r => setTimeout(r, ms));

// Spawns a child with a hard deadline. Output is captured and never printed.
function run(cmd, args, { env, timeoutMs = 600000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`${path.basename(cmd)} timed out`));
    }, timeoutMs);
    child.stdout.on('data', c => (out += c));
    child.stderr.on('data', c => (err += c));
    child.on('error', e => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout: out, stderr: err });
    });
  });
}

function need(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

// Environment for children: operator HATID_* and COMPOSE_* settings are removed.
function baseEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!/^(HATID_|COMPOSE_|DOCKER_COMPOSE)/.test(k)) env[k] = v;
  }
  return env;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

// HTTP or HTTPS request. HTTPS needs the run's CA; verification stays on and the server name is localhost.
function get(url, { method = 'GET', headers = {}, body = null, ca = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const secure = u.protocol === 'https:';
    if (secure && !ca) return reject(new Error('https request without the run CA'));
    const opts = { method, host: '127.0.0.1', port: u.port, path: u.pathname + u.search, headers: { host: u.host, ...headers } };
    if (secure) Object.assign(opts, { servername: 'localhost', ca, rejectUnauthorized: true });
    const req = (secure ? https : http).request(opts, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
      res.on('aborted', () => reject(new Error('response aborted')));
    });
    req.setTimeout(20000, () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// TLS reverse proxy on loopback in front of the app port. Forwarding headers are dropped and replaced from
// the socket peer. Nothing is logged.
function startProxy({ cert, key, listenPort, upstreamPort }) {
  const server = https.createServer({ cert, key }, (req, res) => {
    const headers = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (name === 'host' || HOP_HEADERS.has(name) || FORWARD_HEADERS.has(name)) continue;
      headers[name] = value;
    }
    headers.host = `localhost:${listenPort}`;
    const peer = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
    headers['x-forwarded-for'] = peer;
    headers['x-forwarded-proto'] = 'https';
    const up = http.request({ host: '127.0.0.1', port: upstreamPort, method: req.method, path: req.url, headers }, upRes => {
      const outHeaders = {};
      for (const [name, value] of Object.entries(upRes.headers)) {
        if (!HOP_HEADERS.has(name)) outHeaders[name] = value;
      }
      res.writeHead(upRes.statusCode, outHeaders);
      upRes.pipe(res);
    });
    up.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  });
  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(listenPort, '127.0.0.1', () =>
      resolve({
        close: () => new Promise((res, rej) => {
          server.close(err => (err ? rej(new Error('proxy did not close')) : res()));
          server.closeAllConnections();
        }),
      }));
  });
}

// Per-run CA and leaf certificate (SAN localhost). Keys are 0600 in a private directory.
async function makeTls(tmp) {
  const dir = path.join(tmp, 'tls');
  await fsp.mkdir(dir, { mode: 0o700 });
  const f = name => path.join(dir, name);
  const ossl = async args => {
    const r = await run('openssl', args, { env: baseEnv() });
    if (r.code !== 0) throw new Error(`openssl ${args[0]} failed`);
  };
  const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];
  await ossl(['req', '-x509', ...ec, '-keyout', f('ca.key'), '-out', f('ca.pem'), '-days', '2', '-subj', '/CN=hatid rp test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  await fsp.writeFile(f('leaf.ext'), 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n', { mode: 0o600 });
  await ossl(['req', '-new', ...ec, '-keyout', f('leaf.key'), '-out', f('leaf.csr'), '-subj', '/CN=localhost']);
  await ossl(['x509', '-req', '-in', f('leaf.csr'), '-CA', f('ca.pem'), '-CAkey', f('ca.key'), '-set_serial', `0x${rand()}`,
    '-days', '2', '-extfile', f('leaf.ext'), '-out', f('leaf.pem')]);
  for (const name of ['ca.key', 'leaf.key']) await fsp.chmod(f(name), 0o600);
  return {
    caPem: await fsp.readFile(f('ca.pem')),
    leafCert: await fsp.readFile(f('leaf.pem')),
    leafKey: await fsp.readFile(f('leaf.key')),
  };
}

// Isolated browser HOME whose NSS database trusts only this run's CA. The user's trust store is untouched.
async function isolatedBrowserHome(tmp, caPem) {
  const home = path.join(tmp, 'home');
  const nss = path.join(home, '.pki', 'nssdb');
  await fsp.mkdir(nss, { recursive: true, mode: 0o700 });
  const caPath = path.join(tmp, 'tls', 'ca.pem');
  const db = `sql:${nss}`;
  const env = baseEnv();
  if ((await run('certutil', ['-d', db, '-N', '--empty-password'], { env })).code !== 0) throw new Error('certutil -N failed');
  if ((await run('certutil', ['-d', db, '-A', '-t', 'C,,', '-n', 'hatid-rp-ca', '-i', caPath], { env })).code !== 0) throw new Error('certutil -A failed');
  return { ...env, HOME: home, XDG_CONFIG_HOME: path.join(home, '.config'), XDG_DATA_HOME: path.join(home, '.local', 'share') };
}

async function passkeyContext(browser) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const authId = (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })).authenticatorId;
  return { context, page, cdp, authId };
}

// Engine and compose helpers. The project name is random and this run's own.
class Stack {
  constructor({ store, engine, image, pgPasswordFile, tmp, transport, port, proxyPort, ca, callbackPort, env }) {
    Object.assign(this, { store, engine, image, pgPasswordFile, tmp, transport, port, proxyPort, ca, callbackPort, env });
    this.project = `hatid-rp-${store}-${rand()}`;
    this.composeFile = path.join(COMPOSE_DIR, STORES[store].file);
    this.issuer = transport === 'https' ? `https://localhost:${proxyPort}` : `http://localhost:${port}`;
    this.callback = `http://127.0.0.1:${callbackPort}/callback`;
    this.claimed = false;
  }

  async compose(sub, args = []) {
    const cmd = this.engine === 'podman-compose' ? 'podman-compose' : 'docker';
    const pre = this.engine === 'podman-compose' ? ['--no-ansi'] : ['compose', '--ansi', 'never'];
    const env = {
      ...this.env,
      HATID_IMAGE: this.image,
      HATID_PORT: String(this.port),
      HATID_ISSUER: this.issuer,
      HATID_LOG_LEVEL: 'info',
      HATID_TRUSTED_PROXIES: '',
      HATID_PG_PASSWORD_FILE: this.pgPasswordFile || '',
    };
    const res = await run(cmd, [...pre, '-f', this.composeFile, '-p', this.project, sub, ...args], { env });
    if (res.code !== 0) throw new Error(`compose ${sub} failed (exit ${res.code})`);
    return res;
  }

  // Engine calls by project label, for ownership checks and cleanup.
  async engineLines(args) {
    const r = await run(this.engine === 'podman-compose' ? 'podman' : 'docker', args, { env: this.env });
    if (r.code !== 0) throw new Error('engine query failed');
    return lines(r.stdout);
  }

  async projectResources() {
    const filter = `label=${PROJECT_LABEL}=${this.project}`;
    const containers = await this.engineLines(['ps', '-a', '--filter', filter, '--format', '{{.ID}} {{.Names}}']);
    const volumes = await this.engineLines(['volume', 'ls', '--filter', filter, '--format', '{{.Name}}']);
    const networks = await this.engineLines(['network', 'ls', '--filter', filter, '--format', '{{.Name}}']);
    return { containers: containers.map(r => r.split(' ')[0]), volumes, networks };
  }

  async assertAbsent() {
    const r = await this.projectResources();
    if (r.containers.length || r.volumes.length || r.networks.length) throw new Error('project name already in use');
  }

  async waitHealthy(service) {
    const deadline = Date.now() + 240000;
    while (Date.now() < deadline) {
      const ids = await this.engineLines(['ps', '-q', '--filter', `label=${PROJECT_LABEL}=${this.project}`, '--filter', `label=com.docker.compose.service=${service}`]);
      if (ids.length === 1) {
        const health = (await run(this.engine === 'podman-compose' ? 'podman' : 'docker', ['inspect', '--format', '{{.State.Health.Status}}', ids[0]], { env: this.env })).stdout.trim();
        if (health === 'healthy') return;
      }
      await sleep(2000);
    }
    throw new Error(`${service} did not become healthy`);
  }

  // Removes only resources carrying this run's exact project label, and checks that none remain.
  async teardown() {
    if (!this.claimed) return;
    await this.compose('down', ['-v']).catch(() => {});
    const r = await this.projectResources();
    if (r.containers.length || r.volumes.length || r.networks.length) throw new Error('cleanup left resources behind');
    this.claimed = false;
  }
}

function parseSetupLink(logs, issuer) {
  const esc = issuer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const matches = logs.match(new RegExp(esc + '/setup\\?token=[A-Za-z0-9_-]+', 'g')) || [];
  if (matches.length !== 1) throw new Error(`expected one setup link in logs, found ${matches.length}`);
  return matches[0];
}

async function hatidLogs(S) {
  const r = await run(S.engine === 'podman-compose' ? 'podman' : 'docker', ['logs', (await S.engineLines(['ps', '-a', '-q', '--filter', `label=${PROJECT_LABEL}=${S.project}`, '--filter', 'label=com.docker.compose.service=hatid']))[0]], { env: S.env });
  return r.stdout + r.stderr;
}

// Admin setup through the real setup page. The link is read from logs and never printed.
async function createAdmin(S, page) {
  await page.goto(parseSetupLink(await hatidLogs(S), S.issuer));
  await page.locator('input[name=username]').fill(ADMIN_USER);
  await page.getByRole('button', { name: 'Register a passkey and create the administrator' }).click();
  await page.waitForURL(u => u.origin === S.issuer && u.pathname === '/', { timeout: 30000 });
}

// HTTPS: the page is on the issuer and the session cookie carries the __Host- attributes. Flags only.
async function assertSecureSession(S, context) {
  const cookie = (await context.cookies(S.issuer)).find(c => c.name === SESSION_COOKIE);
  if (!cookie) throw new Error('no __Host- session cookie after setup');
  if (!cookie.secure || !cookie.httpOnly || cookie.path !== '/') throw new Error('session cookie lacks Secure, HttpOnly or Path=/');
}

function parseIdToken(token, jwks, issuer, nonce) {
  const [h, p, s] = token.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
  const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
  const jwk = jwks.keys.find(k => k.kid === header.kid);
  if (!jwk || header.alg !== 'ES256') throw new Error('id token key or algorithm not in /jwks');
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const ok = crypto.verify('sha256', Buffer.from(`${h}.${p}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'));
  if (!ok) throw new Error('id token signature invalid');
  if (payload.iss !== issuer) throw new Error('id token iss mismatch');
  if (payload.aud !== CLIENT_ID && !(Array.isArray(payload.aud) && payload.aud.includes(CLIENT_ID))) throw new Error('id token aud mismatch');
  if (payload.nonce !== nonce) throw new Error('id token nonce mismatch');
  return { sub: payload.sub, kid: header.kid };
}

// Authorization code + PKCE with max_age=0, a real loopback callback, token redeem, ID token checked
// against /jwks. The sign-in page must appear, or the flow is invalid.
async function passkeySignIn(S, who, scope) {
  const verifier = b64url(32);
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = b64url(16);
  const nonce = b64url(16);
  const params = new URLSearchParams({
    client_id: CLIENT_ID, redirect_uri: S.callback, response_type: 'code', scope, state, nonce,
    code_challenge: challenge, code_challenge_method: 'S256', max_age: '0',
  });
  await who.page.goto(`${S.issuer}/authorize?${params}`);
  if (new URL(who.page.url()).pathname !== '/signin') throw new Error('max_age=0 did not require a fresh sign-in');
  await who.page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  await who.page.waitForURL(u => u.href.startsWith(S.callback + '?'), { timeout: 30000 });
  const creds = await who.cdp.send('WebAuthn.getCredentials', { authenticatorId: who.authId });
  if (creds.credentials.length !== 1) throw new Error('virtual authenticator does not hold exactly one credential');
  const back = new URL(who.page.url());
  if (back.searchParams.get('state') !== state) throw new Error('state not returned unchanged');
  const code = back.searchParams.get('code');
  if (!code) throw new Error('no authorization code returned');
  const form = new URLSearchParams({ grant_type: 'authorization_code', client_id: CLIENT_ID, redirect_uri: S.callback, code, code_verifier: verifier });
  const tok = await get(`${S.issuer}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString(), ca: S.ca });
  if (tok.status !== 200) throw new Error(`token redeem returned ${tok.status}`);
  const body = JSON.parse(tok.text);
  const jwks = JSON.parse((await get(`${S.issuer}/jwks`, { ca: S.ca })).text);
  const id = parseIdToken(body.id_token, jwks, S.issuer, nonce);
  return { access: body.access_token, refresh: body.refresh_token, sub: id.sub };
}

async function whoami(S, access) {
  const r = await get(`${S.issuer}/api/v1/whoami`, { headers: { authorization: `Bearer ${access}` }, ca: S.ca });
  if (r.status !== 200) throw new Error(`whoami returned ${r.status}`);
  const body = JSON.parse(r.text);
  if (body.issuer !== S.issuer) throw new Error('whoami issuer mismatch');
  if (!UUID.test(body.user.id)) throw new Error('whoami user id is not a UUID');
  return body.user.id;
}

// Admin API call with a bearer token. Returns status and parsed body (never printed).
async function adminApi(S, access, method, pathname, json) {
  const headers = { authorization: `Bearer ${access}` };
  let body = null;
  if (json !== undefined) {
    headers['content-type'] = 'application/json';
    body = JSON.stringify(json);
  }
  const r = await get(`${S.issuer}${pathname}`, { method, headers, body, ca: S.ca });
  return { status: r.status, body: r.text ? JSON.parse(r.text) : null };
}

async function runStore(store, ctx, browser) {
  const tmp = ctx.tmp;
  const port = await freePort();
  let proxyPort = port;
  while (proxyPort === port) proxyPort = await freePort();
  const pgPasswordFile = path.join(tmp, `${store}-pgpw`);
  if (store === 'postgres') await fsp.writeFile(pgPasswordFile, `${b64url(32)}\n`, { mode: 0o600 });
  const S = new Stack({ store, engine: ctx.engine, image: ctx.image, pgPasswordFile, tmp, transport: 'https', port, proxyPort, ca: ctx.tls.caPem, callbackPort: ctx.callbackPort, env: baseEnv() });
  let proxy = null;
  let stage = `${store}:start`;
  try {
    proxy = await startProxy({ cert: ctx.tls.leafCert, key: ctx.tls.leafKey, listenPort: proxyPort, upstreamPort: port });
    mark(`${store} https proxy`, 'local CA, loopback only');
    await S.assertAbsent();
    S.claimed = true;
    await S.compose('up', ['-d', '--no-build']);
    if (store === 'postgres') await S.waitHealthy('postgres');
    await S.waitHealthy('hatid');
    mark(`${store} first start`);

    const admin = await passkeyContext(browser);
    stage = `${store}:admin-setup`;
    await createAdmin(S, admin.page);
    await assertSecureSession(S, admin.context);
    mark(`${store} admin bootstrapped through the setup page`, 'https page, __Host- session cookie flags');

    stage = `${store}:admin-sign-in`;
    const adminSignIn = await passkeySignIn(S, admin, ADMIN_SCOPE);
    const adminId = await whoami(S, adminSignIn.access);
    mark(`${store} admin passkey sign-in, id token checked against /jwks, whoami UUID`);

    // Second user, created through the admin API with a synthetic verified email, then enrolled through the
    // real enrollment page in a separate browser context with its own passkey.
    stage = `${store}:create-second-user`;
    const created = await adminApi(S, adminSignIn.access, 'POST', '/api/v1/users', { username: SECOND_USER, email: SECOND_EMAIL, display_name: 'RP Bob' });
    if (created.status !== 201 && created.status !== 200) throw new Error(`create user returned ${created.status}`);
    const enrollUrl = created.body && created.body.enrollment_url;
    if (typeof enrollUrl !== 'string' || !enrollUrl.startsWith(`${S.issuer}/enroll?token=`)) throw new Error('create user returned no enrollment link on the issuer');
    mark(`${store} second user created through the admin API`, 'synthetic verified email');

    stage = `${store}:enroll-second-user`;
    const bob = await passkeyContext(browser);
    await bob.page.goto(enrollUrl);
    await bob.page.getByRole('button', { name: /Register a passkey for/ }).click();
    // Enrollment finish redirects to /signin, which is not a session: the user signs in next.
    await bob.page.waitForURL(u => u.origin === S.issuer && u.pathname === '/signin', { timeout: 30000 });
    mark(`${store} second user enrolled a passkey through the enrollment page`);

    stage = `${store}:second-user-sign-in`;
    const bobSignIn = await passkeySignIn(S, bob, USER_SCOPE);
    // whoami is an administrator-only endpoint, so a non-admin identity is read from /userinfo instead.
    const info = await get(`${S.issuer}/userinfo`, { headers: { authorization: `Bearer ${bobSignIn.access}` }, ca: S.ca });
    if (info.status !== 200) throw new Error(`userinfo returned ${info.status}`);
    const infoSub = JSON.parse(info.text).sub;
    if (infoSub !== bobSignIn.sub) throw new Error('userinfo subject differs from the id token subject');
    const bobId = bobSignIn.sub;
    if (bobId === adminSignIn.sub) throw new Error('second user has the admin identity');
    mark(`${store} second user passkey sign-in, distinct identity`);

    stage = `${store}:negative-admin-check`;
    const refused = await adminApi(S, bobSignIn.access, 'GET', '/api/v1/users');
    if (refused.status !== 403) throw new Error(`second user admin API returned ${refused.status}, expected 403`);
    mark(`${store} second user refused the admin API`, 'status 403');

    await bob.context.close();
    await admin.context.close();
    stage = `${store}:teardown`;
    await S.teardown();
    mark(`${store} project removed`);
    return { ok: true };
  } finally {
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
  const engine = opt('--engine') || 'podman-compose';
  if (!['podman-compose', 'docker-compose'].includes(engine)) throw new Error('unknown engine');
  const stores = (opt('--store') || 'sqlite,postgres').split(',');
  for (const s of stores) if (!STORES[s]) throw new Error('unknown store');
  const image = need('HATID_IMAGE');
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('NODE_TLS_REJECT_UNAUTHORIZED=0 is refused');

  const tmpBase = process.env.HATID_SMOKE_TMPDIR || os.tmpdir();
  const tmp = await fsp.mkdtemp(path.join(tmpBase, 'hatid-rp-'));
  await fsp.chmod(tmp, 0o700);
  const tls = await makeTls(tmp);
  const homeEnv = await isolatedBrowserHome(tmp, tls.caPem);
  const callbackPort = await freePort();
  const callbackServer = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  });
  await new Promise(r => callbackServer.listen(callbackPort, '127.0.0.1', r));

  const browser = await chromium.launch({ executablePath: need('HATID_SMOKE_CHROME'), args: ['--no-sandbox'], env: homeEnv });
  let failed = null;
  try {
    for (const store of stores) {
      await runStore(store, { engine, image, tls, tmp, callbackPort }, browser);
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
    console.log(`FAIL error=${failed.message.replace(/https?:\/\/\S+/g, '[URL redacted]')}`);
    process.exit(1);
  }
  console.log(`PASS stores=${stores.join(',')} transport=https engine=${engine} elapsed=${elapsed()}s`);
}

main().catch(err => {
  console.log(`FAIL error=${String(err.message).replace(/https?:\/\/\S+/g, '[URL redacted]')}`);
  process.exit(1);
});
