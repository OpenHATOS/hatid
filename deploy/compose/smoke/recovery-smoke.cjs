#!/usr/bin/env node
// Portable Compose recovery smoke for hatid (#20 CP4a, CP4b).
//
// For each store (sqlite, postgres) it runs the production image through the real Compose file in
// its own random project, with random ports and a private temp directory:
//   1. first administrator through the setup page and a Chromium virtual CTAP2 passkey;
//   2. passkey sign-in through /authorize with PKCE and max_age=0, real loopback callback, token
//      redeem, ID token checked against /jwks (ES256 signature, iss, aud, nonce), whoami UUID;
//   3. restart of the same project: identical /jwks bytes, fresh passkey sign-in, same user id;
//   4. quiesced backup: containers stopped, data volumes archived with tar (numeric owner, 0600);
//   5. restore into a NEW project with new volumes, same issuer and image, then fresh passkey
//      sign-in with the preexisting credential and identical /jwks.
// Then both projects are removed by their exact compose label, and the temp directory is deleted.
//
// Transport (--transport, default http):
//   http   the issuer is http://localhost:<published port>, as in the local quick start.
//   https  (CP4b) the issuer is https://localhost:<proxy port>. A Node TLS reverse proxy on a random
//          loopback port terminates TLS with a leaf certificate (SAN localhost) signed by an
//          ephemeral CA, and forwards to the app's loopback port. The CA is generated per run and
//          trusted only by the browser's isolated NSS database under a temporary HOME. Node clients
//          verify the chain with that CA. No certificate error is ignored, and nothing is disabled.
//          The proxy strips every incoming forwarding header and sets X-Forwarded-For from the
//          socket peer and X-Forwarded-Proto to https. It writes no request log.
//
// Output is stage markers and timings only. Setup links, tokens, codes, passwords, keys, cookie
// values and response bodies are never printed. Compose logs are kept in memory only.
//
// Usage (see README.md in this directory):
//   HATID_IMAGE=localhost/hatid:dev HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
//   NODE_PATH=<dir containing playwright@1.62.1> node recovery-smoke.cjs [--engine podman-compose]
//                                     [--store sqlite,postgres] [--transport http|https]

'use strict';

const { chromium } = require('playwright');
const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { runRestartPlan } = require('./restart-order.cjs');

const COMPOSE_DIR = path.resolve(__dirname, '..');
const RUNTIMES = { 'podman-compose': 'podman', 'docker-compose': 'docker' };
const STORES = {
  sqlite: { file: 'docker-compose.yml', volumes: ['hatid-data'], services: ['hatid'] },
  postgres: { file: 'docker-compose.postgres.yml', volumes: ['pgdata', 'hatid-data'], services: ['postgres', 'hatid'] },
};
const TRANSPORTS = ['http', 'https'];
const PROJECT_LABEL = 'com.docker.compose.project';
const SERVICE_LABEL = 'com.docker.compose.service';
const CLIENT_ID = 'hatid-cli';
const ADMIN_SCOPE = 'openid profile groups offline_access hatid:admin';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SESSION_COOKIE = '__Host-hatid_session';
const APP_PORT_KEY = '8080/tcp';
// Hop-by-hop headers, and forwarding headers that the proxy never passes on from a client.
const HOP_HEADERS = new Set(['connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
const FORWARD_HEADERS = new Set(['forwarded', 'x-real-ip', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-forwarded-port', 'x-forwarded-prefix']);

let stage = 'init';
const cleanupFailures = [];

// Signals (S1). SIGINT and SIGTERM do not end the process at once. onSignal() records the signal,
// stops the work children this run started, and closes the browser so pending page waits end.
// Work started after that is refused, but cleanup (teardown of claimed projects) always runs, and
// no signal stops a cleanup command. Every finally block runs, so the claimed projects and the temp
// directory are removed. The process then exits with 130 (SIGINT) or 143 (SIGTERM).
const EXIT_FOR_SIGNAL = { SIGINT: 130, SIGTERM: 143 };
let interruptedBy = null;
let cleanupDepth = 0;
const workChildren = new Set();
const interruptHooks = [];
const t0 = Date.now();
const elapsed = () => ((Date.now() - t0) / 1000).toFixed(1);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const b64url = n => crypto.randomBytes(n).toString('base64url');
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
const rand = () => crypto.randomBytes(4).toString('hex');

function mark(label, detail = '') {
  console.log(`[${elapsed()}s] ${label} ok${detail ? ' ' + detail : ''}`);
}

function redact(text) {
  return String(text)
    .replace(/https?:\/\/\S+/g, '[URL redacted]')
    .replace(/[A-Za-z0-9_\-+/=]{32,}/g, '[redacted]');
}

// Spawns a command with a hard deadline (default 5 minutes). stdin/stdout may be 'pipe', 'ignore',
// or an open file descriptor number. On timeout the child is killed and the call rejects. Output
// of the child is captured or discarded here, never printed.
//
// Each child is detached into its own process group, so a terminal's Ctrl-C does not reach it. A
// work child is stopped by onSignal(); a cleanup child is never tracked, so no signal stops it.
function run(cmd, args, { env, stdin = 'ignore', stdout = 'pipe', timeoutMs = 300000 } = {}) {
  if (interruptedBy && cleanupDepth === 0) return Promise.reject(new Error(`interrupted by ${interruptedBy}`));
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { env, stdio: [stdin, stdout, 'pipe'], detached: true });
    const tracked = cleanupDepth === 0;
    if (tracked) workChildren.add(child);
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`${path.basename(cmd)} timed out after ${timeoutMs / 1000}s`));
    }, timeoutMs);
    if (stdout === 'pipe') child.stdout.on('data', c => (out += c));
    child.stderr.on('data', c => (err += c));
    child.on('error', e => {
      clearTimeout(timer);
      workChildren.delete(child);
      reject(e);
    });
    child.on('close', code => {
      clearTimeout(timer);
      workChildren.delete(child);
      resolve({ code, stdout: out, stderr: err });
    });
  });
}

// SIGINT or SIGTERM. The first signal sets the state and stops the work children of this run. A
// repeated signal changes nothing: the cleanup already running is not stopped.
function onSignal(signal) {
  if (interruptedBy) return;
  interruptedBy = signal;
  console.error(`signal ${signal} received: stopping work and removing this run's resources`);
  for (const child of workChildren) {
    if (!child.pid) continue;
    try {
      process.kill(-child.pid, 'SIGTERM');
    } catch {
      child.kill('SIGTERM');
    }
  }
  for (const hook of interruptHooks) Promise.resolve().then(hook).catch(() => {});
}

// Runs cleanup work. Cleanup is allowed after a signal, and its children are not stopped by one.
async function inCleanup(fn) {
  cleanupDepth++;
  try {
    return await fn();
  } finally {
    cleanupDepth--;
  }
}

// Environment for child processes: the operator's HATID_* and COMPOSE_* settings are removed so
// nothing leaks into the smoke stacks.
function baseEnv() {
  const env = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (!/^(HATID_|COMPOSE_|DOCKER_COMPOSE)/.test(k)) env[k] = v;
  }
  return env;
}

function need(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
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

// Request to the issuer or to the app. An https URL needs the run's CA; the server name is
// localhost, which the leaf certificate covers, and certificate verification stays on.
function get(url, { method = 'GET', headers = {}, body = null, ca = null } = {}) {
  if (interruptedBy) return Promise.reject(new Error(`interrupted by ${interruptedBy}`));
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const secure = u.protocol === 'https:';
    if (secure && !ca) return reject(new Error('https request without the smoke CA'));
    const opts = { method, host: '127.0.0.1', port: u.port, path: u.pathname + u.search, headers: { host: u.host, ...headers } };
    // rejectUnauthorized is explicit, so an inherited NODE_TLS_REJECT_UNAUTHORIZED cannot turn it off.
    if (secure) Object.assign(opts, { servername: 'localhost', ca, rejectUnauthorized: true });
    const req = (secure ? https : http).request(opts, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
      // A response cut off mid-body never emits 'end'; reject so the run fails instead of hanging.
      res.on('error', reject);
      res.on('aborted', () => reject(new Error('response aborted')));
    });
    req.setTimeout(20000, () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// Engine (podman or docker) helpers.
function engine(S, args, opts) {
  return run(S.runtime, args, { env: S.env, ...opts });
}

async function engineOk(S, args, what) {
  const r = await engine(S, args);
  if (r.code !== 0) throw new Error(`${what} failed (exit ${r.code})`);
  return r.stdout.trim();
}

const lines = text => text.split('\n').map(s => s.trim()).filter(Boolean);

// Compose command. Each invocation is scoped by an explicit -p project name and -f file.
async function compose(S, sub, args = [], { label = sub, port = S.port } = {}) {
  const pre = S.runtime === 'podman' && S.engineName === 'podman-compose'
    ? ['podman-compose', '--no-ansi']
    : ['docker', 'compose', '--ansi', 'never'];
  const argv = pre.slice(1);
  const cmd = pre[0];
  const env = stackEnv(S, port);
  const res = await run(cmd, [...argv, '-f', S.composeFile, '-p', S.project, sub, ...args], { env, timeoutMs: 600000 });
  if (res.code !== 0) throw new Error(`compose ${label} failed (exit ${res.code})`);
  S.logs.push(res.stdout + res.stderr);
  return res;
}

function stackEnv(S, port) {
  return {
    ...S.env,
    HATID_IMAGE: S.image,
    HATID_PORT: String(port),
    HATID_ISSUER: S.issuer,
    HATID_LOG_LEVEL: 'info',
    HATID_TRUSTED_PROXIES: '',
    HATID_PG_PASSWORD_FILE: S.pgPasswordFile || '',
  };
}

// Containers, volumes and networks carrying this exact compose project label.
async function projectResources(S, project) {
  const filter = `label=${PROJECT_LABEL}=${project}`;
  const containers = lines(await engineOk(S, ['ps', '-a', '--filter', filter, '--format', '{{.ID}} {{.Names}}'], 'ps'));
  const volumes = lines(await engineOk(S, ['volume', 'ls', '--filter', filter, '--format', '{{.Name}}'], 'volume ls'));
  const networks = lines(await engineOk(S, ['network', 'ls', '--filter', filter, '--format', '{{.Name}}'], 'network ls'));
  for (const row of containers) {
    if (!row.split(' ')[1].includes(project)) throw new Error('ownership check failed for a container');
  }
  for (const name of [...volumes, ...networks]) {
    if (!name.includes(project)) throw new Error('ownership check failed for a volume or network');
  }
  return { containers: containers.map(r => r.split(' ')[0]), volumes, networks };
}

async function containerId(S, service, project = S.project) {
  const ids = lines(
    await engineOk(S, ['ps', '-a', '-q', '--filter', `label=${PROJECT_LABEL}=${project}`, '--filter', `label=${SERVICE_LABEL}=${service}`], 'ps'),
  );
  if (ids.length !== 1) throw new Error(`expected one ${service} container, found ${ids.length}`);
  return ids[0];
}

// Bounded wait: 150 seconds for the health status to become healthy.
async function waitHealthy(S, service, project = S.project) {
  const id = await containerId(S, service, project);
  const deadline = Date.now() + 150000;
  for (;;) {
    const [state, health] = (await engineOk(S, ['inspect', '--format', '{{.State.Status}} {{.State.Health.Status}}', id], 'inspect')).split(' ');
    if (state !== 'running') throw new Error(`${service} is ${state}, not running`);
    if (health === 'healthy') return;
    if (health === 'unhealthy') throw new Error(`${service} is unhealthy`);
    if (Date.now() > deadline) throw new Error(`${service} not healthy within 150s`);
    await sleep(2000);
  }
}

// Verifies that every service container of a project is stopped before its volumes are read.
async function assertStopped(S, services, project = S.project) {
  for (const service of services) {
    const id = await containerId(S, service, project);
    const state = (await engineOk(S, ['inspect', '--format', '{{.State.Status}}', id], 'inspect')).trim();
    if (state === 'running' || state === 'paused' || state === 'restarting') {
      throw new Error(`${service} is still ${state} before backup`);
    }
  }
}

// Container StartedAt, read by the exact container id of one service of this project.
async function serviceStartedAt(S, service) {
  const id = await containerId(S, service);
  return (await engineOk(S, ['inspect', '--format', '{{.State.StartedAt}}', id], 'inspect')).trim();
}

// Operations for restart-order.cjs. Stop, start and restart use the engine directly, with the exact
// container id of one service of this project, so the order is the order of the calls. Compose
// decides nothing here. SQLite keeps `compose restart`, which has one service to restart.
function restartOps(S) {
  const byId = async (op, service) => engineOk(S, [op, await containerId(S, service)], op);
  return {
    stop: service => byId('stop', service),
    start: service => byId('start', service),
    restart: service => byId('restart', service),
    composeRestart: async service => {
      await compose(S, 'restart', [service], { label: 'restart' });
    },
    assertStopped: services => assertStopped(S, services),
    waitHealthy: service => waitHealthy(S, service),
    startedAt: service => serviceStartedAt(S, service),
  };
}

// Setup links are counted and read from the in-memory logs only; never printed.
async function hatidLogs(S, service = 'hatid') {
  const id = await containerId(S, service);
  const r = await engine(S, ['logs', id]);
  // Error text from a failed `logs` call is never scanned as container output.
  if (r.code !== 0) throw new Error(`reading ${service} logs failed (exit ${r.code})`);
  return r.stdout + r.stderr;
}

function setupLinkCount(text, issuer) {
  return (text.match(new RegExp(issuer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '/setup\\?token=[A-Za-z0-9_-]+', 'g')) || []).length;
}

function parseIdToken(token, jwks, issuer, nonce) {
  const [h, p, s] = token.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString());
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
  if (header.alg !== 'ES256') throw new Error('id token alg is not ES256');
  const jwk = jwks.keys.find(k => k.kid === header.kid);
  if (!jwk) throw new Error('id token kid is not in /jwks');
  const key = crypto.createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: 'jwk' });
  const valid = crypto.verify('sha256', Buffer.from(`${h}.${p}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'));
  if (!valid) throw new Error('id token signature does not verify against /jwks');
  if (claims.iss !== issuer) throw new Error('id token iss is not the configured issuer');
  if (![].concat(claims.aud).includes(CLIENT_ID)) throw new Error('id token aud is not hatid-cli');
  if (claims.nonce !== nonce) throw new Error('id token nonce mismatch');
  if (!(claims.exp > Date.now() / 1000)) throw new Error('id token expired');
  return { sub: claims.sub, kid: header.kid };
}

// One browser context with a resident-key CTAP2 virtual authenticator. Kept across restart and
// restore so the preexisting credential is used for the later sign-ins.
async function passkeyContext(browser) {
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const authId = (await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })).authenticatorId;
  return { context, page, cdp, authId };
}

// Admin setup through the real setup page. The link comes from the logs and is never printed.
async function createAdmin(S, page, username) {
  const logs = await hatidLogs(S);
  const matches = logs.match(new RegExp(S.issuer.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '/setup\\?token=[A-Za-z0-9_-]+', 'g')) || [];
  if (matches.length !== 1) throw new Error(`expected one setup link in logs, found ${matches.length}`);
  await page.goto(matches[0]);
  await page.locator('input[name=username]').fill(username);
  await page.getByRole('button', { name: 'Register a passkey and create the administrator' }).click();
  await page.waitForURL(u => u.origin === S.issuer && u.pathname === '/', { timeout: 30000 });
}

// HTTPS only: the page is on the https issuer and the session cookie has the __Host- attributes.
// Only the flags are checked; the cookie value is never read into the output.
async function assertSecureSession(S, context) {
  if (!S.issuer.startsWith('https://')) throw new Error('https check run without an https issuer');
  const cookie = (await context.cookies(S.issuer)).find(c => c.name === SESSION_COOKIE);
  if (!cookie) throw new Error('no __Host- session cookie after setup');
  if (!cookie.secure || !cookie.httpOnly || cookie.path !== '/') throw new Error('session cookie lacks Secure, HttpOnly or Path=/');
}

// Authorization code + PKCE with max_age=0, real loopback callback, token redeem, ID token check.
async function passkeySignIn(S, who, scope = ADMIN_SCOPE) {
  const page = who.page;
  const verifier = b64url(32);
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = b64url(16);
  const nonce = b64url(16);
  const params = new URLSearchParams({
    client_id: CLIENT_ID, redirect_uri: S.callback, response_type: 'code', scope, state, nonce,
    code_challenge: challenge, code_challenge_method: 'S256', max_age: '0',
  });
  await page.goto(`${S.issuer}/authorize?${params}`);
  // max_age=0 must force a fresh passkey: the sign-in page has to appear, or the test is invalid.
  if (new URL(page.url()).pathname !== '/signin') throw new Error('max_age=0 did not require a fresh sign-in');
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  await page.waitForURL(u => u.href.startsWith(S.callback + '?'), { timeout: 30000 });
  const creds = await who.cdp.send('WebAuthn.getCredentials', { authenticatorId: who.authId });
  if (creds.credentials.length !== 1) throw new Error('virtual authenticator does not hold exactly one credential');
  const back = new URL(page.url());
  if (back.searchParams.get('state') !== state) throw new Error('state not returned unchanged');
  const code = back.searchParams.get('code');
  if (!code) throw new Error('no authorization code returned');
  const form = new URLSearchParams({ grant_type: 'authorization_code', client_id: CLIENT_ID, redirect_uri: S.callback, code, code_verifier: verifier });
  const tok = await get(`${S.issuer}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString(), ca: S.ca });
  if (tok.status !== 200) throw new Error(`token redeem returned ${tok.status}`);
  const body = JSON.parse(tok.text);
  const jwks = JSON.parse((await get(`${S.issuer}/jwks`, { ca: S.ca })).text);
  const id = parseIdToken(body.id_token, jwks, S.issuer, nonce);
  return { access: body.access_token, sub: id.sub, kid: id.kid };
}

async function whoami(S, access) {
  const r = await get(`${S.issuer}/api/v1/whoami`, { headers: { authorization: `Bearer ${access}` }, ca: S.ca });
  if (r.status !== 200) throw new Error(`whoami returned ${r.status}`);
  const body = JSON.parse(r.text);
  if (body.issuer !== S.issuer) throw new Error('whoami issuer mismatch');
  if (!UUID.test(body.user.id)) throw new Error('whoami user id is not a UUID');
  return body.user.id;
}

// Readiness is checked on the app's loopback port, and in HTTPS mode also through the proxy.
async function readiness(S, label) {
  const ready = await get(`http://127.0.0.1:${S.port}/readyz`);
  if (ready.status !== 200) throw new Error(`/readyz returned ${ready.status}`);
  const live = await get(`http://127.0.0.1:${S.port}/healthz`);
  if (live.status !== 200) throw new Error(`/healthz returned ${live.status}`);
  if (S.ca) {
    const viaProxy = await get(`${S.issuer}/readyz`, { ca: S.ca });
    if (viaProxy.status !== 200) throw new Error(`/readyz through the https proxy returned ${viaProxy.status}`);
  }
  mark(label, `readyz=200 healthz=200 transport=${S.transport}`);
}

async function jwksText(S) {
  const r = await get(`${S.issuer}/jwks`, { ca: S.ca });
  if (r.status !== 200) throw new Error(`/jwks returned ${r.status}`);
  return r.text;
}

// Container facts that the smoke checks. Docker reports the requested drop list, which must name
// ALL. Podman may report an expanded list, so its effective and bounding sets are the evidence and
// must both be empty. No-new-privileges and the published ports come from the portable inspect
// fields HostConfig.SecurityOpt and NetworkSettings.Ports.
async function securityFacts(S, service) {
  const id = await containerId(S, service);
  const info = JSON.parse(await engineOk(S, ['inspect', id, '--format', '{{json .}}'], 'inspect'));
  const hc = info.HostConfig;
  let capsNone = false;
  if (S.runtime === 'podman') {
    const top = lines(await engineOk(S, ['top', id, 'capeff', 'capbnd'], 'top'));
    capsNone = /^none\s+none$/.test(top[1] || '');
  }
  const dropped = hc.CapDrop || [];
  const dropOk = S.runtime === 'podman' ? capsNone : dropped.includes('ALL');
  const capsOk = dropOk && (hc.CapAdd || []).length === 0 && hc.Privileged === false;
  const secOpts = hc.SecurityOpt || [];
  const noNewPrivileges = secOpts.some(o => o === 'no-new-privileges' || o === 'no-new-privileges:true');
  const ports = info.NetworkSettings.Ports || {};
  const published = [];
  for (const [key, bindings] of Object.entries(ports)) {
    for (const b of bindings || []) published.push({ key, ip: b.HostIp, port: String(b.HostPort) });
  }
  const socketReadOnly = (info.Mounts || []).some(m => m.Destination === '/var/run/postgresql' && m.RW === false);
  // The bounded /tmp: an engine lists the tmpfs options as given, plus its own defaults. All three
  // restrictions must be present, and the size limit too, so a plain tmpfs cannot pass.
  const tmpOpts = String((hc.Tmpfs || {})['/tmp'] || '').split(',');
  const tmpfsOk = ['rw', 'noexec', 'nosuid', 'nodev'].every(o => tmpOpts.includes(o))
    && tmpOpts.some(o => o === 'size=64m' || o === 'size=67108864');
  return {
    service,
    user: info.Config.User,
    readonly: hc.ReadonlyRootfs === true,
    capsOk,
    noNewPrivileges,
    tmpfsOk,
    networkMode: hc.NetworkMode,
    published,
    socketReadOnly,
  };
}

// Exact match: the same single binding, nothing more.
function sameBindings(actual, expected) {
  if (actual.length !== expected.length) return false;
  return expected.every(e => actual.some(a => a.key === e.key && a.ip === e.ip && a.port === e.port));
}

async function listVolumes(S, project, names) {
  const all = lines(await engineOk(S, ['volume', 'ls', '--filter', `label=${PROJECT_LABEL}=${project}`, '--format', '{{.Name}}'], 'volume ls'));
  return names.map(name => {
    const hit = all.find(v => v === `${project}_${name}`);
    if (!hit) throw new Error(`volume ${name} not found in project`);
    return hit;
  });
}

// Helper containers get an exact name and the project label, so the project's cleanup finds them
// even after a timeout or a kill.
function helperArgs(S, tag) {
  return ['--name', `${S.project}-${tag}-${crypto.randomBytes(3).toString('hex')}`, '--label', `${PROJECT_LABEL}=${S.project}`];
}

async function archive(S, volume, file) {
  const fh = await fsp.open(file, 'w', 0o600);
  try {
    const r = await run(S.runtime, ['run', '--rm', ...helperArgs(S, 'archive'), '--pull=never', '--network', 'none', '--user', '0:0', '-v', `${volume}:/data:ro`,
      '--entrypoint', 'tar', S.pgImage, '-C', '/data', '--numeric-owner', '-cpf', '-', '.'], { env: S.env, stdout: fh.fd });
    if (r.code !== 0) throw new Error(`archive of ${volume} failed (exit ${r.code})`);
  } finally {
    await fh.close();
  }
}

async function restore(S, volume, file) {
  const fh = await fsp.open(file, 'r');
  try {
    const r = await run(S.runtime, ['run', '--rm', '-i', ...helperArgs(S, 'restore'), '--pull=never', '--network', 'none', '--user', '0:0', '-v', `${volume}:/data`,
      '--entrypoint', 'tar', S.pgImage, '-C', '/data', '--numeric-owner', '-xpf', '-'], { env: S.env, stdin: fh.fd });
    if (r.code !== 0) throw new Error(`restore of ${volume} failed (exit ${r.code})`);
  } finally {
    await fh.close();
  }
}

async function ownerOf(S, volume) {
  return engineOk(S, ['run', '--rm', ...helperArgs(S, 'stat'), '--pull=never', '--network', 'none', '--user', '0:0', '-v', `${volume}:/data:ro`,
    '--entrypoint', 'stat', S.pgImage, '-c', '%u:%g %a', '/data'], 'stat');
}

// Startup failure categories. Each pattern matches the server's own fixed error wording (or the
// OS error text it carries). The container log is read in memory, matched, and never printed:
// only the category names leave this function.
const FAILURE_CATEGORIES = [
  ['loader', /error while loading shared librar|cannot open shared object|exec format error|OCI runtime|exec .*no such file/i],
  ['key', /master key|sealed data cannot be opened|signing key is unusable|no active signing key/i],
  ['read-only', /read-only file system|os error 30\b/i],
  ['permission', /permission denied|operation not permitted|os error 13\b/i],
  ['ownership', /not owned by the current user|parent directory is not trusted|is not a directory|replaced while its mode/i],
  ['database', /database error|migration failed|insecure database connection|unable to open database|sqlx/i],
  ['config', /cannot read config file|cannot parse config|insecure issuer|invalid issuer|invalid listen address|no data directory|must be an absolute path|rate limit|log format must be/i],
];

function classifyFailure(logText) {
  const hits = FAILURE_CATEGORIES.filter(([, pattern]) => pattern.test(logText)).map(([name]) => name);
  return hits.length ? hits.join(',') : 'unknown';
}

// Symbolic mode such as "rwxr-x---" as octal ("750"). Set-ID and sticky bits are not in this form.
function symbolicToOctal(symbolic) {
  let bits = 0;
  for (let i = 0; i < 9; i++) bits = bits * 2 + (symbolic[i] === '-' ? 0 : 1);
  return bits.toString(8).padStart(3, '0');
}

// Numeric owner, group and mode of the image's /var/lib/hatid, from the filesystem export of a
// created container that is never started, then removed. `cp` is not used: its archive root does
// not carry the directory's own mode. Only the one entry is read from the export.
async function imageDataDirMeta(S) {
  const id = (await engineOk(S, ['create', ...helperArgs(S, 'imgdir'), '--pull=never', S.image], 'create image')).trim();
  const exportFile = path.join(S.tmp, `imgdir-${rand()}.tar`);
  try {
    const fh = await fsp.open(exportFile, 'w', 0o600);
    try {
      const r = await engine(S, ['export', id], { stdout: fh.fd });
      if (r.code !== 0) throw new Error('image filesystem cannot be exported');
    } finally {
      await fh.close();
    }
    const listing = await run('tar', ['-tvf', exportFile, '--numeric-owner']);
    const entry = lines(listing.stdout).find(l => /\svar\/lib\/hatid\/$/.test(l));
    const m = entry && entry.match(/^d([rwx-]{9})\s+(\d+)\/(\d+)\s/);
    if (!m) throw new Error('image data directory entry not found');
    return `${m[2]}:${m[3]} ${symbolicToOctal(m[1])}`;
  } finally {
    await engine(S, ['rm', '-f', id]);
    await fsp.rm(exportFile, { force: true });
  }
}

// After a failed start: fixed fields only. Container state, failure categories from the in-memory
// log, the numeric owner and mode of the project's data volume, and the image's data directory.
// No log text, setup link, token, code, password or environment value is printed.
async function reportStartupFailure(S, service = 'hatid') {
  const f = { state: 'unavailable', categories: 'unavailable', volume: 'unavailable', image: 'unavailable' };
  try {
    const id = await containerId(S, service);
    f.state = (await engineOk(S, ['inspect', '--format', 'status={{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}}', id], 'inspect')).trim();
  } catch {}
  try {
    f.categories = classifyFailure(await hatidLogs(S, service));
  } catch {}
  try {
    const [dataVolume] = await listVolumes(S, S.project, ['hatid-data']);
    f.volume = await ownerOf(S, dataVolume);
  } catch {}
  try {
    f.image = await imageDataDirMeta(S);
  } catch {}
  console.log(`DIAG stage=${stage} service=${service} ${f.state} categories=${f.categories} volume_uid_gid_mode="${f.volume}" image_dir_uid_gid_mode="${f.image}"`);
}

// A project name must be ours: fixed prefix, engine-safe characters, random suffix. Nothing
// with that label may exist before this run creates it.
async function assertAbsent(S, project) {
  if (!/^hatid-smoke-(sqlite|postgres)-[0-9a-f]{8}$/.test(project)) throw new Error('project name is not a smoke project');
  const r = await projectResources(S, project);
  if (r.containers.length || r.volumes.length || r.networks.length) {
    throw new Error(`project ${project} already has resources; refusing to use it`);
  }
}

async function teardown(S, project) {
  const before = await projectResources(S, project);
  if (before.containers.length || before.volumes.length || before.networks.length) {
    await compose({ ...S, project }, 'down', ['--volumes', '--remove-orphans'], { label: 'down' }).catch(() => {});
  }
  const after = await projectResources(S, project);
  for (const id of after.containers) await engine(S, ['rm', '-f', id]);
  for (const name of after.volumes) await engine(S, ['volume', 'rm', '-f', name]);
  for (const name of after.networks) await engine(S, ['network', 'rm', name]);
  const left = await projectResources(S, project);
  if (left.containers.length || left.volumes.length || left.networks.length) {
    throw new Error(`cleanup left resources behind for project ${project}`);
  }
  mark(`cleanup ${project}`, 'no owned resources left');
}

// ---- HTTPS (CP4b) -----------------------------------------------------------------------------

// Ephemeral CA and a leaf certificate with SAN localhost, generated per run in a private directory.
// Keys are created with mode 0600. Nothing here is a system or user trust store.
async function makeTls(tmp, env) {
  const dir = path.join(tmp, 'tls');
  await fsp.mkdir(dir, { mode: 0o700 });
  const f = name => path.join(dir, name);
  const ossl = async args => {
    const r = await run('openssl', args, { env });
    if (r.code !== 0) throw new Error(`openssl ${args[0]} failed (exit ${r.code})`);
  };
  const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];
  await ossl(['req', '-x509', ...ec, '-keyout', f('ca.key'), '-out', f('ca.pem'), '-days', '2', '-subj', '/CN=hatid smoke test CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
  await fsp.writeFile(f('leaf.ext'), 'subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n', { mode: 0o600 });
  await ossl(['req', '-new', ...ec, '-keyout', f('leaf.key'), '-out', f('leaf.csr'), '-subj', '/CN=localhost']);
  await ossl(['x509', '-req', '-in', f('leaf.csr'), '-CA', f('ca.pem'), '-CAkey', f('ca.key'), '-set_serial', `0x${rand()}`,
    '-days', '2', '-extfile', f('leaf.ext'), '-out', f('leaf.pem')]);
  for (const name of ['ca.key', 'leaf.key']) await fsp.chmod(f(name), 0o600);
  return {
    caPem: await fsp.readFile(f('ca.pem')),
    caPath: f('ca.pem'),
    leafCert: await fsp.readFile(f('leaf.pem')),
    leafKey: await fsp.readFile(f('leaf.key')),
  };
}

// Isolated browser HOME with an NSS database that trusts only this run's CA for TLS servers.
// Chromium on Linux reads $HOME/.pki/nssdb, so the real user's trust store is never touched.
async function isolatedBrowserHome(tmp, env, caPath) {
  const home = path.join(tmp, 'home');
  const nss = path.join(home, '.pki', 'nssdb');
  await fsp.mkdir(nss, { recursive: true, mode: 0o700 });
  const db = `sql:${nss}`;
  const create = await run('certutil', ['-d', db, '-N', '--empty-password'], { env });
  if (create.code !== 0) throw new Error(`certutil -N failed (exit ${create.code})`);
  const add = await run('certutil', ['-d', db, '-A', '-t', 'C,,', '-n', 'hatid-smoke-ca', '-i', caPath], { env });
  if (add.code !== 0) throw new Error(`certutil -A failed (exit ${add.code})`);
  return {
    ...env,
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, '.config'),
    XDG_DATA_HOME: path.join(home, '.local', 'share'),
  };
}

function peerAddress(socket) {
  const a = socket.remoteAddress || '';
  return a.startsWith('::ffff:') ? a.slice(7) : a;
}

// TLS reverse proxy on a loopback port, in front of the app's loopback port. Incoming forwarding
// headers are dropped and replaced from the socket peer. Nothing is logged.
function startProxy({ cert, key, listenPort, upstreamPort }) {
  const server = https.createServer({ cert, key }, (req, res) => {
    const headers = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (name === 'host' || HOP_HEADERS.has(name) || FORWARD_HEADERS.has(name)) continue;
      headers[name] = value;
    }
    headers.host = `localhost:${listenPort}`;
    headers['x-forwarded-for'] = peerAddress(req.socket);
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
  server.listen(listenPort, '127.0.0.1');
  return once(server, 'listening').then(() => ({
    close: () => new Promise((resolve, reject) => {
      server.close(err => (err ? reject(new Error('proxy did not close')) : resolve()));
      server.closeAllConnections();
    }),
  }));
}

// ---- lifecycle --------------------------------------------------------------------------------

async function runStore(store, ctx, browser) {
  const cfg = STORES[store];
  const S = {
    store,
    transport: ctx.transport,
    runtime: ctx.runtime,
    engineName: ctx.engine,
    env: ctx.env,
    image: ctx.image,
    pgImage: ctx.pgImage,
    composeFile: path.join(COMPOSE_DIR, cfg.file),
    project: `hatid-smoke-${store}-${rand()}`,
    port: await freePort(),
    logs: [],
    claimed: false,
    ca: null,
    proxy: null,
  };
  // The app publishes its port on loopback. The issuer is the URL users type. Over HTTP that is the
  // published port. Over HTTPS it is the proxy port, which must differ from the app port.
  if (ctx.transport === 'https') {
    do {
      S.proxyPort = await freePort();
    } while (S.proxyPort === S.port);
    S.issuer = `https://localhost:${S.proxyPort}`;
    S.ca = ctx.tls.caPem;
  } else {
    S.issuer = `http://localhost:${S.port}`;
  }
  S.callback = `http://127.0.0.1:${ctx.callbackPort}/callback`;
  S.tmp = ctx.tmp;
  S.pgPasswordFile = path.join(ctx.tmp, `${store}-pgpw`);
  if (store === 'postgres') {
    await fsp.writeFile(S.pgPasswordFile, `${b64url(32)}\n`, { mode: 0o600 });
  }
  const archives = path.join(ctx.tmp, `${store}-archives`);
  await fsp.mkdir(archives, { mode: 0o700 });
  // The restored project publishes the same app port, and the proxy keeps forwarding to it, so the
  // issuer is identical across the restore.
  const second = { ...S, project: `hatid-smoke-${store}-${rand()}`, logs: [] };
  let page = null;
  let adminContext = null;

  try {
    if (ctx.transport === 'https') {
      S.proxy = await startProxy({ cert: ctx.tls.leafCert, key: ctx.tls.leafKey, listenPort: S.proxyPort, upstreamPort: S.port });
      second.proxy = S.proxy;
      mark(`${store} https proxy`, 'TLS on loopback, local CA, forwarding to the app port');
    }

    // Stage 1: first start, admin passkey, sign-in.
    stage = `${store}:first-start`;
    await assertAbsent(S, S.project);
    S.claimed = true; // from here on this run owns the project name and may remove it
    await compose(S, 'up', ['-d', '--no-build'], { label: 'up-1' });
    // The named volume takes the image directory's owner and mode when a container first starts
    // (checked on local Podman: a volume that has not been mounted by hatid is 0:0 755). So this
    // check runs right after the first start and before the health wait: the volume's numeric owner
    // and mode must be the image's 65532:65532 700. The server does not change an existing
    // directory's owner or mode, so a bad volume shows here, not after a restart loop.
    const [dataVolume] = await listVolumes(S, S.project, ['hatid-data']);
    const started = await ownerOf(S, dataVolume);
    if (started !== '65532:65532 700') throw new Error(`hatid-data volume is ${started} after first start, expected 65532:65532 700`);
    mark(`${store} volume owner`, `hatid-data ${started}`);
    try {
      await waitHealthy(S, 'hatid');
    } catch (err) {
      await reportStartupFailure(S, 'hatid');
      throw err;
    }
    if (store === 'postgres') await waitHealthy(S, 'postgres');
    mark(`${store} first start`, `project=${S.project}`);
    await readiness(S, `${store} readiness`);

    const admin = await passkeyContext(browser);
    adminContext = admin.context;
    page = admin.page;
    stage = `${store}:admin-setup`;
    await createAdmin(S, page, 'smoke-admin');
    mark(`${store} admin passkey created`);
    if (ctx.transport === 'https') {
      stage = `${store}:secure-session`;
      await assertSecureSession(S, admin.context);
      mark(`${store} https page and __Host session cookie (Secure, HttpOnly, Path=/) before fresh sign-in`);
    }

    stage = `${store}:sign-in-1`;
    const first = await passkeySignIn(S, admin);
    const adminId = await whoami(S, first.access);
    const jwks1 = await jwksText(S);
    mark(`${store} passkey sign-in, id token verified against /jwks, whoami UUID`);

    // Stage 2: restart the same project.
    stage = `${store}:restart`;
    await runRestartPlan(store, restartOps(S), { onFailure: service => reportStartupFailure(S, service) });
    mark(`${store} restart order`, store === 'postgres' ? 'hatid stopped, postgres restarted and healthy, then hatid healthy' : 'hatid restarted and healthy');
    await readiness(S, `${store} readiness after restart`);
    const jwks2 = await jwksText(S);
    if (jwks2 !== jwks1) throw new Error('/jwks changed across restart');
    if (setupLinkCount(await hatidLogs(S), S.issuer) !== 1) throw new Error('setup link count changed after restart');
    const again = await passkeySignIn(S, admin);
    if ((await whoami(S, again.access)) !== adminId || again.sub !== first.sub) throw new Error('admin changed after restart');
    mark(`${store} restart: /jwks byte-identical, fresh passkey sign-in, same admin subject`);

    // Stage 3: quiesced backup (containers stopped, verified) of data volumes.
    stage = `${store}:backup`;
    await compose(S, 'stop', [], { label: 'stop-backup' });
    await assertStopped(S, cfg.services);
    const srcVolumes = await listVolumes(S, S.project, cfg.volumes);
    const owners = {};
    for (const [i, vol] of srcVolumes.entries()) {
      owners[cfg.volumes[i]] = await ownerOf(S, vol);
      await archive(S, vol, path.join(archives, `${cfg.volumes[i]}.tar`));
    }
    mark(`${store} quiesced backup`, `volumes=${cfg.volumes.join(',')} services-stopped=${cfg.services.join(',')}`);

    // Stage 4: restore into a new project with new volumes, same issuer and image.
    stage = `${store}:restore`;
    // The source containers are still stopped, so the shared published port is free for the
    // restored project. The issuer stays identical because the port is the same.
    await assertStopped(S, cfg.services);
    if (second.project === S.project) throw new Error('restore project must be new');
    await assertAbsent(second, second.project);
    second.claimed = true;
    await compose(second, 'up', ['--no-start', '--no-build'], { label: 'create-restore-project', port: second.port });
    const dstVolumes = await listVolumes(second, second.project, cfg.volumes);
    for (const [i, vol] of dstVolumes.entries()) {
      await restore(second, vol, path.join(archives, `${cfg.volumes[i]}.tar`));
      const restoredOwner = await ownerOf(second, vol);
      if (restoredOwner !== owners[cfg.volumes[i]]) throw new Error(`owner changed on restore of ${cfg.volumes[i]}`);
    }
    if (store === 'postgres') {
      const pgv = await engineOk(second, ['run', '--rm', ...helperArgs(second, 'pgv'), '--pull=never', '--network', 'none', '--user', '0:0', '-v', `${dstVolumes[0]}:/data:ro`,
        '--entrypoint', 'cat', ctx.pgImage, '/data/PG_VERSION'], 'cat PG_VERSION');
      if (pgv !== '17') throw new Error(`restored PG_VERSION is ${pgv}, expected 17`);
    }
    await compose(second, 'up', ['-d', '--no-build'], { label: 'up-restore' });
    await waitHealthy(second, 'hatid', second.project);
    if (store === 'postgres') await waitHealthy(second, 'postgres', second.project);
    mark(`${store} restored project up`, `project=${second.project}`);
    await readiness(second, `${store} readiness after restore`);
    const jwks3 = await jwksText(second);
    if (jwks3 !== jwks1) throw new Error('/jwks differs after restore');
    if (setupLinkCount(await hatidLogs(second), S.issuer) !== 0) throw new Error('restored project printed a setup link');

    stage = `${store}:sign-in-after-restore`;
    const restored = await passkeySignIn(second, admin);
    if ((await whoami(second, restored.access)) !== adminId || restored.sub !== first.sub) {
      throw new Error('admin changed after restore');
    }
    mark(`${store} fresh passkey sign-in after restore, same admin subject, /jwks byte-identical`);

    // Hardening: hatid checks apply to the app container only. PostgreSQL has its own checks.
    // The app must publish exactly one binding: 127.0.0.1 on the port this run chose.
    stage = `${store}:hardening`;
    const app = await securityFacts(second, 'hatid');
    if (app.user !== '65532:65532' || !app.readonly || !app.capsOk || !app.noNewPrivileges) {
      throw new Error('hatid hardening check failed (user, read-only rootfs, capabilities or no-new-privileges)');
    }
    if (!app.tmpfsOk) throw new Error('hatid /tmp is not the bounded tmpfs (rw, noexec, nosuid, nodev, 64m)');
    const expectedApp = [{ key: APP_PORT_KEY, ip: '127.0.0.1', port: String(second.port) }];
    if (!sameBindings(app.published, expectedApp)) throw new Error('hatid is not published exactly once on 127.0.0.1');
    if (store === 'postgres') {
      const pg = await securityFacts(second, 'postgres');
      if (pg.networkMode !== 'none') throw new Error('postgres has a network');
      if (pg.published.length) throw new Error('postgres publishes a host port');
      if (!app.socketReadOnly) throw new Error('pgsocket is not mounted read-only on hatid');
      mark(`${store} postgres isolation`, 'network=none no-host-port socket=ro-on-hatid');
    }
    mark(`${store} hatid hardening`, 'user=65532 read-only-rootfs tmp=bounded-noexec caps=dropped no-new-privileges loopback-only-exact');
    stage = `${store}:done`;
  } finally {
    if (adminContext) await adminContext.close().catch(() => {});
    // Only projects this run claimed are removed. A project whose name was already occupied is
    // never touched. Each claimed project is attempted even if the other one failed.
    for (const source of [second, S]) {
      if (!source.claimed) continue;
      try {
        await inCleanup(() => teardown(S, source.project));
      } catch (e) {
        cleanupFailures.push(`${source.project}: ${redact(e.message)}`);
      }
    }
    // The proxy is closed on every path. A close failure fails the run.
    if (S.proxy) {
      await S.proxy.close().catch(e => cleanupFailures.push(`proxy: ${redact(e.message)}`));
    }
  }
}

async function main() {
  // Installed first, so a signal at any point after this line runs the cleanup path. With a handler
  // installed, Node does not end the process on the signal by itself.
  process.on('SIGINT', () => onSignal('SIGINT'));
  process.on('SIGTERM', () => onSignal('SIGTERM'));
  const args = process.argv.slice(2);
  let engineName = 'podman-compose';
  let stores = ['sqlite', 'postgres'];
  let transport = 'http';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--engine') engineName = args[++i];
    else if (args[i] === '--store') stores = args[++i].split(',');
    else if (args[i] === '--transport') transport = args[++i];
    else throw new Error(`unknown argument ${args[i]}`);
  }
  if (!RUNTIMES[engineName]) throw new Error('engine must be podman-compose or docker-compose');
  if (stores.some(s => !STORES[s])) throw new Error('store must be sqlite or postgres');
  if (!TRANSPORTS.includes(transport)) throw new Error('transport must be http or https');

  // Refuse to run with TLS verification disabled by the environment, rather than rely on the
  // explicit option alone.
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('NODE_TLS_REJECT_UNAUTHORIZED=0 is refused; TLS verification must stay on');
  const image = need('HATID_IMAGE');
  const chrome = need('HATID_SMOKE_CHROME');
  const runtime = RUNTIMES[engineName];
  const env = baseEnv();
  process.umask(0o077);

  stage = 'image';
  const info = JSON.parse(await engineOk({ runtime, env }, ['image', 'inspect', image], 'image inspect'))[0];
  if (info.Config.User !== '65532:65532') throw new Error('image user is not 65532:65532');
  if (info.Config.Labels['org.opencontainers.image.title'] !== 'hatid') throw new Error('image is not the hatid image');
  mark('image verified', `id=${info.Id.slice(0, 12)} version=${info.Config.Labels['org.opencontainers.image.version']}`);

  const pgCompose = await fsp.readFile(path.join(COMPOSE_DIR, STORES.postgres.file), 'utf8');
  const pgImage = pgCompose.match(/image:\s*(docker\.io\/library\/postgres:17@sha256:[0-9a-f]{64})/)[1];
  if ((await run(runtime, ['image', 'inspect', pgImage], { env })).code !== 0) {
    throw new Error('pinned postgres image is not local; pull it first');
  }

  const base = process.env.HATID_SMOKE_TMPDIR || os.tmpdir();
  // The parent may not exist yet (a fresh machine); create it private, then the run's directory.
  await fsp.mkdir(base, { recursive: true, mode: 0o700 });
  const tmp = await fsp.mkdtemp(path.join(base, 'hatid-smoke-'));
  await fsp.chmod(tmp, 0o700);
  const ctx = { runtime, engine: engineName, env, image, pgImage, tmp, transport, callbackPort: 0, tls: null };

  const callback = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('OIDC callback received');
  });
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  ctx.callbackPort = callback.address().port;

  let browser = null;
  let failed = false;
  try {
    let browserEnv = env;
    if (transport === 'https') {
      stage = 'tls-setup';
      ctx.tls = await makeTls(tmp, env);
      browserEnv = await isolatedBrowserHome(tmp, env, path.join(tmp, 'tls', 'ca.pem'));
      mark('local CA and leaf certificate generated', 'isolated browser trust store');
    }
    browser = await chromium.launch({ headless: true, executablePath: chrome, env: browserEnv });
    // A signal closes the browser, which ends any pending page wait at once.
    const launched = browser;
    interruptHooks.push(() => launched.close());
    for (const store of stores) {
      await runStore(store, ctx, browser);
      mark(`${store} lifecycle complete`, `transport=${transport}`);
    }
  } catch (err) {
    failed = true;
    const reason = interruptedBy ? `interrupted by ${interruptedBy}` : redact(err.message);
    console.error(`FAIL stage=${stage} error=${reason}`);
  } finally {
    if (browser) await browser.close().catch(() => {});
    await new Promise(r => callback.close(r));
    await fsp.rm(tmp, { recursive: true, force: true });
    mark('temp directory removed');
  }
  if (cleanupFailures.length) {
    failed = true;
    console.error(`FAIL stage=cleanup error=${redact(cleanupFailures.join('; '))}`);
  }
  if (interruptedBy) {
    // A run stopped by a signal never prints PASS. Its exit status is 130 for SIGINT and 143 for
    // SIGTERM, whatever the cleanup result. The FAIL line above names the interruption if the
    // stores had already finished when it arrived.
    if (!failed) console.error(`FAIL stage=${stage} error=interrupted by ${interruptedBy}`);
    process.exitCode = EXIT_FOR_SIGNAL[interruptedBy];
    return;
  }
  if (failed) process.exitCode = 1;
  else console.log(`PASS stores=${stores.join(',')} transport=${transport} engine=${engineName} elapsed=${elapsed()}s`);
}

main().catch(err => {
  const reason = interruptedBy ? `interrupted by ${interruptedBy}` : redact(err.message);
  console.error(`FAIL stage=${stage} error=${reason}`);
  process.exitCode = interruptedBy ? EXIT_FOR_SIGNAL[interruptedBy] : 1;
});
