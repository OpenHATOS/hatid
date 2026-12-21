#!/usr/bin/env node
// Portable Compose recovery smoke for hatid (#20 CP4a, minimal).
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
// Output is stage markers and timings only. Setup links, tokens, codes, passwords, keys and
// response bodies are never printed. Compose logs are kept in memory only.
// HTTPS with a local CA is not in this script yet (CP4b).
//
// Usage (see README.md in this directory):
//   HATID_IMAGE=localhost/hatid:dev HATID_SMOKE_CHROME=/usr/sbin/google-chrome \
//   NODE_PATH=<dir containing playwright@1.62.1> node recovery-smoke.cjs [--engine podman-compose]
//                                                                     [--store sqlite,postgres]

'use strict';

const { chromium } = require('playwright');
const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');

const COMPOSE_DIR = path.resolve(__dirname, '..');
const RUNTIMES = { 'podman-compose': 'podman', 'docker-compose': 'docker' };
const STORES = {
  sqlite: { file: 'docker-compose.yml', volumes: ['hatid-data'], services: ['hatid'] },
  postgres: { file: 'docker-compose.postgres.yml', volumes: ['pgdata', 'hatid-data'], services: ['postgres', 'hatid'] },
};
const PROJECT_LABEL = 'com.docker.compose.project';
const SERVICE_LABEL = 'com.docker.compose.service';
const CLIENT_ID = 'hatid-cli';
const ADMIN_SCOPE = 'openid profile groups offline_access hatid:admin';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

let stage = 'init';
const cleanupFailures = [];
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
// or an open file descriptor number. On timeout the child is killed and the call rejects.
function run(cmd, args, { env, stdin = 'ignore', stdout = 'pipe', timeoutMs = 300000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { env, stdio: [stdin, stdout, 'pipe'] });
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
      reject(e);
    });
    child.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout: out, stderr: err });
    });
  });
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

// Plain HTTP request. Returns {status, text}.
function get(url, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request(
      { method, host: '127.0.0.1', port: u.port, path: u.pathname + u.search, headers: { host: u.host, ...headers } },
      res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
      },
    );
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

// Setup links are counted and read from the in-memory logs only; never printed.
async function hatidLogs(S, service = 'hatid') {
  const id = await containerId(S, service);
  const r = await engine(S, ['logs', id]);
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
  const tok = await get(`${S.issuer}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString() });
  if (tok.status !== 200) throw new Error(`token redeem returned ${tok.status}`);
  const body = JSON.parse(tok.text);
  const jwks = JSON.parse((await get(`${S.issuer}/jwks`)).text);
  const id = parseIdToken(body.id_token, jwks, S.issuer, nonce);
  return { access: body.access_token, sub: id.sub, kid: id.kid };
}

async function whoami(S, access) {
  const r = await get(`${S.issuer}/api/v1/whoami`, { headers: { authorization: `Bearer ${access}` } });
  if (r.status !== 200) throw new Error(`whoami returned ${r.status}`);
  const body = JSON.parse(r.text);
  if (body.issuer !== S.issuer) throw new Error('whoami issuer mismatch');
  if (!UUID.test(body.user.id)) throw new Error('whoami user id is not a UUID');
  return body.user.id;
}

async function readiness(S, label) {
  const ready = await get(`http://127.0.0.1:${S.port}/readyz`);
  if (ready.status !== 200) throw new Error(`/readyz returned ${ready.status}`);
  const live = await get(`http://127.0.0.1:${S.port}/healthz`);
  if (live.status !== 200) throw new Error(`/healthz returned ${live.status}`);
  mark(label, 'readyz=200 healthz=200');
}

async function jwksText(S) {
  const r = await get(`${S.issuer}/jwks`);
  if (r.status !== 200) throw new Error(`/jwks returned ${r.status}`);
  return r.text;
}

// Container facts that the smoke records: user, root filesystem, capabilities, published ports.
async function securityFacts(S, service) {
  const id = await containerId(S, service);
  const info = JSON.parse(await engineOk(S, ['inspect', id, '--format', '{{json .}}'], 'inspect'));
  // Engine-neutral: the requested config must add nothing, be unprivileged and drop all capabilities.
  // Podman additionally reports the effective and bounding sets, which must both be empty.
  const dropped = info.HostConfig.CapDrop || [];
  const configDropsAll = dropped.includes('ALL') || ['CAP_CHOWN', 'CAP_SYS_CHROOT', 'CAP_SETUID'].every(c => dropped.includes(c));
  const configOk = configDropsAll && (info.HostConfig.CapAdd || []).length === 0 && info.HostConfig.Privileged === false;
  let effectiveNone = true;
  if (S.runtime === 'podman') {
    const top = lines(await engineOk(S, ['top', id, 'capeff', 'capbnd'], 'top'));
    effectiveNone = /^none\s+none$/.test(top[1] || '');
  }
  const caps = configOk && effectiveNone ? 'none none' : 'not-none';
  const ports = info.NetworkSettings.Ports || {};
  const hostIps = Object.values(ports).flat().filter(Boolean).map(p => p.HostIp);
  const socketReadOnly = (info.Mounts || []).some(m => m.Destination === '/var/run/postgresql' && m.RW === false);
  return {
    service,
    user: info.Config.User,
    readonly: info.HostConfig.ReadonlyRootfs,
    capsNone: /^none\s+none$/.test(caps),
    networkMode: info.HostConfig.NetworkMode,
    hostIps,
    socketReadOnly,
  };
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

async function runStore(store, ctx, browser) {
  const cfg = STORES[store];
  const S = {
    store,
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
  };
  // The issuer is the URL users type, so it carries the published port. The restored project
  // publishes the same port, which keeps the issuer identical.
  S.issuer = `http://localhost:${S.port}`;
  S.callback = `http://127.0.0.1:${ctx.callbackPort}/callback`;
  S.tmp = ctx.tmp;
  S.pgPasswordFile = path.join(ctx.tmp, `${store}-pgpw`);
  if (store === 'postgres') {
    await fsp.writeFile(S.pgPasswordFile, `${b64url(32)}\n`, { mode: 0o600 });
  }
  const archives = path.join(ctx.tmp, `${store}-archives`);
  await fsp.mkdir(archives, { mode: 0o700 });
  const second = { ...S, project: `hatid-smoke-${store}-${rand()}`, logs: [] };
  let page = null;
  let adminContext = null;

  try {
    // Stage 1: first start, admin passkey, sign-in.
    stage = `${store}:first-start`;
    await assertAbsent(S, S.project);
    S.claimed = true; // from here on this run owns the project name and may remove it
    await compose(S, 'up', ['-d', '--no-build'], { label: 'up-1' });
    await waitHealthy(S, 'hatid');
    if (store === 'postgres') await waitHealthy(S, 'postgres');
    mark(`${store} first start`, `project=${S.project}`);
    await readiness(S, `${store} readiness`);

    const admin = await passkeyContext(browser);
    adminContext = admin.context;
    page = admin.page;
    stage = `${store}:admin-setup`;
    await createAdmin(S, page, 'smoke-admin');
    mark(`${store} admin passkey created`);

    stage = `${store}:sign-in-1`;
    const first = await passkeySignIn(S, admin);
    const adminId = await whoami(S, first.access);
    const jwks1 = await jwksText(S);
    mark(`${store} passkey sign-in, id token verified against /jwks, whoami UUID`);

    // Stage 2: restart the same project.
    stage = `${store}:restart`;
    await compose(S, 'restart', [], { label: 'restart' });
    await waitHealthy(S, 'hatid');
    if (store === 'postgres') await waitHealthy(S, 'postgres');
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
    const app = await securityFacts(second, 'hatid');
    if (app.user !== '65532:65532' || !app.readonly || !app.capsNone) throw new Error('hatid hardening check failed');
    if (!app.hostIps.length || !app.hostIps.every(ip => ip === '127.0.0.1')) throw new Error('hatid not published on loopback only');
    if (store === 'postgres') {
      const pg = await securityFacts(second, 'postgres');
      if (pg.networkMode !== 'none') throw new Error('postgres has a network');
      if (pg.hostIps.length) throw new Error('postgres publishes a host port');
      if (!app.socketReadOnly) throw new Error('pgsocket is not mounted read-only on hatid');
      mark(`${store} postgres isolation`, 'network=none no-host-port socket=ro-on-hatid');
    }
    mark(`${store} hatid hardening`, 'user=65532 read-only-rootfs caps=none loopback-only');
    stage = `${store}:done`;
  } finally {
    if (adminContext) await adminContext.close().catch(() => {});
    // Only projects this run claimed are removed. A project whose name was already occupied is
    // never touched. Each claimed project is attempted even if the other one failed.
    for (const source of [second, S]) {
      if (!source.claimed) continue;
      try {
        await teardown(S, source.project);
      } catch (e) {
        cleanupFailures.push(`${source.project}: ${redact(e.message)}`);
      }
    }
  }
}

async function main() {
  const args = process.argv.slice(2);
  let engineName = 'podman-compose';
  let stores = ['sqlite', 'postgres'];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--engine') engineName = args[++i];
    else if (args[i] === '--store') stores = args[++i].split(',');
    else throw new Error(`unknown argument ${args[i]}`);
  }
  if (!RUNTIMES[engineName]) throw new Error('engine must be podman-compose or docker-compose');
  if (stores.some(s => !STORES[s])) throw new Error('store must be sqlite or postgres');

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
  const tmp = await fsp.mkdtemp(path.join(base, 'hatid-smoke-'));
  await fsp.chmod(tmp, 0o700);
  const ctx = { runtime, engine: engineName, env, image, pgImage, tmp, callbackPort: 0 };

  const { createServer } = http;
  const callback = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('OIDC callback received');
  });
  callback.listen(0, '127.0.0.1');
  await once(callback, 'listening');
  ctx.callbackPort = callback.address().port;

  let browser = null;
  let failed = false;
  try {
    browser = await chromium.launch({ headless: true, executablePath: chrome, env });
    for (const store of stores) {
      await runStore(store, ctx, browser);
      mark(`${store} lifecycle complete`);
    }
  } catch (err) {
    failed = true;
    console.error(`FAIL stage=${stage} error=${redact(err.message)}`);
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
  if (failed) process.exitCode = 1;
  else console.log(`PASS stores=${stores.join(',')} engine=${engineName} elapsed=${elapsed()}s`);
}

main().catch(err => {
  console.error(`FAIL stage=${stage} error=${redact(err.message)}`);
  process.exitCode = 1;
});
