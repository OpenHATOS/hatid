#!/usr/bin/env node
'use strict';

// Local-only, disposable conformance infrastructure. Never print child output or exceptions.
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const { spawn } = require('node:child_process');
const L = require('../compose/rp/lib.cjs');

const MONGO = 'docker.io/library/mongo@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070';
const SUITE = 'registry.gitlab.com/openid/conformance-suite@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961';
const LABEL = 'org.openhatos.conformance.run';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

// Only fixed output crosses the diagnostic boundary, including on cleanup errors.
function diagnostic(kind) {
  const allowed = new Set(['starting', 'issuer ready', 'suite ready', 'admin ready', 'cases', 'failure', 'cleanup failure', 'interrupted', 'failure: setup', 'failure: issuer', 'failure: mongo', 'failure: suite', 'failure: browser', 'failure: admin', 'failure: cases']);
  if (!allowed.has(kind)) throw new Error('invalid diagnostic');
  process.stdout.write(`conformance: ${kind}\n`);
}
function safeEnv(extra = {}) {
  const env = {};
  for (const key of ['PATH', 'HOME', 'USER', 'LOGNAME', 'XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS', 'TMPDIR']) {
    if (process.env[key]) env[key] = process.env[key];
  }
  return { ...env, ...extra };
}
async function command(cmd, args, env, timeoutMs = 30000) {
  const result = await L.run(cmd, args, { env, timeoutMs });
  if (result.code !== 0) throw new Error('command failed');
  return result.stdout;
}
function ownedLabel(inspect, token) {
  try {
    const data = JSON.parse(inspect);
    return Array.isArray(data) && data.length === 1 && data[0].Config.Labels[LABEL] === token;
  } catch (_) { return false; }
}
// Inspect by exact random name and require ownership before either stop or removal.
async function removeContainer(name, token, exec, env) {
  const listed = await exec('podman', ['ps', '-a', '--filter', `name=^${name}$`, '--format', '{{.Names}}'], env);
  const names = listed.trim().split('\n').filter(Boolean);
  if (!names.length) return;
  if (names.length !== 1 || names[0] !== name) throw new Error('ambiguous container');
  const inspect = await exec('podman', ['inspect', name], env);
  if (!ownedLabel(inspect, token)) throw new Error('container ownership mismatch');
  await exec('podman', ['stop', '-t', '5', name], env);
  await exec('podman', ['rm', '-v', name], env);
  const remaining = await exec('podman', ['ps', '-a', '--filter', `name=^${name}$`, '--format', '{{.Names}}'], env);
  if (remaining.trim()) throw new Error('container remains');
}
function suitePort(output) {
  const match = /^127\.0\.0\.1:(\d+)\s*$/.exec(output.trim());
  const port = match && Number(match[1]);
  if (!port || port > 65535) throw new Error('invalid port');
  return port;
}
function requestSuite(origin, ca) {
  return new Promise((resolve, reject) => {
    const req = https.get(`${origin}/api/plan?length=1`, { ca, rejectUnauthorized: true }, res => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
      res.on('error', reject);
    });
    const timer = setTimeout(() => req.destroy(new Error('readiness timeout')), 3000);
    req.on('close', () => clearTimeout(timer));
    req.on('error', reject);
  });
}
async function waitFor(probe, interrupted, ms = 120000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (interrupted()) throw new Error('interrupted');
    try { if (await probe()) return; } catch (_) { /* retry only until deadline */ }
    await pause(500);
  }
  throw new Error('readiness timeout');
}
async function closeServer(server) {
  await new Promise((resolve, reject) => server.close(e => e ? reject(e) : resolve()));
}
async function writeStorePasswords(tmp, exposed) {
  const password = crypto.randomBytes(32).toString('hex');
  const passwordFile = path.join(tmp, 'store-password');
  await fs.writeFile(passwordFile, `${password}\n`, { mode: 0o600, flag: 'wx' });
  await fs.writeFile(path.join(exposed, 'java-passwords.args'),
    `-Dserver.ssl.key-store-password=${password}\n-Djavax.net.ssl.trustStorePassword=${password}\n`,
    { mode: 0o600, flag: 'wx' });
  return passwordFile;
}
function mongoArgs(name, token, file) {
  return ['run', '-d', '--pull=never', '--log-driver=none', '--name', name, '--label', `${LABEL}=${token}`, '--tmpfs', '/data/db:rw,size=384m', '--tmpfs', '/data/configdb:rw,size=32m', '-p', '127.0.0.1::27017', '-v', `${file}:/run/run-local-pin:ro,Z`, '-e', 'MONGO_INITDB_ROOT_USERNAME=conformance', '-e', 'MONGO_INITDB_ROOT_PASSWORD_FILE=/dev/shm/init-pin', '--entrypoint', '/bin/sh', MONGO, '-ec', 'install -m 0400 -o mongodb /run/run-local-pin /dev/shm/init-pin && exec /usr/local/bin/docker-entrypoint.sh mongod'];
}
async function main() {
  process.umask(0o077);
  let signal = null;
  const controller = new AbortController();
  let closeBrowser = null;
  const signalHandler = s => {
    if (!signal) {
      signal = s;
      controller.abort();
      if (closeBrowser) void closeBrowser().catch(() => {});
    }
  };
  const onInt = () => signalHandler('SIGINT');
  const onTerm = () => signalHandler('SIGTERM');
  process.on('SIGINT', onInt);
  process.on('SIGTERM', onTerm);
  const cleanups = [];
  const own = fn => cleanups.push(fn);
  const check = () => { if (signal) throw new Error('interrupted'); };
  let phase = 'setup';
  let ok = false;
  let failed = false;
  let cleanupFailed = false;
  try {
    diagnostic('starting');
    if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw new Error('TLS bypass');
    const binary = process.env.HATID_SERVER_BIN;
    const chrome = process.env.CHROME_BIN;
    if (!binary || !chrome || !path.isAbsolute(binary) || !path.isAbsolute(chrome)) throw new Error('missing executables');
    await fs.access(binary, require('node:fs').constants.X_OK);
    await fs.access(chrome, require('node:fs').constants.X_OK);
    const parent = process.env.TMPDIR || os.tmpdir();
    const tmp = await fs.mkdtemp(path.join(parent, 'h59-'));
    own(() => fs.rm(tmp, { recursive: true, force: true }));
    const env = safeEnv();
    const token = crypto.randomBytes(16).toString('hex');
    const mongo = `h59-m-${token}`;
    const suiteName = `h59-s-${token}`;
    const tls = await L.makeTls(tmp);
    check();
    const tlsDir = path.join(tmp, 'tls');
    const exposed = path.join(tmp, 'suite-tls');
    await fs.mkdir(exposed, { mode: 0o700 });
    const passwordFile = await writeStorePasswords(tmp, exposed);
    const mongoPassword = crypto.randomBytes(32).toString('hex');
    const mongoPasswordFile = path.join(tmp, 'mongo-password');
    await fs.writeFile(mongoPasswordFile, `${mongoPassword}\n`, { mode: 0o600, flag: 'wx' });
    const suiteKey = path.join(tmp, 'suite.key');
    const suiteCsr = path.join(tmp, 'suite.csr');
    const suiteCert = path.join(tmp, 'suite.pem');
    const ext = path.join(tmp, 'suite.ext');
    await fs.writeFile(ext, 'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n');
    await command('openssl', ['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', suiteKey, '-out', suiteCsr, '-subj', '/CN=127.0.0.1'], env);
    await command('openssl', ['x509', '-req', '-in', suiteCsr, '-CA', path.join(tlsDir, 'ca.pem'), '-CAkey', path.join(tlsDir, 'ca.key'), '-set_serial', '2', '-days', '2', '-extfile', ext, '-out', suiteCert], env);
    await command('openssl', ['pkcs12', '-export', '-inkey', suiteKey, '-in', suiteCert, '-out', path.join(exposed, 'local.p12'), '-passout', `file:${passwordFile}`], env);
    await command('keytool', ['-importcert', '-noprompt', '-alias', 'issuer-ca', '-file', path.join(tlsDir, 'ca.pem'), '-keystore', path.join(exposed, 'trust.p12'), '-storetype', 'PKCS12', '-storepass:file', passwordFile], env);
    // The suite mount contains the keystores and password argfile, never the CA signing key.
    phase = 'issuer';
    const issuerPort = await L.freePort();
    const issuerTlsPort = await L.freePort();
    const suiteTlsPort = await L.freePort();
    const callbackPort = await L.freePort();
    if (new Set([issuerPort, issuerTlsPort, suiteTlsPort, callbackPort]).size !== 4) throw new Error('port collision');
    const issuer = `https://localhost:${issuerTlsPort}`;
    const suite = `https://127.0.0.1:${suiteTlsPort}`;
    const S = { issuer, ca: tls.caPem, callback: `http://127.0.0.1:${callbackPort}/callback` };
    const callback = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('ok'); });
    await new Promise((resolve, reject) => { callback.once('error', reject); callback.listen(callbackPort, '127.0.0.1', resolve); });
    own(() => closeServer(callback));
    const proxy = await L.startProxy({ cert: tls.leafCert, key: tls.leafKey, listenPort: issuerTlsPort, upstreamPort: issuerPort });
    own(() => proxy.close());
    const data = path.join(tmp, 'data');
    await fs.mkdir(data, { mode: 0o700 });
    const appEnv = safeEnv({ HOME: tmp, XDG_CONFIG_HOME: path.join(tmp, 'config'), XDG_DATA_HOME: path.join(tmp, 'share'), XDG_CACHE_HOME: path.join(tmp, 'cache'), DBUS_SESSION_BUS_ADDRESS: 'disabled:', HATID_LISTEN: `127.0.0.1:${issuerPort}`, HATID_ISSUER: issuer, HATID_DATA_DIR: data });
    const app = spawn(binary, [], { env: appEnv, stdio: ['ignore', 'pipe', 'pipe'] });
    let logs = '';
    let appError = false;
    app.on('error', () => { appError = true; });
    for (const stream of [app.stdout, app.stderr]) stream.on('data', chunk => { if (logs.length < 262144) logs += chunk.toString().slice(0, 262144 - logs.length); });
    const appExit = new Promise(resolve => app.once('close', resolve));
    own(async () => {
      if (app.exitCode === null && app.signalCode === null && !appError) {
        app.kill('SIGTERM');
        const exited = await Promise.race([appExit.then(() => true), pause(5000).then(() => false)]);
        if (!exited) { app.kill('SIGKILL'); await appExit; }
      }
    });
    await waitFor(async () => !appError && (await L.get(`${issuer}/.well-known/openid-configuration`, { ca: tls.caPem })).status === 200, () => signal);
    diagnostic('issuer ready');
    check();
    phase = 'mongo';
    own(() => removeContainer(mongo, token, command, env));
    await command('podman', mongoArgs(mongo, token, mongoPasswordFile), env, 60000);
    const mongoPort = suitePort(await command('podman', ['port', mongo, '27017/tcp'], env));
    check();
    phase = 'suite';
    own(() => removeContainer(suiteName, token, command, env));
    await fs.appendFile(path.join(exposed, 'java-passwords.args'), `-Dspring.mongodb.uri=mongodb://conformance:${mongoPassword}@127.0.0.1:${mongoPort}/test_suite?authSource=admin\n`);
    const java = [`-Djava.net.preferIPv4Stack=true`, '-Dserver.address=127.0.0.1', `-Dserver.port=${suiteTlsPort}`, '-Dserver.ssl.enabled=true', '-Dserver.ssl.key-store=file:/tls/local.p12', '@/tls/java-passwords.args', '-Dserver.ssl.key-store-type=PKCS12', '-Djavax.net.ssl.trustStore=/tls/trust.p12', '-Djavax.net.ssl.trustStoreType=PKCS12', '-Dfintechlabs.startredir=false', '-Xmx1200m'].join(' ');
    await command('podman', ['run', '-d', '--pull=never', '--log-driver=none', '--name', suiteName, '--label', `${LABEL}=${token}`, '--network=host', '-v', `${exposed}:/tls:ro,Z`, '-e', `BASE_URL=${suite}`, '-e', `BASE_MTLS_URL=${suite}`, '-e', 'SPRING_PROFILES_ACTIVE=dev', '-e', 'OIDC_GOOGLE_CLIENTID=google-client', '-e', 'OIDC_GOOGLE_SECRET=google-secret', '-e', 'OIDC_GITLAB_CLIENTID=gitlab-client', '-e', 'OIDC_GITLAB_SECRET=gitlab-secret', '-e', `JAVA_EXTRA_ARGS=${java}`, SUITE], env, 60000);
    await waitFor(async () => (await requestSuite(suite, tls.caPem)) === 200, () => signal);
    diagnostic('suite ready');
    check();
    phase = 'browser';
    const browserEnv = await L.isolatedBrowserHome(tmp, tls.caPem);
    const home = browserEnv.HOME;
    const runtimeDir = path.join(tmp, 'runtime');
    await fs.mkdir(runtimeDir, { mode: 0o700 });
    const { chromium } = require('playwright');
    const browser = await chromium.launch({ executablePath: chrome, env: safeEnv({ HOME: home, XDG_CONFIG_HOME: path.join(home, '.config'), XDG_DATA_HOME: path.join(home, '.local/share'), XDG_CACHE_HOME: path.join(home, '.cache'), DBUS_SESSION_BUS_ADDRESS: 'disabled:', XDG_RUNTIME_DIR: runtimeDir, TMPDIR: tmp }) });
    let browserClosePromise;
    closeBrowser = () => browserClosePromise ||= browser.close();
    own(() => closeBrowser());
    if (signal) { await closeBrowser(); check(); }
    const admin = await L.passkeyContext(browser);
    const browserProbe = await admin.page.goto(`${suite}/api/plan?length=1`, { timeout: 30000 });
    if (!browserProbe || browserProbe.status() !== 200) throw new Error('browser trust failed');
    phase = 'admin';
    await admin.page.goto(L.parseSetupLink(logs, issuer));
    logs = '';
    await admin.page.locator('input[name=username]').fill(L.ADMIN_USER);
    await admin.page.getByRole('button', { name: 'Register a passkey and create the administrator' }).click();
    await admin.page.waitForURL(u => u.origin === issuer && u.pathname === '/', { timeout: 30000 });
    await L.assertSecureSession(S, admin.context);
    const auth = await L.passkeySignIn(S, admin, L.ADMIN_SCOPE);
    const registered = await L.adminApi(S, auth.access, 'POST', '/api/v1/clients', { name: 'conformance-spike', client_type: 'confidential', redirect_uris: [`${suite}/test/a/hatidbasic/callback`], scopes: ['openid', 'profile', 'email'], skip_consent: false });
    const clientId = registered.body && registered.body.client && registered.body.client.id;
    const clientSecret = registered.body && registered.body.client_secret;
    if (![200, 201].includes(registered.status) || typeof clientId !== 'string' || !clientId || typeof clientSecret !== 'string' || !clientSecret) throw new Error('registration failed');
    await admin.context.clearCookies();
    diagnostic('admin ready');
    check();
    phase = 'cases';
    diagnostic('cases');
    const { runCases } = require('./cases.cjs');
    ok = await runCases({ suite, issuer: S.issuer, ca: S.ca, page: admin.page, clientId, clientSecret, signal: controller.signal });
    if (typeof ok !== 'boolean') throw new Error('invalid case result');
    check();
  } catch (_) { failed = true; }
  for (const cleanup of cleanups.reverse()) {
    try { await cleanup(); } catch (_) { cleanupFailed = true; }
  }
  process.off('SIGINT', onInt);
  process.off('SIGTERM', onTerm);
  if (cleanupFailed) diagnostic('cleanup failure');
  if (signal) { diagnostic('interrupted'); return cleanupFailed ? 2 : signal === 'SIGINT' ? 130 : 143; }
  if (failed) { diagnostic(`failure: ${phase}`); return 2; }
  if (cleanupFailed) return 2;
  return ok ? 0 : 1;
}
if (require.main === module) main().then(code => { process.exitCode = code; }, () => { diagnostic('failure'); process.exitCode = 2; });
module.exports = { diagnostic, safeEnv, ownedLabel, removeContainer, suitePort, waitFor, writeStorePasswords, mongoArgs, main };
