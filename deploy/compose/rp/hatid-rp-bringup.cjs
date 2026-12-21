#!/usr/bin/env node
'use strict';
// Issue 21, CP1: production-style HTTPS hatid for each store, with a local CA, the admin bootstrapped
// through the real setup page, and a second user created through the admin API and enrolled through the
// real enrollment page. Both users then sign in through the real /authorize flow with their own passkey in
// separate browser contexts. The second user is checked to be refused the admin API.
// Helpers live in ./lib.cjs. Output is stage markers and a final PASS or FAIL line.
//
// Usage (from the repository root):
//   HATID_IMAGE=ghcr.io/openhatos/hatid@sha256:319b8a49a4ad6dc1a67079ea1a2cff607c075a1a3ca7adaac6ae1c4352fee93a \
//   HATID_SMOKE_CHROME=/usr/sbin/google-chrome NODE_PATH=/path/to/node_modules \
//   node deploy/compose/rp/hatid-rp-bringup.cjs [--engine podman-compose] [--store sqlite,postgres]

const { chromium } = require('playwright');
const crypto = require('node:crypto');
const fsp = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const L = require('./lib.cjs');
const { run, need, baseEnv, freePort, get, startProxy, makeTls, isolatedBrowserHome, passkeyContext, Stack,
  createAdmin, assertSecureSession, passkeySignIn, whoami, adminApi, mark, elapsed, b64url, rand, ADMIN_SCOPE,
  USER_SCOPE, ADMIN_USER, STORES } = L;

const SECOND_USER = 'rp-bob';
const SECOND_EMAIL = 'rp-bob@rp-smoke.example.invalid';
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
