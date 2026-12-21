'use strict';

const https = require('node:https');

const CASES = [
  { label: 'config', plan: 'oidcc-config-certification-test-plan', module: 'oidcc-discovery-endpoint-verification', alias: 'hatidconfig', variant: {}, expected: { server_metadata: 'discovery', client_registration: 'static_client' } },
  { label: 'basic', plan: 'oidcc-basic-certification-test-plan', module: 'oidcc-server', alias: 'hatidbasic', variant: { server_metadata: 'discovery', client_registration: 'static_client' }, expected: { server_metadata: 'discovery', client_registration: 'static_client', response_type: 'code', client_auth_type: 'client_secret_basic', response_mode: 'default' } },
];
const KNOWN = new Set(['OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported', 'OIDCCCheckDiscEndpointClaimsSupported']);
const fail = () => { throw new Error('conformance harness failure'); };
const checkAbort = signal => { if (signal?.aborted) fail(); };
const pause = (ms, signal) => new Promise((resolve, reject) => {
  if (signal?.aborted) return reject(new Error('interrupted'));
  const done = () => { clearTimeout(timer); signal?.removeEventListener('abort', abort); };
  const abort = () => { done(); reject(new Error('interrupted')); };
  const timer = setTimeout(() => { done(); resolve(); }, ms);
  signal?.addEventListener('abort', abort, { once: true });
});
function origin(value) {
  const u = new URL(value);
  if (u.protocol !== 'https:' || u.origin !== value || u.username || u.password) fail();
  return u.origin;
}
function identifier(value) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9]{1,64}$/.test(value)) fail();
  return value;
}
function request(suite, ca, path, method = 'GET', body, signal, transport = https, budget = 10000) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('interrupted'));
    const data = body === undefined ? undefined : JSON.stringify(body);
    let req; let res; let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true; clearTimeout(timer); signal?.removeEventListener('abort', abort);
      if (err) { res?.destroy(); req?.destroy(); reject(new Error('request failed')); }
      else resolve(value);
    };
    const abort = () => finish(true);
    const timer = setTimeout(abort, budget);
    signal?.addEventListener('abort', abort, { once: true });
    try {
      req = transport.request(new URL(path, suite), { method, ca, headers: { 'content-type': 'application/json', ...(data === undefined ? {} : { 'content-length': Buffer.byteLength(data) }) } }, response => {
        res = response; let chunks = []; let size = 0;
        res.on('data', chunk => { size += chunk.length; if (size > 4 * 1024 * 1024) finish(true); else chunks.push(chunk); });
        res.on('error', () => finish(true));
        res.on('aborted', () => finish(true));
        res.on('end', () => {
          if (res.statusCode < 200 || res.statusCode >= 300) return finish(true);
          try { finish(false, size ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : null); } catch { finish(true); }
        });
      });
      req.on('error', () => finish(true)); req.end(data);
    } catch { finish(true); }
  });
}
function checkAuthorization(value, issuer, suite, clientId) {
  const u = new URL(value);
  const callback = `${suite}/test/a/hatidbasic/callback`;
  if (u.origin !== issuer || u.username || u.password || u.hash || u.pathname !== '/authorize') fail();
  for (const [key, expected] of [['client_id', clientId], ['redirect_uri', callback], ['response_type', 'code']]) {
    if (u.searchParams.getAll(key).length !== 1 || u.searchParams.get(key) !== expected) fail();
  }
  return u.href;
}
function classify(info, logs, spec) {
  if (!info || info.testName !== spec.module || !info.variant || Object.entries(spec.expected).some(([k, v]) => info.variant[k] !== v)) fail();
  if (info.status !== 'FINISHED' || !['PASSED', 'FAILED', 'WARNING', 'REVIEW'].includes(info.result) || !Array.isArray(logs) || !logs.length) fail();
  const findings = logs.filter(x => x && ['FAILURE', 'WARNING', 'REVIEW'].includes(x.result));
  if (info.result === 'PASSED') return true;
  if (!findings.length) fail();
  // Only fixed, verified conditions are reportable; unknown failures may be harness faults.
  if (findings.some(x => !KNOWN.has(x.src))) fail();
  if (info.result === 'FAILED' && !findings.some(x => x.result === 'FAILURE')) fail();
  if (info.result === 'WARNING' && !findings.some(x => x.result === 'WARNING')) fail();
  if (info.result === 'REVIEW' && !findings.some(x => x.result === 'REVIEW')) fail();
  for (const name of new Set(findings.map(x => x.src))) console.log(`conformance ${spec.label} condition ${name}`);
  console.log(`conformance ${spec.label} ${info.result}`);
  return false;
}
async function interact(page, url, suite, issuer) {
  let callback = false; let unsafe = false;
  const onRequest = req => {
    if (!req.isNavigationRequest() || req.frame() !== page.mainFrame()) return;
    try {
      const u = new URL(req.url());
      if (u.origin === suite && u.pathname === '/test/a/hatidbasic/callback' && !u.username && !u.password && !u.hash) callback = true;
      else if (u.origin !== issuer) unsafe = true;
    } catch { unsafe = true; }
  };
  const guard = async route => {
    const req = route.request();
    try {
      const u = new URL(req.url());
      const allowedOrigin = u.origin === issuer || u.origin === suite;
      const allowedNavigation = u.origin === issuer ||
        (u.origin === suite && u.pathname === '/test/a/hatidbasic/callback' && !u.hash);
      if (u.username || u.password || !allowedOrigin || (req.isNavigationRequest() && !allowedNavigation)) {
        unsafe = true; await route.abort(); return;
      }
    } catch { unsafe = true; await route.abort(); return; }
    await route.continue();
  };
  await page.route('**/*', guard);
  page.on('request', onRequest);
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20000 });
    await page.getByRole('button', { name: 'Sign in with a passkey', exact: true }).click({ timeout: 20000 });
    await page.getByRole('button', { name: 'Allow', exact: true }).click({ timeout: 20000 });
    await page.waitForURL(u => u.origin === suite && u.pathname === '/test/a/hatidbasic/callback', { timeout: 20000 });
    if (!callback || unsafe) fail();
  } finally { page.off('request', onRequest); await page.unroute('**/*', guard); }
}
async function one(spec, ctx) {
  checkAbort(ctx.signal);
  const call = (path, method, body) => request(ctx.suite, ctx.ca, path, method, body, ctx.signal);
  ctx.phase = `${spec.label} plan-create`;
  const params = new URLSearchParams({ planName: spec.plan, variant: JSON.stringify(spec.variant) });
  // Static client algorithm preferences are not consumed by this OP test's signature verifier;
  // it verifies the token's actual JWS algorithm against the discovered JWKS.
  const config = { alias: spec.alias, server: { discoveryUrl: `${ctx.issuer}/.well-known/openid-configuration` }, client: { client_id: ctx.clientId, client_secret: ctx.clientSecret } };
  const created = await call(`/api/plan?${params}`, 'POST', config);
  const planId = identifier(created?.id);
  const modules = created?.modules;
  if (created?.name !== spec.plan || !Array.isArray(modules) || modules.filter(x => x.testModule === spec.module).length !== 1) fail();
  ctx.phase = `${spec.label} runner-create`;
  const testParams = new URLSearchParams({ test: spec.module, plan: planId });
  const test = await call(`/api/runner?${testParams}`, 'POST');
  if (test?.name !== spec.module) fail();
  const id = identifier(test.id); let visited = false;
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    checkAbort(ctx.signal);
    ctx.phase = `${spec.label} info`;
    const info = await call(`/api/info/${id}`);
    if (info?.testName !== spec.module || !info.variant || Object.entries(spec.expected).some(([k, v]) => info.variant[k] !== v)) fail();
    if (info.status === 'FINISHED') {
      if (spec.label === 'basic' && info.result === 'PASSED' && !visited) fail();
      ctx.phase = `${spec.label} log-classify`;
      const logs = await call(`/api/log/${id}`);
      const result = classify(info, logs, spec);
      if (result) console.log(`conformance ${spec.label} PASSED`);
      return result;
    }
    if (!['NOT_YET_CREATED', 'CREATED', 'CONFIGURED', 'RUNNING', 'WAITING'].includes(info.status)) fail();
    if (spec.label === 'basic' && info.status === 'WAITING' && !visited) {
      ctx.phase = `${spec.label} browser`;
      const browser = await call(`/api/runner/browser/${id}`);
      if (!Array.isArray(browser?.urls) || browser.urls.length > 1) fail();
      if (browser.urls.length === 1) {
        const url = checkAuthorization(browser.urls[0], ctx.issuer, ctx.suite, ctx.clientId);
        checkAbort(ctx.signal);
        await interact(ctx.page, url, ctx.suite, ctx.issuer);
        checkAbort(ctx.signal);
        await call(`/api/runner/browser/${id}/visit?${new URLSearchParams({ url })}`, 'POST');
        visited = true;
      }
    }
    await pause(250, ctx.signal);
  }
  fail();
}
async function runCases(input) {
  const ctx = { ...input, phase: 'input' };
  try {
    origin(ctx.suite); origin(ctx.issuer);
    if (!Buffer.isBuffer(ctx.ca) || !ctx.ca.length || !ctx.page || typeof ctx.clientId !== 'string' || !ctx.clientId || typeof ctx.clientSecret !== 'string' || !ctx.clientSecret) fail();
    let ok = true;
    for (const spec of CASES) { checkAbort(ctx.signal); const result = await one(spec, ctx); ok = result && ok; }
    return ok;
  } catch { console.log(`conformance harness failure ${ctx.phase}`); throw new Error('conformance harness failure'); }
}
module.exports = { runCases, _test: { CASES, checkAuthorization, classify, origin, interact, request, pause } };
