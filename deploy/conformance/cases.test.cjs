'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { runCases, _test: { CASES, classify, checkAuthorization, origin, interact } } = require('./cases.cjs');
const suite = 'https://127.0.0.1:1234', issuer = 'https://localhost:2345';
const client = 'synthetic-client';
const auth = () => { const u = new URL('/authorize', issuer); u.searchParams.set('client_id', client); u.searchParams.set('redirect_uri', `${suite}/test/a/hatidbasic/callback`); u.searchParams.set('response_type', 'code'); return u; };
const info = (spec, result = 'PASSED') => ({ testName: spec.module, variant: spec.expected, status: 'FINISHED', result });
const log = (src, result) => ({ src, result, msg: 'SYNTHETIC_SECRET_MARKER' });
test('authorization requires exact origin, callback, client and unique parameters', () => {
  assert.equal(checkAuthorization(auth().href, issuer, suite, client), auth().href);
  for (const change of [u => u.searchParams.append('client_id', client), u => u.searchParams.set('redirect_uri', `${suite}/other`), u => u.searchParams.set('client_id', 'other'), u => { u.hostname = 'evil.example'; }, u => { u.pathname = '/other'; }]) {
    const u = auth(); change(u); assert.throws(() => checkAuthorization(u.href, issuer, suite, client));
  }
  assert.throws(() => origin(`${issuer}/`));
});
test('persisted result and known evidence control classification without emitting raw data', () => {
  const spec = CASES[0]; const known = 'OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported';
  const old = console.log; const output = []; console.log = s => output.push(s);
  try {
    assert.equal(classify(info(spec, 'FAILED'), [log(known, 'FAILURE')], spec), false);
    assert.equal(classify(info(spec), [log('unknown', 'WARNING')], spec), true);
    assert.throws(() => classify(info(spec, 'FAILED'), [log(known, 'INFO')], spec));
    assert.throws(() => classify(info(spec, 'FAILED'), [log('UnknownCondition', 'FAILURE')], spec));
    assert.throws(() => classify(info(spec, 'SKIPPED'), [log(known, 'FAILURE')], spec));
    assert.throws(() => classify({ ...info(spec), testName: 'other' }, [log(known, 'SUCCESS')], spec));
    assert.throws(() => classify({ ...info(spec), variant: {} }, [log(known, 'SUCCESS')], spec));
    assert.throws(() => classify({ ...info(spec), status: 'INTERRUPTED' }, [log(known, 'FAILURE')], spec));
    assert.ok(!output.join(' ').includes('SYNTHETIC_SECRET_MARKER'));
  } finally { console.log = old; }
});
test('public failure is fixed and excludes untrusted values', async () => {
  await assert.rejects(runCases({ suite: 'SYNTHETIC_SECRET_MARKER' }), e => e.message === 'conformance harness failure');
});

test('interaction routes every request and rejects unsafe destinations without exposing them', async () => {
  const callback = `${suite}/test/a/hatidbasic/callback`;
  async function exercise(target, navigation, allowed) {
    let guard, listener, outcome;
    const frame = {};
    const page = {
      mainFrame: () => frame,
      route: async (_, fn) => { guard = fn; },
      unroute: async () => {},
      on: (_, fn) => { listener = fn; },
      off: () => {},
      goto: async () => {
        const req = { url: () => target, isNavigationRequest: () => navigation, frame: () => ({}) };
        await guard({ request: () => req, abort: async () => { outcome = 'abort'; }, continue: async () => { outcome = 'continue'; } });
        listener({ url: () => callback, isNavigationRequest: () => true, frame: () => frame });
      },
      getByRole: () => ({ click: async () => {} }),
      waitForURL: async () => {},
    };
    if (allowed) await interact(page, issuer, suite, issuer);
    else await assert.rejects(interact(page, issuer, suite, issuer), e => e.message === 'conformance harness failure');
    assert.equal(outcome, allowed ? 'continue' : 'abort');
  }
  for (const [target, navigation, allowed] of [
    [`${issuer}/asset`, false, true], [`${suite}/asset`, false, true],
    [callback, true, true], [`${issuer}/authorize`, true, true],
    [`${suite}/asset`, true, false], ['https://outside.example/asset', false, false],
    ['https://outside.example/', true, false], ['https://user:pass@localhost:2345/asset', false, false],
    ['invalid SYNTHETIC_SECRET_MARKER', false, false],
  ]) await exercise(target, navigation, allowed);
});

test('wall deadline stops a trickling response and successful requests clear the timer', async () => {
  const { EventEmitter } = require('node:events');
  const { request } = require('./cases.cjs')._test;
  let destroyed = false; let interval;
  const transport = { request: (_, __, callback) => {
    const req = new EventEmitter(); req.destroy = () => { destroyed = true; clearInterval(interval); };
    req.end = () => { const res = new EventEmitter(); res.statusCode = 200; res.destroy = () => clearInterval(interval); callback(res); interval = setInterval(() => res.emit('data', Buffer.from(' ')), 2); };
    return req;
  } };
  await assert.rejects(request(suite, Buffer.from('x'), '/', 'GET', undefined, undefined, transport, 30));
  assert.equal(destroyed, true);
  const success = { request: (_, __, callback) => {
    const req = new EventEmitter(); req.destroy = () => { destroyed = true; };
    req.end = () => { const res = new EventEmitter(); res.statusCode = 200; res.destroy = () => {}; callback(res); res.emit('end'); }; return req;
  } };
  destroyed = false;
  const originalSetTimeout = global.setTimeout; const originalClearTimeout = global.clearTimeout;
  let requestTimer; const cleared = [];
  global.setTimeout = (...args) => { requestTimer = originalSetTimeout(...args); return requestTimer; };
  global.clearTimeout = handle => { cleared.push(handle); return originalClearTimeout(handle); };
  try {
    assert.equal(await request(suite, Buffer.from('x'), '/', 'GET', undefined, undefined, success, 20), null);
    assert.ok(requestTimer);
    assert.ok(cleared.includes(requestTimer));
  } finally { global.setTimeout = originalSetTimeout; global.clearTimeout = originalClearTimeout; }
  await new Promise(resolve => setTimeout(resolve, 40));
  assert.equal(destroyed, false);
});

test('abort interrupts requests and pauses and prevents starting a pre-aborted run', async () => {
  const { EventEmitter } = require('node:events');
  const { request, pause } = require('./cases.cjs')._test;
  const controller = new AbortController(); let destroyed = false;
  const transport = { request: () => { const req = new EventEmitter(); req.end = () => {}; req.destroy = () => { destroyed = true; }; return req; } };
  const pending = request(suite, Buffer.from('x'), '/', 'GET', undefined, controller.signal, transport);
  controller.abort(); await assert.rejects(pending); assert.equal(destroyed, true);
  await assert.rejects(pause(100, controller.signal));
  await assert.rejects(runCases({ suite, issuer, ca: Buffer.from('x'), page: {}, clientId: client, clientSecret: 'synthetic', signal: controller.signal }));
});

test('known warning and review remain completed non-passes', () => {
  const spec = CASES[0]; const known = 'OIDCCCheckDiscEndpointClaimsSupported';
  for (const result of ['WARNING', 'REVIEW']) assert.equal(classify(info(spec, result), [log(known, result)], spec), false);
});

test('interrupt during polling prevents the next case', async () => {
  const https = require('node:https'); const { EventEmitter } = require('node:events');
  const original = https.request; const controller = new AbortController(); let calls = 0;
  https.request = (url, options, callback) => {
    calls++;
    const req = new EventEmitter(); req.destroy = () => {};
    req.end = () => queueMicrotask(() => {
      const res = new EventEmitter(); res.statusCode = 200; res.destroy = () => {}; callback(res);
      const value = calls === 1 ? { id: 'plan', name: CASES[0].plan, modules: [{ testModule: CASES[0].module }] } : calls === 2 ? { id: 'test', name: CASES[0].module } : { ...info(CASES[0]), status: 'RUNNING' };
      res.emit('data', Buffer.from(JSON.stringify(value))); res.emit('end');
      if (calls === 3) controller.abort();
    });
    return req;
  };
  try {
    await assert.rejects(runCases({ suite, issuer, ca: Buffer.from('x'), page: {}, clientId: client, clientSecret: 'synthetic', signal: controller.signal }));
    assert.equal(calls, 3);
  } finally { https.request = original; }
});
