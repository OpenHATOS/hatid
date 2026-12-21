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
