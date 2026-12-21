'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { ownedLabel, removeContainer, suitePort, waitFor, safeEnv, diagnostic, writeStorePasswords } = require('./spike.cjs');

const token = 'synthetic-owner';
const name = 'h59-m-synthetic';
const goodInspect = JSON.stringify([{ Config: { Labels: { 'org.openhatos.conformance.run': token } } }]);

test('ownership checks fail closed on malformed or foreign inspection', () => {
  assert.equal(ownedLabel(goodInspect, token), true);
  for (const text of ['', '{}', '[]', '[{}]', goodInspect]) assert.equal(ownedLabel(text, 'other'), false);
});

test('cleanup only removes the exact owned container and verifies absence', async () => {
  const calls = [];
  const responses = [name, goodInspect, '', '', ''];
  const exec = async (cmd, args) => { calls.push([cmd, ...args]); return responses.shift(); };
  await removeContainer(name, token, exec, {});
  assert.deepEqual(calls.map(c => c[1]), ['ps', 'inspect', 'stop', 'rm', 'ps']);
  assert.deepEqual(calls[3].slice(1), ['rm', '-v', name]);
});

test('cleanup refuses foreign ownership, ambiguity, and remaining container', async () => {
  for (const responses of [[name, goodInspect], [`${name}\nforeign`], [name, goodInspect, '', '', name]]) {
    const calls = [];
    const exec = async (_cmd, args) => { calls.push(args[0]); return responses.shift(); };
    const owner = responses.length === 2 ? 'foreign' : token;
    await assert.rejects(removeContainer(name, owner, exec, {}));
    if (owner === 'foreign' || calls.length === 1) assert.equal(calls.includes('rm'), false);
  }
});

test('cleanup propagates command failure and accepts already absent container', async () => {
  await removeContainer(name, token, async () => '', {});
  await assert.rejects(removeContainer(name, token, async () => { throw new Error('synthetic-secret'); }, {}));
});

test('only a loopback port mapping is accepted', () => {
  assert.equal(suitePort('127.0.0.1:12345\n'), 12345);
  for (const value of ['0.0.0.0:12345', '[::1]:12', '127.0.0.1:0', '127.0.0.1:65536', '127.0.0.1:1\n127.0.0.1:2']) assert.throws(() => suitePort(value));
});

test('readiness retries errors and stops on interruption', async () => {
  let count = 0;
  await waitFor(async () => { if (++count === 1) throw new Error('synthetic-secret'); return true; }, () => false, 2000);
  assert.equal(count, 2);
  await assert.rejects(waitFor(async () => true, () => true, 1000));
});

test('top-level failures print only fixed diagnostics', async () => {
  const fs = require('node:fs/promises');
  const os = require('node:os');
  const path = require('node:path');
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'h59-negative-'));
  try {
    const child = spawnSync(process.execPath, [require.resolve('./spike.cjs')], {
      env: { PATH: process.env.PATH, HOME: tmp, TMPDIR: tmp, HATID_SERVER_BIN: 'synthetic-secret', CHROME_BIN: 'synthetic-secret' }, encoding: 'utf8', timeout: 10000,
    });
    assert.equal(child.status, 2);
    assert.equal(child.stdout, 'conformance: starting\nconformance: failure: setup\n');
    assert.equal(child.stderr, '');
  } finally { await fs.rm(tmp, { recursive: true, force: true }); }
});

test('child environment drops synthetic credentials and diagnostic rejects arbitrary text', () => {
  process.env.CONFORMANCE_TEST_SECRET = 'synthetic-secret';
  try {
    assert.equal(safeEnv().CONFORMANCE_TEST_SECRET, undefined);
    assert.throws(() => diagnostic('synthetic-secret'));
  } finally { delete process.env.CONFORMANCE_TEST_SECRET; }
});

test('store password files are private, per-run, and consistent', async () => {
  const fs = require('node:fs/promises');
  const os = require('node:os');
  const path = require('node:path');
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'h59-test-'));
  try {
    const dirs = await Promise.all(['one', 'two'].map(async name => {
      const dir = path.join(tmp, name);
      await fs.mkdir(dir, { mode: 0o700 });
      const exposed = path.join(dir, 'tls');
      await fs.mkdir(exposed, { mode: 0o700 });
      const passwordFile = await writeStorePasswords(dir, exposed);
      const argFile = path.join(exposed, 'java-passwords.args');
      for (const file of [passwordFile, argFile]) assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
      const password = (await fs.readFile(passwordFile, 'utf8')).trim();
      assert.ok(/^[a-f0-9]{64}$/.test(password));
      assert.ok((await fs.readFile(argFile, 'utf8')) === `-Dserver.ssl.key-store-password=${password}\n-Djavax.net.ssl.trustStorePassword=${password}\n`);
      assert.deepEqual(await fs.readdir(exposed), ['java-passwords.args']);
      return password;
    }));
    assert.ok(dirs[0] !== dirs[1]);
  } finally { await fs.rm(tmp, { recursive: true, force: true }); }
});

test('Mongo startup uses a private file and official entrypoint without secret arguments', () => {
  const { mongoArgs } = require('./spike.cjs');
  const args = mongoArgs('synthetic-container', token, 'pin');
  assert.ok(args.includes('pin:/run/run-local-pin:ro,Z'));
  assert.ok(args.includes('MONGO_INITDB_ROOT_PASSWORD_FILE=/dev/shm/init-pin'));
  assert.ok(args.includes('--pull=never'));
  assert.ok(args.some(arg => arg.includes('install -m 0400 -o mongodb') && arg.includes('exec /usr/local/bin/docker-entrypoint.sh mongod')));
  assert.ok(!args.some(arg => /MONGO_INITDB_ROOT_PASSWORD=/.test(arg)));
  assert.ok(!args.some(arg => /mongodb(?:\+srv)?:\/\//i.test(arg)));
  assert.ok(args.filter(arg => arg.includes('MONGO_INITDB_ROOT_PASSWORD_FILE=')).length === 1);
});
