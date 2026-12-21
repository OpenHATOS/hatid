#!/usr/bin/env node
// Cancellation test for recovery-smoke.cjs (#20 S1). It runs the real smoke, unchanged, with a mock
// `docker` on PATH and a stub `playwright` module, so it needs no container engine, image or
// browser. For each case it waits until the smoke has claimed its first project (the mock has
// accepted `compose up` and holds that project's resources), then sends a signal to the smoke
// process only. It asserts:
//   - the exit status: 130 for SIGINT, 143 for SIGTERM;
//   - the mock holds no resources left for any project, and `compose down` ran for the claimed one;
//   - the smoke's temp base directory is empty, so the run's temp directory was removed;
//   - the output names the interruption and never prints the mock's setup link or token.
// The last case sends a second signal while `compose down` is still running. The cleanup must
// finish anyway, and the first signal's status must stand.
//
// Usage: node deploy/compose/smoke/signal-cleanup-test.cjs

'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');

const SMOKE = path.join(__dirname, 'recovery-smoke.cjs');
const SECRET_MARKER = 'MOCK_SETUP_TOKEN_0123456789abcdef';
const CASE_TIMEOUT_MS = 90000;

// The mock engine. It answers only the commands the smoke issues before and during teardown, and
// it keeps each project's resources in a JSON file so that the test can check what is left.
const MOCK_DOCKER = `#!${process.execPath}
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const stateDir = process.env.MOCK_ENGINE_STATE;
const logFile = process.env.MOCK_ENGINE_LOG;
const argv = process.argv.slice(2);
const LABEL = 'label=com.docker.compose.project=';
fs.appendFileSync(logFile, JSON.stringify(argv) + '\\n');
const sleep = ms => new Promise(r => setTimeout(r, ms));
const file = p => path.join(stateDir, p + '.json');
const load = p => (fs.existsSync(file(p)) ? JSON.parse(fs.readFileSync(file(p), 'utf8')) : null);
const projectFilter = () => {
  const hit = argv.find(a => a.startsWith(LABEL));
  return hit ? hit.slice(LABEL.length) : null;
};
const out = s => process.stdout.write(s);

async function main() {
  if (argv[0] === 'image' && argv[1] === 'inspect') {
    out(JSON.stringify([{ Id: 'sha256:' + '0'.repeat(64), Config: { User: '65532:65532', Labels: { 'org.opencontainers.image.title': 'hatid', 'org.opencontainers.image.version': '0.0.0-mock' } } }]));
    return 0;
  }
  if (argv[0] === 'compose') {
    const at = argv.indexOf('-p');
    const project = argv[at + 1];
    const sub = argv[at + 2];
    if (sub === 'up') {
      fs.writeFileSync(file(project), JSON.stringify({
        containers: [{ id: project + '-hatid-id', name: project + '-hatid-1' }],
        volumes: [project + '_hatid-data'],
        networks: [project + '_default'],
      }));
      // A fake setup link, printed only into captured output. The smoke must never print it.
      out('Setup link: http://localhost:1/setup?token=' + ${JSON.stringify(SECRET_MARKER)} + '\\n');
      await sleep(60000); // a slow first start, until the smoke stops this process
      return 0;
    }
    if (sub === 'down') {
      const delay = Number(process.env.MOCK_DOWN_DELAY_MS || 0);
      if (delay) await sleep(delay);
      fs.rmSync(file(project), { force: true });
      return 0;
    }
    return 0;
  }
  if (argv[0] === 'ps') {
    const s = load(projectFilter());
    for (const c of s ? s.containers : []) out(argv.includes('-q') ? c.id + '\\n' : c.id + ' ' + c.name + '\\n');
    return 0;
  }
  if (argv[0] === 'volume' && argv[1] === 'ls') {
    const s = load(projectFilter());
    for (const v of s ? s.volumes : []) out(v + '\\n');
    return 0;
  }
  if (argv[0] === 'network' && argv[1] === 'ls') {
    const s = load(projectFilter());
    for (const n of s ? s.networks : []) out(n + '\\n');
    return 0;
  }
  return 0;
}

main().then(code => { process.exitCode = code; });
`;

const STUB_PLAYWRIGHT = `'use strict';
// Stub: the cancellation test never reaches a page. A launched "browser" only has close().
exports.chromium = {
  launch: async () => ({ close: async () => {} }),
};
`;

let failures = 0;
const ok = msg => console.log(`ok   - ${msg}`);
const bad = msg => {
  failures++;
  console.log(`FAIL - ${msg}`);
};
const check = (cond, msg) => (cond ? ok(msg) : bad(msg));

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

async function waitFor(pred, what, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (!pred()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await sleep(100);
  }
}

function stateFiles(dir) {
  return fs.readdirSync(dir).filter(f => f.endsWith('.json'));
}

function readLog(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
}

async function runCase({ name, signal, expectExit, secondSignal = null, downDelayMs = 0 }, scratch) {
  const work = await fsp.mkdtemp(path.join(scratch, 'case-'));
  const bin = path.join(work, 'bin');
  const stubs = path.join(work, 'node_modules', 'playwright');
  const state = path.join(work, 'state');
  const base = path.join(work, 'smoke-tmp');
  const engineLog = path.join(work, 'engine.log');
  await fsp.mkdir(bin, { mode: 0o700 });
  await fsp.mkdir(stubs, { recursive: true });
  await fsp.mkdir(state, { mode: 0o700 });
  await fsp.mkdir(base, { mode: 0o700 });
  await fsp.writeFile(path.join(bin, 'docker'), MOCK_DOCKER, { mode: 0o755 });
  await fsp.writeFile(path.join(stubs, 'index.js'), STUB_PLAYWRIGHT);
  await fsp.writeFile(engineLog, '');

  const env = {
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    NODE_PATH: path.join(work, 'node_modules'),
    HATID_IMAGE: 'localhost/hatid:mock',
    HATID_SMOKE_CHROME: path.join(work, 'no-browser'),
    HATID_SMOKE_TMPDIR: base,
    MOCK_ENGINE_STATE: state,
    MOCK_ENGINE_LOG: engineLog,
    MOCK_DOWN_DELAY_MS: String(downDelayMs),
  };
  const child = spawn(process.execPath, [SMOKE, '--engine', 'docker-compose', '--store', 'sqlite', '--transport', 'http'], {
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', c => (output += c));
  child.stderr.on('data', c => (output += c));
  const exited = once(child, 'exit');

  // Wait for the first stage: the mock has accepted `compose up` and the project is claimed.
  await waitFor(() => stateFiles(state).length === 1 && readLog(engineLog).some(a => a.includes('up')), 'first stage', CASE_TIMEOUT_MS);
  const signalledAt = Date.now();
  child.kill(signal);

  if (secondSignal) {
    // A second signal only once `compose down` is running. The cleanup must not be stopped by it.
    await waitFor(() => readLog(engineLog).some(a => a.includes('down')), 'compose down', CASE_TIMEOUT_MS);
    child.kill(secondSignal);
  }

  const timer = setTimeout(() => child.kill('SIGKILL'), CASE_TIMEOUT_MS);
  const [code, sig] = await exited;
  clearTimeout(timer);
  // The work child sleeps for a minute, so a run that never stops it would take that long to exit.
  check(Date.now() - signalledAt < 30000, `${name}: exits promptly after the signal (work children are stopped)`);
  check(code === expectExit && sig === null, `${name}: exits ${expectExit} (got ${code === null ? 'signal ' + sig : code})`);
  check(!output.includes(SECRET_MARKER) && !output.includes('setup?token='), `${name}: no setup link or token is printed`);
  check(output.includes(`FAIL stage=sqlite:first-start error=interrupted by ${signal}`), `${name}: names the interruption`);
  check(output.includes('temp directory removed'), `${name}: temp directory removal is reported`);
  const leftover = stateFiles(state);
  check(leftover.length === 0, `${name}: no owned project resources left (${leftover.length} left)`);
  const downs = readLog(engineLog).filter(a => a.includes('down') && a.includes('--volumes'));
  check(downs.length === 1, `${name}: compose down with --volumes ran once for the claimed project`);
  check((await fsp.readdir(base)).length === 0, `${name}: smoke temp base is empty`);
  await fsp.rm(work, { recursive: true, force: true });
}

async function main() {
  const scratch = await fsp.mkdtemp(path.join(os.tmpdir(), 'hatid-signal-test-'));
  try {
    await runCase({ name: 'SIGINT during first start', signal: 'SIGINT', expectExit: 130 }, scratch);
    await runCase({ name: 'SIGTERM during first start', signal: 'SIGTERM', expectExit: 143 }, scratch);
    await runCase({
      name: 'SIGINT, then SIGTERM during compose down',
      signal: 'SIGINT',
      expectExit: 130,
      secondSignal: 'SIGTERM',
      downDelayMs: 1500,
    }, scratch);
  } finally {
    await fsp.rm(scratch, { recursive: true, force: true });
  }
  if (failures) {
    console.log(`signal-cleanup-test: ${failures} check(s) failed`);
    process.exitCode = 1;
  } else {
    console.log('signal-cleanup-test: all checks passed');
  }
}

main().catch(err => {
  console.log(`FAIL - harness error: ${err.message}`);
  process.exitCode = 1;
});
