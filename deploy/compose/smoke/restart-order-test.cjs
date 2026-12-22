#!/usr/bin/env node
// Synthetic regression test for the restart order in restart-order.cjs (#25). It imports the real
// module and drives it with fake operations. No container engine, image, browser or network is
// used, and nothing waits on a timer, so the result does not depend on machine speed.
//
// It asserts:
//   - PostgreSQL order: hatid stopped and verified stopped, postgres restarted alone and healthy,
//     then hatid started and healthy;
//   - a failure stops the plan at that step: hatid is never started while postgres is unhealthy,
//     and a stop that is not verified never reaches the restart;
//   - onFailure receives the failing service once, and a failing onFailure does not change the
//     rejection;
//   - a restart that does not change StartedAt is a failure, not a pass;
//   - SQLite restarts only hatid, and its wait is strict;
//   - the rejection is fixed text: no operation error text (which may come from a log) is carried
//     over, even when the operation's own message holds a marker;
//   - an unknown store is refused.
//
// Usage: node deploy/compose/smoke/restart-order-test.cjs

'use strict';

const { restartPlan, runRestartPlan } = require('./restart-order.cjs');

const RAW_MARKER = 'RAW_LOG_MARKER_SHOULD_NOT_APPEAR';

let failures = 0;
const check = (cond, msg) => {
  if (cond) console.log(`ok   - ${msg}`);
  else {
    failures++;
    console.log(`FAIL - ${msg}`);
  }
};

// Fake operations. Each call that changes a container is logged as `op:service`. `failAt` names one
// call that throws an error carrying RAW_MARKER. `noStartChange` names a restart whose StartedAt
// does not move.
function fakeOps(log, { failAt = null, noStartChange = null } = {}) {
  const started = { hatid: 1, postgres: 1 };
  const step = (name, arg) => {
    const key = `${name}:${arg}`;
    log.push(key);
    if (failAt === key) throw new Error(`mock failure ${RAW_MARKER}`);
  };
  const bump = (name, service) => {
    step(name, service);
    if (noStartChange !== `${name}:${service}`) started[service]++;
  };
  return {
    stop: async service => step('stop', service),
    start: async service => bump('start', service),
    restart: async service => bump('restart', service),
    composeRestart: async service => bump('composeRestart', service),
    assertStopped: async services => step('assertStopped', services.join('+')),
    waitHealthy: async service => step('waitHealthy', service),
    startedAt: async service => `${service}-${started[service]}`,
  };
}

const reject = async promise => {
  try {
    await promise;
    return null;
  } catch (err) {
    return err;
  }
};

async function main() {
  // 1. PostgreSQL: exact order, and every step runs once.
  {
    const log = [];
    const reported = [];
    const n = await runRestartPlan('postgres', fakeOps(log), { onFailure: s => reported.push(s) });
    check(n === 6, 'postgres: six steps run');
    check(
      JSON.stringify(log) === JSON.stringify([
        'stop:hatid',
        'assertStopped:hatid',
        'restart:postgres',
        'waitHealthy:postgres',
        'start:hatid',
        'waitHealthy:hatid',
      ]),
      'postgres: hatid stopped and verified, postgres restarted and healthy, then hatid started and healthy',
    );
    check(reported.length === 0, 'postgres: no failure reported on success');
  }

  // 2. PostgreSQL: postgres never healthy, so hatid is not started.
  {
    const log = [];
    const reported = [];
    const err = await reject(runRestartPlan('postgres', fakeOps(log, { failAt: 'waitHealthy:postgres' }), { onFailure: s => reported.push(s) }));
    check(err !== null, 'postgres unhealthy: the run rejects');
    check(!log.includes('start:hatid') && !log.includes('waitHealthy:hatid'), 'postgres unhealthy: hatid is never started');
    check(JSON.stringify(reported) === JSON.stringify(['postgres']), 'postgres unhealthy: onFailure names postgres once');
    check(err && err.message === 'postgres restart failed at waitHealthy postgres', 'postgres unhealthy: fixed rejection text');
  }

  // 3. PostgreSQL: hatid stop is not verified, so postgres is not restarted.
  {
    const log = [];
    const reported = [];
    const err = await reject(runRestartPlan('postgres', fakeOps(log, { failAt: 'assertStopped:hatid' }), { onFailure: s => reported.push(s) }));
    check(err !== null, 'hatid not verified stopped: the run rejects');
    check(!log.includes('restart:postgres') && !log.includes('start:hatid'), 'hatid not verified stopped: nothing else runs');
    check(JSON.stringify(reported) === JSON.stringify(['hatid']), 'hatid not verified stopped: onFailure names hatid once');
  }

  // 4. PostgreSQL: restart that does not change StartedAt is a failure.
  {
    const log = [];
    const reported = [];
    const err = await reject(runRestartPlan('postgres', fakeOps(log, { noStartChange: 'restart:postgres' }), { onFailure: s => reported.push(s) }));
    check(err !== null, 'postgres restart with unchanged StartedAt: the run rejects');
    check(!log.includes('waitHealthy:postgres') && !log.includes('start:hatid'), 'postgres restart with unchanged StartedAt: the plan stops there');
    check(JSON.stringify(reported) === JSON.stringify(['postgres']), 'postgres restart with unchanged StartedAt: onFailure names postgres');
  }

  // 5. PostgreSQL: hatid start fails, and its strict wait is the last step.
  {
    const log = [];
    const reported = [];
    const err = await reject(runRestartPlan('postgres', fakeOps(log, { failAt: 'start:hatid' }), { onFailure: s => reported.push(s) }));
    check(err !== null && !log.includes('waitHealthy:hatid'), 'hatid start fails: the strict wait for hatid does not run');
    check(JSON.stringify(reported) === JSON.stringify(['hatid']), 'hatid start fails: onFailure names hatid');
  }

  // 6. A failing diagnostic does not change the rejection, and the rejection never carries the raw text.
  {
    const log = [];
    const err = await reject(
      runRestartPlan('postgres', fakeOps(log, { failAt: 'waitHealthy:postgres' }), {
        onFailure: async () => {
          throw new Error('diagnostic failed');
        },
      }),
    );
    check(err && err.message === 'postgres restart failed at waitHealthy postgres', 'failing onFailure: rejection is still the fixed restart text');
    check(err && !err.message.includes(RAW_MARKER), 'failing operation: its raw message does not reach the rejection');
  }

  // 7. SQLite: restart of hatid only, with a strict wait, and no PostgreSQL operation.
  {
    const log = [];
    const n = await runRestartPlan('sqlite', fakeOps(log));
    check(n === 2, 'sqlite: two steps run');
    check(JSON.stringify(log) === JSON.stringify(['composeRestart:hatid', 'waitHealthy:hatid']), 'sqlite: only hatid is restarted, then waited for');
    check(!log.some(k => k.includes('postgres')), 'sqlite: no PostgreSQL operation runs');
  }

  // 8. SQLite: an unhealthy hatid is reported as hatid.
  {
    const log = [];
    const reported = [];
    const err = await reject(runRestartPlan('sqlite', fakeOps(log, { failAt: 'waitHealthy:hatid' }), { onFailure: s => reported.push(s) }));
    check(err !== null && JSON.stringify(reported) === JSON.stringify(['hatid']), 'sqlite unhealthy: onFailure names hatid');
    check(err && err.message === 'sqlite restart failed at waitHealthy hatid', 'sqlite unhealthy: fixed rejection text');
  }

  // 9. The plan is a copy, and an unknown store is refused.
  {
    const a = restartPlan('postgres');
    a[0].op = 'changed';
    a.pop();
    check(restartPlan('postgres')[0].op === 'stop' && restartPlan('postgres').length === 6, 'plan: a returned plan cannot change the next one');
    const err = await reject(runRestartPlan('mysql', fakeOps([])));
    check(err !== null && err.message === 'unknown store for restart', 'plan: an unknown store is refused');
  }

  if (failures) {
    console.log(`restart-order-test: ${failures} check(s) failed`);
    process.exitCode = 1;
  } else {
    console.log('restart-order-test: all checks passed');
  }
}

main().catch(err => {
  console.log(`FAIL - harness error: ${err.message}`);
  process.exitCode = 1;
});
