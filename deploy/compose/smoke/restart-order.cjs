'use strict';
// Restart order for the Compose recovery smoke (#25). Pure orchestration: the caller supplies the
// operations, so this module starts no container and reads no log. recovery-smoke.cjs supplies
// real operations, and restart-order-test.cjs supplies synthetic ones.
//
// SQLite has one service, so it restarts that service. PostgreSQL is ordered explicitly: hatid is
// stopped first, so it never runs against a database that is restarting; PostgreSQL restarts alone
// and must be healthy; only then does hatid start, and it must reach healthy. This does not depend
// on how a Compose version orders `restart` across dependent services.
//
// Each restart or start must change the container's StartedAt, so a no-op cannot pass. The first
// failing step stops the plan, calls onFailure(service) once (the caller prints the safe category
// diagnostic), and rejects with a fixed message. The message never carries the operation's own
// error text, because that text may come from a log.

const PLANS = {
  sqlite: [
    { op: 'composeRestart', service: 'hatid' },
    { op: 'waitHealthy', service: 'hatid' },
  ],
  postgres: [
    { op: 'stop', service: 'hatid' },
    { op: 'assertStopped', services: ['hatid'] },
    { op: 'restart', service: 'postgres' },
    { op: 'waitHealthy', service: 'postgres' },
    { op: 'start', service: 'hatid' },
    { op: 'waitHealthy', service: 'hatid' },
  ],
};

// A fresh copy each call, so a caller cannot change the shared plan.
function restartPlan(store) {
  if (!Object.prototype.hasOwnProperty.call(PLANS, store)) throw new Error('unknown store for restart');
  return PLANS[store].map(step => ({ ...step, services: step.services ? [...step.services] : undefined }));
}

const RESTARTS = new Set(['composeRestart', 'restart', 'start']);

async function execute(step, ops) {
  if (step.op === 'assertStopped') return ops.assertStopped(step.services);
  if (step.op === 'waitHealthy') return ops.waitHealthy(step.service);
  if (step.op === 'stop') return ops.stop(step.service);
  if (RESTARTS.has(step.op)) {
    const before = await ops.startedAt(step.service);
    await ops[step.op](step.service);
    const after = await ops.startedAt(step.service);
    if (!after || after === before) throw new Error('container did not start again');
    return undefined;
  }
  throw new Error('unknown restart step');
}

// Runs the store's plan in order. Resolves with the number of steps run. On failure the plan stops
// at the failing step, onFailure(service) is awaited once, and the rejection names the store, the
// operation and the service, with no operation text.
async function runRestartPlan(store, ops, { onFailure } = {}) {
  const plan = restartPlan(store);
  let index = 0;
  try {
    for (index = 0; index < plan.length; index++) {
      await execute(plan[index], ops);
    }
  } catch {
    const step = plan[index];
    const service = step.service || step.services[0];
    // A diagnostic that fails must not replace the restart failure, so its error is dropped here.
    if (onFailure) {
      try {
        await onFailure(service);
      } catch {}
    }
    throw new Error(`${store} restart failed at ${step.op} ${service}`);
  }
  return plan.length;
}

module.exports = { restartPlan, runRestartPlan };
