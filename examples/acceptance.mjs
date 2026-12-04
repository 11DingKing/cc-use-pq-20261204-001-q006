import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { annex, legacyResolver, main, neighbor, nextResolver, packet, policy, rdnss, ready,
  router, stamp, terminal, unknownMAC } from './lab.mjs';

const directory = mkdtempSync(join(tmpdir(), 'townlink-demo-'));
const file = join(directory, 'verified.sqlite');
function invoke(command, input, reference) {
  const outcome = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', 'bin/townlink.mjs',
    '--db', file, '--at', stamp(reference), command], { input: JSON.stringify(input), encoding: 'utf8', timeout: 5000 });
  if (outcome.status !== 0) throw new Error(command + ' ' + (outcome.stderr || outcome.error));
  return JSON.parse(outcome.stdout);
}

try {
  invoke('initial', policy(), 0);
  invoke('capture', ready('first', 2), 3);
  const initial = invoke('status', { scope: main }, 4);
  assert.equal(initial.state, 'ready');
  invoke('capture', packet('incorrect', [neighbor('unexpected', 5, { mac: unknownMAC })]), 6);
  const alert = invoke('status', { scope: main }, 6);
  assert.equal(alert.state, 'blocked');
  invoke('incident', { id: 'desk-check', owner: 'desk', operator: 'ops', scope: main, code: 'neighbor_blocked',
    key: terminal }, 7);
  invoke('capture', packet('confirmed', [neighbor('renewed', 10)]), 10);
  const resolution = invoke('incident-resolve', { id: 'desk-check', operator: 'desk',
    decision: 'recovered', note: '现场重新核对到登记端口和设备' }, 11);
  assert.deepEqual(resolution.evidence, ['renewed']);
  assert.equal(invoke('status', { scope: annex }, 11).state, 'unobserved');
  const history = invoke('timeline', { scope: main, start: stamp(1), end: stamp(12) }, 12);
  assert.deepEqual(history.periods.map(({ decision }) => decision.state), ['unobserved', 'ready', 'blocked', 'ready']);
  invoke('capture', packet('resolver-cutover', [router('cutover-router', 13, {
    routerSeconds: 0, prefixes: [], dns: [rdnss(nextResolver, 40)],
  })]), 13);
  const cutover = invoke('status', { scope: main }, 14);
  assert.equal(cutover.defaultRoutes[0].kind, 'withdrawn');
  assert.deepEqual(cutover.gaps.map((gap) => gap.code).filter((code) => code.startsWith('resolver_purpose:')),
    ['resolver_purpose:superseded']);
  assert.equal(cutover.dns.purposes.find((entry) => entry.purpose === 'kiosk').kind, 'covered');
  invoke('capture', packet('resolver-keep-legacy', [router('dual-router', 15, {
    dns: [rdnss(legacyResolver, 40), rdnss(nextResolver, 40)],
  })]), 15);
  const maintained = invoke('status', { scope: main }, 16);
  assert.deepEqual(maintained.dns.purposes.map((entry) => entry.kind), ['covered', 'covered']);
  const forecast = invoke('horizon', { scope: main, end: stamp(40) }, 16);
  assert.equal(forecast.spans[0].dns.every((entry) => entry.kind === 'covered'), true);
  const verified = invoke('verify', {}, 16);
  assert.equal(verified.sequence, 8);
  console.log(JSON.stringify({ initial: initial.state, detected: alert.state, recovered: resolution.decision,
    historicalStates: history.periods.length, cutoverGap: cutover.gaps.length,
    maintainedPurposes: maintained.dns.purposes.length, verifiedOperations: verified.sequence }));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
