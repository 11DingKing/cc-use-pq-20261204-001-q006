import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execute } from '../lib/service.mjs';
import { annex, at, backupAdvertisement, dnsPolicy, foreignResolver, heartbeat, legacyResolver, main,
  neighbor, nextResolver, packet, policy, prefix, rdnss, ready, router, secondary, stamp } from '../examples/lab.mjs';

function setup(t, draft = policy()) {
  const dir = mkdtempSync(join(tmpdir(), 'townlink-rdnss-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'work.sqlite');
  const run = (action, body, seconds) => execute(path, action, body, at(seconds));
  run('initial', draft, 0);
  return run;
}

function dnsOf(report, address) {
  return report.dns.resolvers.find((entry) => entry.address === address);
}

function purposeOf(report, name) {
  return report.dns.purposes.find((entry) => entry.purpose === name);
}

test('default-route withdrawal leaves a still-qualified RDNSS promise in force', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('route-off', [router('no-route', 10, {
    routerSeconds: 0,
    prefixes: [],
    dns: [rdnss(legacyResolver, 50)],
  })]), 11);
  const view = run('status', { scope: main }, 12);
  assert.equal(view.defaultRoutes[0].kind, 'withdrawn');
  assert.equal(dnsOf(view, legacyResolver).kind, 'active');
  assert.equal(dnsOf(view, legacyResolver).candidates[0].kind, 'active');
  assert.deepEqual(view.gaps.map(({ code }) => code), ['no_default_route']);
  assert.equal(view.state, 'incomplete');
});

test('RDNSS withdrawal alone does not withdraw the default route or prefix', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('dns-off', [router('dns-stopped', 10, { dns: [rdnss(legacyResolver, 0)] })]), 11);
  const view = run('status', { scope: main }, 12);
  assert.equal(view.defaultRoutes[0].kind, 'active');
  assert.equal(view.advertised[0].kind, 'preferred');
  assert.equal(dnsOf(view, legacyResolver).kind, 'withdrawn');
  assert.equal(dnsOf(view, legacyResolver).candidates[0].kind, 'withdrawn');
  assert.deepEqual(view.gaps.map(({ code }) => code).sort(),
    ['resolver_purpose:withdrawn', 'resolver_purpose:withdrawn']);
});

test('a replacement resolver qualified only for kiosk keeps the counter promise open', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('cutover', [router('new-service', 10, {
    dns: [rdnss(nextResolver, 40)],
  })]), 11);
  const view = run('status', { scope: main }, 12);
  assert.equal(dnsOf(view, nextResolver).kind, 'active');
  assert.equal(dnsOf(view, legacyResolver).kind, 'superseded');
  assert.equal(dnsOf(view, legacyResolver).candidates[0].kind, 'superseded');
  assert.equal(purposeOf(view, 'kiosk').kind, 'covered');
  assert.deepEqual(purposeOf(view, 'kiosk').resolvers, [nextResolver]);
  const counter = purposeOf(view, 'counter');
  assert.equal(counter.kind, 'superseded');
  assert.deepEqual(counter.resolvers, []);
  assert.deepEqual(view.gaps, [{ code: 'resolver_purpose:superseded', key: 'counter' }]);
  assert.equal(view.state, 'incomplete');
});

test('restoring the legacy advertisement after cutover covers every purpose again', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('cutover', [router('new-service', 10, {
    dns: [rdnss(nextResolver, 40)],
  })]), 11);
  run('capture', packet('keep-legacy', [router('both-services', 14, {
    dns: [rdnss(legacyResolver, 40), rdnss(nextResolver, 40)],
  })]), 15);
  const view = run('status', { scope: main }, 16);
  assert.deepEqual(view.dns.purposes.map((entry) => entry.kind).filter((kind) => kind !== 'covered'), []);
  assert.equal(view.state, 'ready');
  assert.deepEqual(purposeOf(view, 'kiosk').resolvers.sort(), [legacyResolver, nextResolver]);
});

test('a DNS lifetime shorter than the route lifetime is forecast before the route gap', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 4);
  run('capture', packet('short-dns', [router('brief', 8, { routerSeconds: 40, dns: [rdnss(legacyResolver, 8)] })]), 9);
  const forecast = run('horizon', { scope: main, end: stamp(60) }, 9);
  assert.equal(forecast.firstUnconfirmed, stamp(16));
  assert.equal(forecast.spans[0].state, 'ready');
  const dnsSpan = forecast.spans.find(({ from }) => from === stamp(16));
  assert.equal(dnsSpan.state, 'incomplete');
  assert.deepEqual(dnsSpan.gaps.map(({ code }) => code),
    ['resolver_purpose:expired', 'resolver_purpose:expired']);
  assert.deepEqual(dnsSpan.dns.map((entry) => ({ purpose: entry.purpose, kind: entry.kind })),
    [{ purpose: 'counter', kind: 'expired' }, { purpose: 'kiosk', kind: 'expired' }]);
  const later = forecast.spans.find(({ from }) => from === stamp(48));
  assert.equal(later.gaps.some(({ code }) => code === 'no_default_route'), true);
});

test('unregistered or foreign-segment DNS advice cannot stand in for local evidence', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('stranger', [router('foreign-dns', 10, { dns: [rdnss(foreignResolver, 30)] })]), 11);
  const view = run('status', { scope: main }, 12);
  assert.equal(view.state, 'blocked');
  assert.ok(view.findings.some((finding) => finding.code === 'resolver_not_registered:' + foreignResolver));
  assert.equal(dnsOf(view, legacyResolver).kind, 'active');
  assert.deepEqual(view.dns.extras.map((entry) => entry.address), [foreignResolver]);
  assert.equal(view.dns.extras[0].kind, 'unauthorized');
  const west = packet('west', [
    router('west-router', 13, { prefixes: [prefix({ prefix: secondary })], dns: [rdnss(legacyResolver, 30)] }),
    neighbor('west-neighbor', 13, { address: '2001:db8:20::20' }),
    heartbeat('west-heartbeat', 13),
  ], annex);
  run('capture', west, 14);
  const western = run('status', { scope: annex }, 15);
  assert.equal(western.dns.resolvers.find((entry) => entry.address === legacyResolver).kind, 'active');
  const eastern = run('status', { scope: main }, 15);
  assert.equal(dnsOf(eastern, legacyResolver).kind, 'active');
  assert.deepEqual(dnsOf(eastern, legacyResolver).candidates.map((entry) => entry.router), ['gateway']);
  assert.deepEqual(eastern.dns.extras.map((entry) => entry.address), [foreignResolver]);
});

test('same-time contradictory RDNSS lifetimes stay in conflict rather than picking one', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 4), 5);
  run('capture', packet('renew-a', [router('dns-long', 10, { dns: [rdnss(legacyResolver, 50)] })]), 11);
  run('capture', packet('renew-b', [router('dns-short', 10, { dns: [rdnss(legacyResolver, 10)] },
    { collector: 'reviewer' })]), 12);
  const conflict = run('status', { scope: main }, 13);
  assert.equal(conflict.state, 'blocked');
  assert.ok(conflict.findings.some(({ code }) => code === 'dns_conflict'));
  assert.equal(dnsOf(conflict, legacyResolver).kind, 'conflict');
  run('capture', packet('coherent', [router('dns-fresh', 15, { dns: [rdnss(legacyResolver, 50)] })]), 16);
  assert.equal(run('status', { scope: main }, 17).state, 'ready');
});

test('a router without DNS permission cannot publish resolver advice', (t) => {
  const draft = dnsPolicy();
  draft.sites[0].segments[0].routers[1].dns = false;
  const run = setup(t, draft);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('backup-talks', [backupAdvertisement('backup-dns', 8, {
    dns: [rdnss(legacyResolver, 30)],
  })]), 9);
  const view = run('status', { scope: main }, 10);
  assert.equal(view.state, 'blocked');
  assert.ok(view.findings.some(({ code }) => code === 'dns_not_permitted'));
});

test('policy without a DNS-capable router cannot register resolver commitments', (t) => {
  const draft = policy();
  draft.sites[0].segments[0].routers[0].dns = false;
  assert.throws(() => execute(':memory:', 'initial', draft, at(1)), { code: 'no_dns_router' });
});

test('ports and reasoning expose which evidence backs each DNS promise', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  const port = run('ports', { scope: main, port: 'uplink' }, 5);
  const entry = port.ports[0].routers[0].resolvers.find(({ address }) => address === legacyResolver);
  assert.equal(entry.kind, 'active');
  assert.deepEqual(entry.evidence, ['baseline-router']);
  const proof = run('reasoning', { scope: main }, 5);
  const roles = proof.entries.find(({ id }) => id === 'baseline-router').roles;
  assert.ok(roles.includes('dns:active'));
});

test('RDNSS evidence is scoped per segment and cannot cross scopes', (t) => {
  const run = setup(t);
  run('capture', ready('east', 4), 4);
  run('capture', packet('west-beat', [heartbeat('west', 6)], annex), 8);
  const western = run('status', { scope: annex }, 9);
  assert.deepEqual(western.dns.resolvers.map((entry) => entry.kind), ['missing', 'missing']);
  assert.deepEqual(western.dns.purposes.map((entry) => entry.kind), ['missing', 'missing']);
  assert.deepEqual(western.gaps.map((gap) => gap.code).filter((code) => code.startsWith('resolver_purpose:')),
    ['resolver_purpose:missing', 'resolver_purpose:missing']);
});

test('RDNSS summaries reject bad ranges, non-unicast addresses and duplicated servers', (t) => {
  const run = setup(t);
  const reject = (dns, code) => {
    assert.throws(() => run('capture', packet('bad', [router('bad-dns', 6, { dns })]), 7), { code });
  };
  reject([{ address: legacyResolver, lifetimeSeconds: 604801 }], 'range');
  reject([{ address: 'fe80::1', lifetimeSeconds: 10 }], 'not_routable');
  reject([rdnss(legacyResolver, 10), rdnss(legacyResolver, 20)], 'duplicate');
  assert.equal(run('verify', {}, 7).facts, 0);
});

test('inventory lists registered resolvers and the router DNS grant', (t) => {
  const run = setup(t);
  const view = run('inventory', { site: main.site }, 4);
  const group = view.groups[0];
  assert.deepEqual(group.resolvers.map((entry) => entry.address), [legacyResolver, nextResolver]);
  assert.equal(group.routers[0].dns, true);
});

test('one router omitting a resolver does not withdraw the promise while another still advertises it', (t) => {
  const run = setup(t, dnsPolicy());
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('backup-alive', [backupAdvertisement('backup-ra', 8, {
    dns: [rdnss(legacyResolver, 30)],
  })]), 9);
  run('capture', packet('primary-cutover', [router('primary-ra', 12, {
    dns: [rdnss(nextResolver, 30)],
  })]), 13);
  const view = run('status', { scope: main }, 14);
  const legacy = dnsOf(view, legacyResolver);
  assert.equal(legacy.kind, 'active');
  assert.deepEqual(legacy.candidates.map((entry) => [entry.router, entry.kind]).sort(),
    [['backup', 'active'], ['gateway', 'superseded']]);
  assert.equal(purposeOf(view, 'counter').kind, 'covered');
  assert.deepEqual(purposeOf(view, 'counter').resolvers, [legacyResolver]);
});

test('a zero-lifetime RDNSS option is a withdrawal but keeps its own evidence', (t) => {
  const run = setup(t);
  run('capture', ready('baseline', 2), 3);
  run('capture', packet('dns-revoke', [router('revoke-ra', 10, { dns: [rdnss(legacyResolver, 0)] })]), 11);
  const view = run('status', { scope: main }, 12);
  const entry = dnsOf(view, legacyResolver);
  assert.equal(entry.kind, 'withdrawn');
  assert.deepEqual(entry.candidates[0].evidence, ['revoke-ra']);
  assert.ok(view.gaps.every((gap) => gap.code.startsWith('resolver_purpose:withdrawn')));
  assert.equal(view.defaultRoutes[0].kind, 'active');
});
