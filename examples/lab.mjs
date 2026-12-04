const origin = Date.parse('2026-12-01T10:00:00.000Z');
export const at = (seconds) => origin + seconds * 1000;
export const stamp = (seconds) => new Date(at(seconds)).toISOString();
export const main = { site: 'town-east', segment: 'counter' };
export const annex = { site: 'town-west', segment: 'counter' };
export const primary = '2001:db8:10::/64';
export const secondary = '2001:db8:20::/64';
export const terminal = '2001:db8:10::20';
export const gatewayMAC = '02:00:00:00:00:01';
export const terminalMAC = '02:00:00:00:00:20';
export const unknownMAC = '02:00:00:00:00:77';
export const legacyResolver = '2001:db8:30::53';
export const nextResolver = '2001:db8:31::53';
export const foreignResolver = '2001:db8:99::53';

function lane(
  router, gateway, link, prefix, device, deviceAddress, access, peer = null,
) {
  const routers = [{ id: router, port: 'uplink', address: link, mac: gateway,
    default: true, dns: true, prefixes: [prefix] }];
  if (peer) routers.push(peer);
  return {
    id: 'counter', requireDefault: true, heartbeatSeconds: 45,
    prefixes: [{ cidr: prefix, autonomous: true, required: true }],
    routers,
    resolvers: [
      { address: legacyResolver, purposes: ['counter', 'kiosk'] },
      { address: nextResolver, purposes: ['kiosk'] },
    ],
    collectors: [
      { id: 'mirror', ports: ['uplink', 'terminal'], kinds: ['advertisement', 'neighbor', 'heartbeat'], maxAgeSeconds: 120 },
      { id: 'reviewer', ports: ['uplink', 'terminal'], kinds: ['advertisement', 'neighbor', 'heartbeat'], maxAgeSeconds: 120 },
    ],
    neighbors: [{ id: device, address: deviceAddress, mac: access, port: 'terminal', required: true }],
  };
}

export const backupRouter = {
  id: 'backup', port: 'uplink', address: 'fe80::2', mac: '02:00:00:00:00:02',
  default: true, dns: true, prefixes: [primary],
};

export function policy(revision = 'base', from = 0) {
  return {
    id: revision, activeFrom: stamp(from),
    sites: [
      { id: 'town-east', segments: [lane('gateway', gatewayMAC, 'fe80::1', primary, 'console', terminal, terminalMAC)] },
      { id: 'town-west', segments: [lane('gateway', gatewayMAC, 'fe80::1', secondary, 'console', '2001:db8:20::20', terminalMAC)] },
    ],
  };
}

export function dnsPolicy(revision = 'base', from = 0) {
  const draft = policy(revision, from);
  draft.sites[0].segments[0] = lane('gateway', gatewayMAC, 'fe80::1', primary, 'console', terminal, terminalMAC,
    structuredClone(backupRouter));
  return draft;
}

export function prefix(properties = {}) {
  return { prefix: primary, validSeconds: 100, preferredSeconds: 60, autonomous: true, onLink: true, ...properties };
}

export function rdnss(address = legacyResolver, lifetimeSeconds = 60) {
  return { address, lifetimeSeconds };
}

function assembly(id, second, port, kind, body, meta) {
  return { id, collector: 'mirror', port, kind, capturedAt: stamp(second), body, ...meta };
}

export function router(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'uplink', 'advertisement', {
    source: 'fe80::1', mac: gatewayMAC, hopLimit: 255, routerSeconds: 60, preference: 'medium',
    prefixes: [prefix()], dns: [rdnss()], ...body,
  }, meta);
}

export function backupAdvertisement(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'uplink', 'advertisement', {
    source: 'fe80::2', mac: '02:00:00:00:00:02', hopLimit: 255, routerSeconds: 60, preference: 'medium',
    prefixes: [prefix()], dns: [], ...body,
  }, meta);
}

export function neighbor(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'terminal', 'neighbor', {
    address: terminal, mac: terminalMAC, state: 'present', ...body,
  }, meta);
}

export function heartbeat(id, second, body = {}, meta = {}) {
  return assembly(id, second, 'uplink', 'heartbeat', {
    healthy: true, sequence: second+1, ...body,
  }, meta);
}

export function packet(id, entries, scope = main) {
  return { id, scope, entries };
}

export function ready(id, timestamp) {
  return packet(id, [router(id+'-router', timestamp), neighbor(id+'-neighbor', timestamp),
    heartbeat(id+'-heartbeat', timestamp)]);
}
