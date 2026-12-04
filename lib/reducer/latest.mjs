import { compare, hash } from '../input.mjs';

export function collect(index, key, event, value) {
  const known = index.get(key);
  const entry = { event, value };
  if (!known || known[0].event.item.captured < event.item.captured) {
    index.set(key, [entry]);
  } else if (known[0].event.item.captured === event.item.captured) {
    known.push(entry);
  }
}

export function describe(records, when) {
  const evidence = records.map(({ event }) => event.item.id).sort(compare);
  const variants = new Set(records.map(({ value }) => hash(value)));
  if (variants.size > 1) return { kind: 'conflict', evidence };
  const expiration = Math.min(...records.map(({ event }) => event.evidenceUntil));
  if (expiration <= when) return { kind: 'stale', evidence };
  return {
    kind: 'current', evidence, expiration,
    captured: records[0].event.item.captured,
    value: records[0].value,
  };
}

export function issue(code, key, entry) {
  return { code, key, evidence: entry.evidence };
}

export function eventIndex(events, binding) {
  const routes = new Map();
  const prefixes = new Map();
  const dns = new Map();
  const dnsUnsafe = new Map();
  const dnsSenders = new Map();
  const neighbors = new Map();
  const heartbeats = new Map();
  const unsafe = new Map();
  const approvedRouters = new Set(binding.routers.map(({ id }) => id));
  for (const event of events) {
    const { item, assessment } = event;
    const { kind, body } = item;
    if (kind === 'heartbeat') {
      collect(heartbeats, item.collector + '/' + item.port, event, body);
      continue;
    }
    if (kind === 'neighbor') {
      collect(neighbors, body.address, event, { body, port: item.port, assessment });
      continue;
    }
    const sender = item.port + '/' + body.source + '/' + body.mac;
    collect(unsafe, sender, event, { assessment });
    if (approvedRouters.has(assessment.router) && assessment.violations.length) {
      for (const server of body.dns) {
        collect(dnsUnsafe, assessment.router + '/' + server.address, event, server);
      }
    }
    if (assessment.violations.length || !approvedRouters.has(assessment.router)) continue;
    const knownSender = dnsSenders.get(assessment.router);
    if (!knownSender || knownSender.captured < item.captured) {
      dnsSenders.set(assessment.router, { captured: item.captured, addresses: body.dns.map((entry) => entry.address) });
    }
    collect(routes, assessment.router, event, { seconds: body.routerSeconds, preference: body.preference });
    for (const prefix of body.prefixes) {
      collect(prefixes, assessment.router + '/' + prefix.prefix, event, prefix);
    }
    for (const server of body.dns) {
      collect(dns, assessment.router + '/' + server.address, event, server);
    }
  }
  return { routes, prefixes, dns, dnsUnsafe, dnsSenders, neighbors, heartbeats, unsafe };
}
