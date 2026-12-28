// What the network map tells about an outage and about the past (queue 105 to
// 108): pure rules over what the server answers, no drawing and no words.
//
// history: GET /api/topology/history: { from, to, step, since, runs: [{ node,
// port, kind, from, to, ended }], cables: [{ id, a, b, aPort, bPort, speed,
// wireless, standby, from, to, ended }], blind: [[from, to]], loads: [{ node,
// port, rx, tx }] }; times are epoch ms.

export const speedBps = (s) => { const m = /([\d.]+)\s*([MG])/i.exec(s || ''); return m ? Number(m[1]) * (m[2].toUpperCase() === 'G' ? 1e9 : 1e6) : 0; };
// load: how full a cable is, 0..1; null when not known
export const load = (p) => { const s = speedBps(p.speed); return s && (p.aBps != null || p.bBps != null) ? Math.max(p.aBps || 0, p.bBps || 0) / s : null; };

// outage: of the devices that do not answer, which is the cause and which only
// stand behind it. The cause is the first one on the way from the router on;
// a device that answers in between starts the search anew. lost: how many
// computers, phones and the like were connected to all of them.
export function outage(nodes, parent) {
  const by = new Map(nodes.map((n) => [n.key, n]));
  const down = (n) => n.managed && !n.outside && n.status === 'offline';
  const causes = new Set(); const behind = new Map(); let lost = 0;
  for (const n of nodes) {
    if (!down(n)) continue;
    let first = n.key;
    const seen = new Set([n.key]);
    for (let k = parent.get(n.key); k != null && !seen.has(k); k = parent.get(k)) {
      seen.add(k);
      const up = by.get(k);
      if (!up?.managed) continue; // a switch that says nothing
      if (!down(up)) break;
      first = k;
    }
    if (first === n.key) causes.add(n.key); else behind.set(n.key, first);
    lost += n.lost || 0;
  }
  return { causes, behind, lost };
}

const at = (r, time) => r.from <= time && (r.to >= time || r.ended === false);
const samePorts = (x, y) => (x.aPort === y.aPort || !x.aPort || !y.aPort) && (x.bPort === y.bPort || !x.bPort || !y.bPort);
const pair = (c) => `${c.a} ${c.b}`;

// eventsOf: what happened, the newest first: { at, type, node | a and b, ... }.
// A cable that stopped because a device at its end did is not told twice.
export function eventsOf(h) {
  const out = [];
  const add = (time, type, more) => { if (time >= h.from) out.push({ at: time, type, ...more }); };
  for (const r of h.runs) {
    const what = r.port ? 'uplink' : 'device';
    add(r.from, `${what}-${r.kind}`, { node: r.node, port: r.port, bad: true });
    if (r.ended) add(r.to, `${what}-back`, { node: r.node, port: r.port, ms: r.to - r.from });
  }
  const deviceDown = (c) => h.runs.some((r) => !r.port && (r.node === c.a || r.node === c.b) && r.from < c.to + 5 * 60000 && (!r.ended || r.to > c.to - 60000));
  const byPair = new Map();
  for (const c of h.cables) byPair.set(pair(c), [...(byPair.get(pair(c)) || []), c]);
  for (const list of byPair.values()) {
    list.sort((x, y) => x.from - y.from);
    list.forEach((c, i) => {
      const before = list.slice(0, i).filter((x) => samePorts(x, c)).at(-1);
      const ends = { a: c.a, b: c.b, aPort: c.aPort, bPort: c.bPort };
      if (before?.ended === 'speed') add(c.from, 'cable-speed', { ...ends, was: before.speed, now: c.speed, bad: speedBps(c.speed) < speedBps(before.speed) });
      else if (before?.ended === 'down') { if (!deviceDown(before)) add(c.from, 'cable-back', { ...ends, ms: c.from - before.to }); }
      else if (h.since && c.from > h.since + 10 * 60000) add(c.from, 'cable-new', ends);
      if (c.ended === 'down' && !deviceDown(c)) add(c.to, 'cable-lost', { ...ends, bad: true });
      if (c.ended === 'gone') add(c.to, 'cable-gone', ends);
    });
  }
  return out.sort((x, y) => y.at - x.at);
}

// stillOf: what stopped working before the time that is told of and does not
// work yet: else a router that is silent for a week is nowhere among the events
export const stillOf = (h) => h.runs.filter((r) => !r.ended && r.from < h.from).sort((x, y) => y.from - x.from)
  .map((r) => ({ at: r.from, type: `${r.port ? 'uplink' : 'device'}-${r.kind}`, node: r.node, port: r.port, bad: true }));

export const blindAt = (h, time) => h.blind.some(([a, b]) => time > a && time < b);

// past: the map as it was at a time: { nodes, links, providers }. What cannot
// be known stays as it is now: devices and lines that are not Mayak's, and the
// cables of before it began to remember them. The numbers of what was
// connected are not kept, so none are given.
export function past(top, h, time) {
  const runs = h.runs.filter((r) => at(r, time));
  const nodes = top.nodes.map((n) => {
    const r = n.managed && runs.find((x) => !x.port && x.node === n.key);
    return { ...n, cpu: undefined, clients: 0, lost: 0, ports: undefined, since: r ? r.from : 0, status: r ? 'offline' : n.status === 'offline' ? 'online' : n.status };
  });
  const known = new Set(nodes.map((n) => n.key));
  const loads = new Map(h.loads.map((l) => [`${l.node} ${l.port}`, l]));
  const slot = Math.floor((time - h.from) / h.step);
  const traffic = (node, port) => { const l = loads.get(`${node} ${port}`); return l && l.rx[slot] != null ? { rx: l.rx[slot], tx: l.tx[slot] } : null; };
  const providers = top.providers.map((p) => {
    const r = runs.find((x) => x.port === p.port && x.node === p.device); const v = traffic(p.device, p.port);
    const dead = runs.some((x) => !x.port && x.node === p.device);
    return { ...p, state: dead ? 'unknown' : r ? r.kind : p.state === 'unknown' ? 'unknown' : 'up', rxBps: v && !dead ? v.rx : null, txBps: v && !dead ? v.tx : null };
  });

  if (!h.since || time < h.since) return { nodes, links: top.links.map((l) => ({ ...l, ports: l.ports.map((p) => ({ ...p, down: false, noLink: false, since: 0, cable: 0, aBps: null, bBps: null })) })), providers };
  const remembered = new Set(h.cables.map(pair));
  const links = new Map();
  // a line drawn by hand is as its ends were
  const handThen = (l) => { const off = runs.filter((r) => !r.port && (r.node === l.a || r.node === l.b)).map((r) => r.from); return { down: off.length > 0, noLink: false, since: off.length ? Math.min(...off) : 0 }; };
  for (const l of top.links) if (!remembered.has(pair(l)) && !remembered.has(pair({ a: l.b, b: l.a }))) links.set(pair(l), { ...l, ports: l.ports.map((p) => ({ ...p, aBps: null, bBps: null, ...(p.hand ? handThen(l) : {}) })) });
  const started = (node, port, after) => port && h.cables.some((c) => c.from > after && c.from <= time && ((c.a === node && c.aPort === port) || (c.b === node && c.bPort === port)));
  const add = (c, more) => {
    const l = links.get(pair(c)) || { a: c.a, b: c.b, ports: [], cables: 0, wireless: c.wireless };
    if (l.ports.some((p) => samePorts({ aPort: p.a, bPort: p.b }, c))) return;
    l.ports.push({ a: c.aPort, b: c.bPort, speed: c.speed, standby: c.standby, aBps: null, bBps: null, ...more });
    l.cables = l.ports.length;
    links.set(pair(c), l);
  };
  const dead = new Map(runs.filter((r) => !r.port).map((r) => [r.node, r.from]));
  const mine = h.cables.filter((c) => known.has(c.a) && known.has(c.b) && c.from <= time);
  for (const c of mine) {
    if (c.to < time && c.ended !== '') continue;
    const off = Math.max(dead.get(c.a) || 0, dead.get(c.b) || 0);
    if (off) { add(c, { down: true, since: off }); continue; }
    const a = traffic(c.a, c.aPort); const b = traffic(c.b, c.bPort);
    add(c, { aBps: a ? a.tx : b ? b.rx : null, bBps: a ? a.rx : b ? b.tx : null });
  }
  for (const c of [...mine].sort((x, y) => y.to - x.to)) {
    if (c.to >= time || c.ended !== 'down' || started(c.a, c.aPort, c.to) || started(c.b, c.bPort, c.to)) continue;
    add(c, { down: true, since: c.to });
  }
  return { nodes, links: [...links.values()], providers };
}
