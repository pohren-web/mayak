// The layers of the network map (queue 206): what a VLAN, the Wi-Fi or the
// health of the devices makes of a box and of a line, and which boxes stay when
// only some are asked for. Pure rules, no drawing and no words.
//
// layers: GET /api/topology/layers: { vlans: [{ id, name }], devices: { key:
// { ports: { name: { role, ids, all } }, radios, clients, weak, temperature,
// routeros, latest, firmware } } }

export const WARM = 60; export const HOT = 75; // °C, as on the page of a device

export const carries = (port, vlan) => !!port && (!!port.all || !!port.ids?.includes(vlan));

// vlanPorts: the ports of a device that carry the VLAN; null: not known
export function vlanPorts(device, vlan) {
  return device?.ports ? Object.entries(device.ports).filter(([, p]) => carries(p, vlan)).map(([name, p]) => ({ name, role: p.role })).sort((x, y) => x.name.localeCompare(y.name, 'en', { numeric: true })) : null;
}

// vlanLine: 'on': the VLAN goes over the cable; 'cut': one end has it and the
// other, whose table is known, has not; 'off': it does not; 'unknown'
export function vlanLine(layers, l, p, vlan) {
  const a = layers.devices[l.a]?.ports?.[p.a]; const b = layers.devices[l.b]?.ports?.[p.b];
  if (!a && !b) return 'unknown';
  const x = carries(a, vlan); const y = carries(b, vlan);
  return a && b ? (x && y ? 'on' : x || y ? 'cut' : 'off') : x || y ? 'on' : 'off';
}

// channelOf: "2412/ax/Ce" → 1, "5180" → 36; '' when it is not a Wi-Fi one
export function channelOf(frequency) {
  const mhz = Number(/\d{4}/.exec(frequency || '')?.[0]);
  if (!mhz) return '';
  if (mhz === 2484) return '14';
  if (mhz > 2400 && mhz < 2484) return String((mhz - 2407) / 5);
  if (mhz >= 5955) return String((mhz - 5950) / 5);
  return mhz >= 5000 ? String((mhz - 5000) / 5) : '';
}

// health: what is wrong with a device, the worst first: [{ kind, bad, … }]
export function health(d, hints = []) {
  const out = [];
  if (d?.temperature >= WARM) out.push({ kind: 'warm', bad: d.temperature >= HOT, temperature: d.temperature });
  for (const kind of ['errors', 'slow']) { const n = hints.filter((h) => h.kind === kind).length; if (n) out.push({ kind, bad: false, n }); }
  if (d?.latest) out.push({ kind: 'routeros', bad: false, now: d.routeros, latest: d.latest });
  if (d?.firmware) out.push({ kind: 'firmware', bad: false });
  return out.sort((x, y) => Number(y.bad) - Number(x.bad));
}

// keepOnly: the nodes to hide when only those that match are asked for: all
// but them and what stands before them
export function keepOnly(keys, parent, match) {
  const keep = new Set();
  for (const k of keys) if (match(k)) for (let x = k; x != null && !keep.has(x); x = parent.get(x)) keep.add(x);
  return keep.size ? keys.filter((k) => !keep.has(k)) : [];
}
