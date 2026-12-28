// The list of what is to be done (queue 173): made of what the other pages
// know, the most pressing first. What is acknowledged is not in it. No DOM and
// no texts here (test/api/todo.test.js); a part the server refuses to a role,
// or that failed, comes as null and is left out.

const HOLES = ['none', 'incomplete', 'overdue'];

// longOffline: the routers that have not answered for three days: longer than
// a weekend of one switched off for the night. at: ms.
export function longOffline(dashboard, at) {
  return (dashboard?.grouped || []).flatMap((g) => g.devices)
    .filter((d) => d.status === 'offline' && d.last_seen && at - Date.parse(`${d.last_seen.replace(' ', 'T')}Z`) > 3 * 86400000);
}

// todoOf: [{ level: 1 now | 2 soon | 3 some day, id, n, routers: [{id, name}] }]
export function todoOf({ dashboard, security, ids, backups, ready, changes, hardening, upgrades, alerts }) {
  const out = [];
  // list: things, each of one router; n: how many things, not routers
  const add = (level, id, list, of = (x) => ({ id: x.id, name: x.name })) => {
    if (!list?.length) return;
    const routers = new Map();
    for (const x of list) { const r = of(x); if (r?.id != null && !routers.has(r.id)) routers.set(r.id, r); }
    out.push({ level, id, n: list.length, routers: [...routers.values()] });
  };
  const byDevice = (x) => ({ id: x.deviceId, name: x.device || x.name });

  add(1, 'flagged', security?.flagged);
  add(1, 'attention', dashboard?.attentionDevices);
  add(1, 'changes', changes, byDevice);
  add(1, 'attackers', ids?.offenders?.filter((o) => o.active && o.confirmed && o.state !== 'blocked'), (o) => o.routers?.[0]);
  add(1, 'open-ipv6', security?.openIPv6?.filter((x) => x.verdict === 'open'));
  add(1, 'open-dns', security?.openDNS?.filter((x) => x.verdict === 'open' && !x.noLink));
  add(1, 'services-reached', security?.openServices?.filter((x) => x.verdict === 'open' && !x.noLink));
  add(1, 'certs-ended', security?.certificates?.filter((c) => c.daysLeft < 0), (c) => ({ id: c.id, name: c.device }));
  add(1, 'backups', backups?.filter((b) => HOLES.includes(b.state)), byDevice);

  add(2, 'offline', dashboard?.longOffline);
  add(2, 'alerts', alerts, (a) => ({ id: a.deviceId, name: a.deviceName }));
  add(2, 'patches', security?.patchGap);
  add(2, 'old-vpn', security?.oldVPN?.filter((x) => !x.off));
  add(2, 'old-vpn-off', security?.oldVPN?.filter((x) => x.off)); // nobody left to move
  add(2, 'missed-uplinks', security?.missedUplinks);
  add(2, 'open-services', security?.openServices?.filter((x) => !['closed', 'inside'].includes(x.verdict) && !(x.verdict === 'open' && !x.noLink))); // not known, or not sure
  add(2, 'accounts', security?.accounts);
  add(2, 'vpn-refused', ids?.vpn?.filter((v) => v.names > 3)); // one or two accounts: an old password on somebody's device
  add(2, 'silent-logs', dashboard?.silentLogs, byDevice);
  add(2, 'slow-uplinks', dashboard?.slowUplinks, byDevice);
  add(2, 'certs-soon', security?.certificates?.filter((c) => c.daysLeft >= 0), (c) => ({ id: c.id, name: c.device }));
  add(2, 'restore', ready?.filter((r) => r.state === 'open' || r.state === 'changed'), byDevice);

  add(3, 'improve', hardening?.filter((d) => d.items.some((x) => !x.acked)), byDevice);
  add(3, 'upgrades', upgrades?.devices?.filter((d) => d.state === 'behind' && !d.acked));
  return out.sort((a, b) => a.level - b.level); // stable: the order above within a level
}
