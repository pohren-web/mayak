import { t, tf, tn } from '../i18n.js';
import { api } from '../api.js';
import { onWs } from '../ws.js';
import { el, clear, statusBadge, pct, deg, duration } from '../util.js';
import { ackButton } from './acks.js';
import { diffModal, notableList } from './backups.js';
import { say } from '../dialog.js';
import { firstSteps } from './first-steps.js';

// the statuses of "Needs attention" (internal/fleet AttentionStatuses)
const ATTENTION = ['auth-failed', 'key-changed', 'other-device', 'not-accessible', 'credentials-unreadable'];

let detach = null; // ends the live updates of the page as last drawn

export async function renderDashboard(root) {
  clear(root);
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Dashboard')),
    el('button', { class: 'btn', onclick: () => renderDashboard(root) }, t('Refresh All')),
  ));
  const holder = el('div', {}, el('div', { class: 'spinner' }, t('Loading…')));
  root.append(holder);

  const data = await api.get('/api/dashboard');
  clear(holder);

  const s = data.summary;
  if (!s.total) { holder.append(firstSteps(s.sites)); return; } // queue 141
  holder.append(el('div', { class: 'stats' },
    stat(s.total, t('Total Devices'), '', '#/devices'),
    stat(s.online, t('Online'), 'good', '#/devices?status=online'),
    stat(s.offline, t('Offline'), s.offline ? 'bad' : '', '#/devices?status=offline'),
    stat(s.attention, s.attentionAcked ? `${t('Needs attention')} (+${s.attentionAcked})` : t('Needs attention'), s.attention ? 'bad' : '', '#/todo'),
    stat(s.stale, t('Stale'), s.stale ? 'warn' : '', '#/devices?status=stale'),
    stat(s.unknown, t('Unknown'), '', '#/devices?status=unknown'),
    stat(s.sites, t('Sites'), '', '#/sites'),
  ));

  // the copy of Mayak's own database failed or is old (queue 56)
  const me = api.user() || {};
  const copies = me.role === 'superadmin' || (me.role === 'admin' && me.allSites) ? await api.get('/api/system/db-copies').catch(() => null) : null;
  if (copies?.problem) {
    holder.append(el('div', { class: 'card alert', style: 'border-color:var(--amber)' },
      el('b', { style: 'color:var(--amber)' }, copies.problem === 'failed' ? t('⚠ The copy of Mayak\'s own database failed') : t('⚠ The copy of Mayak\'s own database is old')),
      copies.error ? el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, copies.error) : null,
      el('div', { style: 'font-size:13px' }, el('a', { href: '#/backups' }, t('Backups page →')))));
  }

  // device-mode flagged (SPEC M9.3): first of all
  const acked = await api.get('/api/acks').catch(() => []); // acknowledged items are not raised (SPEC M17.3)
  const flagged = data.grouped.flatMap((g) => g.devices).filter((d) => d.device_flagged && !acked.some((a) => a.kind === 'flagged' && a.deviceId === d.id));
  if (flagged.length) {
    holder.append(el('div', { class: 'card alert', style: 'border-color:var(--red)' },
      el('b', { style: 'color:var(--red)' }, tf('⚠ RouterOS flagged {routers} (device-mode)', { routers: tn(flagged.length, 'router', 'routers') })),
      el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, t('RouterOS found the configuration suspicious and limits some features. Check these routers for changes nobody made.')),
      el('div', {}, ...flagged.flatMap((d, i) => [i ? ', ' : '', el('a', { href: `#/devices/${d.id}` }, d.name)]))));
  }

  // statuses that need attention (key changed, another router, a refused login …), unless acknowledged (SPEC M17.3)
  const attention = data.grouped.flatMap((g) => g.devices).filter((d) => ATTENTION.includes(d.status) && !acked.some((a) => a.kind === 'status' && a.deviceId === d.id && a.ref === d.status));
  if (attention.length) {
    holder.append(el('div', { class: 'card alert', style: 'border-color:var(--red)' },
      el('b', { style: 'color:var(--red)' }, tf('⚠ Devices that need attention: {n}', { n: attention.length })),
      ...attention.map((d) => el('div', { style: 'margin-top:6px;font-size:13px;display:flex;align-items:center;gap:8px' },
        el('a', { href: `#/devices/${d.id}` }, d.name), statusBadge(d.status),
        ackButton({ kind: 'status', deviceIds: [d.id], ref: d.status, what: `${d.name}: ${d.status}` }, () => renderDashboard(root))))));
  }

  // uplinks below their usual speed (queue 45): a cable or the provider's port
  if (data.slowUplinks?.length) {
    const what = (p) => `${p.port}${p.comment ? ` (${p.comment})` : ''}: ${tf('{now} instead of the usual {usual}', { now: p.speed, usual: p.usual })}`;
    holder.append(el('div', { class: 'card alert', style: 'border-color:var(--amber)' },
      el('b', { style: 'color:var(--amber)' }, tf('⚠ Uplinks below their usual speed: {n}', { n: data.slowUplinks.length })),
      el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, t('Often a cable or the port of the provider. '),
        el('a', { href: '#/port-speeds' }, t('Port speeds →'))),
      ...data.slowUplinks.map((p) => el('div', { style: 'margin-top:6px;font-size:13px;display:flex;flex-wrap:wrap;align-items:center;gap:8px' },
        el('a', { href: `#/devices/${p.deviceId}` }, p.device), what(p),
        ackButton({ kind: 'uplink-speed', deviceIds: [p.deviceId], ref: p.ackRef, what: `${p.device}: ${what(p)}` }, () => renderDashboard(root))))));
  }

  // routers that stopped sending their log (queue 61)
  if (data.silentLogs?.length) {
    const last = (x) => tf('last line {t}', { t: new Date(x.lastAt).toLocaleString() });
    holder.append(el('div', { class: 'card alert', style: 'border-color:var(--amber)' },
      el('b', { style: 'color:var(--amber)' }, tf('⚠ Routers that stopped sending their log: {n}', { n: data.silentLogs.length })),
      el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, t('Without it login attacks and changes on them are not seen. Check logging on the router and the firewall between. '),
        el('a', { href: '#/logs' }, t('Logs page →'))),
      ...data.silentLogs.map((x) => el('div', { style: 'margin-top:6px;font-size:13px;display:flex;flex-wrap:wrap;align-items:center;gap:8px' },
        el('a', { href: `#/devices/${x.deviceId}` }, x.device), last(x),
        ackButton({ kind: 'log-silent', deviceIds: [x.deviceId], ref: x.ackRef, what: `${x.device}: ${last(x)}` }, () => renderDashboard(root))))));
  }

  // changes that matter for the protection of a router (queue 165), until an admin has seen them
  if (['admin', 'superadmin'].includes(me.role)) {
    const box = el('div');
    const drawChanges = async () => {
      const list = await api.get('/api/config-changes').catch(() => []);
      clear(box);
      if (!list.length) return;
      box.append(el('div', { class: 'card alert', id: 'config-changes', style: 'border-color:var(--amber)' },
        el('b', { style: 'color:var(--amber)' }, tf('⚠ Important changes of settings: {n}', { n: list.length })),
        el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, t('What lets more in to a router than before, from its backups and its accounts. If it was you, press "I have seen it".')),
        ...list.slice(0, 10).map((c) => el('div', { style: 'margin-top:8px;font-size:13px' },
          el('div', { style: 'display:flex;flex-wrap:wrap;align-items:center;gap:8px' },
            el('a', { href: `#/devices/${c.deviceId}` }, c.device), el('span', { class: 'muted' }, new Date(c.at).toLocaleString()),
            c.backupId && c.previousId ? el('button', { class: 'btn ghost sm', onclick: () => diffModal([c.previousId, c.backupId]) }, t('Compare the copies')) : null,
            el('button', { class: 'btn ghost sm', onclick: async () => { try { await api.put(`/api/config-changes/${c.id}/seen`, {}); } catch (e) { say(e.message); } drawChanges(); } }, t('I have seen it'))),
          notableList(c.items))),
        list.length > 10 ? el('div', { class: 'muted', style: 'margin-top:6px;font-size:12px' }, tf('…and {n} more', { n: list.length - 10 })) : null));
    };
    holder.append(box);
    drawChanges();
  }

  // differences from the reference configuration (queue 70): admins only, as the rules are
  if (['admin', 'superadmin'].includes(me.role)) {
    const box = el('div');
    const drawReference = async () => {
      const { rules } = await api.get('/api/config-rules').catch(() => ({ rules: [] }));
      const by = new Map();
      for (const r of rules) for (const d of r.deviations) if (!d.acked) by.set(d.deviceId, [...(by.get(d.deviceId) || []), { name: d.name, rule: r.name }]);
      clear(box);
      if (!by.size) return;
      const list = [...by].sort((a, b) => a[1][0].name.localeCompare(b[1][0].name));
      box.append(el('div', { class: 'card alert', style: 'border-color:var(--amber)' },
        el('b', { style: 'color:var(--amber)' }, tf('⚠ Routers that differ from the reference settings: {n}', { n: by.size })),
        el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, t('By their newest complete backup. Nothing is corrected. '),
          el('a', { href: '#/reference' }, t('Reference settings →'))),
        ...list.slice(0, 10).map(([id, x]) => el('div', { style: 'margin-top:6px;font-size:13px' },
          el('a', { href: `#/devices/${id}` }, x[0].name), ': ', x.map((y) => y.rule).join('; '))),
        list.length > 10 ? el('div', { class: 'muted', style: 'margin-top:6px;font-size:12px' }, tf('…and {n} more', { n: list.length - 10 })) : null));
    };
    holder.append(box);
    drawReference();
  }

  // known vulnerabilities (SPEC M9.1): routers whose RouterOS has a High or Critical CVE
  if (s.cveHigh) {
    holder.append(el('div', { class: 'card alert', style: 'border-color:var(--amber)' },
      el('b', { style: 'color:var(--amber)' }, tf('⚠ Routers running a RouterOS with High or Critical CVEs: {n}', { n: s.cveHigh })),
      el('div', { class: 'muted', style: 'font-size:12px;margin:4px 0' }, t('Published vulnerabilities (NVD) that match the installed version. '),
        el('a', { href: '#/security' }, t('Security page →')))));
  }

  // metric alerts (SPEC M3.7): above their threshold for N samples in a row
  const alertsBox = el('div');
  const drawAlerts = async () => {
    const list = await api.get('/api/alerts').catch(() => []);
    clear(alertsBox);
    if (!list.length) return;
    alertsBox.append(el('div', { class: 'card alert', style: 'border-color:var(--red)' },
      el('b', { style: 'color:var(--red)' }, `⚠ ${tn(list.length, 'alert', 'alerts')}`),
      ...list.map((a) => el('div', { style: 'margin-top:6px;font-size:13px' },
        el('a', { href: `#/devices/${a.deviceId}` }, a.deviceName), ': ', alertText(a),
        el('span', { class: 'muted', style: 'font-size:12px' }, ` · ${tf('since {t}', { t: new Date(a.since).toLocaleString() })} `),
        ackButton({ kind: 'alert', deviceIds: [a.deviceId], ref: a.metric, what: `${a.deviceName}: ${alertText(a)}` }, drawAlerts)))));
  };
  holder.append(alertsBox);
  drawAlerts();

  holder.append(el('h2', { class: 'section' }, t('Devices by Site')));
  const tbody = el('tbody');
  for (const grp of data.grouped) {
    tbody.append(el('tr', { class: 'site-row' }, el('td', { colspan: 10 }, `${grp.site === 'No site' ? t('No site') : grp.site} (${grp.devices.length})`)));
    for (const d of grp.devices) {
      // on a phone each row is a card, as in the list of devices (queue 147)
      const cell = (label, attrs, ...kids) => el('td', { ...attrs, 'data-label': label }, ...kids);
      tbody.append(el('tr', { class: `clickable ${edge(d.paused ? 'disabled' : d.status)}`, 'data-id': d.id, onclick: () => { location.hash = `#/devices/${d.id}`; } },
        el('td', { class: 'name' }, d.name, d.read_only ? el('span', { class: 'pill ro', style: 'margin-left:6px' }, t('read-only')) : null,
          d.device_flagged ? flaggedPill() : null, cvePill(d)),
        cell(t('Host'), { class: 'mono' }, d.host),
        cell(t('Status'), { 'data-col': 'status' }, statusBadge(d.status, d)),
        cell(t('Method'), { class: 'method' }, (d.method || '').toUpperCase()),
        cell(t('RouterOS'), {}, d.routeros ? `${d.routeros}${d.channel ? ` (${d.channel})` : ''}` : '–'),
        cell(t('Board'), {}, d.board || '–'),
        cell('CPU', { 'data-col': 'cpu' }, pct(d.cpu)),
        cell('RAM', { 'data-col': 'memory' }, pct(d.memory)),
        cell(t('Temp'), { 'data-col': 'temp' }, deg(d.temperature)),
        cell(t('Uptime'), { 'data-col': 'uptime' }, duration(d.uptime) || '–'),
      ));
    }
  }
  holder.append(el('div', { class: 'card device-cards' },
    el('table', { class: 'device-list' },
      el('thead', {}, el('tr', {},
        ...[t('Device'), t('Host'), t('Status'), t('Method'), t('RouterOS'), t('Board'), 'CPU', 'RAM', t('Temp'), t('Uptime')]
          .map((h) => el('th', {}, t(h))))),
      tbody,
    )));

  // live updates
  detach?.(); // the page drawn before this one (Refresh All, REVIEW BUG-18)
  const off = onWs((ev) => {
    if (ev.type === 'metric-alert') { drawAlerts(); return; }
    const row = tbody.querySelector(`tr[data-id="${ev.deviceId}"]`);
    if (!row) return;
    if (ev.type === 'device-transition') { // e.g. to 'stale': no new values, only the status
      row.querySelector('[data-col="status"]').replaceChildren(statusBadge(ev.to));
      recolour(row, ev.to);
      return;
    }
    if (ev.type !== 'device-status') return;
    row.querySelector('[data-col="status"]').replaceChildren(statusBadge(ev.status));
    recolour(row, ev.status);
    row.querySelector('[data-col="cpu"]').textContent = pct(ev.cpu);
    row.querySelector('[data-col="memory"]').textContent = pct(ev.memory);
    row.querySelector('[data-col="temp"]').textContent = deg(ev.temperature);
    if (ev.uptime) row.querySelector('[data-col="uptime"]').textContent = duration(ev.uptime);
  });
  detach = off;
  // detach when navigating away
  window.addEventListener('hashchange', off, { once: true });
}

// the status as the colour of the card's edge (styles.css)
const edge = (status) => `st-${status || 'unknown'}`;
function recolour(row, status) {
  row.className = `clickable ${edge(status)}`;
}

// Severity colours of a CVE (SPEC M9.1): [text, background].
const SEVERITY = {
  CRITICAL: ['var(--red)', 'rgba(248,81,73,.18)'], HIGH: ['var(--red)', 'rgba(248,81,73,.10)'],
  MEDIUM: ['var(--amber)', 'rgba(210,153,34,.14)'], LOW: ['var(--text-dim)', 'var(--bg-hover)'],
};

// cvePill: "N CVE" next to a router whose RouterOS has known CVEs, coloured by the worst.
export function cvePill(d) {
  if (!d.cves) return null;
  const [fg, bg] = SEVERITY[d.cve_max] || SEVERITY.LOW;
  return el('span', { class: 'pill', style: `margin-left:6px;background:${bg};color:${fg}`, title: tf('Known CVEs for RouterOS {v}: {n}; the worst: {worst}', { v: d.routeros || '', n: d.cves, worst: d.cve_max || t('not scored') }) },
    `${d.cves} CVE`);
}

// severityPill: "CRITICAL 9.1".
export function severityPill(sev, score) {
  const [fg, bg] = SEVERITY[sev] || SEVERITY.LOW;
  return el('span', { class: 'pill', style: `background:${bg};color:${fg};font-weight:600;white-space:nowrap` }, sev ? `${sev} ${Number(score).toFixed(1)}` : t('not scored'));
}

export function flaggedPill() {
  return el('span', { class: 'pill', style: 'margin-left:6px;background:rgba(248,81,73,.15);color:var(--red)', title: t('RouterOS flagged this router (device-mode)') }, t('flagged'));
}

const METRIC = { cpu: ['CPU', '%'], memory: ['RAM', '%'], temperature: [t('Temperature'), '°C'] };
export function alertText(a) {
  if (a.metric === 'second-address') return t('second address does not answer (see the device page)'); // SPEC M17.8
  if (a.metric.startsWith('addrlist:')) return tf('address list {list}: {n} entries (limit {limit})', { list: a.metric.slice(9), n: Math.round(a.value), limit: a.threshold }); // SPEC M17.6
  // queue 63, 65: the state of the router itself
  if (a.metric === 'storage') return tf('free flash memory {n} KiB (limit {limit} KiB)', { n: Math.round(a.value), limit: a.threshold });
  if (a.metric === 'bad-blocks') return tf('bad flash blocks {n}% (limit {limit}%)', { n: a.value, limit: a.threshold });
  if (a.metric === 'clock') return tf(a.value < 0 ? 'clock {n} s behind (limit {limit} s)' : 'clock {n} s ahead (limit {limit} s)', { n: Math.abs(Math.round(a.value)), limit: a.threshold });
  if (a.metric.startsWith('pool:')) return tf('DHCP pool {name} {n}% in use (limit {limit}%)', { name: a.metric.slice(5), n: Math.round(a.value), limit: a.threshold });
  const link = /^(uplink-(?:loss|rtt|jitter)):(.*)$/s.exec(a.metric); // SPEC M16.3
  if (link) {
    const v = { name: a.comment ? `${link[2]} (${a.comment})` : link[2], n: a.value, limit: a.threshold };
    if (link[1] === 'uplink-loss') return tf('uplink {name} loses {n}% of the packets (limit {limit}%)', v);
    return link[1] === 'uplink-rtt' ? tf('uplink {name}: delay {n} ms (limit {limit} ms)', v) : tf('uplink {name}: jitter {n} ms (limit {limit} ms)', v);
  }
  const [label, unit] = METRIC[a.metric] || [a.metric, ''];
  return `${label} ${Math.round(a.value)} ${unit} (${tf('above {limit}', { limit: `${a.threshold} ${unit}` })})`;
}

// href: the list behind the number (queue 141)
function stat(num, lbl, cls = '', href = null) {
  return el(href ? 'a' : 'div', { class: `stat ${cls}`, href }, el('div', { class: 'num' }, String(num)), el('div', { class: 'lbl' }, lbl));
}
