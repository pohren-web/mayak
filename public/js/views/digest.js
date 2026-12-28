import { t, tf, getLang } from '../i18n.js';
// The log digest (SPEC M17.5): per device, what its syslog of the last 24
// hours says — problems first, then changes nobody may have expected. Each
// item opens the lines behind it. Over several devices: one block per site,
// its items summed up, each router's own digest under it.
import { api } from '../api.js';
import { el, clear } from '../util.js';
import { ackButton } from './acks.js';

// The server's titles are English; in another language the same is said from
// their parts. top() of the server ends a long list with "N more".
const list = (v = '') => v.replace(/(\d+) more$/, (_, n) => tf('{n} more', { n }));
const DEVICE = {
  'login-failures': (n, _k, a) => tf('failed logins: {n} (from {list})', { n, list: list(a.list) }),
  flapping: (n, _k, a) => tf('{port}: went down, times: {n}', { n, port: a.port }),
  tunnel: (n, _k, a) => tf('tunnel {port} did not stay up; went down, times: {n}', { n, port: a.port }),
  conflict: (n) => tf('address conflict messages: {n}', { n }),
  script: (n) => tf('a script keeps failing, errors: {n}', { n }),
  'slow-uplink': (_n, _k, a) => tf('uplink {port} runs at {speed} now, below its usual {usual}', a),
  'changed-by': (n, who, a) => tf('configuration changes by {who}: {n} (via {list}); not an account expected to change routers', { n, who, list: list(a.list) }),
  'new-source': (_n, ip, a) => tf('logged in from {ip}, not seen on this router before ({list})', { ip, list: list(a.list) }),
};
const SITE = {
  'login-failures': (n, _k, m) => tf('failed logins: {n}, on routers: {m}', { n, m }),
  flapping: (n, _k, m) => tf('ports going up and down, times: {n}, on routers: {m}', { n, m }),
  tunnel: (n, _k, m) => tf('tunnels not staying up, times: {n}, on routers: {m}', { n, m }),
  conflict: (n, _k, m) => tf('address conflict messages: {n}, on routers: {m}', { n, m }),
  script: (n, _k, m) => tf('scripts failing, errors: {n}, on routers: {m}', { n, m }),
  'slow-uplink': (_n, _k, m) => tf('uplinks below their usual speed, on routers: {m}', { m }),
  'changed-by': (n, who, m) => tf('configuration changes by {who}: {n}, on routers: {m}', { n, who, m }),
  'new-source': (_n, ip, m) => tf('logins from {ip}, not seen before, on routers: {m}', { ip, m }),
};
// digestText: an item of a device, or (with its routers) of a site block.
export function digestText(it) {
  const say = (it.routers ? SITE : DEVICE)[it.kind];
  return getLang() === 'en' || !say ? it.title : say(it.count, it.key, it.routers ? it.routers.length : it.args || {});
}

function item(it, d, redraw) {
  const text = digestText(it);
  if (it.kind === 'slow-uplink') { // from the polls: no lines behind it, acknowledged as on the dashboard (queue 45)
    return el('div', { style: 'margin:4px 0' }, el('a', { href: '#/port-speeds' }, text), ' ',
      ackButton({ kind: 'uplink-speed', deviceIds: [d.deviceId], ref: it.key, what: `${d.deviceName}: ${text}` }, redraw));
  }
  const lines = el('div', { style: 'display:none;margin:4px 0 6px 14px' }, ...it.lines.map((l) => el('div', { class: 'mono', style: 'font-size:12px' },
    el('span', { class: 'muted' }, `${l.ts} `), l.message)));
  return el('div', { style: 'margin:4px 0' },
    el('a', { href: '#', onclick: (e) => { e.preventDefault(); lines.style.display = lines.style.display ? '' : 'none'; } }, text), ' ',
    ackButton({ kind: 'digest', deviceIds: [d.deviceId], ref: `${it.kind}:${it.key}`, what: `${d.deviceName}: ${text}` }, redraw), lines);
}

// digestSection: query is "" (every device the user sees), "device=1" or "site=2".
export function digestSection(query = '', { compact = false } = {}) {
  const holder = el('div', {});
  const draw = async () => {
    let v;
    try { v = await api.get(`/api/logs/digest${query ? `?${query}` : ''}`); } catch (e) { clear(holder).append(el('div', { class: 'err' }, e.message)); return; }
    const expected = v.expected || []; // 0.7.0 sent null when no account was set
    clear(holder).append(el('h2', { class: 'section', 'data-sec': 'digest' }, t('Log digest '), el('span', { class: 'muted', style: 'font-size:12px;font-weight:400' },
      `${t('last 24 hours')}${v.truncated ? ` (${tf('the newest lines only: {names}', { names: v.truncatedDevices.join(', ') })})` : ''}`)));
    if (!v.devices.length) {
      holder.append(el('div', { class: 'card muted', style: 'padding:12px 14px' }, t('Nothing stands out in the stored logs of the last 24 hours.')));
      return;
    }
    const deviceBlock = (d) => el('div', { style: 'margin:6px 0 10px' },
      compact ? null : el('div', { style: 'font-weight:600' }, el('a', { href: `#/devices/${d.deviceId}` }, d.deviceName), d.site ? el('span', { class: 'muted', style: 'font-weight:400' }, ` · ${d.site}`) : null),
      ...(d.problems || []).map((it) => item(it, d, draw)),
      d.changes?.length ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' }, `${t('Changes')}${expected.length ? ` (${tf('expected accounts: {list}', { list: expected.join(', ') })})` : t(' (no account is set as expected: Settings → Logs)')}`) : null,
      ...(d.changes || []).map((it) => item(it, d, draw)));
    if (compact || !v.sites) { // one device: its items only
      holder.append(el('div', { class: 'card', style: 'padding:10px 16px' }, ...v.devices.map(deviceBlock)));
      return;
    }
    // one block per site (SPEC M17.5): its items summed up, the routers behind each, then each router's own digest
    holder.append(...v.sites.map((st) => {
      const own = el('div', { style: 'display:none;margin-top:8px;border-top:1px solid var(--border);padding-top:4px' },
        ...v.devices.filter((d) => d.siteId === st.siteId).map(deviceBlock));
      return el('div', { class: 'card', style: 'padding:10px 16px;margin-bottom:10px' },
        el('div', { style: 'font-weight:600;margin-bottom:4px' }, st.site || t('No site'),
          el('span', { class: 'muted', style: 'font-weight:400' }, tf(' · routers with something in the log: {n}', { n: st.routers }))),
        ...st.items.map((it) => el('div', { style: `margin:3px 0;font-size:13px${it.change ? ';color:var(--amber)' : ''}` }, digestText(it), el('span', { class: 'muted' }, ': '),
          ...it.routers.flatMap((r, i) => [i ? ', ' : '', el('a', { href: `#/devices/${r.id}` }, r.name)]))),
        el('a', { href: '#', style: 'font-size:12px', onclick: (e) => { e.preventDefault(); own.style.display = own.style.display ? '' : 'none'; e.target.textContent = own.style.display ? t('Each router…') : t('Hide routers'); } }, t('Each router…')),
        own);
    }));
  };
  draw();
  return holder;
}
