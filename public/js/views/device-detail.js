import { t, te, tf, tn } from '../i18n.js';
import { api } from '../api.js';
import { ask, askText, say } from '../dialog.js';
import { alertText, severityPill } from './dashboard.js';
import { onWs } from '../ws.js';
import { el, clear, server, STATUS_LABELS, statusBadge, pct, deg, volts, bps, fmtDate, barColor, ago, duration, rangeLabel } from '../util.js';
import { lineChart } from '../chart.js';
import { openDeviceModal } from './devices.js';
import { logTable } from './logs.js';
import { deviceBackups } from './backups.js';
import { certLeft } from './fleet-security.js';
import { confirmAction } from './runas.js';
import { showNotes } from './upgrades.js';
import { routerStateSection } from './router-state.js';
import { uplinksSection } from './uplinks.js';
import { trafficSection } from './traffic.js';
import { sfpSection } from './sfp.js';
import { lteSection } from './lte.js';
import { wifiSection } from './wifi.js';
import { liveTraffic } from './live-traffic.js';
import { configSection } from './config.js';
import { digestSection } from './digest.js';
import { sectionBar } from '../sections.js';
import { writesCard, writesInfo } from './writes.js';
import { whyNot, whyText } from '../why.js';

// the limits on the router's own state (queue 63, 65)
const LIMIT_LABEL = { storage: t('free flash, KiB'), 'bad-blocks': t('bad blocks, %'), clock: t('clock, s'), pool: t('DHCP pool, %'),
  'uplink-loss': t('uplink loss, %'), 'uplink-rtt': t('uplink delay, ms'), 'uplink-jitter': t('uplink jitter, ms') };
const LIMIT_SIGN = { storage: '<', pool: '≥' };
// the tabs of the metric chart, in the words of the cards above it
const METRIC_LABEL = { cpu: t('CPU Load'), memory: t('RAM Used'), temperature: t('Temperature'), voltage: t('Voltage') };

// folded: the buttons of the page. On a phone only the one marked "keep" is
// seen, the rest behind "More" (queue 152, T5): they took three rows above
// every tab. A wide screen shows them all, as before.
function folded(...buttons) {
  const list = buttons.filter(Boolean);
  const row = el('div', { class: 'btn-row folded' }, ...list);
  if (list.some((b) => !b.classList.contains('keep'))) {
    const more = el('button', { type: 'button', class: 'btn ghost sm more', 'aria-expanded': 'false', onclick: () => more.setAttribute('aria-expanded', String(row.classList.toggle('open'))) }, t('More'));
    row.append(more);
  }
  return row;
}

let detach = null; // ends the live updates of the page as last drawn

export async function renderDeviceDetail(root, id) {
  detach?.();
  clear(root);
  root.append(el('div', { class: 'spinner' }, t('Loading device…')));
  const d = await api.get(`/api/devices/${id}`);
  clear(root);
  // actions that go to the router (ADR-0005): operators and up, not SNMP-only
  const canCommandRole = ['operator', 'admin', 'superadmin'].includes((api.user() || {}).role);
  const canCommand = ['operator', 'admin', 'superadmin'].includes((api.user() || {}).role) && !(api.user() || {}).apiKey && d.method !== 'snmp' && d.enabled && d.write_allowed && !server.readOnly;
  // pause (SPEC M16.2): admins; not polled, no alerts, for a time or until resumed
  const canPause = ['admin', 'superadmin'].includes((api.user() || {}).role) && (d.enabled || d.paused);
  // a viewer or an operator sees no button the server would refuse (audit D40)
  const manages = ['admin', 'superadmin'].includes((api.user() || {}).role);
  const setPause = async (seconds) => {
    try {
      if (seconds === null) await api.post(`/api/devices/${id}/resume`);
      else await api.post(`/api/devices/${id}/pause`, { seconds });
    } catch (ex) { say(ex.message); }
    renderDeviceDetail(root, id);
  };
  const pauseControl = () => {
    if (d.paused) return el('button', { class: 'btn ghost sm', title: d.paused_until ? tf('Paused until {t}', { t: fmtDate(d.paused_until) }) : t('Paused until resumed'), onclick: () => setPause(null) }, t('Resume'));
    const sel = el('select', { class: 'sm', style: 'width:auto', title: t('Stop polling this device; no alerts meanwhile') },
      el('option', { value: '' }, t('Pause…')),
      ...[[t('1 hour'), 3600], [t('4 hours'), 14400], [t('8 hours'), 28800], [t('24 hours'), 86400], [t('until resumed'), 0]].map(([label, s]) => el('option', { value: String(s) }, label)));
    sel.addEventListener('change', () => { if (sel.value !== '') setPause(Number(sel.value)); });
    return sel;
  };

  // header + actions
  root.append(el('div', { class: 'page-head' },
    el('div', { style: 'display:flex;align-items:center;gap:14px' },
      el('button', { class: 'btn ghost sm', onclick: () => { location.hash = '#/devices'; } }, t('← Back')),
      el('h1', {}, d.name),
      statusBadge(d.status, d)),
    folded(canCommandRole ? el('button', { class: 'btn ghost sm keep', onclick: testConn }, t('Test Connection')) : null,
      canCommand ? el('button', { class: 'btn ghost sm', onclick: checkUpdates }, t('Check updates')) : null,
      canCommand ? el('button', { class: 'btn ghost sm', onclick: reboot }, t('Reboot…')) : null,
      canPause ? pauseControl() : null,
      ...(manages ? [
        el('button', { class: 'btn ghost sm', onclick: () => openDeviceModal(d, () => renderDeviceDetail(root, id)) }, t('Edit')),
        el('button', { class: 'btn ghost sm', onclick: duplicate }, t('Duplicate')),
        el('button', { class: 'btn danger sm', onclick: remove }, t('Delete'))] : [])),
  ), sectionBar(root, `#/devices/${id}`)); // queue 113

  // its state, told again when it changes while the page is open (queue 141)
  let shown = root.querySelector('.page-head .badge');
  const stateBox = el('div', { 'data-always': '' }); // seen on every tab of a phone (queue 148)
  root.append(stateBox);
  const drawState = (/** @type {any} */ d) => {
    clear(stateBox);
    // refused identity (REVIEW SEC-5, BUG-4): show what the device presented; an
    // admin accepts exactly that, after a confirmation
    if (d.pending_identity && ['key-changed', 'other-device'].includes(d.status)) {
      const p = d.pending_identity;
      const rows = [
        [t('SSH host key'), d.ssh_host_key, p.sshHostKey],
        [t('TLS certificate (SHA-256)'), d.tls_fingerprint, p.tlsFingerprint],
        [t('Serial'), d.serial, p.serial],
        [t('Software ID'), d.software_id, p.softwareId],
      ].filter((r) => r[2]);
      const role = (api.user() || {}).role;
      stateBox.append(el('div', { class: 'card alert' },
        el('div', { style: 'font-weight:600;color:var(--red);margin-bottom:6px' },
          d.status === 'key-changed' ? t('⚠ The device presents a different key — polling stopped before the password was sent')
            : t('⚠ Another router answers at this address — nothing it reports is stored')),
        el('div', { class: 'muted', style: 'margin-bottom:10px' },
          t('Accept only if you know the router was replaced, reinstalled or its certificate renewed. Otherwise someone may be intercepting the connection.')),
        el('table', {}, el('tbody', {}, ...rows.map(([k, was, now]) => el('tr', {},
          el('td', { style: 'width:190px' }, k),
          el('td', {}, el('div', { class: 'fp' }, tf('now: {v}', { v: now })), el('div', { class: 'fp muted' }, tf('trusted: {v}', { v: was || '–' }))))))),
        ['admin', 'superadmin'].includes(role)
          ? el('div', { style: 'margin-top:10px' }, el('button', { class: 'btn danger sm', onclick: () => accept(p, rows) }, t('Accept new identity')))
          : el('div', { class: 'muted', style: 'margin-top:10px' }, t('An admin can accept it.'))));
    } else if (d.last_error) { // online too: an answer that broke off, some of the page is older (audit D3)
      const why = d.paused ? null : whyNot(d); // queue 141: in words, and what to look at
      stateBox.append(el('div', { class: 'card', style: `padding:12px 16px;margin-bottom:14px${why ? ';border-color:var(--red)' : ''}` },
        why ? el('b', {}, why.what) : null,
        why ? el('ol', { class: 'todo' }, ...why.todo.map((x) => el('li', {}, x))) : null,
        el('span', { class: 'muted' }, t('Last error: ')), why ? el('span', { class: 'muted' }, d.last_error) : te(d.last_error)));
    } else if (d.enabled && !d.last_check) {
      stateBox.append(el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px' },
        t('Mayak has not finished its first look at this device: it takes up to a minute. Test Connection asks at once.')));
    }
  };
  drawState(d);

  if (canCommandRole && d.enabled) { // queue 138: not marked for writing
    const card = writesCard(d, () => renderDeviceDetail(root, id));
    if (card) root.append(card);
  }

  if (d.read_only) {
    root.append(el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px;border-color:var(--amber)' },
      el('span', { class: 'ro' }, t('⚠ RouterOS account is read-only')),
      el('span', { class: 'muted' }, tf(' — the stored account "{user}" has no write policy: monitoring and backups work; a reboot, service changes and update checks need another account for that action ("run as").', { user: d.username || '' }))));
  }

  // REST without TLS (audit D48)
  if (d.method === 'rest' && d.api_port === 80) {
    root.append(el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px;border-color:var(--red)' },
      el('b', { style: 'color:var(--red)' }, t('⚠ The password of this router is sent unencrypted')),
      el('div', { class: 'muted', style: 'margin-top:4px' }, t('REST on port 80 is plain HTTP: whoever is on the way reads the user name and the password at every poll. Switch the service www-ssl on at the router and use port 443, or poll over SSH.'))));
  }

  // metric cards
  const mc = el('div', { class: 'metric-cards' },
    metricCard(t('CPU Load'), pct(d.cpu), d.cpu),
    metricCard(t('RAM Used'), pct(d.memory), d.memory),
    metricCard(t('Temperature'), deg(d.temperature), d.temperature, 60, 75),
    metricCard(t('Voltage'), volts(d.voltage), null),
    metricCard(t('Uptime'), duration(d.uptime) || '–', null),
  );
  root.append(mc);

  // device-mode flagged (SPEC M9.3)
  if (d.device_flagged) {
    root.append(el('div', { class: 'card', style: 'padding:10px 14px;margin-bottom:14px;border-color:var(--red)' },
      el('b', { style: 'color:var(--red)' }, t('⚠ RouterOS flagged this router (device-mode)')),
      el('div', { style: 'font-size:13px;margin-top:4px' },
        t('RouterOS found its configuration suspicious and limits some features. Check it for changes nobody made — users, scheduler, scripts, files, firewall. '),
        t('Clearing the flag is a device-mode change on the router itself, with physical access.'))));
  }

  // metric alerts (SPEC M3.7)
  const alerts = await api.get(`/api/alerts?device=${d.id}`).catch(() => []);
  if (alerts.length) {
    root.append(el('div', { class: 'card', style: 'padding:10px 14px;margin-bottom:14px;border-color:var(--red)' },
      el('b', { style: 'color:var(--red)' }, t('⚠ Alert')),
      ...alerts.map((a) => el('div', { style: 'font-size:13px' }, alertText(a), el('span', { class: 'muted' }, ` · ${tf('since {t}', { t: new Date(a.since).toLocaleString() })}`)))));
  }

  // known vulnerabilities of its RouterOS (SPEC M9.1)
  if (d.cve_max === 'CRITICAL' || d.cve_max === 'HIGH') {
    root.append(el('div', { class: 'card', style: 'padding:10px 14px;margin-bottom:14px;border-color:var(--amber)' },
      el('b', { style: 'color:var(--amber)' }, tf('⚠ RouterOS {v}: known vulnerabilities {n}, the worst {worst}', { v: d.routeros, n: d.cves, worst: d.cve_max })),
      el('div', { style: 'font-size:13px;margin-top:4px' }, t('Published in NVD for this version; see the list below. An upgrade to a version past the affected ranges removes them.'))));
  }

  // info grid
  root.append(el('div', { class: 'info-grid' },
    info(t('Host'), d.host, true),
    info(t('Identity'), identityInfo(d)),
    d.host2 ? info(t('Second address'), secondInfo(d)) : null,
    info(t('Board'), d.board),
    info(t('Architecture'), d.architecture),
    info(t('Serial'), d.serial, true),
    info(t('Software ID'), d.software_id, true),
    info(t('Method'), (d.method || '').toUpperCase() + (d.pollVia && d.pollVia !== d.method ? tf(' · last poll over {via}', { via: d.pollVia.toUpperCase() }) : '')),
    info(t('RouterOS'), d.routeros ? `${d.routeros}${d.channel ? ` (${d.channel})` : ''}` : '–'),
    d.health.length ? info(t('Sensors'), healthInfo(d.health)) : null,
    info(t('Device-mode'), `${d.device_mode || '–'}${d.device_flagged === true ? ` · ${t('flagged')}` : d.device_flagged === false ? ` · ${t('not flagged')}` : ''}`),
    d.poweredBy || d.powers.length ? info(t('PoE (set by hand)'), poeInfo(d)) : null,
    Object.keys(d.thresholds || {}).length ? info(t('Own alert limits'), Object.entries(d.thresholds).map(([k, v]) => (k.startsWith('addrlist:') ? `${tf('list {name}', { name: k.slice(9) })} ${v ? `≥ ${v}` : t('not counted')}` : `${LIMIT_LABEL[k] || k} ${v ? `${LIMIT_SIGN[k] || '>'} ${v}` : t('off')}`)).join(', ')) : null,
    latestInfo(d),
    channelInfo(d, canCommand ? changeChannel : null),
    info(t('Firmware'), d.firmware_current ? `${d.firmware_current}${d.firmware_upgrade && d.firmware_upgrade !== d.firmware_current ? ` (${tf('the installed RouterOS brings {v}', { v: d.firmware_upgrade })})` : ''}` : '–'),
    info(t('Update check on the router'), d.update_checked_at ? `${d.update_status || '–'}${d.update_latest ? ` (${tf('latest {v}', { v: d.update_latest })})` : ''} · ${ago(d.update_checked_at)}` : t('not run')),
    info(t('Last Check'), fmtDate(d.last_check)),
    info(t('Last Seen'), fmtDate(d.last_seen)),
    writesInfo(d, () => renderDeviceDetail(root, id)),
    d.ssh_host_key ? info(t('SSH host key'), d.ssh_host_key, true) : null,
    d.tls_fingerprint ? info(t('TLS certificate (SHA-256)'), d.tls_fingerprint, true) : null,
  ));

  // tags
  if ((d.tags || []).length) root.append(el('div', { style: 'margin-bottom:14px' }, ...d.tags.map((t) => el('span', { class: 'pill tag' }, t))));

  // its CVEs (SPEC M9.1)
  if (d.cves) {
    const v = await api.get(`/api/security?device=${d.id}`).catch(() => ({ cves: [] }));
    root.append(el('h2', { class: 'section', 'data-sec': 'cves' }, t('Known vulnerabilities '), el('span', { class: 'chip' }, String(v.cves.length)),
      el('a', { href: '#/security', style: 'font-size:13px;font-weight:400;margin-left:10px' }, t('Security page →'))),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...['CVE', t('Severity'), t('Affected versions'), t('Published')].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...v.cves.map((c) => el('tr', {},
        el('td', { class: 'mono', style: 'white-space:nowrap' }, el('a', { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}`, target: '_blank', rel: 'noopener noreferrer' }, c.id)),
        el('td', {}, severityPill(c.severity, c.score)),
        el('td', { class: 'mono', style: 'font-size:12px' }, c.rangeText.join('; ')),
        el('td', { style: 'font-size:12px;white-space:nowrap' }, (c.published || '').slice(0, 10))))))));
  }

  // PoE budget (SPEC M4.2): delivered against the model's or the device's own ceiling
  if (d.poe) root.append(poeCard(d, ['admin', 'superadmin'].includes((api.user() || {}).role)));

  // metric history chart
  const chartMetric = { cur: 'cpu' };
  const chartHolder = el('div', {});
  // SFP readings are sensors too: drawn in their own section (sfp.js)
  const available = (await api.get(`/api/metrics/${id}/available`).catch(() => [])).filter((m) => !m.startsWith('sensor:sfp.') && !m.startsWith('sensor:lte.') && !m.startsWith('sensor:wifi.'));
  if (available.length) {
    const tabs = el('div', { class: 'chart-tabs' });
    const ranges = el('div', { class: 'chart-tabs', style: 'margin-left:auto' });
    let curRange = '24h';
    const drawChart = async () => {
      clear(chartHolder);
      chartHolder.append(el('div', { class: 'spinner', style: 'padding:20px' }, t('Loading chart…')));
      const res = await api.get(`/api/metrics/${id}?metric=${encodeURIComponent(chartMetric.cur)}&range=${curRange}`);
      const color = { cpu: '#2f81f7', memory: '#a371f7', temperature: '#d29922', voltage: '#3fb950' }[chartMetric.cur] || '#2f81f7';
      // points are 5-minute or hourly averages: a hole longer than 2.5 steps is drawn as a gap
      const gapMs = Math.max(15 * 60000, 2.5 * (res.stepMs || 0));
      clear(chartHolder).append(lineChart(res.points, { color, gapMs, unit: metricUnit(chartMetric.cur, d.health) }));
    };
    tabs.append(...available.map((m) => el('button', {
      class: m === chartMetric.cur ? 'active' : '',
      onclick: (e) => { chartMetric.cur = m; [...tabs.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); drawChart(); },
    }, m.startsWith('sensor:') ? m.slice(7) : METRIC_LABEL[m] || m)));
    ranges.append(...['1h', '6h', '24h', '7d', '30d'].map((r) => el('button', {
      class: r === curRange ? 'active' : '',
      onclick: (e) => { curRange = r; [...ranges.children].forEach((b) => b.classList.remove('active')); e.target.classList.add('active'); drawChart(); },
    }, rangeLabel(r))));
    root.append(el('h2', { class: 'section', 'data-sec': 'metrics' }, t('Metric history')),
      el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' }, tabs, ranges),
      el('div', { class: 'card', style: 'padding:14px' }, chartHolder));
    drawChart();
  }

  root.append(routerStateSection(d, manages)); // queue 63-66: flash, clock, DHCP pools, tunnels, accounts
  // interfaces (SPEC M4.1): faceplate of the physical ports, VLAN picker,
  // grouped tables; IP services (M4.3); discovery neighbours
  // uplinks (SPEC M17.2): provider links with their traffic over 24 hours and 7 days
  root.append(uplinksSection(d, canPause));
  root.append(trafficSection(d)); // SPEC M3.5: any interface, minute to 30 days
  root.append(sfpSection(d)); // SPEC M3.5: SFP optics and their history
  root.append(lteSection(d)); // SPEC M4.8: LTE radio, its history and this month's data
  root.append(wifiSection(d)); // SPEC M4.5: radios, SSIDs, clients, a CAPsMAN's access points
  // the interface lists of each port (SPEC M17.7) come from the on-demand read of M17.1, asked only by the button
  const ifHolder = el('div', {});
  const liveBar = liveTraffic(d, ifHolder); // SPEC M3.8: Rx / Tx every 2 s while the page is open, under the heading
  const drawInterfaces = (lists = null, note = '') => {
    clear(ifHolder).append(...interfacesSection(d, {
      lists, note, watch: manages ? watchPort : null, read: canCommandRole && d.method !== 'snmp' && d.enabled ? readLists : null }));
    if (liveBar && ifHolder.firstChild) ifHolder.firstChild.after(liveBar);
  };
  // which ports are watched (queue 90): a setting of Mayak; one change after the other
  let saving = Promise.resolve();
  const watchPort = (name, on) => (saving = saving.catch(() => {}).then(async () => {
    const watch = on ? [...new Set([...d.watchedPorts, name])] : d.watchedPorts.filter((x) => x !== name);
    d.watchedPorts = (await api.put(`/api/devices/${d.id}/ports`, { watch })).watched;
  }));
  const readLists = async () => {
    drawInterfaces(null, t('Asking the router…'));
    try {
      const lst = (await api.get(`/api/devices/${d.id}/config/interface-lists`)).tables.find((x) => x.name === 'By interface');
      if (!lst || lst.error) { drawInterfaces(null, tf('Not read: {err}', { err: lst ? te(lst.error) : t('no answer') })); return; }
      drawInterfaces(Object.fromEntries(lst.rows.map((r) => [r.interface, r.lists.split(',')])), te(lst.note || ''));
    } catch (e) { drawInterfaces(null, e.message); }
  };
  drawInterfaces();
  root.append(ifHolder);
  root.append(...servicesSection(d, canCommand ? toggleService : null));
  root.append(...certificatesSection(d));
  // configuration read on demand (SPEC M17.1, M17.7): operators and up; not for SNMP
  if (canCommandRole && d.method !== 'snmp' && d.enabled) root.append(configSection(d, canCommand));

  // configuration backups (SPEC M7)
  await deviceBackups(root, d);

  // latest syslog messages of this device (SPEC M8.4)
  const recent = await api.get(`/api/logs?device=${id}&limit=20`).catch(() => ({ rows: [] }));
  root.append(el('h2', { class: 'section', 'data-sec': 'logs' }, t('Logs '), el('a', { href: `#/logs?device=${id}`, style: 'font-size:13px;font-weight:400' }, t('all messages →'))),
    recent.rows.length ? logTable(recent.rows, { showDevice: false }).node
      : el('div', { class: 'card muted', style: 'padding:14px' }, t('No syslog messages from this device yet (Logs → Router setup).')));
  if (recent.rows.length) root.append(digestSection(`device=${id}`, { compact: true })); // SPEC M17.5

  // live updates for the metric cards
  const off = onWs(async (ev) => {
    if (String(ev.deviceId) !== String(id)) return;
    if (!d.last_check && ['device-status', 'device-transition'].includes(ev.type) && !document.querySelector('.overlay')) { // the first look at it is done
      off();
      renderDeviceDetail(root, id);
      return;
    }
    if (ev.type === 'device-transition') {
      const now = await api.get(`/api/devices/${id}`).catch(() => null);
      if (!now) return;
      const badge = statusBadge(now.status, now);
      shown.replaceWith(badge);
      shown = badge;
      drawState(now);
      return;
    }
    if (ev.type !== 'device-status') return;
    const cards = mc.children;
    setCard(cards[0], pct(ev.cpu), ev.cpu);
    setCard(cards[1], pct(ev.memory), ev.memory);
    setCard(cards[2], deg(ev.temperature), ev.temperature, 60, 75);
    if (ev.uptime) cards[4].querySelector('.v').textContent = duration(ev.uptime);
  });
  detach = off;
  window.addEventListener('hashchange', off, { once: true });

  async function reboot() {
    const done = await confirmAction({
      title: tf('Reboot {name}?', { name: d.name }), danger: true, submit: t('Reboot'), readOnly: d.read_only && !d.hasWriteAccount, command: '/system reboot',
      text: t('The router restarts at once and is offline for a minute or two. Everything connected through it loses the link meanwhile.'),
      run: (runAs) => api.post(`/api/devices/${id}/reboot`, { confirm: true, runAs }),
    });
    if (done) renderDeviceDetail(root, id);
  }
  async function checkUpdates() {
    const r = await confirmAction({
      title: tf('Check for updates on {name}', { name: d.name }), submit: t('Check'), readOnly: true, command: '/system package update check-for-updates',
      text: t('The router asks MikroTik\'s server for the latest version of its channel. Nothing is installed. RouterOS allows this only to an account with the "policy" permission.'),
      run: (runAs) => api.post(`/api/devices/${id}/check-updates`, { runAs }),
    });
    if (r) renderDeviceDetail(root, id);
  }
  async function toggleService(s) {
    const disable = !s.disabled;
    const done = await confirmAction({
      title: disable ? tf('Disable {service} on {device}?', { service: s.name, device: d.name }) : tf('Enable {service} on {device}?', { service: s.name, device: d.name }), danger: disable, submit: disable ? t('Disable') : t('Enable'), readOnly: d.read_only && !d.hasWriteAccount,
      command: `/ip service set [find where name="${s.name}" and !dynamic] disabled=${disable ? 'yes' : 'no'}`,
      text: disable ? tf('Nobody can connect to {name} (port {port}) afterwards, including you if you use it.', { name: s.name, port: s.port })
        : (s.allowed ? tf('{name} (port {port}) accepts connections from {from} afterwards.', { name: s.name, port: s.port, from: s.allowed }) : tf('{name} (port {port}) accepts connections from any address afterwards.', { name: s.name, port: s.port })),
      run: (runAs) => api.put(`/api/devices/${id}/services/${s.name}`, { disabled: disable, confirm: true, runAs }),
    });
    if (done) renderDeviceDetail(root, id);
  }
  // the update channel (SPEC M6.9): pick one, then confirm the literal command
  async function changeChannel(to) {
    const from = d.update_channel || d.channel;
    if (!to) {
      const channels = await api.get('/api/upgrades').then((v) => Object.fromEntries(v.channels.map((c) => [c.channel, c.version]))).catch(() => ({}));
      to = await pickChannel(from, channels, d.routeros);
      if (!to) return;
    }
    const r = await confirmAction({
      title: tf('Update channel of {name}: {from} → {to}?', { name: d.name, from, to }), submit: t('Change'), readOnly: d.read_only && !d.hasWriteAccount,
      command: `/system package update set channel=${to}`,
      text: tf('Upgrades then come from {to}. Nothing is installed now. A channel whose latest version is older than the installed {v} gives no upgrade until it passes it — never a downgrade.', { to, v: d.routeros || '' }),
      run: (runAs) => api.put(`/api/devices/${id}/channel`, { channel: to, confirm: true, runAs }),
    });
    if (r) {
      if (r.note) say(te(r.note));
      renderDeviceDetail(root, id);
    }
  }
  async function testConn(e) {
    const btn = e.currentTarget; // no answer takes up to half a minute: say that it goes on
    const was = btn.textContent;
    btn.disabled = true;
    btn.textContent = t('Asking the router…');
    const r = await api.post(`/api/devices/${id}/test`).catch((ex) => ({ ok: false, error: ex.message }));
    btn.disabled = false;
    btn.textContent = was;
    say(r.ok ? (r.readOnly ? tf('Connection OK (status: {s}, read-only account)', { s: STATUS_LABELS[r.status] || r.status }) : tf('Connection OK (status: {s})', { s: STATUS_LABELS[r.status] || r.status })) : whyText(d, r.error || '', r.status));
  }
  async function accept(presented, rows) {
    const list = rows.map(([k, , now]) => `${k}: ${now}`).join('\n');
    if (!(await ask(tf('Accept the new identity of "{name}"?\n\n{list}\n\nFrom now on only this will be trusted.', { name: d.name, list }) + (d.write_allowed ? `\n\n${t('Mayak will only read it until an admin allows writing again.')}` : ''), { yes: t('Accept'), danger: true }))) return;
    try {
      await api.post(`/api/devices/${id}/accept-identity`, presented);
    } catch (e) {
      say(tf('Not accepted: {err}', { err: e.message }));
    }
    renderDeviceDetail(root, id);
  }
  async function duplicate() {
    const [name, host] = await askText('', [{ label: t('Name for the copy'), value: `${d.name}-copy` }, { label: t('Host / IP for the copy') }], { yes: t('Copy') }) || [];
    if (!name) return;
    let nd;
    try { nd = await api.post(`/api/devices/${id}/duplicate`, { name, host }); } catch (e) { say(e.message); return; }
    // passwords and the SNMP community are never copied to a new address
    await say(t('Copied without passwords and SNMP community: enter them in Edit.'));
    location.hash = `#/devices/${nd.id}`;
  }
  async function remove() {
    const backups = await api.get(`/api/devices/${id}/backups`).catch(() => null);
    const go = await askDelete(d, backups && backups.length, canPause && !d.paused);
    if (go === 'pause') { setPause(0); return; }
    if (go !== 'delete') return;
    try { await api.del(`/api/devices/${id}`); } catch (e) { say(e.message); return; }
    location.hash = '#/devices';
  }
}

function metricCard(label, value, raw, warn = 75, crit = 90) {
  const card = el('div', { class: 'metric-card' },
    el('div', { class: 'k' }, label),
    el('div', { class: 'v', style: raw != null ? `color:${barColor(raw, warn, crit)}` : '' }, value));
  if (raw != null) {
    card.append(el('div', { class: 'bar' }, el('i', { style: `width:${Math.min(100, raw)}%;background:${barColor(raw, warn, crit)}` })));
  }
  return card;
}
function setCard(card, value, raw, warn = 75, crit = 90) {
  const v = card.querySelector('.v'); if (v) { v.textContent = value; if (raw != null) v.style.color = barColor(raw, warn, crit); }
  const bar = card.querySelector('.bar > i'); if (bar && raw != null) { bar.style.width = `${Math.min(100, raw)}%`; bar.style.background = barColor(raw, warn, crit); }
}
// the update channel (SPEC M6.9) with change and undo for operators
function channelInfo(d, change) {
  const ch = d.update_channel || d.channel;
  return el('div', {}, el('div', { class: 'k' }, t('Update channel')),
    el('div', { class: 'v' }, ch || '–',
      change && ch ? el('button', { class: 'btn ghost sm', style: 'margin-left:8px', onclick: () => change(null) }, t('Change…')) : null,
      change && d.previous_channel && d.previous_channel !== ch
        ? el('button', { class: 'btn ghost sm', style: 'margin-left:6px', onclick: () => change(d.previous_channel) }, tf('Back to {ch}', { ch: d.previous_channel })) : null));
}

// what goes with a device (audit D15), and the way to keep it: a pause
function askDelete(d, backups, canPause) {
  return new Promise((resolve) => {
    const close = (v) => { overlay.remove(); resolve(v); };
    const box = el('div', { class: 'modal' }, el('h3', {}, tf('Delete device "{name}"?', { name: d.name })),
      el('p', {}, t('Deleted with it, for good:')),
      el('ul', {},
        el('li', {}, backups === null ? t('its configuration backups') : tn(backups, 'configuration backup', 'configuration backups')),
        el('li', {}, t('the history of its graphs, traffic and sensors')),
        el('li', {}, t('its stored log messages'))),
      canPause ? el('p', { class: 'muted' }, t('To stop polling and alerts but keep all this, pause it until resumed.')) : null,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
        el('button', { class: 'btn ghost', onclick: () => close(null) }, t('Cancel')),
        canPause ? el('button', { class: 'btn ghost', onclick: () => close('pause') }, t('Pause instead')) : null,
        el('button', { class: 'btn danger', onclick: () => close('delete') }, t('Delete for good'))));
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(null); } }, box);
    document.body.append(overlay);
  });
}

function pickChannel(from, latest, installed) {
  return new Promise((resolve) => {
    const close = (v) => { overlay.remove(); resolve(v); };
    const opts = ['stable', 'long-term', 'testing', 'development'].filter((c) => c !== from).map((c) => {
      const older = latest[c] && installed && cmpVersions(latest[c], installed) < 0;
      return el('button', { class: 'btn ghost', style: 'display:block;width:100%;text-align:left;margin:6px 0', onclick: () => close(c) },
        el('b', {}, c), el('span', { class: 'muted', style: 'margin-left:10px' }, latest[c] ? tf('latest {v}', { v: latest[c] }) : t('latest unknown')),
        older ? el('span', { style: 'color:var(--amber);margin-left:10px;font-size:12px' }, tf('older than the installed {v}: no upgrade until it passes it', { v: installed })) : null);
    });
    const box = el('div', { class: 'modal' }, el('h3', {}, tf('Update channel (now {ch})', { ch: from })), ...opts,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' }, el('button', { class: 'btn ghost', onclick: () => close(null) }, t('Cancel'))));
    const overlay = el('div', { class: 'overlay' }, box);
    document.body.append(overlay);
  });
}

// RouterOS versions by their numbers (7.9 < 7.10); a pre-release before its release
function cmpVersions(a, b) {
  const parts = (v) => v.split('.').map((p) => { const m = /^(\d+)(alpha|beta|rc)?(\d*)/.exec(p) || []; return [Number(m[1] || 0), m[2] ? { alpha: -3000, beta: -2000, rc: -1000 }[m[2]] + Number(m[3] || 0) : 0]; });
  const x = parts(a); const y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    for (let j = 0; j < 2; j++) {
      const p = (x[i] || [0, 0])[j]; const q = (y[i] || [0, 0])[j];
      if (p !== q) return p < q ? -1 : 1;
    }
  }
  return 0;
}

// the latest version of the device's channel, from the MikroTik feed (SPEC M6.6)
function latestInfo(d) {
  const l = d.latest_in_channel;
  if (!l || !d.routeros) return info(t('Latest in channel'), l || '–');
  if (l === d.routeros) return info(t('Latest in channel'), tf('{v} — up to date', { v: l }));
  if (cmpVersions(l, d.routeros) < 0) return info(t('Latest in channel'), tf('{l} — older than the installed: no upgrade (never a downgrade)', { l }));
  return el('div', {}, el('div', { class: 'k' }, t('Latest in channel')),
    el('div', { class: 'v' }, `${l} `, el('a', { href: '#', onclick: (e) => { e.preventDefault(); showNotes(`from=${d.routeros}&to=${l}`, `${d.name}: ${d.routeros} → ${l}`); } }, t("what's new"))));
}
// PoE (SPEC M6.8): who powers this device and whom it powers — an upgrade
// takes a powered device before its PSE.
function poeInfo(d) {
  const link = (id, name) => el('a', { href: `#/devices/${id}` }, name);
  const parts = [];
  if (d.poweredBy) parts.push(el('div', {}, t('powered by '), d.poweredByName ? link(d.poweredBy, d.poweredByName) : t('a device you do not see')));
  if (d.powers.length) parts.push(el('div', {}, t('powers '), ...d.powers.flatMap((x, i) => [i ? ', ' : '', link(x.id, x.name)])));
  return el('div', {}, ...parts);
}

// /system identity (SPEC M3.4): said when it is not the name given here
function identityInfo(d) {
  if (!d.identity) return null;
  if (d.identity === d.name) return d.identity;
  return el('span', {}, d.identity, el('span', { class: 'muted' }, tf(' · the name here is {name}', { name: d.name })));
}

// /system health as the router names it (SPEC M3.4): a power supply that is
// not "ok" stands out
const UNITS = { C: '°C', V: ' V', A: ' A', W: ' W', RPM: ' rpm', '%': '%' };
function healthInfo(list) {
  return el('span', { style: 'display:flex;flex-wrap:wrap;gap:4px' }, ...list.map((h) => {
    const bad = !h.type && /^(psu|fan)\d*-state$/.test(h.name) && h.value !== 'ok';
    return el('span', { class: 'chip', style: bad ? 'color:var(--red);border-color:var(--red)' : '', title: h.name },
      `${h.name} ${h.value}${UNITS[h.type] ?? (h.type ? ` ${h.type}` : '')}`);
  }));
}

// the unit of a chart: the fixed metrics, or a sensor's own (SPEC M3.5)
function metricUnit(m, health) {
  if (m === 'temperature') return '°';
  if (m === 'voltage') return 'V';
  if (!m.startsWith('sensor:')) return '%';
  const h = (health || []).find((x) => x.name === m.slice(7));
  return h ? (UNITS[h.type] ?? ` ${h.type}`) : '';
}

function info(k, v, mono = false) {
  return el('div', {}, el('div', { class: 'k' }, k), el('div', { class: `v ${mono ? 'mono' : ''}` }, v || '–'));
}
const GROUPS = [
  [t('Ethernet'), (t) => ['ether', 'sfp', 'sfp-sfpplus', 'combo'].includes(t)],
  [t('Wi-Fi'), (t) => /^(wlan|wifi|wifiwave2|cap)/.test(t)],
  [t('Bridge, VLAN, bond'), (t) => ['bridge', 'vlan', 'bond', 'bonding', 'vxlan'].includes(t)],
  [t('Tunnels and VPN'), (t) => /^(wg|wireguard|ovpn|l2tp|pptp|sstp|gre|eoip|ipip|6to4|pppoe|lte|zerotier|ipsec)/.test(t)],
];
const OTHER = t('Other');
const kindOf = (t) => (GROUPS.find(([, f]) => f(t || '')) || [OTHER])[0];
const roleMark = { access: 'A', trunk: 'T', hybrid: 'H' };

// watch(name, on): saves which ports are watched (queue 90); null: the user may only look
function interfacesSection(d, { lists = null, note = '', read = null, watch = null } = {}) {
  // natural order: ether2 before ether10
  const all = [...(d.interfaces || [])].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }));
  if (!all.length) return [];
  const eyes = {}; // the mark of a watched port on the faceplate
  const watchErr = el('div', { class: 'err' });
  const watchBox = (name) => el('input', { type: 'checkbox', checked: d.watchedPorts.includes(name), disabled: !watch, 'aria-label': tf('Watch {name}', { name }), onchange: async (e) => {
    const box = e.target;
    watchErr.textContent = '';
    try { await watch(name, box.checked); } catch (x) { watchErr.textContent = x.message; }
    box.checked = d.watchedPorts.includes(name);
    if (eyes[name]) eyes[name].hidden = !box.checked;
  } });
  const listsOf = (name) => (lists && lists[name]) || [];
  const out = [el('h2', { class: 'section', 'data-sec': 'interfaces' }, t('Interfaces '), el('span', { class: 'chip' }, String(all.length)),
    read ? el('button', { class: 'btn ghost sm', style: 'margin-left:10px', title: t('Read the interface lists from the router now (nothing is changed)'), onclick: read }, lists ? t('Read lists again') : t('Interface lists')) : null,
    note ? el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:8px' }, note) : null)];
  const phys = all.filter((i) => kindOf(i.type) === 'Ethernet');
  const vlanIds = [...new Set(all.flatMap((i) => i.vlan_ids || []))].sort((a, b) => a - b);
  if (phys.length) {
    const sparks = {};
    const ports = phys.map((p) => el('div', { class: `port ${p.running ? 'up' : ''} ${p.disabled ? 'off' : ''} ${p.running ? speedClass(p.speed) : ''}`, title: portTitle(p) + (listsOf(p.name).length ? `\n${tf('lists: {v}', { v: listsOf(p.name).join(', ') })}` : ''), 'data-vlans': (p.vlan_ids || []).join(',') },
      el('span', { class: 'led' }),
      p.poe_watts ? el('span', { class: 'poe' }, '⚡') : null,
      p.vlan_role ? el('span', { class: `vrole ${p.vlan_role}`, title: `${p.vlan_role}: VLAN ${(p.vlan_ids || []).join(', ')}` }, roleMark[p.vlan_role] || '') : null,
      p.neighbor ? el('span', { class: 'nb', title: tf('neighbor: {name}', { name: p.neighbor }) }, '◆') : null,
      eyes[p.name] = el('span', { class: 'eye', hidden: !d.watchedPorts.includes(p.name), title: t('watched: the webhooks are told when it goes down') }, '◉'),
      el('span', { class: 'nm' }, p.name.replace('sfp-sfpplus', 'sfp').replace('ether', 'e')),
      sparks[p.name] = el('span', { class: 'spark' })));
    // queue 36: the last hour of each port, one request for all of them
    (d._portTraffic ||= api.get(`/api/traffic/${d.id}/ports`).catch(() => null)).then((r) => {
      if (!r) return;
      for (const [name, points] of Object.entries(r.ports || {})) if (sparks[name] && points.length > 1) sparks[name].append(sparkline(points));
    });
    const picker = vlanIds.length ? el('select', { style: 'max-width:180px', onchange: (e) => {
      for (const port of ports) {
        const ids = port.getAttribute('data-vlans').split(',');
        port.classList.toggle('dim', !!e.target.value && !ids.includes(e.target.value));
        port.classList.toggle('hl', !!e.target.value && ids.includes(e.target.value));
      }
    } }, el('option', { value: '' }, t('Highlight a VLAN…')), ...vlanIds.map((v) => el('option', { value: v }, `VLAN ${v}`))) : null;
    out.push(el('div', { class: 'card', style: 'padding:6px' },
      picker ? el('div', { style: 'padding:6px 8px' }, picker, el('span', { class: 'muted', style: 'font-size:12px;margin-left:10px' }, t('A access · T trunk · H hybrid · ◆ neighbour'))) : null,
      el('div', { class: 'muted speed-legend', style: 'font-size:11px;padding:2px 8px' }, t('Light: '),
        ...[['spd-10m', '10M'], ['spd-100m', '100M'], ['spd-1g', '1G'], ['spd-mg', '2.5–5G'], ['spd-10g', '10G+']].flatMap(([c, l]) => [el('span', { class: `dot ${c}` }), `${l} `]),
        t('· the line under a port: its traffic over the last hour')),
      el('div', { class: 'faceplate' }, ...ports)));
  }
  for (const [group] of [...GROUPS, [OTHER]]) {
    const list = all.filter((i) => kindOf(i.type) === group);
    if (!list.length) continue;
    out.push(el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, `${group} (${list.length})`),
      el('div', { class: 'card' }, el('table', {},
        el('thead', {}, el('tr', {}, ...[t('Watch'), t('Interface'), t('Type'), t('State'), 'VLAN', ...(lists ? [t('Lists')] : []), t('Neighbour'), t('Rx'), t('Tx')].map((h) => el('th', {}, t(h))))),
        el('tbody', {}, ...list.map((i) => el('tr', {},
          el('td', { style: 'width:70px' }, watchBox(i.name)),
          el('td', { class: 'name mono' }, i.name),
          el('td', {}, el('span', { class: 'pill' }, i.type || '–')),
          el('td', {}, i.disabled ? statusBadge('disabled') : statusBadge(i.running ? 'online' : 'offline')),
          el('td', {}, i.vlan_role ? `${i.vlan_role} ${(i.vlan_ids || []).join(', ')}` : (i.vlan_ids || []).join(', ') || '–'),
          lists ? el('td', {}, ...listsOf(i.name).map((l) => el('span', { class: 'pill', style: 'margin-right:4px' }, l)), listsOf(i.name).length ? null : el('span', { class: 'muted' }, '–')) : null,
          el('td', { class: 'muted' }, i.neighbor || '–'),
          el('td', { 'data-live': i.name, 'data-dir': 'rx' }, bps(i.rx_bps)),
          el('td', { 'data-live': i.name, 'data-dir': 'tx' }, bps(i.tx_bps))))))));
  }
  const gone = d.watchedPorts.filter((n) => !all.some((i) => i.name === n));
  if (gone.length) {
    out.push(el('div', { class: 'card', style: 'margin-top:14px;padding:10px 14px;display:flex;flex-wrap:wrap;gap:6px 16px;align-items:center' }, t('Watched, but not on the router:'),
      ...gone.map((n) => el('label', { class: 'check-inline', style: 'color:var(--text)' }, watchBox(n), el('span', { class: 'mono' }, n)))));
  }
  out.push(watchErr, el('p', { class: 'muted', style: 'font-size:12px;margin:10px 14px' },
    t('A watched interface: the webhooks that take port.down and port.up are told when it stops running, is switched off or disappears, and when it runs again. A Wi-Fi access point runs only while somebody is connected to it.')));
  // BGP sessions (SPEC M4.9): RouterOS's cache — a session that went down stays a while, not established
  const bgp = d.bgp || [];
  if (bgp.length) {
    out.push(el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, tf('BGP sessions ({n})', { n: bgp.length })),
      el('div', { class: 'card' }, el('table', {},
        el('thead', {}, el('tr', {}, ...[t('Session'), t('Remote'), t('Remote AS'), t('Local AS'), t('State'), t('Up for'), t('Prefixes')].map((h) => el('th', {}, t(h))))),
        el('tbody', {}, ...bgp.map((b) => el('tr', {},
          el('td', { class: 'name mono' }, b.name, b.instance ? el('div', { class: 'muted', style: 'font-size:11px' }, b.instance) : null),
          el('td', { class: 'mono' }, b.remoteAddress || '–'),
          el('td', {}, b.remoteAs || '–'),
          el('td', {}, b.localAs || '–'),
          el('td', {}, el('span', { class: `badge ${b.established ? 'online' : 'offline'}` }, el('span', { class: 'dot' }), b.established ? t('Established') : t('Down'))),
          el('td', {}, duration(b.uptime) || '–'),
          el('td', {}, b.prefixes ?? '–')))))));
  }
  out.push(...routingBlocks(d.routing)); // SPEC M4.11, M4.9: route counts, OSPF and IPv6 neighbours
  const nb = d.neighbors || [];
  if (nb.length) {
    out.push(el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, tf('Neighbours ({n})', { n: nb.length })),
      el('div', { class: 'card' }, el('table', {},
        el('thead', {}, el('tr', {}, ...[t('Port'), t('Identity'), t('Address'), t('Board'), t('Version')].map((h) => el('th', {}, t(h))))),
        el('tbody', {}, ...nb.map((n) => el('tr', {},
          el('td', { class: 'mono' }, n.interface || '–'), el('td', { class: 'name' }, n.identity || '–'),
          el('td', { class: 'mono' }, n.address || n.mac || '–'), el('td', {}, n.board || n.platform || '–'), el('td', {}, n.version || '–')))))));
  }
  return out;
}

// Routing (SPEC M4.11, M4.9): how many routes each protocol put into the
// IPv4 and IPv6 tables, the OSPF neighbours, the IPv6 neighbours — as read
// every few minutes.
const ROUTE_COLS = [['connect', t('Connected')], ['static', t('Static')], ['dhcp', 'DHCP'], ['bgp', 'BGP'], ['ospf', 'OSPF'], ['rip', 'RIP'], ['other', t('Other')]];
function routingBlocks(r) {
  if (!r) return [];
  const out = [];
  const fams = [['IPv4', r.v4], ['IPv6', r.v6]].filter(([, c]) => c);
  const h3 = (t) => el('h3', { class: 'muted', style: 'margin:14px 0 6px;font-size:13px' }, t);
  if (fams.length) {
    const cols = ROUTE_COLS.filter(([k]) => fams.some(([, c]) => (c.by || {})[k]));
    out.push(h3(t('Routes')), el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Family'), t('Total'), t('Active'), ...cols.map(([, l]) => l)].map((x) => el('th', {}, x)))),
      el('tbody', {}, ...fams.map(([f, c]) => el('tr', {},
        el('td', { class: 'name' }, f), el('td', { class: 'mono' }, String(c.total)), el('td', { class: 'mono' }, String(c.active)),
        ...cols.map(([k]) => el('td', { class: 'mono' }, String((c.by || {})[k] || 0)))))))));
  }
  const ospf = r.ospf || [];
  if (ospf.length) {
    out.push(h3(tf('OSPF neighbours ({n})', { n: ospf.length })), el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Address'), t('Router ID'), t('Area'), t('State'), t('Up for'), t('State changes')].map((x) => el('th', {}, x)))),
      el('tbody', {}, ...ospf.map((n) => el('tr', {},
        el('td', { class: 'mono' }, n.address || '–', n.instance ? el('div', { class: 'muted', style: 'font-size:11px' }, n.instance) : null),
        el('td', { class: 'mono' }, n.routerId || '–'),
        el('td', {}, n.area || '–'),
        el('td', {}, el('span', { class: `badge ${/^full$/i.test(n.state) ? 'online' : 'offline'}` }, el('span', { class: 'dot' }), n.state || t('unknown'))),
        el('td', {}, n.adjacency || '–'),
        el('td', { class: 'mono' }, n.stateChanges ?? '–')))))));
  }
  const v6 = r.ipv6Neighbors || [];
  if (v6.length) {
    const table = el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Address'), 'MAC', t('Interface'), t('Status'), t('Router')].map((x) => el('th', {}, x)))),
      el('tbody', {}, ...v6.map((n) => el('tr', {},
        el('td', { class: 'mono' }, n.address), el('td', { class: 'mono' }, n.mac || '–'), el('td', {}, n.interface || '–'),
        el('td', {}, n.status || '–'), el('td', {}, n.router ? t('yes') : '–'))))));
    out.push(v6.length > 10
      ? el('details', { style: 'margin-top:14px' }, el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' }, tf('IPv6 neighbours ({n})', { n: v6.length })), table)
      : el('div', {}, h3(tf('IPv6 neighbours ({n})', { n: v6.length })), table));
  }
  return out;
}

// Certificates of the router (SPEC M16.7), the earliest end first.
function certificatesSection(d) {
  const list = d.certificates || [];
  if (!list.length) return [];
  return [el('h2', { class: 'section', 'data-sec': 'certificates' }, t('Certificates')),
    el('div', { class: 'card' }, el('table', {},
      el('thead', {}, el('tr', {}, ...[t('Name'), t('Common name'), t('Valid until'), ''].map((h) => el('th', {}, t(h))))),
      el('tbody', {}, ...list.map((c) => el('tr', {},
        el('td', { class: 'mono' }, c.name),
        el('td', {}, c.commonName || '–'),
        el('td', { class: 'mono' }, fmtDate(c.expires)),
        el('td', { style: c.daysLeft < 0 ? 'color:var(--red)' : (c.daysLeft <= 30 ? 'color:var(--amber, #d29922)' : '') }, certLeft(c)))))))];
}

// IP services (SPEC M4.3): a click switches one, after a confirmation; the
// service Mayak reaches the router through is never disabled from here, nor
// ssh, which backups use on REST routers too (REVIEW R13).
function servicesSection(d, toggle) {
  const list = d.services || [];
  if (!list.length) return [];
  const mgmt = d.method === 'rest' ? (d.api_port === 80 ? 'www' : 'www-ssl') : 'ssh';
  const why = (name) => name === mgmt ? t('Mayak reaches the router through it') : name === 'ssh' ? t('Mayak makes backups through it') : '';
  return [el('h2', { class: 'section', 'data-sec': 'services' }, t('IP services'), toggle ? el('span', { class: 'muted', style: 'font-size:12px;font-weight:400;margin-left:10px' }, t('click to enable or disable')) : null),
    el('div', { class: 'card', style: 'padding:12px 14px;display:flex;flex-wrap:wrap;gap:8px' },
      ...list.map((s) => {
        const locked = !!why(s.name) && !s.disabled;
        const title = (s.disabled ? t('disabled') : s.allowed ? tf('enabled, only from {from}', { from: s.allowed }) : t('enabled, from anywhere')) +
          (locked ? ` — ${tf('{why}: not disabled from here', { why: why(s.name) })}` : '');
        const clickable = toggle && !locked;
        return el(clickable ? 'button' : 'span', { class: `svc ${s.disabled ? 'off' : 'on'} ${clickable ? 'click' : ''}`, title, onclick: clickable ? () => toggle(s) : null },
          `${s.name}:${s.port}`, !s.disabled && !s.allowed ? el('span', { class: 'warn-dot', title: t('open to any address') }, ' !') : null,
          locked && toggle ? el('span', { class: 'muted' }, ' 🔒') : null);
      }))];
}

// speedClass: the colour of a running port's light by its speed (queue 36)
function speedClass(speed) {
  const m = /([\d.]+)\s*([MG])(?:bps|b\/s)?(?![a-z])/i.exec(speed || ''); // "1G", "100Mbps", "2.5Gbps"
  if (!m) return '';
  const mbps = parseFloat(m[1]) * (m[2].toUpperCase() === 'G' ? 1000 : 1);
  if (mbps <= 10) return 'spd-10m';
  if (mbps <= 100) return 'spd-100m';
  if (mbps <= 1000) return 'spd-1g';
  if (mbps < 10000) return 'spd-mg';
  return 'spd-10g';
}

// sparkline: rx (green) and tx (blue) of one port over the hour, scaled to
// its own highest minute; the title says that peak
function sparkline(points) {
  const W = 44, H = 12, NS = 'http://www.w3.org/2000/svg';
  const top = Math.max(1, ...points.map((p) => Math.max(p.rx, p.tx)));
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('width', String(W));
  svg.setAttribute('height', String(H));
  for (const [key, cls] of [['rx', 'rx'], ['tx', 'tx']]) {
    const line = document.createElementNS(NS, 'polyline');
    line.setAttribute('class', cls);
    line.setAttribute('points', points.map((p, i) => `${(i * (W - 1) / (points.length - 1)).toFixed(1)},${(H - 1 - (p[key] / top) * (H - 2)).toFixed(1)}`).join(' '));
    svg.append(line);
  }
  const title = document.createElementNS(NS, 'title');
  title.textContent = tf('last hour, highest minute: {v}', { v: bps(top) });
  svg.append(title);
  return svg;
}

function portTitle(p) {
  return `${p.name}\n${tf('state: {s}', { s: p.disabled ? t('disabled') : p.running ? t('up') : t('down') })}${p.speed ? `\n${tf('speed: {v}', { v: p.speed })}` : ''}` +
    `${p.rx_bps != null ? `\nrx ${bps(p.rx_bps)} / tx ${bps(p.tx_bps)}` : ''}` +
    `${p.poe_watts ? `\nPoE: ${p.poe_watts} ${t('W')}` : ''}${p.neighbor ? `\n${tf('neighbor: {name}', { name: p.neighbor })}` : ''}` +
    `${(p.vlan_ids || []).length ? `\nVLANs: ${p.vlan_ids.join(', ')} (${p.vlan_role || ''})` : ''}`;
}

// the second address (SPEC M17.8): where the device is polled now, how the
// last check of the second went
function secondInfo(d) {
  const at = d.host2_active ? tf('polled here since {t} (the first did not answer)', { t: fmtDate(d.host2_since) }) : t('standby');
  const check = d.host2_ok === null ? t('not checked yet (first the router\'s identity is pinned at the first address)')
    : d.host2_ok ? tf('answers as this router (checked {ago})', { ago: ago(d.host2_checked_at) })
      : tf('does not answer: {err} ({ago})', { err: d.host2_error || '–', ago: ago(d.host2_checked_at) });
  return `${d.host2} · ${at} · ${check}`;
}

// poeCard: what the ports deliver against the ceiling, per group when the
// model has groups; a warning for low input voltage or a budget near its end.
function poeCard(d, canEdit) {
  const p = d.poe;
  const used = p.ceiling ? p.delivered / p.ceiling : null;
  const bar = (frac) => el('div', { style: 'height:8px;background:var(--bg-3, #30363d);border-radius:4px;overflow:hidden;margin-top:6px' },
    el('div', { style: `height:100%;width:${Math.min(100, frac * 100).toFixed(1)}%;background:${frac > 1 ? 'var(--red)' : frac >= 0.9 ? 'var(--amber)' : 'var(--green)'}` }));
  const from = { device: t('set on this device'), model: t('the model\'s figure'), psu: t('the power supply') }[p.from];
  const card = el('div', { class: 'card', style: 'padding:18px 20px;margin-bottom:16px' },
    el('div', { style: 'display:flex;justify-content:space-between;align-items:center;margin-bottom:8px' },
      el('h3', { style: 'margin:0' }, t('PoE Budget')),
      el('span', { class: 'chip' }, tf('Ports powered: {n}', { n: p.ports }))),
    el('div', { style: 'font-size:26px;font-weight:700;color:var(--green)' },
      `${p.delivered.toFixed(1)} ${t('W')}`, p.ceiling ? el('span', { class: 'muted', style: 'font-size:16px;font-weight:400' }, ` ${tf('of {w} W ({p}%)', { w: p.ceiling.toFixed(0), p: (used * 100).toFixed(0) })}`) : ''),
    used !== null ? bar(used) : '',
    el('div', { class: 'muted', style: 'font-size:12px;margin-top:6px' },
      t('Draw read from the device meter. '),
      p.ceiling ? `${tf('Ceiling: {from}', { from })}${p.portW ? tf(', up to {w} W a port', { w: p.portW }) : ''}. ` : t('No ceiling known for this model: set the power supply\'s on this device. '),
      p.source && p.from === 'model' ? el('a', { href: p.source, target: '_blank', rel: 'noopener noreferrer' }, t('MikroTik product page')) : ''),
    p.note ? el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' }, te(p.note)) : '');
  for (const g of p.groups || []) {
    card.append(el('div', { style: 'margin-top:10px;font-size:13px' }, tf('{ports}: {used} of {w} W', { ports: g.ports, used: g.delivered.toFixed(1), w: g.ceiling }), bar(g.delivered / g.ceiling)));
  }
  if (p.warning) card.append(el('div', { style: 'margin-top:10px;color:var(--amber);font-size:13px' }, `⚠ ${te(p.warning)}`));
  if (canEdit) {
    const input = el('input', { type: 'number', min: '1', max: '10000', step: '1', placeholder: t('model\'s'), value: p.setW ?? '', style: 'width:145px;flex:none' });
    const msg = el('span', { class: 'muted', style: 'font-size:12px' });
    const save = async (watts) => {
      try {
        await api.put(`/api/devices/${d.id}/poe-budget`, { watts });
        msg.textContent = t('Saved — shown with the next refresh.');
      } catch (e) { msg.textContent = e.message; }
    };
    if ((p.psus || []).length) {
      // queue 22: the MikroTik supply the device runs on, instead of watts
      const pick = el('select', { style: 'max-width:260px' },
        el('option', { value: '' }, t('— not chosen —')),
        ...p.psus.map((x) => el('option', { value: x.name, selected: x.name === d.poePsu },
          `${x.name} — ${x.v ? `${x.v} V, ` : ''}${x.w} ${t('W')}`)));
      card.append(el('div', { style: 'display:flex;gap:8px;align-items:center;margin-top:12px;font-size:13px;flex-wrap:wrap' },
        t('MikroTik power supply:'), pick,
        el('button', { class: 'btn', onclick: async () => {
          try {
            await api.put(`/api/devices/${d.id}/poe-budget`, { psu: pick.value || null });
            msg.textContent = t('Saved — shown with the next refresh.');
          } catch (e) { msg.textContent = e.message; }
        } }, t('Save'))));
    }
    card.append(el('div', { style: 'display:flex;gap:8px;align-items:center;margin-top:12px;font-size:13px;flex-wrap:wrap' },
      t('or a budget by hand, W:'), input,
      el('button', { class: 'btn', onclick: () => save(input.value === '' ? null : Number(input.value)) }, t('Save')),
      p.setW != null ? el('button', { class: 'btn', onclick: () => { input.value = ''; save(null); } }, t('Use the model\'s')) : '', msg));
  }
  return card;
}
