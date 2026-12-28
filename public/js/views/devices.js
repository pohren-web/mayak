import { t, te, tf, tn } from '../i18n.js';
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { openWrites } from './writes.js';
import { loadKeys, signInChoice } from './ssh-keys.js';
import { flaggedPill, cvePill } from './dashboard.js';
import { el, clear, copyText, statusBadge, pct, STATUS_LABELS, ROLE_LABELS } from '../util.js';
import { firstSteps } from './first-steps.js';
import { tempPassword } from './users.js';

// bulk edit of connection parameters (SPEC M2.4): admins tick devices in the list
const picked = new Set();

// asked: "site=3" (queue 112) or "status=offline" (queue 141) of the address
export async function renderDevices(root, asked = null) {
  clear(root);
  picked.clear();
  const admin = ['admin', 'superadmin'].includes((api.user() || {}).role);
  const superadmin = (api.user() || {}).role === 'superadmin';
  const bulkBtn = el('button', { class: 'btn ghost', style: 'display:none', title: t('One change of the connection parameters for the ticked devices — in Mayak only, nothing is sent to the routers') }, t('Edit connection'));
  // device bundles (SPEC M2.7): to another Mayak, credentials included
  const exportBtn = el('button', { class: 'btn ghost', style: 'display:none', title: t('A file for another Mayak: the ticked devices with their credentials, sealed with a passphrase') }, t('Export'));
  const importBtn = el('button', { class: 'btn ghost', title: t('Devices from a file another Mayak exported'), onclick: () => openImportModal(() => load()) }, t('Import…'));
  const showPicked = () => {
    bulkBtn.style.display = picked.size ? '' : 'none';
    bulkBtn.textContent = tf('Edit connection ({n})', { n: picked.size });
    exportBtn.style.display = picked.size ? '' : 'none';
    exportBtn.textContent = tf('Export ({n})', { n: picked.size });
  };
  root.append(el('div', { class: 'page-head' },
    el('h1', {}, t('Devices')),
    el('div', { class: 'btn-row' },
      admin ? bulkBtn : null,
      superadmin ? exportBtn : null,
      superadmin ? importBtn : null,
      admin && !(api.user() || {}).apiKey ? el('button', { class: 'btn ghost', title: t('Which routers Mayak may change; on the others it only reads'), onclick: () => openWrites(() => load()) }, t('Writing to routers')) : null,
      el('a', { class: 'btn ghost', href: '#/port-labels', title: t('Ports whose comment names another device than the neighbour seen on them') }, t('Port labels')),
      el('a', { class: 'btn ghost', href: '#/port-speeds', title: t('Ports at 10 or 100 Mbit/s and uplinks below their usual speed') }, t('Port speeds')),
      el('button', { class: 'btn ghost', title: t('One line per device: serial, model, RouterOS, firmware, open CVEs, last seen — no credentials'), onclick: () => api.download('/api/devices/register.csv').catch((e) => say(e.message)) }, t('Fleet register (CSV)')),
      admin ? el('button', { class: 'btn', onclick: () => openDeviceModal() }, t('+ Add Device')) : null),
  ));

  const sites = await api.get('/api/sites');
  const search = el('input', { placeholder: t('Search name, host, board…'), style: 'max-width:280px' });
  const siteSel = el('select', { style: 'max-width:180px' },
    el('option', { value: '' }, t('All sites')),
    ...sites.map((s) => el('option', { value: s.id }, s.name)));
  const from = new URLSearchParams(asked || '');
  if (from.get('site')) siteSel.value = from.get('site');
  const statusSel = el('select', { style: 'max-width:180px' },
    el('option', { value: '' }, t('All status')),
    ...Object.entries(STATUS_LABELS).map(([value, label]) => el('option', { value }, label)));

  if (from.get('status')) statusSel.value = from.get('status');
  const roleSel = el('select', { style: 'max-width:160px' },
    el('option', { value: '' }, t('All roles')),
    ...Object.entries(ROLE_LABELS).map(([value, label]) => el('option', { value }, { router: t('Routers'), switch: t('Switches'), ap: t('Access points') }[value] || label)));

  const toolbar = el('div', { class: 'toolbar' }, search, siteSel, statusSel, roleSel);
  const holder = el('div', {});
  root.append(toolbar, holder);

  async function load() {
    const params = new URLSearchParams();
    if (search.value) params.set('q', search.value);
    if (siteSel.value) params.set('site', siteSel.value);
    if (statusSel.value) params.set('status', statusSel.value);
    if (roleSel.value) params.set('role', roleSel.value);
    const devices = await api.get('/api/devices?' + params.toString());
    if (!devices.length && !params.size) { clear(holder).append(firstSteps(sites.length)); return; } // queue 141
    renderTable(holder, devices, sites, admin ? { showPicked } : null);
  }
  bulkBtn.addEventListener('click', () => openBulkModal([...picked], () => { picked.clear(); showPicked(); load(); }));
  exportBtn.addEventListener('click', () => openExportModal([...picked]));
  let typing; search.addEventListener('input', () => { clearTimeout(typing); typing = setTimeout(load, 200); });
  siteSel.addEventListener('change', load);
  statusSel.addEventListener('change', load);
  roleSel.addEventListener('change', load);
  await load();
}

function renderTable(holder, devices, sites, pick) {
  clear(holder);
  if (!devices.length) { holder.append(el('div', { class: 'spinner' }, t('No devices match.'))); return; }
  const siteName = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  const boxes = [];
  const tick = (d) => {
    const box = el('input', { type: 'checkbox', checked: picked.has(d.id), title: t('Tick for Edit connection or Export'),
      onclick: (e) => e.stopPropagation(),
      onchange: () => { if (box.checked) picked.add(d.id); else picked.delete(d.id); pick.showPicked(); } });
    boxes.push([box, d.id]);
    return el('td', { onclick: (e) => e.stopPropagation() }, box);
  };
  const all = pick ? el('input', { type: 'checkbox', title: t('Tick every device shown'),
    onchange: () => { for (const [b, id] of boxes) { b.checked = all.checked; if (all.checked) picked.add(id); else picked.delete(id); } pick.showPicked(); } }) : null;
  // on a phone each row is a card (SPEC M13): the label of each cell from data-label,
  // the status as the colour of the card's edge
  const cell = (label, attrs, ...kids) => el('td', { ...attrs, 'data-label': t(label) }, ...kids);
  const tbody = el('tbody', {}, ...devices.map((d) => el('tr', { class: `clickable st-${d.paused ? 'disabled' : d.status || 'unknown'}`, onclick: () => { location.hash = `#/devices/${d.id}`; } },
    pick ? tick(d) : null,
    el('td', { class: 'name' }, d.name, d.device_flagged ? flaggedPill() : null, cvePill(d)),
    cell('Host', { class: 'mono' }, d.host),
    cell('Status', {}, statusBadge(d.status, d)),
    cell('Method', { class: 'method' }, (d.method || '').toUpperCase()),
    cell('Role', {}, ROLE_LABELS[d.role] || d.role),
    cell('Site', {}, d.site_id ? siteName[d.site_id] || '–' : el('span', { class: 'muted' }, t('No site'))),
    cell('RouterOS', {}, d.routeros || '–'),
    cell('CPU', {}, pct(d.cpu)),
    cell('Tags', { class: (d.tags || []).length ? '' : 'empty' }, (d.tags || []).map((tg) => el('span', { class: 'pill tag' }, tg))),
  )));
  holder.append(el('div', { class: 'card device-cards' }, el('table', { class: 'device-list' },
    el('thead', {}, el('tr', {}, pick ? el('th', {}, all) : null, ...[t('Device'), t('Host'), t('Status'), t('Method'), t('Role'), t('Site'), t('RouterOS'), 'CPU', t('Tags')].map((h) => el('th', {}, t(h))))),
    tbody)));
}

// How to make the read-only account on the router (queue 141): the commands of
// docs/ROUTER-ACCOUNTS.md with a password made here; opening it fills the form.
// again: for a device that is here - a router that was reset has lost its accounts
// (queue 155). Closed again, the password it made is taken back out of the form.
function accountHelp(username, password, again = false) {
  const server = el('select', {});
  const code = el('textarea', { rows: 6, readonly: true, class: 'mono', style: 'width:100%;font-size:12px' });
  const quoted = (x) => x.replace(/[\\"$]/g, '\\$&'); // between "" in RouterOS
  const fill = () => {
    code.value = `/user group add name=mayak-ro policy=ssh,read,test,api,rest-api,web\n/user add name="${quoted(username.value)}" group=mayak-ro address=${server.value}/${server.value.includes(':') ? 128 : 32} password="${quoted(password.value)}"`;
  };
  server.addEventListener('change', fill);
  const copy = el('button', { class: 'btn ghost sm', type: 'button', onclick: () => copyText(code.value, copy) }, t('Copy'));
  const box = el('details', { style: 'margin-bottom:10px' },
    el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' }, again ? t('The router was reset and the account is gone? Commands for a new one') : t('No account on the router yet? Commands for it')),
    el('p', { class: 'muted', style: 'font-size:12px' }, t('A read-only account for Mayak with a password made here; both are filled in above. Paste the commands into the terminal of the router. Mayak runs nothing itself.')),
    el('div', { class: 'field' }, el('label', {}, t('Address of this server as the router reaches it')), server),
    code, el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:6px' }, copy));
  let made = '';
  box.addEventListener('toggle', async () => {
    if (!box.open) { if (again && password.value === made) password.value = ''; return; }
    if (server.options.length) { if (!password.value) password.value = made; fill(); return; }
    const rcv = await api.get('/api/logs/receiver').catch(() => null);
    const addrs = rcv?.serverAddresses?.length ? rcv.serverAddresses : [t('<server address>')];
    server.append(...addrs.map((a) => el('option', { value: a }, a)));
    if (!username.value.trim()) username.value = 'mayak-ro';
    made = tempPassword();
    if (!password.value) password.value = made;
    fill();
  });
  username.addEventListener('input', fill);
  password.addEventListener('input', fill);
  return box;
}

export function openDeviceModal(device = null, onSaved = null) {
  Promise.all([api.get('/api/sites'), api.get('/api/devices'), loadKeys()]).then(([sites, all, keys]) => {
    const f = {};
    const inp = (key, val = '') => (f[key] = el('input', { value: val ?? '' }));
    const name = inp('name', device?.name);
    const host = inp('host', device?.host);
    // the second address (SPEC M17.8): the same router through a second provider
    const host2 = el('input', { value: device?.host2 || '', placeholder: t('optional: the same router via a second provider') });
    const username = inp('username', device?.username);
    const password = el('input', { type: 'password', placeholder: device ? t('(unchanged)') : '' });
    const writeUser = el('input', { value: device?.write_username || '', placeholder: t('optional') });
    const writePass = el('input', { type: 'password', autocomplete: 'new-password', placeholder: device?.hasWriteAccount ? t('(unchanged)') : '' });
    const community = el('input', { type: 'password', autocomplete: 'new-password', placeholder: device?.hasSnmpCommunity ? t('(unchanged)') : t('SNMP method or SNMP first') });
    const portOf = (m) => ({ rest: device?.api_port, snmp: device?.snmp_port }[m] || device?.ssh_port);
    const port = el('input', { type: 'number', min: 1, max: 65535, placeholder: t('usual'), value: device ? portOf(device.method) : '' }); // queue 141
    const method = el('select', {},
      ...['ssh', 'rest', 'snmp'].map((m) => el('option', { value: m, selected: device?.method === m }, m.toUpperCase())));
    const siteSel = el('select', {},
      el('option', { value: '' }, t('No site')),
      ...sites.map((s) => el('option', { value: s.id, selected: device?.site_id === s.id }, s.name)));
    const tags = el('input', { value: (device?.tags || []).join(', '), placeholder: t('comma,separated') });
    // role (SPEC M16.9): told from the model unless chosen here
    const role = el('select', {},
      el('option', { value: '' }, device && !device.role_set ? tf('By model ({role})', { role: ROLE_LABELS[device.role] || device.role }) : t('By model')),
      ...Object.entries(ROLE_LABELS).map(([value, label]) => el('option', { value, selected: device?.role_set === value }, label)));
    // PoE (SPEC M6.8): an upgrade takes this device before the one powering it
    const poweredBy = el('select', {},
      el('option', { value: '' }, t('Not over PoE from a device here')),
      ...all.filter((d) => d.id !== device?.id).sort((a, b) => a.name.localeCompare(b.name))
        .map((d) => el('option', { value: d.id, selected: device?.poweredBy === d.id }, d.name)));
    // alert limits (SPEC M3.7): empty = the global one (Settings), 0 = off for this device
    const LIMIT_MAX = { temperature: 150, storage: 1048576, clock: 86400, 'uplink-rtt': 10000, 'uplink-jitter': 10000 };
    const limit = (k) => el('input', { type: 'number', min: 0, max: LIMIT_MAX[k] || 100, placeholder: t('global'), value: device?.thresholds?.[k] ?? '', style: 'max-width:110px' });
    const limits = { cpu: limit('cpu'), memory: limit('memory'), temperature: limit('temperature'),
      storage: limit('storage'), 'bad-blocks': limit('bad-blocks'), clock: limit('clock'), pool: limit('pool'), // queue 63, 65
      'uplink-loss': limit('uplink-loss'), 'uplink-rtt': limit('uplink-rtt'), 'uplink-jitter': limit('uplink-jitter') }; // SPEC M16.3
    // address lists of its own (SPEC M17.6): "list=number, …"; 0 = a global list not counted on this device
    const ownLists = el('input', { placeholder: t('e.g. port-scan=50, ddos=0'), style: 'max-width:320px',
      value: Object.entries(device?.thresholds || {}).filter(([k]) => k.startsWith('addrlist:')).map(([k, v]) => `${k.slice(9)}=${v}`).join(', ') });
    const err = el('div', { class: 'err' });

    // A new address or method may be another machine: the stored secrets are
    // never sent there, so they are typed in again (the server refuses
    // otherwise - attack review A1).
    const moved = el('div', { class: 'muted', style: 'font-size:12px;margin:-4px 0 10px;display:none' },
      t('New address, port or method: enter the password(s) and SNMP community again. Stored ones are never sent to a new address.'));
    const onMove = () => {
      if (!device) return;
      const m = host.value.trim().toLowerCase() !== device.host.toLowerCase() || method.value !== device.method || (port.value !== '' && Number(port.value) !== portOf(method.value));
      moved.style.display = m ? '' : 'none';
      const ph = (stored) => (stored ? (m ? t('enter again') : t('(unchanged)')) : '');
      password.placeholder = ph(device.hasCredentials);
      writePass.placeholder = ph(device.hasWriteAccount);
      community.placeholder = device.hasSnmpCommunity ? ph(true) : t('SNMP method or SNMP first');
    };
    // an SSH key instead of the password (queue 118): only over SSH
    const signIn = signInChoice(keys, device?.ssh_key_id);
    const signInField = signIn ? el('div', { class: 'field' }, el('label', {}, t('Sign in with')), signIn)
      : device?.ssh_key_id ? el('div', { class: 'muted', style: 'font-size:12px;margin-bottom:10px' }, tf('Signs in with the SSH key {name}; its address and user are changed by an admin of all sites.', { name: device.ssh_key_name })) : null;
    const byKey = () => method.value === 'ssh' && (signIn ? signIn.value !== 'password' : !!device?.ssh_key_id);
    const passwordField = el('div', { class: 'field' }, el('label', {}, t('Password')), password);
    const signInRow = el('div', { class: 'row2' }, el('div', { class: 'field' }, el('label', {}, t('Username')), username), passwordField);
    const communityField = el('div', { class: 'field' }, el('label', {}, t('SNMP community (stored encrypted, never shown again)')), community);
    const newAccount = accountHelp(username, password, !!device);
    // the community of an SNMP device is its sign-in; else it is an extra (SNMP first)
    const main = el('div');
    const extra = el('div');
    const onSignIn = () => {
      const snmp = method.value === 'snmp';
      if (signInField) signInField.style.display = method.value === 'ssh' ? '' : 'none';
      passwordField.style.display = byKey() ? 'none' : '';
      signInRow.style.display = snmp ? 'none' : '';
      if (newAccount) newAccount.style.display = snmp || byKey() ? 'none' : '';
      (snmp ? main : extra).append(communityField);
    };
    signIn?.addEventListener('change', onSignIn);
    method.addEventListener('change', onSignIn);
    onSignIn();
    method.addEventListener('change', () => { port.value = device ? portOf(method.value) : ''; });
    port.addEventListener('input', onMove);
    host.addEventListener('input', onMove);
    method.addEventListener('change', onMove);

    const save = async () => {
      err.textContent = '';
      const lists = {};
      for (const part of ownLists.value.split(',').map((x) => x.trim()).filter(Boolean)) {
        const m = /^([^=\s]+)\s*=\s*(\d+)$/.exec(part);
        if (!m) { err.textContent = tf('Address lists: "{part}" is not list=number', { part }); return; }
        lists[`addrlist:${m[1]}`] = Number(m[2]);
      }
      const body = {
        name: name.value.trim(), host: host.value.trim(), host2: method.value === 'snmp' ? '' : host2.value.trim(), username: username.value.trim(),
        method: method.value, siteId: siteSel.value ? Number(siteSel.value) : null,
        tags: tags.value.split(',').map((t) => t.trim()).filter(Boolean),
        role: role.value,
        poweredBy: poweredBy.value ? Number(poweredBy.value) : null,
        thresholds: { ...Object.fromEntries(Object.entries(limits).filter(([, i]) => i.value.trim() !== '').map(([k, i]) => [k, Number(i.value)])), ...lists },
      };
      if (port.value !== '' && Number(port.value) !== (device && portOf(method.value))) body[{ rest: 'apiPort', snmp: 'snmpPort' }[method.value] || 'sshPort'] = Number(port.value);
      if (password.value && !byKey()) body.password = password.value;
      if (byKey() ? signIn : device?.ssh_key_id) body.sshKeyId = byKey() ? Number(signIn.value) : null;
      body.writeUsername = writeUser.value.trim(); // empty: no account for changes
      if (writePass.value) body.writePassword = writePass.value;
      if (community.value) body.snmpCommunity = community.value;
      try {
        if (!device) { // to its page: whether Mayak got in is seen there
          const made = await api.post('/api/devices', body);
          overlay.remove();
          location.hash = `#/devices/${made.id}`;
          return;
        }
        await api.put(`/api/devices/${device.id}`, body);
        overlay.remove();
        onSaved ? onSaved() : location.reload();
      } catch (ex) { err.textContent = ex.message; }
    };

    // open when something in it is set: an edit must not hide what is there
    const more = device && (device.host2 || device.role_set || device.poweredBy || (device.tags || []).length || device.hasSnmpCommunity || Object.keys(device.thresholds || {}).length);
    const modal = el('div', { class: 'modal' },
      el('h3', {}, device ? t('Edit Device') : t('Add Device')),
      el('div', { class: 'field' }, el('label', {}, t('Name')), name),
      el('div', { class: 'row2' },
        el('div', { class: 'field' }, el('label', {}, t('Host / IP')), host),
        el('div', { class: 'field' }, el('label', {}, t('Site')), siteSel)),
      el('div', { class: 'row2' },
        el('div', { class: 'field' }, el('label', {}, t('Method')), method),
        el('div', { class: 'field' }, el('label', {}, t('Port')), port)),
      signInRow,
      signInField,
      newAccount,
      main,
      moved,
      el('details', { open: more ? '' : null, style: 'margin-bottom:10px' },
        el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px;margin-bottom:10px' }, t('More: second address, role, tags, PoE, alert limits')),
        el('div', { class: 'field' }, el('label', { title: t('Polled when the first address stops answering, and only once the router there shows the identity pinned at the first (SSH host key, REST certificate). SSH and REST only.') }, t('Second address')), host2),
        extra,
        el('div', { class: 'field' }, el('label', {}, t('Role')), role),
        el('div', { class: 'field' }, el('label', {}, t('Tags')), tags),
        el('div', { class: 'field' }, el('label', { title: t('An upgrade takes this device before the one powering it: the reboot of that one cuts its power') }, t('Powered over PoE by')), poweredBy),
        el('div', { class: 'field' }, el('label', {}, t('Alert limits for this device (empty: the global one from Settings; 0: off)')),
          el('div', { style: 'display:flex;gap:10px;align-items:center;flex-wrap:wrap;font-size:13px' },
            ...[[t('CPU %'), limits.cpu], [t('RAM %'), limits.memory], [t('Temperature °C'), limits.temperature], [t('Free flash, KiB'), limits.storage],
              [t('Bad blocks %'), limits['bad-blocks']], [t('Clock, s'), limits.clock], [t('DHCP pool %'), limits.pool],
              [t('Uplink loss %'), limits['uplink-loss']], [t('Uplink delay, ms'), limits['uplink-rtt']], [t('Uplink jitter, ms'), limits['uplink-jitter']]]
              .map(([label, input]) => el('label', { style: 'display:inline-flex;align-items:center;gap:6px;white-space:nowrap;margin:0' }, label, input)))),
        el('div', { class: 'field' }, el('label', { title: t('Counted every 5 minutes on the router, besides the lists of Settings → Alerts') }, t('Address lists for this device (list=number: an alert at or above it; 0: a list of Settings not counted here)')), ownLists)),
      el('details', { open: device?.hasWriteAccount ? '' : null, style: 'margin-bottom:10px' },
        el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' }, t('Account for changes (optional)')),
        el('div', { class: 'row2', style: 'margin-top:8px' },
          el('div', { class: 'field' }, el('label', {}, t('User')), writeUser),
          el('div', { class: 'field' }, el('label', {}, t('Password')), writePass)),
        el('div', { class: 'muted', style: 'font-size:12px' },
          t('Used for commands, device actions and upgrades instead of the account above, which then can stay read-only for polling. '),
          t('Needed for scheduled upgrades (nobody is there to type a password); upgrades need its group to have the "policy" permission. '),
          t('Stored encrypted, never shown again. Empty user: no such account.'))),
      err,
      el('div', { class: 'btn-row right', style: 'justify-content:flex-end;margin-top:8px' },
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn', onclick: save }, t('Save'))),
    );
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, modal);
    document.body.append(overlay);
    setTimeout(() => name.focus(), 0);
  });
}

// One change of the connection parameters for many devices (SPEC M2.4).
// Empty fields stay as they are on each device. A new port or method needs
// the password(s) typed here: stored ones are never sent to a new address.
function dialog(title, ...body) {
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } },
    el('div', { class: 'modal' }, el('h3', {}, title), ...body));
  document.body.append(overlay);
  return overlay;
}

// Export (SPEC M2.7): the passphrase twice; the file is saved by the browser.
function openExportModal(ids) {
  const pass = el('input', { type: 'password', autocomplete: 'new-password', placeholder: t('at least 12 characters') });
  const again = el('input', { type: 'password', autocomplete: 'new-password' });
  const err = el('div', { class: 'err' });
  const go = async () => {
    err.textContent = '';
    if (pass.value !== again.value) { err.textContent = t('The two passphrases differ.'); return; }
    try {
      const file = await api.post('/api/devices/export', { ids, passphrase: pass.value });
      const href = URL.createObjectURL(new Blob([JSON.stringify(file)], { type: 'application/json' }));
      const a = Object.assign(document.createElement('a'), { href, download: `mayak-devices-${file.made.slice(0, 10)}.json` });
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 10000);
      overlay.remove();
    } catch (ex) { err.textContent = ex.message; }
  };
  const overlay = dialog(tf('Export devices: {n}', { n: ids.length }),
    el('p', { class: 'muted', style: 'font-size:12px;margin-top:0' },
      t('A file for another Mayak: each device with its passwords, SNMP community, pinned identity, site name, tags and notes, sealed with this passphrase. Keep the passphrase apart from the file: whoever has both has the passwords. The automatic blocking switch is not carried.')),
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Passphrase')), pass),
      el('div', { class: 'field' }, el('label', {}, t('Again')), again)),
    err,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:8px' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: go }, t('Export'))));
}

// Import (SPEC M2.7): a file, its passphrase; disabled unless ticked.
function openImportModal(onDone) {
  const file = el('input', { type: 'file', accept: '.json,application/json' });
  const pass = el('input', { type: 'password', autocomplete: 'off' });
  const poll = el('input', { type: 'checkbox' });
  const err = el('div', { class: 'err' });
  const result = el('div', {});
  const go = async () => {
    err.textContent = '';
    clear(result);
    if (!file.files[0]) { err.textContent = t('Choose the file.'); return; }
    let bundle;
    try { bundle = JSON.parse(await file.files[0].text()); } catch { err.textContent = t('Not a JSON file.'); return; }
    try {
      const r = await api.post('/api/devices/import', { bundle, passphrase: pass.value, enabled: poll.checked });
      result.append(el('div', { class: 'card', style: 'padding:10px 14px;margin-top:8px;font-size:13px' },
        el('div', {}, tf('Added: {n}', { n: r.added.length }) + (r.added.length ? ' — ' + r.added.map((x) => x.name).join(', ') : '')),
        ...r.skipped.map((x) => el('div', { class: 'muted' }, tf('Left out: {name} ({why})', { name: x.name, why: te(x.reason) }))),
        ...r.notes.map((n) => el('div', { class: 'muted' }, n))));
      onDone();
    } catch (ex) { err.textContent = ex.message; }
  };
  const overlay = dialog(t('Import devices'),
    el('p', { class: 'muted', style: 'font-size:12px;margin-top:0' },
      t('A file another Mayak exported. A device already here (same address, method and port) is left out; sites are matched by name. All devices come in, or none.')),
    el('div', { class: 'field' }, el('label', {}, t('File')), file),
    el('div', { class: 'field' }, el('label', {}, t('Passphrase')), pass),
    el('div', { class: 'field' }, el('label', { class: 'check' }, poll, t(' Poll them at once (else they come in disabled)'))),
    err, result,
    el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:8px' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Close')),
      el('button', { class: 'btn', onclick: go }, t('Import'))));
}

async function openBulkModal(ids, onSaved) {
  const signIn = signInChoice(await loadKeys(), null, true);
  const num = (ph) => el('input', { type: 'number', min: 1, max: 65535, placeholder: ph, style: 'max-width:120px' });
  const method = el('select', {}, el('option', { value: '' }, t('Unchanged')), ...['ssh', 'rest', 'snmp'].map((m) => el('option', { value: m }, m.toUpperCase())));
  const same = t('unchanged');
  const ssh = num(same);
  const apiPort = num(same);
  const snmp = num(same);
  // REST on port 80 (audit D48)
  const plain = el('div', { class: 'err', style: 'display:none;margin:0 0 10px' }, t('REST on port 80 is plain HTTP: the password of the router is sent unencrypted. Use port 443 (service www-ssl).'));
  apiPort.addEventListener('input', () => { plain.style.display = Number(apiPort.value) === 80 ? '' : 'none'; });
  const username = el('input', { placeholder: same });
  const password = el('input', { type: 'password', autocomplete: 'new-password', placeholder: same });
  const writeUser = el('input', { placeholder: same });
  const writePass = el('input', { type: 'password', autocomplete: 'new-password', placeholder: same });
  const community = el('input', { type: 'password', autocomplete: 'new-password', placeholder: same });
  const interval = el('select', {}, el('option', { value: '' }, t('Unchanged')), el('option', { value: 'global' }, t('The global one (Settings)')),
    ...[30, 60, 120, 300, 600].map((sec) => el('option', { value: String(sec * 1000) }, tf('{n} s', { n: sec }))));
  const err = el('div', { class: 'err' });
  const save = async () => {
    err.textContent = '';
    const set = {};
    if (method.value) set.method = method.value;
    for (const [k, i] of [['sshPort', ssh], ['apiPort', apiPort], ['snmpPort', snmp]]) if (i.value.trim()) set[k] = Number(i.value);
    if (username.value.trim()) set.username = username.value.trim();
    if (password.value) set.password = password.value;
    if (signIn?.value) set.sshKeyId = signIn.value === 'password' ? null : Number(signIn.value);
    if (writeUser.value.trim()) set.writeUsername = writeUser.value.trim();
    if (writePass.value) set.writePassword = writePass.value;
    if (community.value) set.snmpCommunity = community.value;
    if (interval.value) set.pollIntervalMs = interval.value === 'global' ? null : Number(interval.value);
    if (!Object.keys(set).length) { err.textContent = t('Nothing to change: fill in at least one field.'); return; }
    if (!(await ask(tf('Change the connection parameters of {devices} in Mayak? Nothing is sent to the routers; the next poll uses the new values.', { devices: tn(ids.length, 'device', 'devices') }), { yes: t('Change') }))) return;
    try {
      await api.post('/api/devices/bulk-edit', { ids, set });
      overlay.remove();
      onSaved();
    } catch (ex) { err.textContent = ex.message; }
  };
  const modal = el('div', { class: 'modal' },
    el('h3', {}, tf('Edit connection — {devices}', { devices: tn(ids.length, 'device', 'devices') })),
    el('p', { class: 'muted', style: 'font-size:12px;margin-top:0' },
      t('Empty fields stay as they are on each device. Changed in Mayak only. A new port or method: enter the password(s) and SNMP community here too — stored ones are never sent to a new address. All devices change, or none.')),
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Method')), method),
      el('div', { class: 'field' }, el('label', {}, t('Poll interval')), interval)),
    el('div', { style: 'display:flex;gap:10px;flex-wrap:wrap' },
      el('div', { class: 'field' }, el('label', {}, t('SSH port')), ssh),
      el('div', { class: 'field' }, el('label', {}, t('API port')), apiPort),
      el('div', { class: 'field' }, el('label', {}, t('SNMP port')), snmp)),
    plain,
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Username')), username),
      el('div', { class: 'field' }, el('label', {}, t('Password')), password)),
    signIn ? el('div', { class: 'field' }, el('label', {}, t('Sign in with')), signIn) : null,
    el('div', { class: 'row2' },
      el('div', { class: 'field' }, el('label', {}, t('Account for changes')), writeUser),
      el('div', { class: 'field' }, el('label', {}, t('Its password')), writePass)),
    el('div', { class: 'field' }, el('label', {}, t('SNMP community')), community),
    err,
    el('div', { class: 'btn-row right', style: 'justify-content:flex-end;margin-top:8px' },
      el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
      el('button', { class: 'btn', onclick: save }, t('Save'))),
  );
  const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, modal);
  document.body.append(overlay);
}
