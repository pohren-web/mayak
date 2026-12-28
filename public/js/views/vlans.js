import { t, te, tf } from '../i18n.js';
// VLANs of a router's bridges, to look at only (SPEC M5, queue 140): what is
// set, and what a change would come to - the VLANs afterwards, the commands, why
// a plan is refused. Nothing is sent to the router from here, and there is no
// button that would.
import { api } from '../api.js';
import { el, clear, fmtDate } from '../util.js';

const card = (...kids) => el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px' }, ...kids);
const small = (...kids) => el('div', { class: 'muted', style: 'font-size:12px;margin-top:4px' }, ...kids);
const list = (names) => (names.length ? names.join(', ') : '–');

export async function renderVlans(root, id) {
  clear(root);
  root.append(el('div', { class: 'spinner' }, t('Asking the router…')));
  let d;
  let v;
  const load = async (fresh = false) => { v = await api.get(`/api/devices/${id}/vlans${fresh ? '?fresh=1' : ''}`); };
  const back = () => el('button', { class: 'btn ghost sm', onclick: () => { location.hash = `#/devices/${id}`; } }, t('← Back'));
  try {
    d = await api.get(`/api/devices/${id}`);
    await load();
  } catch (e) {
    clear(root).append(el('div', { class: 'page-head' }, el('div', { style: 'display:flex;align-items:center;gap:14px' }, back(), el('h1', {}, 'VLAN'))), el('div', { class: 'card err', style: 'padding:12px' }, e.message));
    return;
  }
  const holder = el('div', {});
  let chosen = 0;
  const when = el('span', { class: 'muted', style: 'font-size:12px' });
  const again = el('button', { class: 'btn ghost sm', onclick: async () => {
    again.disabled = true;
    try { await load(true); draw(); } catch (e) { clear(holder).append(el('div', { class: 'card err', style: 'padding:12px' }, e.message)); }
    again.disabled = false;
  } }, t('Read again'));
  clear(root).append(el('div', { class: 'page-head' },
    el('div', { style: 'display:flex;align-items:center;gap:14px' }, back(), el('h1', {}, tf('VLAN: {name}', { name: d.name }))),
    el('div', { style: 'display:flex;align-items:center;gap:10px' }, when, again)),
  card(el('b', {}, t('Only to look at')), el('span', { class: 'muted' }, ` — ${t('try a change and see what it would come to. Nothing on this page is sent to the router, and there is no way to apply it from here.')}`)),
  holder);

  function draw() {
    when.textContent = tf('read {t}', { t: fmtDate(v.readAt) });
    clear(holder);
    if (!v.bridges.length) { holder.append(card(t('This router has no bridge.'))); return; }
    chosen = Math.min(chosen, v.bridges.length - 1);
    if (v.bridges.length > 1) {
      holder.append(el('div', { class: 'chart-tabs' }, ...v.bridges.map((b, i) => el('button', { class: i === chosen ? 'active' : '', onclick: () => { chosen = i; draw(); } }, b.name))));
    }
    holder.append(...bridge(v.bridges[chosen]));
  }

  function bridge(b) {
    const result = el('div', {});
    const way = b.ways.map((w) => (w.port
      ? (w.vlan ? (w.tagged ? tf('Mayak comes in by {port} in VLAN {vlan} with a tag', { port: w.port, vlan: w.vlan }) : tf('Mayak comes in by {port} in VLAN {vlan} without a tag', { port: w.port, vlan: w.vlan })) : tf('Mayak comes in by {port}', { port: w.port }))
      : tf('Mayak comes through this bridge, by which port is not known', {})));
    const out = [el('h2', { class: 'section' }, t('As it is set')),
      card(el('div', {}, b.filtering ? t('The bridge filters VLANs: the table below counts.') : t('The bridge does not filter VLANs: every port passes everything, the table below does nothing until filtering is on.')),
        ...way.map((x) => small(x)), ...v.unsure.map((x) => small('⚠ ', te(x))),
        b.interfaces.length ? small(tf('VLAN interfaces: {list}', { list: b.interfaces.map((i) => `${i.name} (${i.vlan})`).join(', ') })) : null),
      members(b.members, b)];
    if (b.problem) {
      out.push(card(el('b', { style: 'color:var(--amber)' }, t('No plan is made for this bridge')), small(te(b.problem))));
      return out;
    }
    const filtering = el('input', { type: 'checkbox', checked: b.filtering });
    const rows = [{ name: b.name, own: true, pvid: b.pvid, tagged: b.tagged }, ...b.ports].map((p) => ({ p,
      pvid: el('input', { type: 'number', min: p.own ? 1 : 0, max: 4094, value: p.pvid, style: 'width:90px', disabled: p.dynamic, 'aria-label': tf('{port}: VLAN without a tag', { port: p.name }) }),
      tagged: el('input', { value: p.tagged.join(', '), style: 'width:100%;min-width:120px', disabled: p.dynamic, placeholder: '10, 20-22', 'aria-label': tf('{port}: VLANs with a tag', { port: p.name }) }) }));
    const split = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
    const plan = async () => {
      clear(result).append(el('div', { class: 'spinner', style: 'padding:16px' }, t('Working…')));
      const one = (r) => ({ pvid: Number(r.pvid.value) || 0, tagged: split(r.tagged.value) });
      try {
        const p = await api.post(`/api/devices/${id}/vlans/plan`, { bridge: b.name, filtering: filtering.checked, ...one(rows[0]), ports: Object.fromEntries(rows.slice(1).map((r) => [r.p.name, one(r)])) });
        clear(result).append(...outcome(p, b));
      } catch (e) { clear(result).append(el('div', { class: 'card err', style: 'padding:12px' }, e.message)); }
    };
    out.push(el('h2', { class: 'section' }, t('Try a change')),
      card(el('label', { class: 'check-inline' }, filtering, t('the bridge filters VLANs')),
        el('div', { style: 'overflow:auto;margin-top:8px' }, el('table', {},
          el('thead', {}, el('tr', {}, el('th', {}, t('Port')), el('th', {}, t('Without a tag (PVID)')), el('th', {}, t('With a tag')))),
          el('tbody', {}, ...rows.map((r) => el('tr', {}, el('td', { class: 'mono' }, r.p.name, r.p.own ? el('span', { class: 'muted' }, ` · ${t('the router itself')}`) : null, r.p.disabled ? el('span', { class: 'muted' }, ` · ${t('off')}`) : null),
            el('td', {}, r.pvid), el('td', {}, r.tagged)))))),
        small(t('PVID 0: the port takes no frames without a tag. The router itself is tagged in every VLAN in which it has an address.')),
        el('div', { class: 'btn-row', style: 'margin-top:10px' },
          el('button', { class: 'btn', onclick: plan }, t('Show what it comes to')),
          el('button', { class: 'btn ghost', onclick: draw }, t('Reset')))),
      result);
    return out;
  }
  draw();
}

// the VLANs with their ports; was: those before, to mark what changes
function members(now, b, was = null) {
  const old = Object.fromEntries((was || []).map((m) => [m.vlan, m]));
  const cell = (names, before) => el('td', { class: 'mono', style: 'font-size:12px' }, was
    ? [...names.map((n) => el('span', { style: before.includes(n) ? '' : 'color:var(--green);font-weight:600' }, before.includes(n) ? n : `+${n}`)),
      ...before.filter((n) => !names.includes(n)).map((n) => el('span', { style: 'color:var(--red);text-decoration:line-through' }, n))].flatMap((x, i) => (i ? [', ', x] : [x]))
    : list(names));
  const rows = [...now, ...Object.values(old).filter((m) => !now.some((x) => x.vlan === m.vlan)).map((m) => ({ vlan: m.vlan, tagged: [], untagged: [] }))].sort((x, y) => x.vlan - y.vlan);
  const label = (vlan) => b.interfaces.filter((i) => i.vlan === vlan).map((i) => i.name).join(', ');
  return el('div', { class: 'card', style: 'overflow:auto;margin-bottom:14px' }, el('table', {},
    el('thead', {}, el('tr', {}, el('th', {}, 'VLAN'), el('th', {}, t('Ports without a tag')), el('th', {}, t('Ports with a tag')))),
    el('tbody', {}, ...rows.map((m) => el('tr', {}, el('td', {}, el('b', {}, String(m.vlan)), label(m.vlan) ? el('span', { class: 'muted' }, ` · ${label(m.vlan)}`) : null),
      cell(m.untagged, old[m.vlan]?.untagged || []), cell(m.tagged, old[m.vlan]?.tagged || []))))));
}

function outcome(p, b) {
  const out = [el('h2', { class: 'section' }, t('What it comes to'))];
  if (p.refused.length) {
    out.push(el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px;border-color:var(--red)' }, el('b', { style: 'color:var(--red)' }, t('This plan is refused')),
      ...p.refused.map((x) => el('div', { style: 'margin-top:4px' }, te(x)))));
  } else if (!p.do.length) {
    return [...out, card(t('Nothing changes: the router is set like that already.'))];
  }
  if (p.warnings.length) {
    out.push(el('div', { class: 'card', style: 'padding:12px 16px;margin-bottom:14px;border-color:var(--amber)' }, el('b', { style: 'color:var(--amber)' }, t('Worth a look')),
      ...p.warnings.map((x) => el('div', { style: 'margin-top:4px;font-size:13px' }, te(x)))));
  }
  if (p.members.length) out.push(members(p.members, b, b.members));
  if (p.do.length) {
    out.push(card(el('b', {}, t('The commands it needs')), small(t('To read, not to paste: run by hand, nothing takes them back when the router is cut off.')), el('pre', { class: 'cmd-preview' }, p.do.join('\n')),
      el('details', {}, el('summary', { class: 'muted', style: 'cursor:pointer;font-size:13px' }, t('What would take them back')), el('pre', { class: 'cmd-preview' }, p.undo.join('\n')))));
  }
  return out;
}
