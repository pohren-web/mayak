// The network map corrected by hand (queue 114): in the panel of a device an
// admin gives it a name of its own on the map and draws a line to another
// device, where Mayak sees no cable. Kept in Mayak: nothing goes to a router.
import { t, te, tf } from '../i18n.js';
import { api } from '../api.js';
import { el, clear } from '../util.js';

// handForms: what an admin may say of a node. others: the devices a line may
// lead to, [{ id, name }]; covered: the lines of it that are not drawn, because
// Mayak sees a cable there by now; begun(): something was typed; done(): read
// the map again
export function handForms({ node, others, covered, title, begun, done }) {
  const err = el('div', { class: 'err', hidden: true });
  const send = async (fn) => {
    err.hidden = true;
    try { await fn(); done(); } catch (e) { err.textContent = te(e.message); err.hidden = false; }
  };
  const name = el('input', { value: node.own || '', maxlength: 60, placeholder: node.real || node.name || title, 'aria-label': t('Name on the map') });
  name.addEventListener('input', begun);
  const out = [el('form', { class: 'topo-edit no-print', onsubmit: (e) => { e.preventDefault(); send(() => api.put('/api/topology/name', { node: node.key, name: name.value })); } },
    el('div', { class: 'muted' }, t('A name for the map only; the device keeps its own. Empty: as it is called.')), name, el('button', { class: 'btn' }, t('Save')))];
  if (node.managed && others.length) out.push(lineForm({ node, others, begun, send }));
  for (const l of covered) out.push(el('div', { class: 'topo-hint no-print' }, tf('The line you drew to {name} is not shown: Mayak sees the cable itself now.', { name: l.name }), ' ',
    el('button', { class: 'topo-to', onclick: () => send(() => api.del(`/api/topology/lines/${l.id}`)) }, t('Delete the drawn line'))));
  out.push(err);
  return out;
}

function lineForm({ node, others, begun, send }) {
  const ports = (label) => el('select', { 'aria-label': label });
  const to = el('select', { 'aria-label': t('To which device') }, el('option', { value: '' }, t('To which device')), ...others.map((o) => el('option', { value: o.id }, o.name)));
  const mine = ports(t('Port here')); const theirs = ports(t('Port there'));
  const note = el('input', { maxlength: 60, placeholder: t('What it is: a radio bridge, a switch without a password…'), 'aria-label': t('Note') });
  const fill = async (sel, id) => {
    const first = () => el('option', { value: '' }, `${sel.getAttribute('aria-label')}: ${t('not known')}`);
    clear(sel).append(first());
    if (!id) return;
    let d;
    try { d = await api.get(`/api/devices/${id}`); } catch { return; } // a line without ports is a line too
    clear(sel).append(first(), ...(d.interfaces || []).filter((i) => /^(ether|sfp|wlan|wifi|w60g|cap)/i.test(i.type || i.name)).map((i) => el('option', { value: i.name }, i.comment ? `${i.name} · ${i.comment}` : i.name)));
  };
  const box = el('details', { class: 'topo-line no-print' }, el('summary', {}, t('Draw a line to another device')),
    el('form', { class: 'topo-edit', onsubmit: (e) => { e.preventDefault(); if (to.value) send(() => api.post('/api/topology/lines', { a: node.deviceId, b: Number(to.value), aPort: mine.value, bPort: theirs.value, note: note.value })); else to.focus(); } },
      el('div', { class: 'muted' }, t('For a cable Mayak cannot see. It is drawn differently, and gives way once Mayak sees the cable itself.')), to, mine, theirs, note, el('button', { class: 'btn' }, t('Draw the line'))));
  box.addEventListener('toggle', () => { if (box.open) { begun(); if (!mine.options.length) { fill(mine, node.deviceId); fill(theirs, null); } } });
  to.addEventListener('change', () => fill(theirs, to.value));
  return box;
}
