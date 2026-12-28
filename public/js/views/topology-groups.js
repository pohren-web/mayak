// The departments of the network map (queue 109): who sits where and is what
// works. Everyone sees the numbers; operators and up what is in them; admins
// say what Mayak could not tell. Nothing here is written to a router.
import { t, tf } from '../i18n.js';
import { el } from '../util.js';
import { iconEl } from '../mapicons.js';

const LONG = 40; // things on a card, the rest are counted

// why: how Mayak came to the department of a thing
export const why = (by) => ({ hand: t('said by hand'), port: t('said of the port'), label: t('by the comment of the port'), name: t('by its name'), device: t('by its switch') }[by] || t('not known'));

// groupCards draws the departments. host: { groups, things: Map(group id →
// [{ key, x, port }]) or null for a viewer, kinds, isAdmin, oneSite, short(name),
// nameOf(x), pick(key, mac), edit(group | null), fromSwitches() }
export function groupCards(host) {
  const real = host.groups.filter((g) => g.id); const rest = host.groups.find((g) => !g.id);
  const card = (g) => {
    const list = host.things?.get(g.id) || [];
    const kinds = g.kinds.filter((k) => k.all).map((k) => el('span', { title: `${host.kinds[k.kind]}: ${k.online} / ${k.all}` }, iconEl(k.kind), ` ${k.online}`, k.all > k.online ? el('small', { class: 'muted' }, `/${k.all}`) : ''));
    const chip = ({ key, x, port }) => el('button', { class: `topo-who${x.lost ? ' lost' : x.online ? '' : ' gone'}${x.groupUnsure ? ' unsure' : ''}`, onclick: () => host.pick(key, x.mac),
      title: [host.nameOf(x), host.kinds[x.kind], x.lost ? t('without the network: its switch does not answer') : '', x.addresses.join(', '), port, x.groupUnsure ? t('The port and the name speak of different departments: open it and choose') : ''].filter(Boolean).join('\n') }, iconEl(x.kind), el('span', {}, host.nameOf(x)));
    return el('section', { class: `card topo-group${!g.lost ? '' : g.lost * 2 >= g.online + g.lost ? ' bad' : ' part'}${g.id ? '' : ' rest'}` },
      el('header', {}, el('h3', {}, g.id ? g.name : real.length ? t('In no department') : t('Everything connected')), el('span', { class: 'num' }, tf('{n} of {m}', { n: g.online, m: g.all })),
        g.id && host.isAdmin ? el('button', { class: 'topo-to topo-change no-print', onclick: () => host.edit(g) }, t('Change')) : ''),
      g.lost ? el('div', { class: 'topo-lost' }, tf('without the network: {n}', { n: g.lost })) : '',
      el('div', { class: 'topo-kinds' }, ...kinds),
      g.on.length ? el('div', { class: 'topo-on muted' }, ...g.on.flatMap((d, i) => [i ? ' · ' : '', el('button', { class: `topo-to${d.status === 'offline' ? ' dead' : ''}`, onclick: () => host.pick(`d:${d.deviceId}`, null) }, host.short(d.name))])) : '',
      list.length ? el('div', { class: 'topo-whos' }, ...list.slice(0, LONG).map(chip), list.length > LONG ? el('span', { class: 'muted' }, tf('and {n} more', { n: list.length - LONG })) : '') : '');
  };
  const out = [];
  if (!real.length) {
    out.push(el('section', { class: 'card topo-start' }, el('h3', {}, t('No departments yet')),
      el('p', {}, t('A department is a name and the words its computers and port comments begin with, or simply all that is on a switch. Mayak sorts the devices by itself; what it got wrong you correct by hand.')),
      host.isAdmin && !host.oneSite ? el('p', { class: 'muted' }, t('Departments belong to a site: choose one site above.')) : '',
      host.isAdmin && host.oneSite ? el('div', { class: 'btn-row' }, el('button', { class: 'btn', onclick: host.fromSwitches }, t('Make one of every switch')), el('button', { class: 'btn ghost', onclick: () => host.edit(null) }, t('Add a department'))) : ''));
  }
  const cards = real.map(card);
  if (rest?.all) cards.push(card(rest));
  return el('div', { class: 'topo-groups' }, ...out, ...cards);
}

// groupForm: a department made or changed, in the panel. host: { group,
// devices: [{ id, name, group }], save(name, words, ids), remove() }
export function groupForm(host) {
  const g = host.group;
  const name = el('input', { value: g?.name || '', maxlength: 60, required: '', 'aria-label': t('Name') });
  const words = el('input', { value: g?.words.join(', ') || '', 'aria-label': t('Words') });
  const boxes = host.devices.map((d) => { const b = el('input', { type: 'checkbox', checked: g && d.group === g.id ? '' : null, value: d.id }); return { b, row: el('label', {}, b, d.name, d.group && d.group !== g?.id ? el('small', { class: 'muted' }, ` (${d.of})`) : '') }; });
  const err = el('div', { class: 'err', role: 'alert' });
  return [el('h3', {}, g ? g.name : t('New department')),
    el('form', { class: 'topo-edit no-print', onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      try { await host.save(name.value, words.value.split(',').map((x) => x.trim()).filter(Boolean), boxes.filter(({ b }) => b.checked).map(({ b }) => Number(b.value))); } catch (x) { err.textContent = x.message; }
    } },
    el('label', {}, t('Name'), name),
    el('label', {}, t('Words'), words), el('small', { class: 'muted' }, t('With commas between them. A computer is of this department when its name or the comment of its port has a word that begins so.')),
    boxes.length ? el('fieldset', {}, el('legend', {}, t('All that is on these devices')), ...boxes.map((x) => x.row)) : '',
    el('div', { class: 'btn-row' }, el('button', { class: 'btn' }, t('Save')), g ? el('button', { class: 'btn ghost', type: 'button', onclick: host.remove }, t('Delete')) : ''), err)];
}
