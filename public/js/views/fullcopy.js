// Full copies (SPEC M7.10, queue 93): the whole of Mayak in one file under a
// password, and a copy put back - a full one or one of the database alone.
// Superadmins only; the card of the Backups page shows the buttons.
import { t, tf, tn, te } from '../i18n.js';
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { getPasskey } from '../passkey.js';
import { el, clear } from '../util.js';

const FULL = '.mayak';
// what the server says when it has no file any more (fullcopy.ErrNoFile)
const FORGOTTEN = 'the file was not sent, or was forgotten since: send it again';
const size = (b) => (b < 1048576 ? `${Math.ceil(b / 1024)} KB` : `${(b / 1048576).toFixed(1)} MB`);
const secret = (autocomplete, placeholder = '') => el('input', { type: 'password', autocomplete, placeholder });
const field = (label, input) => el('div', { class: 'field' }, el('label', {}, label), input);
const note = (text) => el('p', { class: 'muted', style: 'font-size:12px;margin-top:0' }, text);
const buttons = (...b) => el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:8px' }, ...b);

// v: the state of the copies (GET /api/system/db-copies); done: draw it again
export function fullCopyButtons(v, done) {
  return [
    el('button', { class: 'btn ghost sm', onclick: () => fullModal() }, t('Full copy…')),
    el('button', { class: 'btn ghost sm', onclick: () => nightlyModal(v, done) }, v.full ? t('Nightly full copies: on') : t('Nightly full copies: off')),
    el('button', { class: 'btn ghost sm', onclick: () => restoreModal(v) }, t('Restore…')),
  ];
}

// A dialog that stays while work goes on: a click beside it must not lose a
// file on its way.
function modal(title, ...body) {
  const overlay = el('div', { class: 'overlay' }, el('div', { class: 'modal' }, el('h3', {}, title), ...body));
  document.body.append(overlay);
  return overlay;
}

// The own password again, and the second factor of whoever has one: a code, or
// the passkey, asked when the button is pressed.
function own() {
  const password = secret('current-password');
  const code = el('input', { inputmode: 'numeric', autocomplete: 'one-time-code' });
  const box = el('div', {}, field(t('Your own password for Mayak'), password));
  let byKey = false;
  api.get('/api/auth/me').then((me) => {
    byKey = me.passkey && !me.twoFactor;
    if (byKey) box.append(note(t('The browser then asks for your passkey.')));
    if (me.twoFactor) box.append(field(t('Code from the authenticator app (or a backup code)'), code));
  }).catch(() => { /* the request itself will say it */ });
  return { box, async values() {
    const v = { password: password.value, code: code.value.trim() };
    if (!byKey) return v;
    const { ceremony, options } = await api.post('/api/auth/passkeys/confirm', {});
    return { ...v, passkey: { ceremony, credential: await getPasskey(options) } };
  } };
}

// The password of the copy, twice, and the own one.
function passwordForm(err) {
  const pass = secret('new-password', t('at least 12 characters'));
  const again = secret('new-password');
  const me = own();
  return {
    nodes: [el('div', { class: 'row2' }, field(t('Password of the copy'), pass), field(t('Again'), again)), me.box, err],
    values() {
      if ([...pass.value].length < 12) { err.textContent = t('The password of the copy needs at least 12 characters.'); return null; }
      if (pass.value !== again.value) { err.textContent = t('The two passwords differ.'); return null; }
      return async () => ({ copyPassword: pass.value, ...await me.values() });
    },
  };
}

// busy: the button waits for its work and shows what goes wrong
async function busy(btn, err, words, work) {
  const text = btn.textContent;
  err.textContent = '';
  btn.disabled = true; btn.textContent = words;
  try { return await work(); } catch (e) { err.textContent = e.message; return undefined; } finally { btn.disabled = false; btn.textContent = text; }
}

function fullModal() {
  const err = el('div', { class: 'err' });
  const form = passwordForm(err);
  const go = el('button', { class: 'btn', onclick: async () => {
    const body = form.values();
    if (body) await busy(go, err, t('Copying…'), async () => { await api.download('/api/system/full-copy', await body()); overlay.remove(); });
  } }, t('Make and save'));
  const overlay = modal(t('Full copy of Mayak'),
    note(t('One file with everything: the database and the key of the router passwords in it, sealed with the password below. With the file and its password Mayak can be brought up on a new computer; without the password nobody can open it, and it cannot be recovered. Keep the two apart.')),
    note(t('Not in it: a certificate of your own for HTTPS and what the server is started with (ports, addresses).')),
    ...form.nodes, buttons(el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')), go));
}

function nightlyModal(v, done) {
  const err = el('div', { class: 'err' });
  const form = passwordForm(err);
  const go = el('button', { class: 'btn', onclick: async () => {
    const body = form.values();
    if (body) await busy(go, err, t('Saving…'), async () => { await api.put('/api/system/full-copy/nightly', await body()); overlay.remove(); done(); });
  } }, v.full ? t('Change the password') : t('Switch on'));
  const off = el('button', { class: 'btn ghost', onclick: async () => {
    if (await ask(t('Make no more nightly full copies? Those already made stay.'), { yes: t('Switch off') })) {
      await busy(off, err, t('Saving…'), async () => { await api.del('/api/system/full-copy/nightly'); overlay.remove(); done(); });
    }
  } }, t('Switch off'));
  const overlay = modal(t('Nightly full copies'),
    note(tf('With each nightly copy a full one is made beside it, in {dir}; as many of them are kept. The password is not stored: write it down in a safe place. Copies made before a change keep the password they were made with.', { dir: v.dir })),
    ...form.nodes, buttons(el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')), v.full ? off : null, go));
}

function restoreModal(v) {
  const err = el('div', { class: 'err' });
  const from = el('select', {}, el('option', { value: '' }, t('A file from this computer')),
    ...v.files.map((f) => el('option', { value: f.name }, `${f.name} (${size(f.bytes)}${f.full ? `, ${t('full copy')}` : ''})`)));
  const file = el('input', { type: 'file', accept: `${FULL},.db` });
  const pass = secret('off');
  const fileField = field(t('File'), file);
  const passField = field(t('Password of the copy'), pass);
  const show = () => {
    const name = from.value || file.files[0]?.name || FULL;
    fileField.style.display = from.value ? 'none' : '';
    passField.style.display = name.endsWith('.db') ? 'none' : '';
  };
  from.addEventListener('change', show);
  file.addEventListener('change', () => { sent = null; show(); });
  let sent = null; // the file the server has already: another password needs no second sending
  const body = el('div', {});
  const cancel = el('button', { class: 'btn ghost', onclick: () => { api.del('/api/system/restore').catch(() => {}); overlay.remove(); } }, t('Cancel'));
  const check = el('button', { class: 'btn', onclick: async () => {
    const f = file.files[0];
    if (!from.value && !f) { err.textContent = t('Choose the file.'); return; }
    const c = await busy(check, err, t('Checking…'), async () => {
      const look = () => api.post('/api/system/restore/check', { file: from.value, name: from.value ? '' : f.name.slice(0, 200), copyPassword: pass.value });
      if (from.value) { sent = null; return look(); } // the server forgets a file sent before
      if (sent === f) {
        try { return await look(); } catch (e) { if (e.raw !== FORGOTTEN) throw e; }
      }
      sent = null;
      await api.post('/api/system/restore/upload', f);
      sent = f;
      return look();
    });
    if (c) summary(clear(body), c, overlay, cancel);
  } }, t('Check the copy'));
  body.append(note(t('First the copy is checked; nothing changes yet. A full copy (.mayak) brings the key of its router passwords, a copy of the database (.db) needs the key this Mayak has.')),
    field(t('Copy to restore'), from), fileField, passField, err, buttons(cancel, check));
  const overlay = modal(t('Restore Mayak from a copy'), body);
  show();
}

// What the copy is, and what follows from putting it in place.
function summary(box, c, overlay, cancel) {
  const err = el('div', { class: 'err' });
  const me = own();
  const line = (text, bad = false) => el('li', bad ? { style: 'color:var(--amber)' } : {}, text);
  const go = el('button', { class: 'btn danger', onclick: async () => {
    const { started } = await busy(go, err, t('Restoring…'), async () => {
      const now = await api.get('/api/system/restore');
      await api.post('/api/system/restore/start', { token: c.token, ...await me.values() });
      return now;
    }) || {};
    if (started === undefined) return;
    clear(box).append(el('div', { class: 'spinner' }, t('Mayak starts again with the copy. This takes up to a minute…')));
    const text = await outcome(started);
    overlay.remove();
    say(text);
  } }, t('Restore and start again'));
  box.append(
    el('p', { style: 'margin-top:0' }, el('b', {}, c.name), ' · ', new Date(c.made).toLocaleString(), c.host ? ` · ${c.host}` : '', c.program ? ` · Mayak ${c.program}` : ''),
    el('ul', { style: 'font-size:13px;padding-left:18px;margin:0 0 10px' },
      line(`${tn(c.devices, 'device', 'devices')}, ${tn(c.users, 'account', 'accounts')}`),
      line(tf('stored passwords that open: {n} of {all}', { n: c.opened, all: c.secrets }), c.opened < c.secrets),
      c.older ? line(t('made by an older Mayak; it is brought up to date, and the older Mayak will not open it then')) : null,
      line(tf('everything changed here since the copy was made is no longer seen; the database in use is kept in the data folder as {files}', { files: c.aside.join(', ') })),
      line(tf('everybody is signed out; accounts, passwords and API keys are those of the copy. Superadmins in it: {names}', { names: c.admins.join(', ') })),
      c.waiting ? line(tf('scheduled upgrades that were waiting: {n}. They are paused until you look at them', { n: c.waiting }), true) : null,
      c.blocking ? line(t('automatic blocking of attackers is on in the copy: this Mayak will write to the routers'), true) : null,
      c.newKey ? line(t('if the Mayak the copy comes from still runs, stop it: two of them would poll the same routers'), true) : null,
      ...c.differs.map((d) => line(tf('{what}: there {there}, here {here}', { what: t(d.label), there: t(d.there), here: t(d.here) }), true))),
    me.box, err, buttons(cancel, go));
}

// outcome waits for the next start of the server and says how it went: the
// copy in place signs everybody out, one refused leaves the session as it is.
async function outcome(before) {
  const until = Date.now() + 5 * 60000;
  while (Date.now() < until) {
    await new Promise((r) => { setTimeout(r, 1000); });
    try {
      const s = await api.get('/api/system/restore');
      if (s.started === before) continue; // not stopped yet
      return s.last?.error ? tf('The copy was not put in place, everything is as it was: {why}', { why: te(s.last.error) }) : t('The copy is in place. Sign in with an account of the copy.');
    } catch (e) {
      if (e.raw === 'signed out') return t('The copy is in place. Sign in with an account of the copy.');
    }
  }
  return t('Mayak does not answer yet. Look at its log on the server; the database before is kept in the data folder.');
}
