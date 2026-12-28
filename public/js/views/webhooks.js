import { t, tf, LANGS, getLang } from '../i18n.js';
// Webhooks (SPEC M10): what is told where. JSON, ntfy, Discord or a custom
// request; signed with HMAC-SHA256 when a secret is set. The address, the
// headers and the secret are write-only: the list shows a hint and names.
import { api } from '../api.js';
import { ask, say } from '../dialog.js';
import { el, clear } from '../util.js';

const when = (ms) => (ms ? new Date(ms).toLocaleString() : '–');
const FORMATS = { json: 'JSON', ntfy: 'ntfy', discord: 'Discord', custom: t('Custom') };

// queue 52: the language of the texts a webhook sends
const langName = (code) => (LANGS.find(([c]) => c === code) || [code, code])[1];

// queue 44: the server's title of an event in the chosen language; in the
// list only its beginning, before the explanation (" (", ": " or " — ")
const short = (title) => title.split(/ \(|: | — /)[0];

export async function renderWebhooks(root) {
  clear(root);
  const me = api.user() || {};
  if (!['admin', 'superadmin'].includes(me.role)) {
    root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Webhooks'))),
      el('div', { class: 'card muted', style: 'padding:16px' }, t('Webhooks are managed by admins.')));
    return;
  }
  const [v, sites] = await Promise.all([api.get('/api/webhooks'), api.get('/api/sites')]);
  const siteName = Object.fromEntries(sites.map((s) => [s.id, s.name]));
  const title = Object.fromEntries(v.events.map((e) => [e.name, t(e.title)]));
  const eventList = (names) => {
    const lines = names.map((e) => el('div', { title: `${title[e] || ''} · ${e}` }, short(title[e] || e)));
    if (lines.length <= 8) return lines;
    return [...lines.slice(0, 6), el('details', {}, el('summary', { class: 'muted', style: 'cursor:pointer' }, tf('{n} more', { n: lines.length - 6 })), ...lines.slice(6))];
  };
  root.append(el('div', { class: 'page-head' }, el('h1', {}, t('Webhooks')),
    el('div', { class: 'btn-row' }, el('button', { class: 'btn sm', onclick: () => edit(null) }, t('+ New webhook')))));

  root.append(v.webhooks.length ? el('div', { class: 'card' }, el('table', {},
    el('thead', {}, el('tr', {}, ...[t('Webhook'), t('Sends to'), t('Events'), t('For'), t('Last delivery'), ''].map((h) => el('th', {}, t(h))))),
    el('tbody', {}, ...v.webhooks.map((h) => el('tr', { class: h.enabled ? '' : 'muted' },
      el('td', { class: 'name' }, h.name, el('div', { class: 'muted', style: 'font-size:12px;font-weight:400' },
        FORMATS[h.format], h.format === 'custom' ? ` ${h.method}` : '', h.hasSecret ? t(' · signed') : '', ` · ${langName(h.lang)}`, h.enabled ? '' : t(' · off'))),
      el('td', { class: 'mono', style: 'font-size:12px' }, h.urlHint),
      el('td', { style: 'font-size:12px;min-width:190px' }, ...eventList(h.events),
        h.holdOfflineS ? el('div', { class: 'muted' }, tf('offline held {s} s', { s: h.holdOfflineS })) : null,
        h.events.includes('device.still-offline') ? el('div', { class: 'muted' }, tf('reminded every {h} h', { h: h.remindOfflineH })) : null),
      el('td', { style: 'font-size:12px' }, h.siteIds ? h.siteIds.map((id) => siteName[id] || `#${id}`).join(', ') : t('every site'),
        h.tags.length ? el('div', { class: 'muted' }, tf('tags: {list}', { list: h.tags.join(', ') })) : null,
        h.excludeTags?.length ? el('div', { class: 'muted' }, tf('without tags: {list}', { list: h.excludeTags.join(', ') })) : null),
      el('td', { style: 'font-size:12px;max-width:260px' }, h.lastAt
        ? [el('span', { class: `badge ${h.lastStatus === 'ok' ? 'online' : 'offline'}` }, el('span', { class: 'dot' }), h.lastStatus === 'ok' ? t('Delivered') : t('Failed')),
          el('div', { class: 'muted' }, when(h.lastAt)), h.lastError ? el('div', { class: 'muted' }, h.lastError) : null]
        : el('span', { class: 'muted' }, t('none yet')),
        h.failures ? el('div', {}, el('a', { href: '#', onclick: (e) => { e.preventDefault(); showFailures(h); } }, tf('failed deliveries: {n}', { n: h.failures }))) : null),
      el('td', { style: 'min-width:170px;line-height:2.6' },
        el('button', { class: 'btn ghost sm', onclick: () => sendTest(h) }, t('Test')), ' ',
        el('button', { class: 'btn ghost sm', onclick: () => examples(h) }, t('Examples')), ' ',
        el('button', { class: 'btn ghost sm', onclick: () => edit(h) }, t('Edit')), ' ',
        el('button', { class: 'btn ghost sm', onclick: () => remove(h) }, t('Delete'))))))))
    : el('div', { class: 'card muted', style: 'padding:16px' }, t('No webhooks yet. A webhook tells another service — ntfy, Discord, a chat bot, your own script — when a router goes offline, comes back, restarts or gets another RouterOS.')));
  root.append(el('p', { class: 'muted', style: 'font-size:12px;margin-top:10px' },
    t('Each attempt waits 10 seconds at most; with retries on, a failed delivery is tried again after 30 s, 2 min and 10 min, then kept under "failed deliveries". With a secret, the request carries X-Mayak-Signature: sha256=<HMAC-SHA256 of the body>. '),
    t('The address, the headers and the secret are stored encrypted and never shown again.')));

  async function sendTest(h) {
    try {
      const r = await api.post(`/api/webhooks/${h.id}/test`);
      say(r.ok ? tf('Delivered to {url}.', { url: h.urlHint }) : tf('Failed: {err}', { err: r.error }));
    } catch (e) { say(e.message); }
    renderWebhooks(root);
  }

  // queue 40: what this webhook would get for each of its events — built by
  // the same code as the real ones, about a made-up router; nothing is sent
  // unless asked
  function examples(h) {
    const names = h.events.length ? h.events : v.events.map((e) => e.name);
    const pick = el('select', { style: 'max-width:100%' }, ...names.map((n) => el('option', { value: n }, `${title[n] || n} · ${n}`)));
    const summary = el('div', { style: 'font-weight:600;margin:10px 0 6px' });
    const meta = el('div', { class: 'muted', style: 'font-size:12px;margin-bottom:6px' });
    const body = el('pre', { class: 'mono', style: 'max-height:320px;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:12px;background:var(--bg);padding:10px;border-radius:6px;border:1px solid var(--border)' });
    const show = async () => {
      summary.textContent = t('Loading…'); body.textContent = ''; meta.textContent = '';
      try {
        const x = await api.get(`/api/webhooks/${h.id}/example?event=${encodeURIComponent(pick.value)}`);
        summary.textContent = x.summary;
        meta.textContent = [x.method, x.contentType, x.title ? `${t('title')}: ${x.title}` : ''].filter(Boolean).join(' · ');
        let text = x.body || t('(no body)');
        try { text = JSON.stringify(JSON.parse(x.body), null, 2); } catch { /* not JSON: as it is */ }
        body.textContent = text;
      } catch (e) { summary.textContent = e.message; }
    };
    pick.addEventListener('change', show);
    const close = () => { overlay.remove(); renderWebhooks(root); };
    const box = el('div', { class: 'modal', style: 'width:720px' }, el('h3', {}, tf('Examples for {name}', { name: h.name })),
      el('p', { class: 'muted', style: 'font-size:12px' }, t('What this webhook would get for an event: the same text and body as a real one, about a made-up router (example-gw, 192.0.2.1). Nothing is sent until you press "Send this example".')),
      pick, summary, meta, body,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
        el('button', { class: 'btn ghost', onclick: async () => {
          if (!(await ask(tf('Send the example of {event} to {url}?', { event: `“${short(title[pick.value] || pick.value)}”`, url: h.urlHint }), { yes: t('Send') }))) return;
          try {
            const r = await api.post(`/api/webhooks/${h.id}/test`, { event: pick.value });
            say(r.ok ? tf('Delivered to {url}.', { url: h.urlHint }) : `${t('Failed')}: ${r.error}`);
          } catch (e) { say(e.message); }
        } }, t('Send this example')),
        el('button', { class: 'btn', onclick: close }, t('Close'))));
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(); } }, box);
    document.body.append(overlay);
    show();
  }

  async function showFailures(h) {
    const body = el('div', { class: 'spinner' }, t('Loading…'));
    const close = () => { overlay.remove(); renderWebhooks(root); };
    const box = el('div', { class: 'modal', style: 'width:760px' }, el('h3', {}, tf('Failed deliveries of {name}', { name: h.name })), body,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end;margin-top:10px' },
        el('button', { class: 'btn ghost', onclick: async () => {
          if (!(await ask(t('Clear every failed delivery of this webhook? They are not sent.'), { yes: t('Clear all'), danger: true }))) return;
          await api.del(`/api/webhooks/${h.id}/failures`).catch((e) => say(e.message));
          close();
        } }, t('Clear all')),
        el('button', { class: 'btn', onclick: close }, t('Close'))));
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) close(); } }, box);
    document.body.append(overlay);
    const draw = async () => {
      const list = await api.get(`/api/webhooks/${h.id}/failures`);
      clear(body).className = '';
      if (!list.length) { body.append(el('p', { class: 'muted' }, t('None.'))); return; }
      body.append(el('table', {}, el('thead', {}, el('tr', {}, ...[t('Event'), t('Attempts'), t('Next'), t('Last error'), ''].map((x) => el('th', {}, x)))),
        el('tbody', {}, ...list.map((f) => el('tr', {},
          el('td', { style: 'font-size:12px' }, el('div', { title: f.event }, short(title[f.event] || f.event)), el('div', { class: 'muted' }, f.summary), el('div', { class: 'muted' }, when(f.createdAt))),
          el('td', {}, f.attempts),
          el('td', { style: 'font-size:12px' }, f.nextAt ? when(f.nextAt) : t('given up')),
          el('td', { class: 'muted', style: 'font-size:12px;max-width:260px' }, f.lastError),
          el('td', {}, el('button', { class: 'btn ghost sm', onclick: async () => {
            const r = await api.post(`/api/webhooks/${h.id}/failures/${f.id}/resend`).catch((e) => ({ ok: false, error: e.message }));
            if (!r.ok) say(tf('Failed again: {err}', { err: r.error }));
            draw();
          } }, t('Send again'))))))));
    };
    draw().catch((e) => { clear(body).className = 'err'; body.textContent = e.message; });
  }

  async function remove(h) {
    if (!(await ask(tf('Delete the webhook "{name}"? It sends nothing more, and what it still had to send again is dropped.', { name: h.name }), { yes: t('Delete'), danger: true }))) return;
    await api.del(`/api/webhooks/${h.id}`).catch((e) => say(e.message));
    renderWebhooks(root);
  }

  function edit(h) {
    const lang = el('select', {}, ...v.langs.map((c) => el('option', { value: c }, langName(c))));
    lang.value = h?.lang || getLang();
    const name = el('input', { value: h?.name || '', maxlength: 100 });
    const format = el('select', {}, ...v.formats.map((f) => el('option', { value: f }, FORMATS[f] || f)));
    format.value = h?.format || 'json';
    const url = el('input', { placeholder: h ? `${h.urlHint} ${t('(unchanged)')}` : 'https://ntfy.sh/my-topic', spellcheck: 'false' });
    const secret = el('input', { type: 'password', autocomplete: 'new-password', placeholder: h?.hasSecret ? t('(unchanged)') : t('optional') });
    const dropSecret = el('input', { type: 'checkbox' });
    const method = el('select', {}, ...v.methods.map((m) => el('option', { value: m }, m)));
    method.value = h?.method || 'POST';
    const headers = el('textarea', { rows: 3, spellcheck: 'false', placeholder: h?.headerNames.length ? tf('(unchanged: {list})', { list: h.headerNames.join(', ') }) : t('Name: value — one per line'), style: 'width:100%;font-family:ui-monospace,Consolas,monospace;font-size:12px' });
    const dropHeaders = el('input', { type: 'checkbox' });
    // stored secrets never go to a new address: entered again or removed (audit D11)
    const moved = el('div', { class: 'muted', style: 'display:none;font-size:12px;margin:-8px 0 12px;color:var(--amber)' },
      t('A new address: enter the stored headers and the secret again, or remove them. They are never sent to a new address by themselves.'));
    url.addEventListener('input', () => { moved.style.display = url.value.trim() && (h?.hasSecret || h?.headerNames.length) ? '' : 'none'; });
    const body = el('textarea', { rows: 5, spellcheck: 'false', style: 'width:100%;font-family:ui-monospace,Consolas,monospace;font-size:12px' });
    body.value = h?.bodyTemplate || '{"text": "{{summary}}", "router": "{{device.name}}"}';
    const customBox = el('div', {},
      el('div', { class: 'field' }, el('label', {}, t('Method')), method),
      el('div', { class: 'field' }, el('label', {}, t('Headers (stored encrypted)')), headers,
        h?.headerNames.length ? el('label', { class: 'check', style: 'margin-top:4px' }, dropHeaders, t('Remove the headers')) : null),
      el('div', { class: 'field' }, el('label', {}, t('Body')), body),
      el('div', { class: 'muted', style: 'font-size:12px;margin:-8px 0 12px' }, t('Placeholders, in the body and the address: '), v.placeholders.map((p) => `{{${p}}}`).join(' '),
        t('. Each value is escaped for where it goes: inside a JSON string when the Content-Type is JSON, as a form field for a form.')));
    const events = v.events.map((e) => ({ name: e.name, box: el('input', { type: 'checkbox', checked: h ? h.events.includes(e.name) : ['device.offline', 'device.online'].includes(e.name) }), title: title[e.name] }));
    const hold = el('input', { type: 'number', min: 0, max: 86400, value: h?.holdOfflineS || 0, style: 'max-width:120px' });
    const remind = el('input', { type: 'number', min: 1, max: 168, value: h?.remindOfflineH || 24, style: 'max-width:120px' });
    const every = el('input', { type: 'checkbox', checked: v.everySite && (!h || h.siteIds === null), disabled: !v.everySite });
    const siteBoxes = sites.map((s) => ({ id: s.id, box: el('input', { type: 'checkbox', checked: h?.siteIds?.includes(s.id) || false }), name: s.name }));
    const sitesBox = el('div', { style: 'display:flex;flex-wrap:wrap;gap:4px 14px' }, ...siteBoxes.map((s) => el('label', { class: 'check' }, s.box, s.name)));
    const tags = el('input', { value: (h?.tags || []).join(', '), placeholder: t('any tag; empty: every router') });
    const exclude = el('input', { value: (h?.excludeTags || []).join(', '), placeholder: t('e.g. night-off; empty: none left out') });
    const enabled = el('input', { type: 'checkbox', checked: h ? h.enabled : true });
    const retry = el('input', { type: 'checkbox', checked: h ? h.retry : true });
    const noAddresses = el('input', { type: 'checkbox', checked: h ? h.noAddresses : false });
    const err = el('div', { class: 'err' });
    const sync = () => {
      customBox.style.display = format.value === 'custom' ? '' : 'none';
      sitesBox.style.display = every.checked ? 'none' : '';
    };
    format.addEventListener('change', sync);
    every.addEventListener('change', sync);
    sync();

    const save = async () => {
      err.textContent = '';
      const input = {
        name: name.value.trim(), format: format.value, lang: lang.value, events: events.filter((e) => e.box.checked).map((e) => e.name),
        siteIds: every.checked ? null : siteBoxes.filter((s) => s.box.checked).map((s) => s.id),
        tags: tags.value.split(',').map((t) => t.trim()).filter(Boolean), excludeTags: exclude.value.split(',').map((t) => t.trim()).filter(Boolean),
        holdOfflineS: Number(hold.value) || 0, remindOfflineH: Number(remind.value) || 24, enabled: enabled.checked, retry: retry.checked, noAddresses: noAddresses.checked,
      };
      if (url.value.trim()) input.url = url.value.trim();
      if (dropSecret.checked) input.secret = null;
      else if (secret.value) input.secret = secret.value;
      if (format.value === 'custom') {
        input.method = method.value;
        input.bodyTemplate = body.value;
        if (headers.value.trim() || !h || dropHeaders.checked) {
          const hs = {};
          for (const line of (dropHeaders.checked ? '' : headers.value).split('\n').map((l) => l.trim()).filter(Boolean)) {
            const i = line.indexOf(':');
            if (i < 1) { err.textContent = tf('Not "Name: value": {line}', { line }); return; }
            hs[line.slice(0, i).trim()] = line.slice(i + 1).trim();
          }
          input.headers = hs;
        }
      }
      try {
        if (h) await api.put(`/api/webhooks/${h.id}`, input);
        else await api.post('/api/webhooks', input);
        overlay.remove();
        renderWebhooks(root);
      } catch (e) { err.textContent = e.message; }
    };

    const box = el('div', { class: 'modal', style: 'width:640px' },
      el('h3', {}, h ? tf('Edit webhook {name}', { name: h.name }) : t('New webhook')),
      el('div', { class: 'row2' },
        el('div', { class: 'field' }, el('label', {}, t('Name')), name),
        el('div', { class: 'field' }, el('label', {}, t('Format')), format)),
      el('div', { class: 'field' }, el('label', {}, t('Address (stored encrypted: a Discord or ntfy address is itself a secret)')), url),
      moved,
      el('div', { class: 'row2' },
        el('div', { class: 'field' }, el('label', {}, t('Signing secret (HMAC-SHA256)')), secret),
        h?.hasSecret ? el('div', { class: 'field', style: 'align-self:end' }, el('label', { class: 'check' }, dropSecret, t('Remove the secret'))) : el('div')),
      customBox,
      el('div', { class: 'field' }, el('label', {}, t('Language of the messages (names of events and data fields stay English)')), lang),
      el('div', { class: 'field' }, el('label', {}, t('Events')), ...events.map((e) => el('label', { class: 'check', title: e.name }, e.box, e.title))),
      el('div', { class: 'field' }, el('label', {}, t('Hold offline alerts for (seconds; a router back within it is told neither offline nor online)')), hold),
      el('div', { class: 'field' }, el('label', {}, t('Remind while a router stays down every (hours; with the event "still down" ticked)')), remind),
      el('div', { class: 'field' }, el('label', {}, t('Routers')),
        el('label', { class: 'check', title: v.everySite ? '' : t('An admin of some sites names them') }, every, t('Every site (and routers without one)')), sitesBox),
      el('div', { class: 'field' }, el('label', {}, t('Only routers with one of these tags')), tags),
      el('div', { class: 'field' }, el('label', {}, t('Leave out routers with one of these tags')), exclude),
      el('div', { class: 'field' }, el('label', { class: 'check', title: t('For a receiver others may read (a public ntfy topic): the router is named, its address is not') }, noAddresses, t('Leave IP addresses and host names out of what is sent'))),
      el('div', { class: 'field' }, el('label', { class: 'check' }, retry, t('Try a failed delivery again after 30 s, 2 min and 10 min')),
        el('label', { class: 'check', style: 'margin-top:6px' }, enabled, t('On'))),
      err,
      el('div', { class: 'btn-row', style: 'justify-content:flex-end' },
        el('button', { class: 'btn ghost', onclick: () => overlay.remove() }, t('Cancel')),
        el('button', { class: 'btn', onclick: save }, t('Save'))));
    const overlay = el('div', { class: 'overlay', onclick: (e) => { if (e.target === overlay) overlay.remove(); } }, box);
    document.body.append(overlay);
    setTimeout(() => name.focus(), 0);
  }
}
