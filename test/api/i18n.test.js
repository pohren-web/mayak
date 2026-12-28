// Languages (SPEC M13): every UI literal that goes through t() has a Russian
// and a Ukrainian text, and nothing else is in the dictionary by mistake.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
globalThis.document ??= { documentElement: {} };
globalThis.localStorage ??= { getItem: () => null, setItem() {} };
const { DICT, ERRORS, PLURALS, SAID, t, te, tf, tn, setLang } = await import(new URL('../../public/js/i18n.js', import.meta.url));

const sources = () => {
  const dir = path.join(ROOT, 'public/js');
  return [...fs.readdirSync(dir).filter((f) => f.endsWith('.js')).map((f) => path.join(dir, f)),
    ...fs.readdirSync(path.join(dir, 'views')).map((f) => path.join(dir, 'views', f))];
};

test('M13: every t(\'…\') literal has ru and uk', () => {
  const missing = new Set();
  let n = 0;
  for (const f of sources()) {
    const s = fs.readFileSync(f, 'utf8');
    for (const m of s.matchAll(/\bt\('((?:[^'\\]|\\.)+)'\)/g)) { n++; if (!DICT[m[1].replace(/\\'/g, "'")]) missing.add(m[1]); }
    // the header arrays mapped through t(h)
    for (const m of s.matchAll(/\[((?:'[^']*',\s*)+'[^']*')\]\s*\.map\(\(h\) => el\('th', \{\}, t\(h\)\)\)/g)) {
      for (const k of m[1].match(/'([^']*)'/g).map((q) => q.slice(1, -1))) { n++; if (k && !DICT[k]) missing.add(k); }
    }
  }
  assert.ok(n > 250, `only ${n} literals found: the scan is broken`);
  assert.deepEqual([...missing], [], 'no translation for these');
  for (const [k, v] of Object.entries(DICT)) assert.ok(Array.isArray(v) && v.length === 2 && v[0] && v[1], `entry ${k}`);
});

test('M13: English is the source, the others are looked up, unknown text stays', () => {
  setLang('ru'); assert.equal(t('Devices'), 'Устройства'); assert.equal(t('east-gw'), 'east-gw');
  setLang('uk'); assert.equal(t('Devices'), 'Пристрої');
  setLang('xx'); assert.equal(t('Devices'), 'Пристрої', 'an unknown language is refused');
  setLang('en'); assert.equal(t('Devices'), 'Devices');
});

// the settings page shows the server's own labels, help and groups through t()
test('M13: every setting text has ru and uk', { timeout: 30000 }, async () => {
  const { startServer, http, adminToken } = await import('../helpers/server.js');
  const srv = await startServer({});
  try {
    const root = await adminToken(srv.base);
    const { settings } = (await http(srv.base, 'GET', '/api/settings', { token: root })).body;
    assert.ok(settings.length > 25);
    const missing = settings.flatMap((s) => [s.group, s.label, s.help]).filter((x) => x && !DICT[x]);
    assert.deepEqual([...new Set(missing)], [], 'no translation for these settings texts');
  } finally { srv.stop(); }
});

// queue 25: phrases with values — every tf('…') has both translations with
// the same placeholders, every tn() noun its three forms
test('M13: phrases with values and plural forms', () => {
  const bad = [];
  let n = 0;
  const names = (x) => [...x.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(',');
  for (const f of sources()) {
    const s = fs.readFileSync(f, 'utf8');
    for (const m of s.matchAll(/\btf\('((?:[^'\\]|\\.)+)'/g)) {
      n++;
      const key = m[1].replace(/\\'/g, "'").replace(/\\n/g, '\n');
      const e = DICT[key];
      if (!e) { bad.push(`no entry: ${key}`); continue; }
      for (const tr of e) if (names(tr) !== names(key)) bad.push(`placeholders differ: ${key} / ${tr}`);
    }
    for (const m of s.matchAll(/\btn\([^,]+, '(\w+)', '(\w+)'\)/g)) if (!PLURALS[m[1]]) bad.push(`no plural forms: ${m[1]}`);
  }
  assert.ok(n > 120, `only ${n} phrases found: the scan is broken`);
  assert.deepEqual(bad, []);
  setLang('ru');
  assert.deepEqual([1, 2, 5, 11, 12, 21, 22, 25, 111].map((k) => tn(k, 'router', 'routers')),
    ['1 роутер', '2 роутера', '5 роутеров', '11 роутеров', '12 роутеров', '21 роутер', '22 роутера', '25 роутеров', '111 роутеров']);
  assert.equal(tf('Delete the template "{name}"? Routers are not touched.', { name: 'ntp' }), 'Удалить шаблон «ntp»? Роутеры не затрагиваются.');
  setLang('uk');
  assert.equal(tn(3, 'device', 'devices'), '3 пристрої');
  setLang('en');
  assert.equal(tn(1, 'router', 'routers'), '1 router');
  assert.equal(tn(2, 'router', 'routers'), '2 routers');
  assert.equal(tf('Run on {routers}…', { routers: tn(2, 'router', 'routers') }), 'Run on 2 routers…');
  assert.equal(tf('{a} and {b}', { a: '{b}' }), '{b} and {b}', 'a value is not read as a placeholder again');
});

test('queue 27: the server\'s error messages, each still a message of the server', () => {
  const go = ['internal/api', 'internal/fleet', 'internal/backup', 'internal/ops', 'internal/store', 'internal/dbcopy', 'internal/fullcopy', 'internal/poller'].map((d) => path.join(ROOT, d))
    .flatMap((dir) => fs.readdirSync(dir).filter((f) => f.endsWith('.go') && !f.endsWith('_test.go')).map((f) => fs.readFileSync(path.join(dir, f), 'utf8'))).join('\n');
  const gone = Object.keys(ERRORS).filter((k) => !go.includes(JSON.stringify(k).slice(0, -1)));
  assert.deepEqual(gone, [], 'translated messages the server no longer sends');
  for (const [k, e] of Object.entries(ERRORS)) assert.ok(e[0] && e[1], k);
  setLang('ru');
  try {
    assert.equal(te('device not found'), 'устройство не найдено');
    assert.equal(te('the router refused: bad command name'), 'роутер отказал: bad command name', 'a known beginning, the router\'s words kept');
    assert.equal(te('something new'), 'something new', 'an unknown message stays as it is');
  } finally { setLang('en'); }
  assert.equal(te('device not found'), 'device not found');
});

// phone-pages review T2: a space at the edge of a phrase joins it to what comes
// next; 51 Ukrainian ones had lost it, and the words ran together
test('a translation keeps the spaces at the edges of its phrase', () => {
  const edges = (x) => [x.match(/^ */)[0].length, x.match(/ *$/)[0].length].join();
  const lost = Object.entries(DICT).filter(([k, e]) => e.some((x) => edges(x) !== edges(k))).map(([k]) => k);
  assert.deepEqual(lost, []);
});

// queue 153: lengths of time come as RouterOS writes them; the names of the
// configuration's tables come from the server
test('durations, chart ranges and the names of the tables are said in ru and uk', async () => {
  const { duration, rangeLabel } = await import(new URL('../../public/js/util.js', import.meta.url));
  try {
    setLang('ru');
    assert.deepEqual(['27d 14h 26m', '1m12s', '3w2d', '480ms', '', null, 'never'].map(duration), ['27 д 14 ч 26 мин', '1 мин 12 с', '3 нед 2 д', '480 мс', '', '', 'never']);
    assert.deepEqual(['1h', '24h', '30d'].map(rangeLabel), ['1 ч', '24 ч', '30 д']);
    setLang('uk');
    assert.equal(duration('8d13h37m'), '8 д 13 год 37 хв');
  } finally { setLang('en'); }
  assert.equal(duration('27d 14h 26m'), '27d 14h 26m');
  const go = fs.readFileSync(path.join(ROOT, 'internal/poller/config.go'), 'utf8');
  const names = [...new Set([...go.matchAll(/\{name: "([^"]+)"/g)].map((m) => m[1]))];
  assert.ok(names.length > 15, `only ${names.length} tables found: the scan is broken`);
  // the same in every language: what RouterOS and everybody calls them
  const same = new Set(['ARP', 'DNS', 'Ethernet', 'Filter', 'IPv4', 'IPv6', 'Mangle', 'NAT', 'Raw']);
  assert.deepEqual(names.filter((n) => !same.has(n) && !DICT[n]), []);
});

// queue 44: the events a webhook can take come from the server with an English
// title; the webhooks page shows it through t()
test('queue 44: every webhook event has ru and uk, short in the list as in the dialog', () => {
  const go = fs.readFileSync(path.join(ROOT, 'internal/notify/notify.go'), 'utf8');
  const events = [...go.slice(go.indexOf('var Events'), go.indexOf('func Known')).matchAll(/\{"([a-z.-]+)", "((?:[^"\\]|\\.)+)"\}/g)].map((m) => [m[1], m[2]]);
  assert.ok(events.length >= 37, `only ${events.length} events found: the scan is broken`);
  assert.deepEqual(events.filter(([, title]) => !DICT[title]).map(([name]) => name), [], 'no translation for these');
  // the list shows a title up to " (", ": " or " — ": two events must not look the same there
  for (const texts of [events.map(([, x]) => x), ...[0, 1].map((i) => events.map(([, x]) => DICT[x][i]))]) {
    const short = texts.map((x) => x.split(/ \(|: | — /)[0]);
    assert.equal(new Set(short).size, short.length, short.filter((x, i) => short.indexOf(x) !== i).join('; '));
  }
});

// The log digest: the server says each kind in English, the page from its
// parts in the chosen language. Every kind the server knows has a text.
test('M13: every kind of digest item is said in ru and uk, from its parts', async () => {
  const { digestText } = await import(new URL('../../public/js/views/digest.js', import.meta.url));
  const go = fs.readFileSync(path.join(ROOT, 'internal/logrules/site.go'), 'utf8');
  const kinds = [...go.match(/var kindOrder = \[\]string\{([^}]+)\}/)[1].matchAll(/"([a-z-]+)"/g)].map((m) => m[1]);
  assert.ok(kinds.length >= 8, kinds.join());
  const args = { list: 'ssh ×3, api ×1, 2 more', port: 'ether1 (WAN)', speed: '100M', usual: '1G' };
  try {
    for (const lang of ['ru', 'uk']) {
      setLang(lang);
      for (const kind of kinds) {
        for (const extra of [{ args }, { routers: [{ id: 1 }, { id: 2 }] }]) {
          const text = digestText({ kind, key: 'KEY', count: 7, title: 'TITLE', ...extra });
          assert.match(text, /[а-яіїє]{4}/i, `${lang} ${kind}: ${text}`);
          assert.doesNotMatch(text, /TITLE|\{|undefined| more/, `${lang} ${kind}: ${text}`);
        }
      }
    }
    setLang('ru');
    assert.equal(digestText({ kind: 'login-failures', key: '', count: 6, title: 'x', args }), 'неудачных входов: 6 (с ssh ×3, api ×1, ещё 2)');
    assert.equal(digestText({ kind: 'later', title: 'said by the server' }), 'said by the server', 'a kind the page does not know');
  } finally { setLang('en'); }
  assert.equal(digestText({ kind: 'conflict', count: 1, title: '1 address conflict message(s)' }), '1 address conflict message(s)');
});

// queue 88: what the page shows goes through t(), tf(), tn() or te(). The
// scripts are parsed; a word written straight into an element, a tooltip, a
// placeholder or a dialog would stay English in every language.
const SHOWN = new Set(['title', 'placeholder', 'aria-label', 'alt', 'label', 'text', 'submit', 'data-label']);
// names, units and protocols: the same in every language
const TECHNICAL = /\b(Mayak|MikroTik|RouterOS|CAPsMAN|WireGuard|IPsec|IPv[46]|VLANs?|SSID|MAC|ARP|DHCP|DNS|NTP|LTE|PoE|PCI|OSPF|BGP|RIP|CVEs?|CVSS|NVD|API|REST|SSH|SNMP|UDP|TCP|UTC|CEF|CC BY|2FA|JSON|CSV|TXT|ntfy|Discord|OK|CPU|RAM|dBm?|mA|[KMGT]i?B|[KMG]?bps|ms|rx|tx)\b/g;
// what is typed as it stands: commands, headers, the words of the filter
const TYPED = [/^\/[a-z]/, /^X-API-Key: /, /^Authorization: /, /^https:\/\//, /^SYSLOG_PORT=0$/, /^mayak-backup$/, /^admin$/, /^superadmin$/,
  /^site:HQ /, /^name: host: site: model: channel:$/, /^tag:$/, /^\/regex\/$/, /^ros:7/, /^status:online/, /^role:router/, /^-key:value$/, /^\{"text": /];

test('queue 88: no text is shown in English only', async () => {
  const { parse } = await import('acorn');
  const bad = [];
  let shown = 0;
  const callee = (n) => (n.type === 'Identifier' ? n.name : n.type === 'MemberExpression' ? n.property.name || '' : '');
  const texts = (n) => {
    switch (n?.type) {
      case 'Literal': return typeof n.value === 'string' ? [[n, n.value]] : [];
      case 'TemplateLiteral': return [[n, n.quasis.map((q) => q.value.cooked).join(' ')], ...n.expressions.flatMap(texts)];
      case 'ConditionalExpression': return [...texts(n.consequent), ...texts(n.alternate)];
      case 'LogicalExpression': case 'BinaryExpression': return ['||', '??', '&&', '+'].includes(n.operator) ? [...texts(n.left), ...texts(n.right)] : [];
      case 'ArrayExpression': return n.elements.flatMap(texts);
      case 'SpreadElement': return texts(n.argument);
      default: return [];
    }
  };
  for (const f of sources().filter((x) => !x.endsWith('i18n.js'))) {
    const visit = (n) => {
      if (Array.isArray(n)) { n.forEach(visit); return; }
      if (!n?.type) return;
      let list = [];
      if (n.type === 'CallExpression') {
        const c = callee(n.callee);
        if (c === 'el') { list = n.arguments.slice(2).flatMap(texts); shown += list.length; }
        if (/^(say|info|metricCard|h3|dim|field|kv|append|prepend|replaceChildren)$/.test(c)) list = n.arguments.flatMap(texts);
      }
      if (n.type === 'Property' && SHOWN.has(n.key.name || n.key.value)) list = texts(n.value);
      if (n.type === 'AssignmentExpression' && /^(textContent|title|placeholder)$/.test(callee(n.left))) list = texts(n.right);
      for (const [at, s] of list) {
        const line = s.replace(/\s+/g, ' ').trim();
        if (!TYPED.some((re) => re.test(line)) && /[A-Za-z]{2,}/.test(line.replace(TECHNICAL, ''))) bad.push(`${path.basename(f)}:${at.loc.start.line}: ${line}`);
      }
      for (const [k, v] of Object.entries(n)) if (k !== 'loc' && v && typeof v === 'object') visit(v);
    };
    visit(parse(fs.readFileSync(f, 'utf8'), { ecmaVersion: 'latest', sourceType: 'module', locations: true }));
  }
  assert.ok(shown > 200, `only ${shown} texts found: the scan is broken`);
  assert.deepEqual([...new Set(bad)], [], 'give these to t() or tf(), with an entry in i18n.js');
});

// The server's own sentences with values in them (SAID): each is still said
// by the server, and none it says about these matters is left in English.
test('queue 88: the server\'s sentences are said in ru and uk', () => {
  const files = fs.readdirSync(path.join(ROOT, 'internal'), { recursive: true }).filter((f) => f.endsWith('.go') && !f.endsWith('_test.go'));
  const go = files.map((f) => fs.readFileSync(path.join(ROOT, 'internal', f), 'utf8')).join('\n');
  // a value before the first word is either in the text ("%s ...") or added to it (name + " ...")
  const quoted = (k) => k.split(/(\{\w+\})/).map((x, i) => (i === 1 && k.startsWith('{') ? '(?:%[-+ #0-9.]*[a-z]|\\+\\s*")' : /^\{\w+\}$/.test(x) ? '(?:%[-+ #0-9.]*[a-z]|"\\s*\\+[^"\\n]+(?:\\+\\s*")?)'
    : JSON.stringify(x).slice(1, -1).replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/%/g, '%%?'))).join('');
  const names = (x) => [...x.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(',');
  const gone = Object.keys(SAID).filter((k) => !new RegExp(quoted(k)).test(go));
  assert.deepEqual(gone, [], 'translated sentences the server no longer says');
  for (const [k, e] of Object.entries(SAID)) for (const x of e) assert.equal(names(x), names(k), `placeholders of: ${k}`);

  const missing = [];
  try {
    setLang('ru');
    for (const f of ['poller/exposure.go', 'fleet/poe_budget.go']) {
      const src = fs.readFileSync(path.join(ROOT, 'internal', f), 'utf8');
      for (const [, s] of src.matchAll(/"((?:[^"\\\n]|\\.)*%(?:[^"\\\n]|\\.)*)"/g)) {
        if (!/[a-z]{3,}[^"]* [a-z]{2,}/i.test(s)) continue; // "ether%d–ether%d"
        const said = s.replace(/^; /, '').replace(/%%/g, '%').replace(/%[-+ #0-9.]*d/g, '7').replace(/%[-+ #0-9.]*[a-z]/g, 'X1');
        if (!/[а-я]{3}/i.test(te(said))) missing.push(`${f}: ${s}`);
      }
    }
    assert.deepEqual(missing, [], 'the server says these; give them an entry in SAID');
    assert.equal(te('ether1: rule #3 drops it; pppoe-out1: rule #4 drops it (except some sources: src-address-list=lan)'),
      'ether1: правило №3 отбрасывает; pppoe-out1: правило №4 отбрасывает (кроме некоторых источников: src-address-list=lan)');
    assert.equal(te('not read: Filter: no answer in time'), 'не прочитано: Filter: нет ответа вовремя');
    // queue 91: a rule of raw, and one known by its line in a backup
    assert.equal(te('UDP: ether1: rule #0 in raw drops it; TCP: ether1: rule #4 drops it'), 'UDP: ether1: правило №0 в raw отбрасывает; TCP: ether1: правило №4 отбрасывает');
    assert.equal(te('UDP: from ether1: rule on line 42 of the backup accepts it'), 'UDP: со стороны ether1: правило в строке 42 копии пропускает');
    // queue 125: a drop nobody could decide, beside "open"
    assert.equal(te('UDP: from ether1: rule #1 accepts it; not counted: rule #0 may drop it (time=0s-8h,mon); not counted: rule #2 in raw may drop it (limit=1,5:packet)'),
      'UDP: со стороны ether1: правило №1 пропускает; не учтено: правило №0 может отбрасывать, но его условие Маяк не разбирает (time=0s-8h,mon); не учтено: правило №2 в raw может отбрасывать, но его условие Маяк не разбирает (limit=1,5:packet)');
    // a change under an undo timer: what it says inside is said too
    assert.equal(te('the change was taken back, the router is as before: the router did not answer after the change: timeout'), 'изменение отменено, роутер в прежнем состоянии: роутер не ответил после изменения: timeout');
    assert.equal(te('nothing was sent, the router cannot read what takes them back: bad command name bla'), 'ничего не отправлено, роутер не смог прочитать команды отмены: bad command name bla');
    assert.equal(te('the router did not answer after the change: timeout; whether the router went back is not known (no answer): check this router'), 'роутер не ответил после изменения: timeout; неизвестно, отменил ли роутер изменение (нет ответа): проверьте этот роутер');
    assert.equal(te('gw-1 did not confirm the change and took it back'), 'gw-1 не подтвердил изменение и вернул всё назад');
    assert.equal(te('gw-1: up; running'), 'gw-1: up; running', 'a text of no known sentence stays as it is');
  } finally { setLang('en'); }
});
