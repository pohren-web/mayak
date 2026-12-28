import { t, tf } from '../i18n.js';
// Live traffic (SPEC M3.8): while the device page is open and visible, the
// Rx / Tx cells of the interface tables are refreshed every 2 s from the
// router's counters (GET /api/traffic/{id}/live). It stops when the page is
// left, waits while the tab is hidden, and pauses by itself after 10
// minutes so a forgotten tab does not keep asking the router.
import { api } from '../api.js';
import { el, bps } from '../util.js';

const EVERY_MS = 2000;
const PAUSE_AFTER_MS = 10 * 60 * 1000;

export function liveTraffic(d, holder) {
  if (!d.enabled || d.method === 'snmp' || !(d.interfaces || []).length) return null;
  const dot = el('span', { class: 'dot' });
  const text = el('span', {}, t('Live traffic: starting…'));
  const btn = el('button', { class: 'btn ghost sm', style: 'margin-left:10px' }, t('Pause'));
  const bar = el('div', { class: 'muted', style: 'font-size:12px;margin:6px 0;display:flex;align-items:center;gap:6px' },
    el('span', { class: 'badge online', style: 'padding:0 6px' }, dot, t('Live')), text, btn);
  let running = true;
  let started = Date.now();
  let timer = null;

  const stop = (why) => { running = false; clearTimeout(timer); text.textContent = why; btn.textContent = t('Resume'); bar.firstChild.className = 'badge offline'; };
  const resume = () => { running = true; started = Date.now(); btn.textContent = t('Pause'); bar.firstChild.className = 'badge online'; tick(); };
  btn.onclick = () => (running ? stop(t('Live traffic paused.')) : resume());

  const paint = (ifaces) => {
    const by = new Map(ifaces.map((i) => [i.name, i]));
    for (const td of holder.querySelectorAll('td[data-live]')) {
      const i = by.get(td.getAttribute('data-live'));
      const v = i && i[td.getAttribute('data-dir') === 'rx' ? 'rx_bps' : 'tx_bps'];
      if (v != null) { td.textContent = bps(v); td.title = t('live, every 2 s'); }
    }
  };

  async function tick() {
    clearTimeout(timer);
    if (!document.contains(bar)) return; // the page was left
    if (!running) return;
    if (Date.now() - started > PAUSE_AFTER_MS) { stop(t('Paused after 10 minutes, so a forgotten tab does not keep asking the router.')); return; }
    if (document.hidden) { timer = setTimeout(tick, EVERY_MS); return; }
    try {
      const a = await api.get(`/api/traffic/${d.id}/live`);
      if (!running) return;
      paint(a.interfaces);
      text.textContent = a.interfaces.some((i) => i.rx_bps != null) ? tf('every {s} s · read {t}', { s: a.interval, t: new Date(`${a.readAt.replace(' ', 'T')}Z`).toLocaleTimeString() }) : t('first read: the rates come with the next one');
      timer = setTimeout(tick, EVERY_MS);
    } catch (e) {
      if (!running) return;
      if (/^the router did not answer/.test(e.raw)) { // 502: try again, slower
        text.textContent = tf('{err} — trying again', { err: e.message });
        timer = setTimeout(tick, 5 * EVERY_MS);
        return;
      }
      stop(e.message); // demo, paused, SNMP, too many pages, no access: not asked again until Resume
    }
  }
  setTimeout(tick, 0);
  return bar;
}
