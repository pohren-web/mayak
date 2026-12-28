// WebSocket client: connects with a one-time ticket (no token in the URL,
// REVIEW SEC-2), reconnects with backoff and a fresh ticket — after a
// refreshed session too (REVIEW BUG-15) — and gives up after repeated
// authorisation failures instead of retrying forever.
import { api } from './api.js';

const subs = new Set();
let ws = null, reconnectTimer = null, connected = false, authFailures = 0, attempt = 0;

export function wsState() { return connected; }
export function onWs(fn) { subs.add(fn); return () => subs.delete(fn); }
function emit(ev) { for (const fn of subs) { try { fn(ev); } catch { /* */ } } }

function schedule() {
  clearTimeout(reconnectTimer);
  const delay = Math.min(30000, 1000 * 2 ** Math.min(attempt, 5));
  attempt++;
  reconnectTimer = setTimeout(connectWs, delay);
}

export async function connectWs() {
  clearTimeout(reconnectTimer);
  if (!api.isAuthed()) return;
  let ticket;
  try { ticket = await api.wsTicket(); } catch { schedule(); return; }
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}/ws?ticket=${encodeURIComponent(ticket)}`);
  ws.onopen = () => { connected = true; attempt = 0; authFailures = 0; emit({ type: 'ws-open' }); };
  ws.onclose = (ev) => {
    connected = false; emit({ type: 'ws-close' });
    if (ev.code === 4001 && ++authFailures >= 3) return; // session ended: stop until the next sign-in
    schedule();
  };
  ws.onerror = () => { try { ws.close(); } catch { /* */ } };
  ws.onmessage = (m) => {
    let ev;
    try { ev = JSON.parse(m.data); } catch { return; }
    if (ev.type === 'device-statuses') ev.devices.forEach(emit); // the newest of each device, once a second (PERF-3)
    else emit(ev);
  };
}
