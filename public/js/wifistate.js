// Is the modem in the network? registration-status says "registered"; a modem
// without it has "status": "running" on a real FG621-EA, "connected" in
// MikroTik's CLI reference.
export const lteWorks = (state) => /^(registered|connected|running)/.test(state || '');

// What the state of a radio means (queue 203). RouterOS calls an access point
// "running" only while it has clients, and a radio run by a CAPsMAN not even
// then: neither is a fault. No DOM and no texts here (test/api/wifi.test.js).
export function radioState(i) {
  if (i.disabled) return 'off';
  if (i.running || i.clients > 0) return 'works';
  return (i.mode || '').startsWith('station') ? 'down' : 'idle';
}
