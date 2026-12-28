// The pictures of the README (docs/img/), taken from the simulator with the
// made-up fleet: no router, no real data. Needs `npm run build:dev` before.
//   node scripts/screenshots.mjs
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { startServer, http, adminToken, waitFor, ROOT, TEST_ADMIN_PASSWORD } from '../test/helpers/server.js';
import { openBrowser } from '../test/helpers/browser.js';

const PAGES = { dashboard: '#/', map: '#/topology' };
const srv = await startServer({ MONITOR_INTERVAL_MS: '2000' });
const browser = await openBrowser();
try {
  if (!browser) throw new Error('no Edge or Chrome on this computer');
  const token = await adminToken(srv.base);
  await waitFor(async () => (await http(srv.base, 'GET', '/api/devices', { token })).body.every((d) => d.status !== 'unknown' || !d.enabled), 60000);
  await sleep(15000); // a little history for the charts
  const tab = await browser.tab();
  await tab.send('Emulation.setDeviceMetricsOverride', { width: 1366, height: 800, deviceScaleFactor: 1, mobile: false });
  await tab.send('Page.navigate', { url: `${srv.base}/` });
  await sleep(1500);
  const status = await tab.run(`localStorage.setItem('mayak.lang', 'en'); fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: ${JSON.stringify(JSON.stringify({ username: 'admin', password: TEST_ADMIN_PASSWORD, session: 'cookie' }))} }).then(async (r) => { await r.text(); return r.status; })`);
  if (status !== 200) throw new Error(`the sign-in answered ${status}`);
  await tab.send('Page.reload');
  fs.mkdirSync(path.join(ROOT, 'docs/img'), { recursive: true });
  for (const [name, hash] of Object.entries(PAGES)) {
    await tab.run(`location.hash = ${JSON.stringify(hash)}`);
    await sleep(4000);
    const { data } = await tab.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(ROOT, 'docs/img', `${name}.png`), Buffer.from(data, 'base64'));
    console.log(`docs/img/${name}.png`);
  }
} finally {
  await browser?.close();
  await srv.stop();
}
