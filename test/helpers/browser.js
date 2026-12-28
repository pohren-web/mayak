// A real browser for a test, spoken to over its DevTools protocol: Edge or
// Chrome of this computer (or MAYAK_BROWSER), headless, with a throw-away
// profile. No dependency: Node has the WebSocket. No browser: null.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

export function browserPath() {
  if (process.env.MAYAK_BROWSER) return process.env.MAYAK_BROWSER;
  const { ProgramFiles: pf = '', 'ProgramFiles(x86)': pf86 = '', PATH = '' } = process.env;
  const names = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge'];
  return [
    path.join(pf86, 'Microsoft/Edge/Application/msedge.exe'), path.join(pf, 'Google/Chrome/Application/chrome.exe'),
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    ...(process.platform === 'win32' ? [] : PATH.split(':').flatMap((d) => names.map((n) => path.join(d, n)))),
  ].find((p) => path.isAbsolute(p) && fs.existsSync(p)) || null;
}

export async function openBrowser() {
  const exe = browserPath();
  if (!exe) return null;
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'mayak-browser-'));
  const child = spawn(exe, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
    '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-extensions', '--disable-gpu',
    ...(process.platform === 'linux' ? ['--no-sandbox', '--disable-dev-shm-usage'] : []), 'about:blank'], { stdio: 'ignore' });
  const gone = new Promise((r) => { child.once('exit', r); child.once('error', r); });
  const removeProfile = async () => {
    for (let i = 0; i < 20; i++) { // its helpers let go of the files a moment later
      try { fs.rmSync(profile, { recursive: true, force: true }); return; } catch { await sleep(250); }
    }
  };
  try {
    const portFile = path.join(profile, 'DevToolsActivePort');
    const until = performance.now() + 30000;
    let at = [];
    while (at.length < 2) {
      if (performance.now() > until || child.exitCode !== null) throw new Error(`${exe} did not start`);
      await sleep(100);
      try { at = fs.readFileSync(portFile, 'utf8').trim().split('\n'); } catch { /* not yet */ }
    }
    const ws = new WebSocket(`ws://127.0.0.1:${at[0]}${at[1]}`);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('no connection to the browser')); });
    let n = 0;
    const waiting = new Map();
    const listeners = new Set();
    ws.onmessage = (m) => {
      const msg = JSON.parse(m.data);
      if (msg.id) {
        const w = waiting.get(msg.id);
        if (!w) return; // answered after its deadline
        waiting.delete(msg.id);
        clearTimeout(w.late);
        if (msg.error) w.reject(new Error(`${w.method}: ${msg.error.message}`)); else w.resolve(msg.result);
      } else for (const fn of listeners) fn(msg);
    };
    const send = (method, params = {}, sessionId = undefined) => new Promise((resolve, reject) => {
      // a browser that never answers fails the test instead of holding it for ever
      const id = ++n;
      const late = setTimeout(() => { waiting.delete(id); reject(new Error(`${method}: the browser did not answer in 45 s`)); }, 45000);
      waiting.set(id, { method, resolve, reject, late });
      ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
    return {
      // a tab with cookies and storage of its own: send(method, params), on(fn),
      // run(expression) -> its value
      async tab() {
        const { browserContextId } = await send('Target.createBrowserContext');
        const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId });
        const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
        const own = (method, params) => send(method, params, sessionId);
        for (const d of ['Page', 'Runtime', 'Network', 'Log']) await own(`${d}.enable`);
        return {
          // a reload is over when the new page is there: what is asked in between
          // may be answered by the old page, or never (seen on macOS)
          async send(method, params) {
            if (method !== 'Page.reload') return own(method, params);
            let hear;
            const loaded = new Promise((r) => { hear = (m) => { if (m.sessionId === sessionId && m.method === 'Page.loadEventFired') r(); }; });
            listeners.add(hear);
            try {
              const r = await own(method, params);
              await Promise.race([loaded, sleep(20000, undefined, { ref: false })]);
              return r;
            } finally { listeners.delete(hear); }
          },
          on: (fn) => listeners.add((m) => { if (m.sessionId === sessionId) fn(m); }),
          async run(expression) {
            const r = await own('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
            if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
            return r.result.value;
          },
        };
      },
      async close() {
        send('Browser.close').catch(() => {});
        await Promise.race([gone, sleep(5000)]);
        if (child.exitCode === null) child.kill();
        ws.close();
        for (const w of waiting.values()) clearTimeout(w.late);
        await removeProfile();
      },
    };
  } catch (err) {
    child.kill();
    await gone;
    await removeProfile();
    throw err;
  }
}
