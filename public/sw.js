// Mayak's service worker (SPEC M13): the page's own files (HTML, scripts,
// styles, icons) are kept for a start without the network; API data never is.
// Network first, so a new version arrives on the next load; the copy is used
// only when the server does not answer. Anything under /api, /ws, /metrics or
// /mcp, any request with credentials in a header and anything not a GET goes
// straight to the network and is never stored.
const CACHE = 'mayak-shell-v1';
const NEVER = /^\/(api|ws|metrics|mcp)(\/|$)/;
const SHELL_TYPES = /^(text\/html|text\/javascript|text\/css|image\/svg\+xml|image\/png|application\/manifest\+json)/;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin || NEVER.test(url.pathname)) return;
  if (req.headers.has('authorization') || req.headers.has('x-api-key')) return;
  // a page of the app is the one index.html, whatever its hash route
  const key = req.mode === 'navigate' ? '/' : url.pathname;
  e.respondWith(fetch(req).then((res) => {
    if (res.ok && SHELL_TYPES.test(res.headers.get('content-type') || '')) {
      const copy = res.clone();
      caches.open(CACHE).then((c) => c.put(key, copy));
    }
    return res;
  }).catch(() => caches.match(key).then((hit) => hit || Response.error())));
});
