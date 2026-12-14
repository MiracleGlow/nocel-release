const CACHE_VERSION = 'v3';
const STATIC_CACHE = `nocel-static-${CACHE_VERSION}`;
const CDN_CACHE = `nocel-cdn-${CACHE_VERSION}`;
const OFFLINE_URL = '/offline';

const PRECACHE_ASSETS = [
  OFFLINE_URL,
  '/static/css/style.css',
  '/static/js/theme-init.js',
  '/static/js/app.js',
  '/static/js/session.js',
  '/static/icons/icon-192.png',
  '/static/manifest.json'
];

const CDN_HOSTS = [
  'cdn.jsdelivr.net',
  'fonts.googleapis.com',
  'fonts.gstatic.com'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(STATIC_CACHE)
      .then((cache) => cache.addAll(PRECACHE_ASSETS))
      .catch(() => {})
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k !== STATIC_CACHE && k !== CDN_CACHE)
          .map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);

  // NEVER cache private sessions, uploaded files, or API endpoints
  if (
    url.pathname.startsWith('/files/') ||
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/session/private/') ||
    url.pathname.startsWith('/access/') ||
    url.pathname === '/success'
  ) {
    return;
  }

  // Static assets: stale-while-revalidate so updates propagate cleanly
  if (url.origin === self.location.origin && url.pathname.startsWith('/static/')) {
    event.respondWith(
      caches.open(STATIC_CACHE).then(async (cache) => {
        const cached = await cache.match(req);
        const networkFetch = fetch(req).then((res) => {
          if (res && (res.ok || res.type === 'opaque')) {
            cache.put(req, res.clone()).catch(() => {});
          }
          return res;
        }).catch(() => cached || Response.error());
        return cached || networkFetch;
      })
    );
    return;
  }

  // CDN assets: stale-while-revalidate
  if (CDN_HOSTS.includes(url.hostname)) {
    event.respondWith(
      caches.open(CDN_CACHE).then(async (cache) => {
        const cached = await cache.match(req);
        const networkFetch = fetch(req).then((res) => {
          if (res && (res.ok || res.type === 'opaque')) {
            cache.put(req, res.clone()).catch(() => {});
          }
          return res;
        }).catch(() => cached || Response.error());
        return cached || networkFetch;
      })
    );
    return;
  }

  // HTML navigations: network-first with offline fallback page
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(async () => {
        const cache = await caches.open(STATIC_CACHE);
        return (await cache.match(OFFLINE_URL)) || new Response('Offline', {
          status: 503,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        });
      })
    );
  }
});
