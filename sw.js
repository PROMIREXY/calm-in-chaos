/*
 * sw.js
 * Saves the site's static pages and assets for offline use.
 * Only the fixed list below is cached. Nothing typed or pasted into a tool
 * reaches this worker.
 *
 * When changing any cached file, run: node tests/update-offline-cache.js
 */
'use strict';

const SCOPE = '/calm-in-chaos/';
const CACHE_PREFIX = 'calm-in-chaos-';
// BEGIN PRECACHE
const CACHE_NAME = CACHE_PREFIX + '6ffcc42f8d84';
const PRECACHE = [
  ['/calm-in-chaos/404.html', 'sha256-tr029O4yivdapmdB9yNPvT85OKEzlsJsyhp5l2lxLPY='],
  ['/calm-in-chaos/butter-network-report/', 'sha256-FHaGQgFgWLsL/Xox6mG6tHj3k5VaEOOavWlt+DrfVCM='],
  ['/calm-in-chaos/css/report.css', 'sha256-a1JAtprQ3m8SiL+KSu36POen+zhSYULh2hQTJTeSF/I='],
  ['/calm-in-chaos/css/style.css', 'sha256-jveSS/DjZsUyOAZWbKzMVZO+H/6g+Nc+QKh2qAXeRAo='],
  ['/calm-in-chaos/img/apple-touch-icon.png', 'sha256-pB9gFoADKLnr3HJtgB7EkN2/y6JF3g5SMwMBhJncIco='],
  ['/calm-in-chaos/img/icon-192.png', 'sha256-vdZvZjZysZE0HLJo/Da0Y/2Tksr0vPEriXVohInquzQ='],
  ['/calm-in-chaos/img/icon-512.png', 'sha256-rbFq53aBO4qqhVrW8H+ZHTZD/tO494s3M/qve2sUxxo='],
  ['/calm-in-chaos/img/icon-maskable-512.png', 'sha256-w8YavH1LTcQfam/rycUmdFSolTRpa5rhcYJ/Pp5S0XY='],
  ['/calm-in-chaos/img/og.png', 'sha256-MUTzuJxFp5vlXF4a8d947ffTJla47fEcqjfFHRvI/Ng='],
  ['/calm-in-chaos/', 'sha256-NXlyBICPjjccqoD+MFS+WJuyPnvUFndVapIZcGLeS3I='],
  ['/calm-in-chaos/js/address.js', 'sha256-M2obRx3710nS0WrosAiEeep58+iC4BSzKG0X+pU4JVM='],
  ['/calm-in-chaos/js/app.js', 'sha256-axR5Ef6Ua3q2QwYwnflundgDHs1w1vd+o5N2XQRiupw='],
  ['/calm-in-chaos/js/approval.js', 'sha256-v7IG+lIuQ/oX/KstbuoU0dUhT+bTUPl4cfaj/8TwtWQ='],
  ['/calm-in-chaos/js/keccak.js', 'sha256-gzW8/HP0NKW0h59hTAk3mchRlBSxEMF8D7rroP4993s='],
  ['/calm-in-chaos/js/linkcheck.js', 'sha256-y68d1bC0o25QVTldgy4wS2obiWNC413GN7YPBjzQBNY='],
  ['/calm-in-chaos/js/offline.js', 'sha256-JPRjJR9Zro22jw6yUM4uX9/ThcH9NUHkn4zHRgmSMu0='],
  ['/calm-in-chaos/js/paste-checks.js', 'sha256-Eu/OSuPyqh7bAFYmkuA86mDNIfiSsxGIrSwNVH6KlUM='],
  ['/calm-in-chaos/js/scamdm.js', 'sha256-/xezpYodVMHYqFnDRvSuYbTnaUe3tnAOdfy58q8EpeE='],
  ['/calm-in-chaos/js/sha256.js', 'sha256-maBBZr/TBsskxi+C92gNt/M4KXmxg5hZin0WlgXa3pc='],
  ['/calm-in-chaos/manifest.webmanifest', 'sha256-lliy0t32WU/yRSZaN0/aLoOA+/tdGbiysctfocCNZv4='],
  ['/calm-in-chaos/nostr-report/', 'sha256-PribVAjmf5PxeVj5SJqAO8acfp/rJJGDtmj8TS3G5LI='],
  ['/calm-in-chaos/portfolio/', 'sha256-ALN6x2jxO8/1My5d5FbRzN/RaB53BEotuGOlVJZ1q/o='],
  ['/calm-in-chaos/tac-bridge-report/', 'sha256-alyOAXOZuuoJhAM8iNIavh/v/aVcGE8jhde8C37ZjDU=']
];
// END PRECACHE
const CACHED_PATHS = new Set(PRECACHE.map((entry) => entry[0]));

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    try {
      const requests = PRECACHE.map(([url, integrity]) => new Request(url, {
        cache: 'reload',
        credentials: 'same-origin',
        integrity: integrity
      }));
      await cache.addAll(requests);
    } catch (error) {
      await caches.delete(CACHE_NAME);
      throw error;
    }
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names
      .filter((name) => name.startsWith(CACHE_PREFIX) && name !== CACHE_NAME)
      .map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(SCOPE)) return;

  let pathname = url.pathname;
  if (pathname.endsWith('/index.html')) pathname = pathname.slice(0, -'index.html'.length);

  if (CACHED_PATHS.has(pathname)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(pathname);
      if (cached) return cached;
      return fetch(request);
    })());
    return;
  }

  // Match the host's redirect from /page to /page/, including while offline.
  if (request.mode === 'navigate' && !pathname.endsWith('/') && CACHED_PATHS.has(pathname + '/')) {
    event.respondWith(Response.redirect(url.origin + pathname + '/' + url.search, 301));
    return;
  }

  // Unknown pages come from the network; offline, show the saved 404 page.
  if (request.mode === 'navigate') {
    event.respondWith((async () => {
      try {
        return await fetch(request);
      } catch (error) {
        const cache = await caches.open(CACHE_NAME);
        const missing = await cache.match(SCOPE + '404.html');
        if (missing) {
          return new Response(await missing.text(), {
            status: 404,
            statusText: 'Not Found',
            headers: { 'Content-Type': 'text/html; charset=utf-8' }
          });
        }
        throw error;
      }
    })());
  }
});
