const CACHE = 'mawa-hq-offline-v3';
const ASSETS = [
  './MAWA_HQ_Standalone_Offline.html',
  './mawa-guard.js',
  './mawa-manifest.webmanifest'
];
self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(ASSETS)));
  self.skipWaiting();
});
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((key) => key !== CACHE).map((key) => caches.delete(key)))
    )
  );
  self.clients.claim();
});
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    fetch(event.request).catch(() =>
      caches.match(event.request).then((match) =>
        match || caches.match('./MAWA_HQ_Standalone_Offline.html')
      )
    )
  );
});
