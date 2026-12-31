// Auktionshaus 1.2.0: Mitteilungen und Start ohne Netz
const LAGER = 'auktionshaus-1.2.0';
const DATEIEN = ['./', 'index.html', 'manifest.json', 'icon-180.png', 'icon-512.png'];
self.addEventListener('install', (e) => { self.skipWaiting(); e.waitUntil(caches.open(LAGER).then((c) => c.addAll(DATEIEN))); });
self.addEventListener('activate', (e) => e.waitUntil((async () => {
  for (const k of await caches.keys()) if (k.startsWith('auktionshaus-') && k !== LAGER) await caches.delete(k);
  await self.clients.claim();
})()));
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET' || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith((async () => {
    const c = await caches.open(LAGER);
    try {
      const r = await fetch(e.request);
      if (r.ok) c.put(e.request, r.clone());
      return r;
    } catch { return (await c.match(e.request, { ignoreSearch: true })) || (await c.match('index.html')); }
  })());
});
self.addEventListener('push', (e) => {
  let m = {};
  try { m = e.data.json(); } catch { /* leer */ }
  e.waitUntil(self.registration.showNotification(m.titel || 'Auktionshaus', { body: m.text || '', icon: 'icon-512.png' }));
});
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const [f] = await self.clients.matchAll({ type: 'window' });
    return f ? f.focus() : self.clients.openWindow('./');
  })());
});
