// Varsity Hero: decrypts the page's files in the browser after the password is entered.
// Every file on the server is AES-256-GCM ciphertext (12-byte IV, then ciphertext and tag).
// The key is derived on the lock screen and kept in this browser's IndexedDB as a
// non-extractable key; it never leaves the browser and is never sent anywhere.
const PLAIN = new Set(['', 'index.html', 'sw.js', 'lock.json', 'README.md']);
const TYPES = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  json: 'application/json', md: 'text/markdown; charset=utf-8', svg: 'image/svg+xml', png: 'image/png',
  jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif', txt: 'text/plain; charset=utf-8' };

let KEY = null;
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('vh-lock', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function getKey() {
  if (KEY) return KEY;
  const db = await idb();
  KEY = await new Promise((res) => {
    const q = db.transaction('k').objectStore('k').get('key');
    q.onsuccess = () => res(q.result || null);
    q.onerror = () => res(null);
  });
  return KEY;
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => { if (e.data === 'reset') KEY = null; });

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  const base = new URL(self.registration.scope);
  if (e.request.method !== 'GET' || url.origin !== base.origin || !url.pathname.startsWith(base.pathname)) return;
  const rel = decodeURIComponent(url.pathname.slice(base.pathname.length));
  if (PLAIN.has(rel)) return;
  e.respondWith(serve(e.request, url, rel, base));
});

async function serve(req, url, rel, base) {
  const key = await getKey();
  if (!key) {
    if (req.mode === 'navigate') return Response.redirect(base.href, 302);
    return new Response('Locked', { status: 401 });
  }
  const r = await fetch(url.href, { cache: 'no-cache' });
  if (!r.ok) return r;
  const buf = await r.arrayBuffer();
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, key, buf.slice(12));
  } catch (err) {
    // wrong or old key (the page was rebuilt with a new password): lock again
    KEY = null;
    if (req.mode === 'navigate') return Response.redirect(base.href + '?relock=1', 302);
    return new Response('Locked', { status: 401 });
  }
  const ext = (rel.split('.').pop() || '').toLowerCase();
  return new Response(plain, { status: 200, headers: { 'content-type': TYPES[ext] || 'application/octet-stream', 'cache-control': 'no-store' } });
}
