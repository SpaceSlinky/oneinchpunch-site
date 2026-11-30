// Decrypts the site on the device. The key (from the entry code) is kept in IndexedDB by the
// entry page; with it, every request in this folder is answered with the decrypted file from
// enc/<same path>. Without it (or with a key that no longer fits) requests go to the network,
// which only has the entry pages and ciphertext.
const SCOPE = new URL(self.registration.scope);
const TYPES = {
  html: 'text/html; charset=utf-8', js: 'text/javascript', mjs: 'text/javascript', css: 'text/css',
  json: 'application/json', wasm: 'application/wasm', svg: 'image/svg+xml', png: 'image/png',
  jpg: 'image/jpeg', jpeg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif', mp4: 'video/mp4',
  webm: 'video/webm', woff: 'font/woff', woff2: 'font/woff2', ttf: 'font/ttf', otf: 'font/otf',
  txt: 'text/plain', ico: 'image/x-icon',
};

function db() {
  return new Promise((ok, no) => {
    const r = indexedDB.open('oip-gate', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => ok(r.result);
    r.onerror = () => no(r.error);
  });
}
async function idb(mode, fn) {
  const d = await db();
  return new Promise((ok, no) => {
    const t = d.transaction('k', mode);
    const r = fn(t.objectStore('k'));
    t.oncomplete = () => ok(r?.result);
    t.onerror = () => no(t.error);
  });
}
let keyP = null;
const getKey = () => (keyP ??= idb('readonly', (s) => s.get('key')).catch(() => null));
async function forget() {
  keyP = null;
  await idb('readwrite', (s) => s.delete('key')).catch(() => {});
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => {
  if (e.data === 'key-changed') keyP = null;
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== SCOPE.origin || !url.pathname.startsWith(SCOPE.pathname)) return;
  let rel = decodeURIComponent(url.pathname.slice(SCOPE.pathname.length));
  if (rel === '' || rel.endsWith('/')) rel += 'index.html';
  if (rel === 'sw.js' || rel === 'gate.json' || rel.startsWith('enc/') || rel.startsWith('icons/') || rel.endsWith('.webmanifest')) return;
  e.respondWith(serve(req, rel));
});

// the decrypted file; null when there is no such file, false when it doesn't open with this key
async function open(rel, key, cache) {
  const r = await fetch(new URL('enc/' + rel, SCOPE), { cache });
  if (!r.ok) return null;
  const buf = await r.arrayBuffer();
  try {
    return await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, 0, 12) }, key, new Uint8Array(buf, 12));
  } catch {
    return false;
  }
}
async function serve(req, rel) {
  const key = await getKey();
  if (!key) return fetch(req);
  // always the current file (asks the server whether it changed): a kept copy of an older
  // version would not open with a newer key
  let plain = await open(rel, key, 'no-cache');
  if (plain === null) return fetch(req);
  // didn't open: once more straight from the server, past every kept copy
  if (plain === false) plain = await open(rel, key, 'reload');
  if (plain === null) return fetch(req);
  if (!plain) {
    // still not: the site was published with another code; ask for it again
    await forget();
    return fetch(req);
  }
  const type = TYPES[rel.split('.').pop().toLowerCase()] || 'application/octet-stream';
  const size = plain.byteLength;
  const range = /bytes=(\d*)-(\d*)/.exec(req.headers.get('range') || '');
  if (range) {
    // video players ask for pieces
    const start = range[1] ? +range[1] : Math.max(0, size - +range[2]);
    const end = range[1] && range[2] ? Math.min(+range[2], size - 1) : size - 1;
    return new Response(plain.slice(start, end + 1), {
      status: 206,
      headers: { 'Content-Type': type, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Content-Length': String(end - start + 1), 'Accept-Ranges': 'bytes' },
    });
  }
  return new Response(plain, { headers: { 'Content-Type': type, 'Content-Length': String(size), 'Accept-Ranges': 'bytes' } });
}
