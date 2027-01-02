// Decrypts the family site inside the browser. The key never leaves this device.
const BASE = self.registration.scope;           // e.g. https://x.github.io/repo/
const APP = BASE + 'app/';
let key = null, manifest = null, loadedAt = 0;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('family-site', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function idbDo(mode, fn) {
  const db = await idb();
  return new Promise((res, rej) => {
    const tx = db.transaction('k', mode), st = tx.objectStore('k'), r = fn(st);
    tx.oncomplete = () => res(r && r.result); tx.onerror = () => rej(tx.error);
  });
}
const saveRaw = raw => idbDo('readwrite', s => s.put(raw, 'key'));
const loadRaw = () => idbDo('readonly', s => s.get('key'));
const clearRaw = () => idbDo('readwrite', s => s.delete('key'));

async function decrypt(k, buf) {
  const u = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, k, u.slice(12));
}
async function readManifest(k) {
  const r = await fetch(BASE + 'm.bin', { cache: 'no-store' });
  if (!r.ok) throw new Error('no manifest');
  const buf = new Uint8Array(await r.arrayBuffer());
  return JSON.parse(new TextDecoder().decode(await decrypt(k, buf.slice(16))));
}
async function ready(force) {
  try {
    if (!key) {
      const raw = await loadRaw();
      if (!raw) return false;
      key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    }
    if (force || !manifest || Date.now() - loadedAt > 60000) {
      manifest = await readManifest(key); loadedAt = Date.now();
    }
    return true;
  } catch (e) {
    if (manifest && !force && navigator.onLine === false) return true;   // offline: keep what we have
    key = null; manifest = null; await clearRaw().catch(() => {});      // password changed
    return false;
  }
}

self.addEventListener('message', e => {
  const port = e.ports[0], d = e.data || {};
  (async () => {
    if (d.type === 'status') return { ok: await ready(true) };
    if (d.type === 'setKey') {
      const k = await crypto.subtle.importKey('raw', d.raw, 'AES-GCM', false, ['decrypt']);
      manifest = await readManifest(k); loadedAt = Date.now(); key = k;
      await saveRaw(d.raw);
      return { ok: true };
    }
    if (d.type === 'logout') { key = null; manifest = null; await clearRaw(); return { ok: true }; }
  })().then(r => port && port.postMessage(r || {}), err => port && port.postMessage({ ok: false, error: String(err) }));
});

self.addEventListener('fetch', e => {
  const url = e.request.url.split('#')[0].split('?')[0];
  if (!url.startsWith(APP) && url !== BASE + 'app') return;
  e.respondWith((async () => {
    const nav = e.request.mode === 'navigate';
    if (!(await ready(nav))) return nav ? Response.redirect(BASE, 302) : new Response('locked', { status: 403 });
    let rel = decodeURIComponent(url.slice(APP.length)) || 'index.html';
    if (rel.endsWith('/')) rel += 'index.html';
    const ent = manifest.files[rel];
    if (!ent) return new Response('not found', { status: 404 });
    const r = await fetch(BASE + 'd/' + ent.f + '.bin');
    if (!r.ok) return new Response('error', { status: 502 });
    const body = await decrypt(key, await r.arrayBuffer());
    return new Response(body, { headers: { 'Content-Type': ent.t, 'Cache-Control': 'no-store' } });
  })());
});
