// Отдаёт сайт кейса из зашифрованных файлов d/*.bin. Ключ приходит от страницы после ввода пароля.
const SCOPE = new URL("./", self.location.href).href, VROOT = SCOPE + "_/";
let keyP = null, manP = null;
const idb = () => new Promise((ok, no) => { const r = indexedDB.open("vmst-sw", 1); r.onupgradeneeded = () => r.result.createObjectStore("k"); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
const idbGet = async () => { const db = await idb(); return new Promise(ok => { const q = db.transaction("k").objectStore("k").get("key"); q.onsuccess = () => ok(q.result || null); q.onerror = () => ok(null); }); };
const idbSet = async v => { const db = await idb(); return new Promise(ok => { const t = db.transaction("k", "readwrite"); t.objectStore("k").put(v, "key"); t.oncomplete = () => ok(); t.onerror = () => ok(); }); };
const imp = raw => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
function key() { if (!keyP) keyP = idbGet().then(raw => raw ? imp(raw) : null); return keyP; }
async function dec(name) {
  const k = await key(); if (!k) throw new Error("nokey");
  const r = await fetch(SCOPE + "d/" + name + ".bin"); if (!r.ok) throw new Error("http " + r.status);
  const u = new Uint8Array(await r.arrayBuffer());
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: u.subarray(0, 12) }, k, u.subarray(12));
}
function manifest() { if (!manP) manP = dec("m").then(b => JSON.parse(new TextDecoder().decode(b))).catch(e => { manP = null; throw e; }); return manP; }

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("message", e => {
  const d = e.data || {};
  if (d.k) { const raw = Uint8Array.from(atob(d.k), c => c.charCodeAt(0)); keyP = imp(raw); manP = null; e.waitUntil(idbSet(raw).then(() => e.ports[0] && e.ports[0].postMessage("ok"))); }
});
self.addEventListener("fetch", e => {
  const url = e.request.url.split("#")[0].split("?")[0];
  if (!url.startsWith(VROOT) || e.request.method !== "GET") return;
  e.respondWith((async () => {
    let rel; try { rel = decodeURIComponent(url.slice(VROOT.length)); } catch (_) { rel = url.slice(VROOT.length); }
    if (rel === "" || rel.endsWith("/")) rel += "index.html";
    try {
      const m = await manifest(), hit = m[rel];
      if (!hit) return new Response("not found", { status: 404 });
      let buf;
      if (Array.isArray(hit[0])) { const parts = await Promise.all(hit[0].map(dec)); const u = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0)); let o = 0; for (const p of parts) { u.set(new Uint8Array(p), o); o += p.byteLength; } buf = u.buffer; }
      else buf = await dec(hit[0]);
      const h = { "Content-Type": hit[1], "Cache-Control": "no-store", "Accept-Ranges": "bytes" };
      const rg = /^bytes=(\d*)-(\d*)$/.exec(e.request.headers.get("range") || "");
      if (rg) {
        const n = buf.byteLength; let a = rg[1] === "" ? Math.max(0, n - Number(rg[2])) : Number(rg[1]), b = rg[1] !== "" && rg[2] !== "" ? Math.min(Number(rg[2]), n - 1) : n - 1;
        if (a > b || a >= n) return new Response(null, { status: 416, headers: { "Content-Range": "bytes */" + n } });
        h["Content-Range"] = `bytes ${a}-${b}/${n}`;
        return new Response(buf.slice(a, b + 1), { status: 206, headers: h });
      }
      return new Response(buf, { status: 200, headers: h });
    } catch (err) {
      if (e.request.mode === "navigate") return Response.redirect(SCOPE, 302);
      return new Response("locked", { status: 401 });
    }
  })());
});
