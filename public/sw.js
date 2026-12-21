// Caches the app shell so Raazdar opens instantly and works as an installed app.
const CACHE = "raazdar-v7.15.0";
const SHELL = ["/app", "/app.js", "/style.css", "/icon.svg", "/manifest.webmanifest", "/pq.js", "/pq2.js", "/qr.js", "/callshield.js", "/icon-180.png", "/icon-192.png"];
self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener("activate", (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))); self.clients.claim(); });
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.pathname.startsWith("/api/") || u.pathname === "/ws" || u.pathname === "/wipe" || u.pathname.startsWith("/admin")) return;
  // network first, fall back to cache when offline.
  // Security fix (Dec 2026): only the app's own files are kept. Pages like /paid (which shows a Work code) used to be
  // saved to disk too, despite "no-store"; never anything with a query string, never a payment page.
  const keep = u.origin === self.location.origin && !u.search && (SHELL.includes(u.pathname) || /^\/(site\/|fonts\/)?[\w.-]+\.(js|css|svg|png|webp|woff2?|webmanifest)$/.test(u.pathname));
  e.respondWith(fetch(e.request).then((r) => { if (keep && r.ok) { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); } return r; }).catch(() => caches.match(e.request).then((r) => r || caches.match("/app"))));
});

// Wake-up notice (iOS requires one for every push). The push says only "call" or "msg", encrypted for this
// phone so Apple/Google/Mozilla can't read it; never a name, ID or text. Older sign-ups get an empty push.
// Since 7.13 the content is also sealed with a 256-bit key this browser keeps (IndexedDB "pushk"), so even
// breaking the push standard's P-256 layer later reveals nothing.
const idbGet = (key) => new Promise((res) => { try { const r = indexedDB.open("gc", 1); r.onupgradeneeded = () => r.result.createObjectStore("kv"); r.onerror = () => res(null);
  r.onsuccess = () => { try { const q = r.result.transaction("kv").objectStore("kv").get(key); q.onsuccess = () => { res(q.result || null); r.result.close(); }; q.onerror = () => res(null); } catch { res(null); } }; } catch { res(null); } });
async function pushKind(e) {
  let j = null; try { j = e.data ? e.data.json() : null; } catch {}
  if (!j) return "";
  if (typeof j.x !== "string") return String(j.k || "");
  try {
    const raw = await idbGet("pushk"), b = Uint8Array.from(atob(j.x), (c) => c.charCodeAt(0));
    const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b.subarray(0, 12), additionalData: new TextEncoder().encode("rz-push1") }, key, b.subarray(12));
    return String(JSON.parse(new TextDecoder().decode(pt)).k || "");
  } catch { return ""; }
}
self.addEventListener("push", (e) => { e.waitUntil(pushKind(e).then((k) => showPush(k))); });
function showPush(k) {
  const ring = k === "call";
  return self.registration.showNotification(ring ? "Incoming Raazdar call" : k === "msg" ? "New message" : "New activity", {
    body: ring ? "Tap to answer" : k === "msg" ? "Open Raazdar to read it" : "", tag: ring ? "rz-call" : "gc", renotify: true,
    requireInteraction: ring, ...(ring ? { vibrate: [600, 400, 600, 400, 600, 400, 600] } : {}),
    icon: "/icon-192.png", badge: "/icon-192.png", silent: false });
}
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((cs) => {
    for (const c of cs) if (new URL(c.url).pathname.startsWith("/app")) return c.focus();
    return self.clients.openWindow("/app");
  }));
});
