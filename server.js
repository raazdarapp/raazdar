// Raazdar v2 relay server — built to run as a Tor onion service.
//
// What this server knows:     an anonymous ID's public keys, and locked blobs waiting for that ID.
// What it never knows:        phone, email, IP (behind Tor every visitor is 127.0.0.1), message content,
//                             message size (padded), or WHO sent a message (sealed sender).
// With DATA_FILE=memory it never writes anything to disk; a restart erases everything.

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const VOPRF = require("./lib/voprf-core.js"); // blind Plus codes
const https = require("https");
const os = require("os");
const { webcrypto, createHash } = crypto;
const { WebSocketServer } = require("ws");
const subtle = webcrypto.subtle;

const PORT = +process.env.PORT || 3000;
const HOST = process.env.HOST || "127.0.0.1";           // localhost only: reachable only through Tor
// Tor's onion service gets its own local port (Dec 2026, RZ-05ABEC/C59CDF/C72C63): requests arriving there come
// straight from Tor, not through Caddy, so their address headers are never trusted (anyone could write them).
const ONION_PORT = process.env.ONION_PORT === "0" ? 0 : +process.env.ONION_PORT || PORT + 1;
// The owner panel's private door (localhost only): Tailscale forwards the owner's own devices here. When private mode
// is on (raazdar-admin private on), the public address answers "not found" for /admin (see ADMIN_PRIVATE_FLAG).
const ADMIN_PORT = process.env.ADMIN_PORT === "0" ? 0 : +process.env.ADMIN_PORT || PORT + 2;
const DATA_FILE = process.env.DATA_FILE || "memory";     // "memory" = RAM only, nothing on disk
const PUBLIC_DIR = path.join(__dirname, "public");
const MAX_ENV = 6 * 1024 * 1024;             // max size of one sealed envelope (base64): photos ~0.7 MB, files up to 2 MB become ~3.6 MB
const MAX_QUEUE_BYTES = 25 * 1024 * 1024;    // max waiting data per user
const MAX_QUEUE = 1000;                      // max waiting envelopes per user
const QUEUE_TTL = 7 * 24 * 3600 * 1000;      // undelivered envelopes are destroyed after 7 days
const CURVE = { name: "ECDSA", namedCurve: "P-384" }, SIG = { name: "ECDSA", hash: "SHA-384" };
const RAW_LEN = 97;                          // uncompressed P-384 public key
const KEM_LEN = 1184;                        // ML-KEM-768 public key (post-quantum)
// --- abuse limits (VAPT fixes W06–W08) ---
const POW_BITS = +process.env.POW_BITS || 18;                      // signup proof-of-work (~0.3–3 s per account)
// Stress test 2026-11-28 (1 vCPU / 1 GB replica): ~4 KB RAM per online socket here, ~8 KB per registered ID,
// but the TLS proxy in front (Caddy) needs ~80 KB per socket and every online phone keeps 2 sockets.
// So the safety caps scale with the machine's RAM instead of being fixed (override with env vars).
const RAM_MB = Math.round(os.totalmem() / 1048576);
const MAX_USERS = +process.env.MAX_USERS || Math.max(5000, RAM_MB * 30);              // 1 GB → ~30k IDs
const MAX_CONNS = +process.env.MAX_CONNS || Math.max(1000, RAM_MB * 4);               // 1 GB → ~4k sockets ≈ 2k phones online
const GLOBAL_QUEUE_BYTES = +process.env.GLOBAL_QUEUE_BYTES || Math.min(512, Math.round(RAM_MB * 0.15)) * 1024 * 1024;
const DROP_CONN_BYTES = Math.round(GLOBAL_QUEUE_BYTES / 4);  // one anonymous connection's share for offline recipients
const DROPS_PER_MIN = +process.env.DROPS_PER_MIN || 120;           // per recipient
const IDLE_MS = 15 * 60 * 1000;                                    // close silent sockets

// ---------- storage ----------
const persistent = DATA_FILE !== "memory";
let db = { users: {}, queue: {} };
if (persistent) { try { db = JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); } catch {} }
let saveTimer = null;
function save() {
  if (!persistent) return;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.writeFile(DATA_FILE + ".tmp", JSON.stringify(db), { mode: 0o600 }, (e) => { if (!e) fs.rename(DATA_FILE + ".tmp", DATA_FILE, () => {}); });
  }, 300);
}

// Restart-safe without touching disk: systemd's RuntimeDirectory (/run/ghostchat) is RAM (tmpfs).
// On stop/update the queue is handed over there, read back on start, then deleted. A reboot erases it.
const RUN_DIR = process.env.RUNTIME_DIRECTORY ? process.env.RUNTIME_DIRECTORY.split(":")[0] : null;
const HANDOVER = RUN_DIR && path.join(RUN_DIR, "handover.json");
if (!persistent && HANDOVER) {
  try { const h = JSON.parse(fs.readFileSync(HANDOVER, "utf8")); if (h && h.users && h.queue) db = { users: h.users, queue: h.queue, ...(h.epoch ? { epoch: h.epoch } : {}) }; } catch {}
  try { fs.unlinkSync(HANDOVER); } catch {}
}
// The waiting-message "epoch": the same as long as the queue survives (handover, or a disk file).
// If the server lost its queue (crash, reboot), the epoch changes and apps quietly send again
// whatever the other phone hasn't confirmed yet (7.14).
if (!db.epoch || typeof db.epoch !== "string") db.epoch = crypto.randomBytes(9).toString("base64url");
const STARTED = Date.now();
function handover() {
  if (!persistent && HANDOVER) { try { fs.writeFileSync(HANDOVER, JSON.stringify(db), { mode: 0o600 }); } catch {} }
  process.exit(0);
}
process.on("SIGTERM", handover); process.on("SIGINT", handover);

// ---------- helpers ----------
const b64 = (buf) => Buffer.from(buf).toString("base64");
const unb64 = (s) => new Uint8Array(Buffer.from(String(s || ""), "base64"));
const B32 = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function base32(bytes) {
  let bits = 0, val = 0, out = "";
  for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) % B32.length]; bits -= 5; } }
  return out;
}
async function idFromSignKey(raw) {
  const h = new Uint8Array(await subtle.digest("SHA-384", raw));
  return base32(h.slice(0, 10)).slice(0, 16).match(/.{4}/g).join("-");
}
async function verify(rawSignPub, sigB64, data) {
  try {
    const key = await subtle.importKey("raw", rawSignPub, CURVE, false, ["verify"]);
    return await subtle.verify(SIG, key, unb64(sigB64), data);
  } catch { return false; }
}
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const validId = (id) => typeof id === "string" && /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(id);
// Audit 2026-11 M3: signup gets harder as the server fills up, so mass account creation can't exhaust RAM.
const powBits = () => POW_BITS + Math.min(3, Math.floor(Object.keys(db.users).length / 25000));
// "tight" = this process is big, OR the whole machine is low on free memory (Caddy, Tor and coturn share it)
function memAvailable() { try { return +fs.readFileSync("/proc/meminfo", "utf8").match(/MemAvailable:\s+(\d+)/)[1] * 1024; } catch { return os.freemem(); } }
let memCache = { t: 0, v: false };
const memTight = () => {
  const now = Date.now(); if (now - memCache.t < 1000) return memCache.v;
  memCache = { t: now, v: process.memoryUsage().rss > 0.7 * os.totalmem() || memAvailable() < Math.max(96 * 1048576, 0.1 * os.totalmem()) };
  return memCache.v;
};
const powOk = (sign, pow) => {
  if (typeof pow !== "string" || pow.length > 32) return false;
  const h = createHash("sha256").update("gc-pow:" + sign + ":" + pow).digest();
  let bits = 0; for (const b of h) { if (b === 0) { bits += 8; continue; } bits += Math.clz32(b) - 24; break; }
  return bits >= powBits();
};
let queueBytes = 0, bigBytes = 0; // total bytes waiting in all queues (bigBytes: envelopes over 256 KB)
const unq = (n) => { queueBytes -= n; if (n > 256 * 1024) bigBytes -= n; };
const dropRate = new Map(); // recipient -> {t, n}
const validSpk = (s) => s && typeof s.id === "string" && /^[A-Za-z0-9_-]{4,24}$/.test(s.id) && unb64(s.pub).length === RAW_LEN && unb64(s.kem).length === KEM_LEN && typeof s.sig === "string";
// prekey = classic P-384 key + post-quantum ML-KEM-768 key (+ ML-KEM-1024 since 7.12), all signed by the identity key
// since 7.12 a prekey may also carry an ML-KEM-1024 key (kem2), signed together with the rest (sig2)
const KEM2_LEN = 1568;
const spkOk = async (signRaw, s) => {
  if (!validSpk(s) || !(await verify(signRaw, s.sig, concat(new TextEncoder().encode(s.id), unb64(s.pub), unb64(s.kem))))) return false;
  if (s.kem2 === undefined && s.sig2 === undefined) return true;
  if (typeof s.kem2 !== "string" || typeof s.sig2 !== "string" || unb64(s.kem2).length !== KEM2_LEN) return false;
  return verify(signRaw, s.sig2, concat(new TextEncoder().encode("rzspk2|" + s.id), unb64(s.pub), unb64(s.kem), unb64(s.kem2)));
};
// since 7.13 also an ML-DSA-87 signature (sig3) by the account's post-quantum identity key; apps check it
const DSA_SIG_B64 = 6172, DSA_PK_LEN = 2592;
const dsaSigOk = (x) => typeof x === "string" && x.length <= DSA_SIG_B64 && /^[A-Za-z0-9+/=]+$/.test(x);
const pubSpk = (s) => ({ id: s.id, pub: s.pub, kem: s.kem, sig: s.sig, ...(typeof s.kem2 === "string" ? { kem2: s.kem2, sig2: s.sig2 } : {}), ...(dsaSigOk(s.sig3) ? { sig3: s.sig3 } : {}) });

// ---------- linked devices (v7.9) ----------
// One Raazdar ID can be open on up to 4 more devices (a computer, a tablet). They share the ID's identity
// key (like Signal's linked devices), but each device has its OWN prekeys, its own encryption sessions
// with every contact and its own waiting-message queue, addressed "ID.dev". Senders seal a separate
// copy for each device. The list of devices is signed by the identity key, so the server can't add one.
//  * a device's prekey id is the 6-letter device name + 12 random characters (signed), so a prekey
//    can never be passed off as another device's; the main phone's prekey ids are 12 characters.
const DEV_RE = /^[a-z0-9]{6}$/, MAX_DEVS = 4;
const devSpkOk = async (signRaw, s, dev) => !!s && typeof s.id === "string" && (dev ? s.id.length === 18 && s.id.startsWith(dev) : s.id.length === 12) && (await spkOk(signRaw, s));
async function devListOk(signRaw, id, dl) {
  if (!dl || !Array.isArray(dl.devs) || dl.devs.length > MAX_DEVS || !dl.devs.every((d) => typeof d === "string" && DEV_RE.test(d)) || new Set(dl.devs).size !== dl.devs.length) return false;
  if (!Number.isFinite(+dl.ts) || +dl.ts > Date.now() + 5 * 60e3) return false;
  return verify(signRaw, dl.sig, new TextEncoder().encode(`rzdevs1|${id}|${+dl.ts}|${dl.devs.join(",")}`));
}
function dropQueue(addr) { for (const x of db.queue[addr] || []) unq(x.env.length); delete db.queue[addr]; }
/** Applies a newer signed device list: unknown devices are removed, with their queues and connections. */
function setDevList(u, id, dl) {
  if (u.dl && +dl.ts < +u.dl.ts) return false; // never roll back to an older list
  u.dl = { ts: +dl.ts, devs: dl.devs.slice(), sig: dl.sig, ...(dsaSigOk(dl.ds) ? { ds: dl.ds } : {}) };
  if (u.devGone) { u.devGone = u.devGone.filter((d) => dl.devs.includes(d)); if (!u.devGone.length) delete u.devGone; }
  u.devs = u.devs || {};
  for (const d of Object.keys(u.devs)) if (!dl.devs.includes(d)) {
    delete u.devs[d]; dropQueue(id + "." + d);
    for (const ws of online.get(id + "." + d) || []) try { ws.close(4004, "unlinked"); } catch {}
  }
  return true;
}
const gone = new Map(); // IDs whose owner erased the account: their linked devices may not bring them back (RAM only, 30 days)
// ---------- main-phone key (Dec 2026 bounty fixes) ----------
// Linked devices share the identity key, so the identity key alone can't tell the main phone from a laptop that was
// removed. Once an ID links a device, its main phone registers a second key that is never copied to linked devices.
// From then on the server requires it to sign in as the main phone and to change the device list, so a removed
// device can't put itself back. The pin (and an erased ID's tombstone) is kept on disk, keyed by an HMAC of the ID,
// so it survives restarts; nothing else about the account is stored.
const hid = (id) => crypto.createHmac("sha256", Buffer.from(plans.mac, "base64")).update("rzmk|" + id).digest("base64url").slice(0, 22);
const mainKey = (id) => { const v = plans && plans.mk && plans.mk[hid(id)]; return typeof v === "string" ? v : null; };
const erased = (id) => !!(plans && plans.mk && Array.isArray(plans.mk[hid(id)]));   // [timestamp] = this ID was erased for good
const devsMsg = (id, dl) => new TextEncoder().encode(`rzdevs1|${id}|${+dl.ts}|${dl.devs.join(",")}`);

setInterval(() => {
  const now = Date.now();
  for (const id of Object.keys(db.queue)) {
    db.queue[id] = db.queue[id].filter((m) => (m.exp > now ? true : (unq(m.env.length), false)));
    if (!db.queue[id].length) delete db.queue[id];
  }
  dropRate.clear();
  for (const [k, t] of lastPush) if (now - t > 60000) lastPush.delete(k); // checklist: memory leak fix
  save();
}, 10 * 60 * 1000);
for (const q of Object.values(db.queue)) for (const m of q) { queueBytes += m.env.length; if (m.env.length > 256 * 1024) bigBytes += m.env.length; }

// ---------- push notifications (opt-in) ----------
// The push carries NO content and NO sender: it only wakes the phone so it fetches sealed envelopes.
// Push services (Apple/Google/Mozilla) learn only that "some message arrived" for an anonymous endpoint.
const PUSH_HOSTS = /(^|\.)(fcm\.googleapis\.com|push\.services\.mozilla\.com|push\.apple\.com|notify\.windows\.com)$/;
let vapid = null;
function loadVapid() {
  const file = RUN_DIR && path.join(RUN_DIR, "vapid.json");
  try { const j = JSON.parse(fs.readFileSync(file, "utf8")); vapid = { pub: j.pub, key: crypto.createPrivateKey(j.pem) }; return; } catch {}
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const jwk = publicKey.export({ format: "jwk" });
  vapid = { pub: Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]).toString("base64url"), key: privateKey };
  if (file) try { fs.writeFileSync(file, JSON.stringify({ pub: vapid.pub, pem: privateKey.export({ format: "pem", type: "pkcs8" }) }), { mode: 0o600 }); } catch {}
}
loadVapid();
const validPushUrl = (u) => { try { const x = new URL(u); return x.protocol === "https:" && !x.port && !x.username && !x.password && PUSH_HOSTS.test(x.hostname) && u.length < 800; } catch { return false; } };
// Signing certificates of the official Android app (the APK key; add Google Play's app-signing key here once on Play).
const ANDROID_CERTS = ["7D:9F:64:47:32:76:9B:E5:71:C2:A0:63:15:16:8A:84:4E:CA:64:34:CA:54:77:7B:28:63:CC:51:D1:13:60:CF"]
  .concat(String(process.env.ANDROID_CERTS || "").split(",").map((x) => x.trim().toUpperCase()).filter((x) => /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(x)));
const lastPush = new Map(), ringCount = new Map(); setInterval(() => ringCount.clear(), 3600e3).unref();
// Web push payloads are encrypted for the phone (RFC 8291), so Apple/Google/Mozilla can't read them.
// The payload is only {"k":"call"} or {"k":"msg"}: never a name, ID or text.
function pushPayload(keys, obj) {
  const ua = Buffer.from(String(keys.p256dh), "base64url"), auth = Buffer.from(String(keys.auth), "base64url");
  if (ua.length !== 65 || ua[0] !== 4 || auth.length !== 16) return null;
  const ecdh = crypto.createECDH("prime256v1"); ecdh.generateKeys();
  const as = ecdh.getPublicKey(), secret = ecdh.computeSecret(ua), salt = crypto.randomBytes(16);
  const ikm = Buffer.from(crypto.hkdfSync("sha256", secret, auth, Buffer.concat([Buffer.from("WebPush: info\0"), ua, as]), 32));
  const cek = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
  const nonce = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
  const c = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const body = Buffer.concat([c.update(Buffer.concat([Buffer.from(JSON.stringify(obj)), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const head = Buffer.alloc(21); salt.copy(head, 0); head.writeUInt32BE(4096, 16); head[20] = 65;
  return Buffer.concat([head, as, body]);
}
// A call rings at once (at most every 3 s); other activity wakes the phone at most every 20 s.
function sendPush(id, ring) {
  const u = db.users[id]; if (!u) return;
  const now = Date.now(), k = ring ? id + "!" : id;
  if (now - (lastPush.get(k) || 0) < (ring ? 3000 : 20000)) return; lastPush.set(k, now);
  if (ring) { const r = ringCount.get(id) || { t: now, n: 0 }; if (now - r.t > 600e3) { r.t = now; r.n = 0; } if (++r.n > 6) { ringCount.set(id, r); return; } ringCount.set(id, r); } // anyone can ask a phone to ring: at most 6 rings per 10 minutes
  wakeSend(u, ring ? "call" : "msg");
  if (!u.push) return;
  try {
    const url = new URL(u.push), enc64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const unsigned = enc64({ typ: "JWT", alg: "ES256" }) + "." + enc64({ aud: url.origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: "mailto:privacy@raazdar.app" });
    const jwt = unsigned + "." + crypto.sign("sha256", Buffer.from(unsigned), { key: vapid.key, dsaEncoding: "ieee-p1363" }).toString("base64url");
    let inner = { k: ring ? "call" : "msg" };
    if (u.pushK) { const iv = crypto.randomBytes(12), c = crypto.createCipheriv("aes-256-gcm", unb64(u.pushK), iv); c.setAAD(Buffer.from("rz-push1")); inner = { x: Buffer.concat([iv, c.update(Buffer.from(JSON.stringify(inner).padEnd(16))), c.final(), c.getAuthTag()]).toString("base64") }; } // quantum-safe inner layer
    let body = null; try { if (u.pushKeys) body = pushPayload(u.pushKeys, inner); } catch { body = null; }
    const headers = { TTL: ring ? "60" : "86400", Urgency: "high", "Content-Length": body ? body.length : 0, Authorization: `vapid t=${jwt}, k=${vapid.pub}` };
    if (body) { headers["Content-Encoding"] = "aes128gcm"; headers["Content-Type"] = "application/octet-stream"; }
    const req = https.request(url, { method: "POST", timeout: 10000, headers }, (res) => {
      res.resume(); if (res.statusCode === 404 || res.statusCode === 410) { if (db.users[id]) { delete db.users[id].push; delete db.users[id].pushKeys; } }
    });
    req.on("error", () => {}); req.on("timeout", () => req.destroy()); req.end(body || undefined);
  } catch {}
}
// ---------- "Ring when closed" for the Android app, without Google ----------
// The app keeps one quiet connection open to GET /api/wake/<secret>. When a call or message waits, the
// server writes one word ("call" or "msg") down it. The server stores only a hash of the secret.
const WAKE_RE = /^[A-Za-z0-9_-]{32,64}$/, MAX_WAKE = MAX_CONNS * 2; // wake streams are light (RZ-05DAF9: more room, and phones retry after 60 s, not 10 min)
const wakeConns = new Map(); // hash -> response
let wakeIdx = { t: 0, set: new Set() }; // which wake hashes exist, rebuilt at most every 5 s (was: a scan of every ID per request)
const wakeKnown = (h) => { if (Date.now() - wakeIdx.t > 5000) { const set = new Set(); for (const u of Object.values(db.users)) if (u.wake) set.add(u.wake); wakeIdx = { t: Date.now(), set }; } return wakeIdx.set.has(h); };
const wakeHash = (t) => crypto.createHash("sha256").update("rz-wake|" + t).digest("hex");
function wakeSend(u, what) {
  const res = u && u.wake && wakeConns.get(u.wake); if (!res) return;
  try { res.write("data: " + what + "\n\n"); } catch {}
}
function wakeOpen(req, res, token) {
  if (!WAKE_RE.test(token)) { res.writeHead(404); return res.end(); }
  const h = wakeHash(token);
  if (!wakeKnown(h)) { res.writeHead(404, { "Cache-Control": "no-store" }); return res.end(); }
  if (wakeConns.size >= MAX_WAKE && !wakeConns.has(h)) { res.writeHead(503, { "Retry-After": "60" }); return res.end(); }
  const old = wakeConns.get(h); if (old) try { old.end(); } catch {}
  res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-store", "X-Accel-Buffering": "no" });
  res.write(": ok\n\n");
  wakeConns.set(h, res);
  const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch {} }, 25000);
  const close = () => { clearInterval(ping); if (wakeConns.get(h) === res) wakeConns.delete(h); };
  req.on("close", close); res.on("error", close);
  if (req.socket) req.socket.setTimeout(0);
}

// ---------- move to a new device: one-time, double-encrypted handover blobs ----------
// The app encrypts its (already passcode-locked) backup with a random key that stays in the link's #fragment,
// which browsers never send to servers. We hold only ciphertext, for 10 minutes, and hand it out once.
const moves = new Map(); let moveBytes = 0;
const MOVE_MAX = 8 * 1024 * 1024, MOVE_TOTAL = 128 * 1024 * 1024, MOVE_TTL = 10 * 60 * 1000;
setInterval(() => { const now = Date.now(); for (const [k, v] of moves) if (v.exp < now) { moveBytes -= v.blob.length; moves.delete(k); } }, 60000);

// ---------- large files: encrypted media store ----------
// Files over ~1 MB are encrypted on the sender's phone with a one-off key, uploaded here as ciphertext,
// and the key travels inside the end-to-end encrypted message. We store only unreadable bytes, in RAM,
// for at most 7 days or until downloaded by every member (max 64 downloads).
const BLOB_MAX = +process.env.BLOB_MAX || 65 * 1024 * 1024, BLOB_TOTAL = +process.env.BLOB_TOTAL || Math.min(300, Math.round(RAM_MB * 0.2)) * 1024 * 1024, BLOB_TTL = 7 * 24 * 3600 * 1000;
const blobs = new Map(); let blobBytes = 0;
setInterval(() => { const now = Date.now(); for (const [k, v] of blobs) if (v.exp < now) { blobBytes -= v.buf.length; blobs.delete(k); } }, 10 * 60 * 1000);
// Audit 2026-11 M2: uploads need a one-time token that only a signed-in ID can get (over its inbox socket),
// with a daily allowance per ID, so nobody can fill the file store anonymously.
const UP_PER_ID = 24, UP_TOTAL = 20000;
const upTokens = new Map(), upUse = new Map(); // token -> {uid, kind, exp}; uid -> {day, bytes, moves}
const today = () => Math.floor(Date.now() / 864e5);
function useOf(uid) { let u = upUse.get(uid); if (!u || u.day !== today()) { u = { day: today(), bytes: 0, moves: 0 }; upUse.set(uid, u); } return u; }
function takeToken(req, kind) {
  const t = String(req.headers["x-upload-token"] || ""), v = upTokens.get(t);
  if (!v || v.kind !== kind || v.exp < Date.now()) return null;
  upTokens.delete(t); return v;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of upTokens) if (v.exp < now) upTokens.delete(k); for (const [k, v] of upUse) if (v.day !== today()) upUse.delete(k); }, 10 * 60 * 1000);
function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", (c) => { size += c.length; if (size > limit) { const e = new Error("big"); e.code = 413; reject(e); req.pause(); } else chunks.push(c); });
    let done = false;
    req.on("end", () => { done = true; resolve(Buffer.concat(chunks)); }); req.on("error", reject);
    req.on("close", () => { if (!done) { const e = new Error("aborted"); e.code = 400; reject(e); } }); // a dropped upload releases its reservation
  });
}

// ---------- Raazdar Plus & Work: anonymous vouchers and signed passes ----------
// Paying never links money to a chat ID. You buy a VOUCHER CODE (on the website, by UPI/card), then type it
// into the app. The code is HMAC-signed, so the server stores no list of sold codes, only the serial
// numbers already used. Redeeming returns a PASS signed by this server ({id, tier, expiry}) that the app
// keeps in its own encrypted vault and shows the server on every connect. The server keeps no table of who
// pays: after a reboot it simply re-checks the passes phones present.
// Work (B2B): the organisation admin's pass also carries the organisation's public key and its seat count.
// The admin's app signs SEAT CERTIFICATES for colleagues; the server checks that chain and the seat number.
// Revoked seats are stored only as random certificate numbers, never as IDs.
const STATE_DIR = process.env.STATE_DIRECTORY ? process.env.STATE_DIRECTORY.split(":")[0] : (process.env.LIC_DIR || path.join(__dirname, ".state"));
const STATE_FILE = path.join(STATE_DIR, "plans.json"), ADMIN_FILE = path.join(STATE_DIR, "admin.key");
const LIMITS = {
  free: { blob: +process.env.FREE_BLOB || 25 * 1024 * 1024, daily: +process.env.FREE_DAILY || 200 * 1024 * 1024, moves: 6 }, // what everyone had before Plus: never reduced
  plus: { blob: +process.env.PLUS_BLOB || 64 * 1024 * 1024, daily: +process.env.PLUS_DAILY || 1024 * 1024 * 1024, moves: 20 },
};
const TIERS = { 1: "plus", 2: "work" }, TIER_N = { plus: 1, work: 2 };
let plans = null, licKey = null;
function savePlans() {
  const out = { v: 1, mac: plans.mac, jwk: plans.jwk, vk: plans.vk, counter: plans.counter, spent: [...(plans.spentSet || plans.spent || [])], revoked: [...(plans.revokedSet || plans.revoked || [])], banned: plans.banned || [], issued: plans.issued, redeemed: plans.redeemed, notice: plans.notice || "",
    // fix: online orders (7 days) and paid counts were kept in memory only and lost on every restart
    orders: plans.orders || {}, doneRefs: plans.doneRefs || {}, paid: plans.paid || {}, ledger: plans.ledger || [], daily: plans.daily || {}, invoiceSeq: plans.invoiceSeq || {}, reports: plans.reports || {}, legal: plans.legal || [], legalSeq: plans.legalSeq || {}, priv: plans.priv || null, invites: plans.invites || {}, legacy: plans.legacy || {}, legacyOut: plans.legacyOut || {}, setups: plans.setups || {}, mk: plans.mk || {}, passOf: plans.passOf || {}, revokedPass: plans.revokedPass || [], revokedOrg: plans.revokedOrg || [] };
  try { fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 }); fs.writeFileSync(STATE_FILE + ".tmp", JSON.stringify(out), { mode: 0o600 }); fs.renameSync(STATE_FILE + ".tmp", STATE_FILE); } catch {}
}
async function loadPlans() {
  try { plans = JSON.parse(fs.readFileSync(STATE_FILE, "utf8")); } catch {}
  if (!plans || !plans.mac || !plans.jwk) {
    const kp = await subtle.generateKey(CURVE, true, ["sign", "verify"]);
    plans = { v: 1, mac: crypto.randomBytes(32).toString("base64"), jwk: await subtle.exportKey("jwk", kp.privateKey), counter: 0, spent: [], revoked: [], issued: {}, redeemed: {}, notice: "" };
    savePlans();
  }
  // A family's server can be installed already private: PRIVATE_NAME="Kapoor Family" (only applied once, on first start)
  if (process.env.PRIVATE_NAME && !plans.priv) { plans.priv = { on: true, name: String(process.env.PRIVATE_NAME).replace(/[\r\n<>]/g, "").slice(0, 60) }; savePlans(); }
  if (!plans.vk) { plans.vk = {}; for (const pl of Object.values(VOPRF.PLANS)) plans.vk[pl] = VOPRF.keygen((k) => crypto.randomBytes(k)); savePlans(); }
  plans.spentSet = new Set(plans.spent); plans.revokedSet = new Set(plans.revoked);
  licKey = await subtle.importKey("jwk", plans.jwk, CURVE, false, ["sign"]);
  const pubJwk = { kty: "EC", crv: plans.jwk.crv, x: plans.jwk.x, y: plans.jwk.y };
  plans.pub = await subtle.importKey("jwk", pubJwk, CURVE, false, ["verify"]);
  try { if (!fs.existsSync(ADMIN_FILE)) fs.writeFileSync(ADMIN_FILE, crypto.randomBytes(24).toString("base64url") + "\n", { mode: 0o600 }); } catch {}
}
const plansReady = loadPlans().then((r) => { try { privMark(); } catch {} return r; });
// ---- owner panel: sessions, two-step login (authenticator app), 24-hour history ----
// The admin key (or key + 6-digit code) is exchanged for a short-lived session token kept in RAM only.
const adminSessions = new Map(); // token -> { exp }
const ADMIN_IDLE = 30 * 60e3, TOTP_FILE = path.join(STATE_DIR, "admin.totp");
// ---- owner-panel passkeys (Face ID / fingerprint). Once one exists, the admin key alone no longer opens the panel. ----
const WA = require("./lib/webauthn.js");
const PASSKEY_FILE = path.join(STATE_DIR, "admin.passkeys.json"), ADMIN_PRIVATE_FLAG = path.join(STATE_DIR, "admin.private");
function passkeys() { try { const a = JSON.parse(fs.readFileSync(PASSKEY_FILE, "utf8")); return Array.isArray(a) ? a : []; } catch { return []; } }
function savePasskeys(a) { fs.writeFileSync(PASSKEY_FILE + ".tmp", JSON.stringify(a), { mode: 0o600 }); fs.renameSync(PASSKEY_FILE + ".tmp", PASSKEY_FILE); }
const adminPrivate = () => { try { return fs.existsSync(ADMIN_PRIVATE_FLAG); } catch { return false; } };
const paChallenges = new Map(); // one-time passkey challenges (RAM only, 2 minutes)
function paChallenge(kind, rp, tok = "") {
  const now = Date.now(); for (const [k, v] of paChallenges) if (v.exp < now) paChallenges.delete(k);
  if (paChallenges.size > 200) paChallenges.clear();
  const c = crypto.randomBytes(32).toString("base64url"); paChallenges.set(c, { kind, rp: rp.rpId, tok, exp: now + 120e3 }); return c;
}
function paTake(c, kind, rp, tok = "") { const v = paChallenges.get(String(c || "")); paChallenges.delete(String(c || "")); return !!v && v.kind === kind && v.rp === rp.rpId && v.tok === tok && v.exp > Date.now(); }
function adminRp(req) { // the address the owner's browser is on; a passkey belongs to one address
  const h = String(req.headers.host || "").toLowerCase(), host = h.replace(/:\d+$/, "");
  if (!/^[a-z0-9.-]{1,200}$/.test(host) || /^\d+(\.\d+){3}$/.test(host)) return null;
  const local = host === "localhost" && !req.headers["x-forwarded-proto"];
  return { rpId: host, origin: (local ? "http://" : "https://") + h };
}
const STEPUP_OPS = new Set(["ban", "unban", "rotatekey", "totp_disable", "totp_enable", "backup", "seclogs", "vouchers", "revoke", "refund", "cancel", "setup_make", "setup_cancel", "private", "invite_make", "invite_revoke", "remove", "notice", "rule", "legal", "alerts", "pk_begin_add", "pk_add", "pk_remove"]);
const STEPUP_MS = +process.env.STEPUP_MS || 10 * 60e3; // a Face ID check covers risky actions for 10 minutes
// wrong tries are counted per address, so an attacker locks out only themselves (the owner keeps working)
const adminLocks = new Map();
function lockOf(req) {
  const k = req.socket.rzAdmin ? "private" : (clientIp(req) || "hidden"); let l = adminLocks.get(k);
  if (!l) { if (adminLocks.size > 5000) adminLocks.clear(); l = { t: 0, n: 0, until: 0 }; adminLocks.set(k, l); } return l;
}
const panicTokens = new Map(); // one-tap "That wasn't me" links sent with each sign-in alert (RAM only, 24 hours)
const TB32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const b32enc = (buf) => { let bits = 0, val = 0, out = ""; for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += TB32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += TB32[(val << (5 - bits)) & 31]; return out; };
const b32dec = (str) => { let bits = 0, val = 0; const out = []; for (const c of String(str).replace(/=+$/, "").toUpperCase()) { const i = TB32.indexOf(c); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
function totpAt(secret, step) { const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(step)); const h = crypto.createHmac("sha1", b32dec(secret)).update(msg).digest(); const o = h[19] & 15; return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0"); }
let totpUsed = new Set(); // codes already used (no replay within their window)
function totpOk(secret, code) {
  code = String(code || "").replace(/\s/g, ""); if (!/^\d{6}$/.test(code)) return false;
  const step = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) { const want = totpAt(secret, step + d); if (crypto.timingSafeEqual(Buffer.from(want), Buffer.from(code)) && !totpUsed.has(step + d + ":" + code)) { totpUsed.add(step + d + ":" + code); if (totpUsed.size > 50) totpUsed = new Set([...totpUsed].slice(-20)); return true; } }
  return false;
}
const totpSecret = () => { try { return fs.readFileSync(TOTP_FILE, "utf8").trim() || null; } catch { return null; } };
const adminHistory = []; // every 5 minutes for 24 h: counts only, nothing about any user
const sampleHistory = () => {
  try {
    if (memTight()) alert("Raazdar: memory is low", "The server is refusing new sign-ups and big files until memory frees up. Consider a bigger server.", { prio: 4, tag: "warning", key: "mem", every: 6 * 3600e3 });
    const dk = diskInfo(); if (dk && dk.freeGB < 2) alert("Raazdar: disk almost full", dk.freeGB + " GB free. Clear old files or add disk space.", { prio: 4, tag: "warning", key: "disk", every: 12 * 3600e3 });
    const ist = new Date(Date.now() + 5.5 * 3600e3);
    if (plans && ist.getUTCHours() === 9 && ist.getUTCMinutes() < 5) { // daily summary at 9 AM India time
      const y = istDay(Date.now() - 864e5), d = (plans.daily || {})[y] || {}, rev = (plans.ledger || []).filter((e) => istDay(e.t) === y).reduce((a, e) => a + e.amt, 0);
      const open = Object.values(plans.reports || {}).filter((x) => !["resolved", "closed"].includes(x.status)), od = open.filter((x) => Date.now() - x.t > 13 * 864e5).length;
      alert("Raazdar yesterday", `${d.ids || 0} new IDs · peak ${d.peak || 0} online · ${d.calls || 0} calls · revenue ₹${rev.toLocaleString("en-IN")}\n${open.length} open report${open.length === 1 ? "" : "s"}${od ? ` · ${od} due within 2 days or overdue` : ""}`, { prio: od ? 4 : 2, tag: "bar_chart", key: "daily", every: 20 * 3600e3 });
    }
  } catch {}
  if (plans) { const d = dayRec(); if (online.size > d.peak) { d.peak = online.size; dailyDirty = true; } if (dailyDirty) { dailyDirty = false; savePlans(); } }
  adminHistory.push({ t: Date.now(), users: Object.keys(db.users).length, online: online.size, queueMB: +(queueBytes / 1048576).toFixed(2), ramMB: Math.round(process.memoryUsage().rss / 1048576), load: +os.loadavg()[0].toFixed(2) });
  if (adminHistory.length > 288) adminHistory.shift();
  for (const [k, v] of adminSessions) if (v.exp < Date.now()) adminSessions.delete(k);
};
setInterval(sampleHistory, 5 * 60e3).unref(); setTimeout(sampleHistory, 15e3).unref();
function diskInfo() { try { const st = fs.statfsSync(STATE_DIR); return { freeGB: +(st.bavail * st.bsize / 1073741824).toFixed(1), totalGB: +(st.blocks * st.bsize / 1073741824).toFixed(1) }; } catch { return null; } }
const VERSION = (() => { try { return (fs.readFileSync(path.join(PUBLIC_DIR, "app.js"), "utf8").match(/APP_VER = "Raazdar ([0-9.]+)/) || ["", ""])[1].replace(/^(?=.)/, "Raazdar v"); } catch { return ""; } })();
// Crockford base32 (no I, L, O, U): easy to read aloud and type
const CB32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function cb32(buf) { let bits = 0, val = 0, out = ""; for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += CB32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += CB32[(val << (5 - bits)) & 31]; return out; }
function uncb32(s) {
  s = String(s || "").toUpperCase().replace(/[^0-9A-Z]/g, ""); if ((s.length === 27 && s.startsWith("RZD")) || (s.length === 45 && s.startsWith("RZP"))) s = s.slice(3);
  s = s.replace(/O/g, "0").replace(/[IL]/g, "1");
  let bits = 0, val = 0; const out = [];
  for (const ch of s) { const i = CB32.indexOf(ch); if (i < 0) return null; val = ((val << 5) | i) & 0xffff; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}
// voucher = version(1) tier(1) months(1) seats(2) serial(4) + 6-byte HMAC  →  15 bytes  →  24 characters
const vmac = (b) => crypto.createHmac("sha256", Buffer.from(plans.mac, "base64")).update(b).digest().subarray(0, 6);
function makeVoucher(tier, months, seats) {
  const b = Buffer.alloc(9); const serial = ++plans.counter;
  b[0] = 1; b[1] = TIER_N[tier]; b[2] = months; b.writeUInt16BE(seats, 3); b.writeUInt32BE(serial, 5);
  const tag = vmac(b); // SIV-style: the payload is also scrambled with a key derived from its tag, so codes look random
  return "RZD-" + cb32(Buffer.concat([xorKs(b, tag), tag])).match(/.{4}/g).join("-");
}
function xorKs(b, tag) { const ks = crypto.createHmac("sha256", Buffer.from(plans.mac, "base64")).update(Buffer.concat([Buffer.from("ks"), tag])).digest(); return Buffer.from(b.map((x, i) => x ^ ks[i])); }
function readVoucher(code) {
  const raw = uncb32(code); if (!raw || raw.length !== 15) return null;
  const tag = raw.subarray(9), b = xorKs(raw.subarray(0, 9), tag);
  if (!crypto.timingSafeEqual(vmac(b), tag)) return null;
  const tier = TIERS[b[1]], months = b[2], seats = b.readUInt16BE(3), serial = b.readUInt32BE(5);
  if (b[0] !== 1 || !tier || months < 1 || months > 36 || (tier === "work" && (seats < 1 || seats > 5000))) return null;
  return { tier, months, seats, serial };
}
// Any code: a blind Plus code (bought on the website; unlinkable to the payment) or an owner-made code.
// spent = what's remembered once used: a hash-free serial, or the blind token's random part (never an ID).
function readCode(code) {
  const raw = uncb32(code);
  if (raw && raw.length === 26) {
    const t = VOPRF.parse(new Uint8Array(raw)); if (!t || !plans.vk[t.plan] || !VOPRF.check(plans.vk[t.plan].k, t.plan, t.t, t.y)) return null;
    return { tier: "plus", months: t.plan === "plus-12" ? 12 : 1, seats: 0, spent: "b:" + VOPRF.hex(t.t), blind: true };
  }
  const v = readVoucher(code); return v && { ...v, spent: v.tier + ":" + v.serial };
}
// Security log (CERT-In directions, 2022): admin activity only, kept 180 days, never anything about users.
// The daily system job (deploy/security-logs.sh) adds server logins and blocked network attacks beside it.
const SECLOG_DIR = path.join(STATE_DIR, "security"), SECLOG_DAYS = 180;
// ---------- direct downloads: /dl/windows, /dl/mac, … → the newest matching file on GitHub releases ----------
// The website links here so a click downloads the file straight away instead of opening the GitHub page.
// The release list is fetched from GitHub's public API (no user data is sent) and cached for 15 minutes.
const GH_REPO = process.env.GH_REPO || "raazdarapp/raazdar";
const DL_KINDS = {
  windows: (n) => /\.exe$/i.test(n) && !/portable/i.test(n), portable: (n) => /portable.*\.exe$/i.test(n),
  mac: (n) => /\.dmg$/i.test(n), linux: (n) => /\.AppImage$/.test(n), deb: (n) => /\.deb$/i.test(n),
};
let dlCache = { at: 0, rels: null };
async function dlReleases() {
  if (dlCache.rels && Date.now() - dlCache.at < 15 * 60e3) return dlCache.rels;
  const r = await fetch(`https://api.github.com/repos/${GH_REPO}/releases?per_page=40`, { headers: { Accept: "application/vnd.github+json", "User-Agent": "raazdar-server" }, signal: AbortSignal.timeout(6000) });
  if (!r.ok) throw new Error("github " + r.status);
  const rels = (await r.json()).filter((x) => !x.draft && !x.prerelease).map((x) => ({ tag: String(x.tag_name || ""), at: Date.parse(x.published_at || x.created_at) || 0, assets: (x.assets || []).map((a) => ({ name: String(a.name || ""), url: String(a.browser_download_url || "") })) }));
  dlCache = { at: Date.now(), rels }; return rels;
}
async function dlRedirect(res, kind) {
  const go = (to) => { res.writeHead(302, { Location: to, "Cache-Control": "no-store" }); res.end(); };
  if (kind === "android") return go(`https://github.com/${GH_REPO}/releases/latest/download/Raazdar.apk`);
  const want = Object.hasOwn(DL_KINDS, kind) ? DL_KINDS[kind] : null; if (!want) { res.writeHead(404); return res.end(); }
  try {
    const rels = (await dlReleases()).filter((x) => x.tag.startsWith("desktop-")).sort((a, b) => b.at - a.at);
    for (const rl of rels) { const a = rl.assets.find((x) => want(x.name)); if (a && a.url.startsWith(`https://github.com/${GH_REPO}/releases/download/`)) return go(a.url); }
  } catch {}
  go(`https://github.com/${GH_REPO}/releases?q=desktop`); // GitHub unreachable: show the release page instead
}
function secLog(line) {
  try {
    fs.mkdirSync(SECLOG_DIR, { recursive: true, mode: 0o700 });
    const f = path.join(SECLOG_DIR, "admin.log"), cut = Date.now() - SECLOG_DAYS * 864e5;
    let old = ""; try { old = fs.readFileSync(f, "utf8"); } catch {}
    const keep = old.split("\n").filter((l) => l && Date.parse(l.slice(0, 24)) >= cut);
    keep.push(new Date().toISOString() + " " + String(line).replace(/[\r\n]/g, " ").slice(0, 300));
    fs.writeFileSync(f, keep.join("\n") + "\n", { mode: 0o600 });
  } catch {}
}
function secLogsText() {
  let out = "Raazdar security logs (last " + SECLOG_DAYS + " days). Generated " + new Date().toISOString() + "\nContains: owner-panel activity, server logins, blocked network attacks. Never user activity, messages or users' IP addresses.\n";
  try { for (const n of fs.readdirSync(SECLOG_DIR).sort()) out += "\n===== " + n + " =====\n" + fs.readFileSync(path.join(SECLOG_DIR, n), "utf8"); } catch {}
  return out;
}
// ---- Mail Desk (deploy/maildesk.py): emails to the privacy address become report tickets ----
// The agent (root) reads the mailbox and drops each email in maildesk/in; we make or update the ticket and answer in
// maildesk/done. Replies the owner approves go to maildesk/out; the agent sends them and reports back in maildesk/sent.
const MAILDESK = path.join(STATE_DIR, "maildesk");
const TICKET_RE = /\[?(RZ-[0-9A-F]{6})\]?/;
function mdRead(dir) { try { return fs.readdirSync(path.join(MAILDESK, dir)).filter((f) => /^[\w.-]+\.json$/.test(f)); } catch { return []; } }
function mdTake(dir, f) { const p = path.join(MAILDESK, dir, f); try { const v = JSON.parse(fs.readFileSync(p, "utf8")); fs.unlinkSync(p); return v; } catch { try { fs.unlinkSync(p); } catch {} return null; } }
function mdWrite(dir, f, v) { const d = path.join(MAILDESK, dir); fs.mkdirSync(d, { recursive: true, mode: 0o700 }); fs.writeFileSync(path.join(d, f + ".tmp"), JSON.stringify(v), { mode: 0o600 }); fs.renameSync(path.join(d, f + ".tmp"), path.join(d, f)); }
const clip = (v, n) => String(v || "").replace(/\r/g, "").slice(0, n);
async function mailDeskTick() {
  if (!plans || !fs.existsSync(MAILDESK)) return;
  plans.reports = plans.reports || {}; let changed = false;
  for (const f of mdRead("in")) {
    const m = mdTake("in", f); if (!m || typeof m.from !== "string") continue;
    const subject = clip(m.subject, 200), text = clip(m.text, 12000).trim() || "(no text)", from = clip(m.from, 120), msgId = clip(m.msgId, 300);
    const draft = clip(m.draft, 6000), cat = typeof m.cat === "string" && Object.hasOwn(REPORT_CATS, m.cat) ? m.cat : "other";
    // a reply to an earlier email joins its ticket: by the [RZ-XXXXXX] tag in the subject, or by the thread's message IDs
    let ticket = (subject.match(TICKET_RE) || [])[1];
    // only the original sender can add to a ticket (RZ-D363AE): the exact From address, and only when the mail provider
    // confirmed it (SPF/DKIM/DMARC pass). Reply-To is chosen by the sender, so it never decides this.
    const sender = clip(m.sender || "", 120).toLowerCase(), addr = (x) => String(x || "").toLowerCase().trim();
    const owner = (r) => !!m.verified && !!sender && [r.mail && (r.mail.sender || r.mail.from), r.contact].some((x) => addr(x) === sender);
    if (!(ticket && Object.hasOwn(plans.reports, ticket) && owner(plans.reports[ticket]))) {
      ticket = null; const refs = Array.isArray(m.refs) ? m.refs.map(String) : [];
      for (const [k, r] of Object.entries(plans.reports)) if (r.mail && owner(r) && (r.mail.ids || []).some((id) => refs.includes(id))) { ticket = k; break; } // the thread's IDs alone aren't proof (RZ-B0FC28 #3)
    }
    let isNew = false;
    if (ticket) {
      const r = plans.reports[ticket]; r.thread = r.thread || []; r.thread.push({ t: Date.now(), dir: "in", subject, text });
      if (!r.mail) r.mail = { from, sender, name: clip(m.name, 80), subject, ids: [] };   // a website ticket the reporter now answers by email
      r.mail.ids = [...(r.mail.ids || []), msgId].filter(Boolean).slice(-30); r.mail.last = msgId || r.mail.last;
      if (draft) r.draft = draft; if (["resolved", "closed"].includes(r.status)) { r.status = "ack"; delete r.doneAt; }
      alert("Email reply on " + ticket, `${from} wrote again. Open the owner panel → Reports.`, { tag: "inbox_tray", key: "mail" + ticket, every: 600e3 });
    } else {
      do { ticket = "RZ-" + crypto.randomBytes(4).toString("hex").toUpperCase().slice(0, 6); } while (plans.reports[ticket]);
      plans.reports[ticket] = { t: Math.min(Date.now(), +m.date || Date.now()), cat, about: "", text: (subject ? "Subject: " + subject + "\n\n" : "") + text, contact: from, src: "email", status: "new", notes: [], reply: "",
        tok: createHash("sha256").update(crypto.randomBytes(12)).digest("hex"), mail: { from, sender, name: clip(m.name, 80), subject, ids: [msgId].filter(Boolean), last: msgId }, thread: [{ t: Date.now(), dir: "in", subject, text }], draft };
      isNew = true;
      alert(cat === "child" ? "URGENT: child safety email" : "New email: " + REPORT_CATS[cat], `Ticket ${ticket} from ${from}. ${draft ? "A draft reply is ready. " : ""}Open the owner panel → Reports.`, { prio: cat === "child" ? 5 : cat === "security" ? 4 : 3, tag: cat === "child" ? "rotating_light" : "inbox_tray" });
    }
    mdWrite("done", f, { ticket, isNew }); changed = true;
  }
  for (const f of mdRead("sent")) {
    const s2 = mdTake("sent", f); const r = s2 && plans.reports[s2.ticket]; if (!r) continue;
    r.thread = r.thread || [];
    if (s2.kind === "ack") r.thread.push({ t: Date.now(), dir: "out", auto: true, text: clip(s2.text, 3000), ok: !!s2.ok });
    else { const it = r.thread.find((x) => x.id === s2.id); if (it) { it.pending = false; it.ok = !!s2.ok; it.err = s2.ok ? undefined : clip(s2.err, 200); } if (!s2.ok) alert("Email not sent", `The reply on ${s2.ticket} couldn't be sent: ${clip(s2.err, 120)}. It's still in the owner panel.`, { prio: 4, tag: "warning" }); }
    if (s2.ok && s2.msgId) r.mail.ids = [...(r.mail.ids || []), clip(s2.msgId, 300)].slice(-30);
    changed = true;
  }
  if (changed) { reportsPrune(); savePlans(); }
}
setInterval(() => { mailDeskTick().catch(() => {}); }, 5e3).unref();

// ---- Attack signals for Raazdar Sentry (deploy/sentry.py) ----
// Only requests that ARE attacks are written down, with the sender's address, so Sentry can block that address.
// Ordinary visitors and users are never recorded. Owner sign-ins record the owner's address so Sentry never blocks the owner.
const PROBE_PATH = /(^|\/)(\.env|\.git|\.svn|\.hg|\.aws|\.ssh|\.htaccess|\.htpasswd|\.DS_Store|wp-(admin|login|content|includes|config)|xmlrpc\.php|phpmyadmin|phpinfo|pma|adminer|cgi-bin|server-status|actuator|vendor\/phpunit|boaform|HNAP1|owa\/|autodiscover|solr|jenkins|manager\/html|console\/|\.vscode|config\.(php|yml|yaml)|id_rsa|shell|setup\.cgi)|\.(php\d?|asp|aspx|jsp|cgi|sql|bak|old|swp|tgz|7z|rar)$|\/etc\/passwd|\.\.(\/|%2f)/i;
const PROBE_QS = /(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|<script|%3cscript|\bor(\s|\+|%20)+1=1|'(\s|\+|%20)*or(\s|\+|%20)*'|sleep\(\d|benchmark\(|\$\{jndi:|%24%7bjndi|\/etc\/passwd|%2e%2e%2f|\.\.%2f|base64_decode|eval\()/i;
const metrics = { req: 0, e4: 0, e5: 0, r429: 0, reg: 0, threats: 0, adminFail: 0 };
const threatTimes = [];
function clientIp(req) { // Our Caddy setup removes visitors' addresses. It adds X-Rz-Sentry-IP only to requests that are attacks
  // by their address (scanner paths, injection) and to owner-panel requests, and removes it from all others.
  if (req.socket.rzOnion || req.socket.rzAdmin) return ""; // the owner's private door (Tailscale) has no public address; onion visitors: Tor hides their address, and their headers prove nothing
  const ra = String(req.socket.remoteAddress || ""), proxied = /^(127\.|::1$|::ffff:127\.)/.test(ra);
  const x = proxied ? String(req.headers["x-rz-sentry-ip"] || String(req.headers["x-forwarded-for"] || "").split(",")[0]).trim() : ra.replace(/^::ffff:/, "");
  return /^[0-9a-f.:]{3,45}$/i.test(x) && !/^(127\.|::1$)/.test(x) ? x : "";
}
function secAppend(file, line) { try { fs.mkdirSync(SECLOG_DIR, { recursive: true, mode: 0o700 }); fs.appendFileSync(path.join(SECLOG_DIR, file), line + "\n", { mode: 0o600 }); } catch {} }
function threat(req, what) {
  metrics.threats++; if (/owner panel/.test(what)) metrics.adminFail++;
  const ip = clientIp(req); if (!ip) return;
  const now = Date.now(); while (threatTimes.length && now - threatTimes[0] > 60e3) threatTimes.shift();
  if (threatTimes.length >= 240) return; threatTimes.push(now); // a flood can't fill the disk
  secAppend("threats.log", `${new Date(now).toISOString()} ${ip} ${String(what).replace(/[^\w .:/-]/g, "").slice(0, 90)}`);
}
function trustIp(req) { const ip = clientIp(req); if (ip) secAppend("trusted.log", `${new Date().toISOString()} ${ip} owner sign-in`); }
setInterval(() => { // counters only (no addresses), read by Sentry every minute to spot floods and outages
  try { fs.mkdirSync(SECLOG_DIR, { recursive: true, mode: 0o700 }); fs.writeFileSync(path.join(SECLOG_DIR, "metrics.json"), JSON.stringify({ t: Date.now(), ...metrics, ws: wss ? wss.clients.size : 0, rss: Math.round(process.memoryUsage().rss / 1048576) }), { mode: 0o600 }); } catch {}
  for (const k of Object.keys(metrics)) metrics[k] = 0;
}, 60e3).unref();
const passText = (p) => `rzpass1|${p.id}|${p.tier}|${p.exp}|${p.seats || 0}|${p.org || ""}`;
const passHash = (p) => createHash("sha256").update(String(p.sig || "")).digest("base64url").slice(0, 22);
const seatText = (c) => `rzseat1|${c.org}|${c.id}|${c.seat}|${c.cid}|${c.exp}`;
// Passes are checked only by this server, so since 7.13 they also carry a keyed hash (HMAC-SHA-384 with a server
// secret). Symmetric keys aren't weakened by quantum computers, so a pass can't be forged even if P-384 falls.
// Passes made before 7.13 are accepted without it until PASS_MAC_FROM, and swapped for one with it when shown.
const PASS_MAC_FROM = Date.parse("2027-06-01");
const passMac = (p) => crypto.createHmac("sha384", Buffer.from(plans.mac, "base64")).update("rzpass-mac|" + passText({ ...p, exp: +p.exp })).digest("base64");
async function signPass(p) { const q = { ...p, sig: b64(await subtle.sign(SIG, licKey, new TextEncoder().encode(passText(p)))) }; q.mac = passMac(q); return q; }
const orgKeyOk = (x) => typeof x === "string" && /^[A-Za-z0-9+/]{130}==$/.test(x) && unb64(x).length === RAW_LEN; // exactly 97 bytes, nothing else
async function passOk(p) {
  if (!p || typeof p !== "object" || !validId(p.id) || !["plus", "work"].includes(p.tier) || !Number.isFinite(+p.exp) || !/^\d{10,15}$/.test(String(p.exp)) || typeof p.sig !== "string") return false;
  if (p.seats !== undefined && !(Number.isInteger(p.seats) && p.seats >= 0 && p.seats <= 10000)) return false;
  if (p.org !== undefined && !orgKeyOk(p.org)) return false;
  if (plans.revokedPass && plans.revokedPass.includes(passHash(p))) return false; // refunded (RZ-1464BB)
  if (typeof p.mac === "string") { const a = Buffer.from(p.mac, "base64"), b = Buffer.from(passMac(p), "base64"); if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false; }
  else if (Date.now() >= PASS_MAC_FROM) return false;
  try { return await subtle.verify(SIG, plans.pub, unb64(p.sig), new TextEncoder().encode(passText({ ...p, exp: +p.exp }))); } catch { return false; }
}
const orgIdOf = (orgPub) => createHash("sha256").update(unb64(orgPub)).digest("hex").slice(0, 20);
const MONTH = 30.44 * 864e5;
const seatsInUse = new Map(); // RAM only: "org:seat" -> {id, cid, t} so one seat can't be shared by many IDs at once
const redeemFails = new Map(); // uid -> {t, n}
const redeeming = new Set(); // codes being redeemed right now: the same code sent twice at once counts once (security fix, Dec 2026)
async function planFor(ws, m) { // a phone shows its pass (and, for Work members, its seat certificate)
  const now = Date.now(), p = m.pass;
  if (!(await passOk(p)) || +p.exp < now) return { tier: "free", error: p ? "expired" : undefined };
  if (!m.cert) return p.id === ws.uid ? { tier: p.tier, exp: +p.exp, seats: p.seats, org: p.org ? orgIdOf(p.org) : undefined, role: p.tier === "work" ? "admin" : undefined } : { tier: "free", error: "not yours" };
  // Work member: pass belongs to the organisation admin; the certificate (signed by the org key) names this ID
  const c = m.cert;
  if (p.tier !== "work" || !p.org || !c || typeof c !== "object" || c.id !== ws.uid || !Number.isInteger(c.seat) || c.seat < 2 || c.seat > (p.seats || 0) ||
      typeof c.cid !== "string" || !/^[A-Za-z0-9_-]{8,32}$/.test(c.cid) || +c.exp > +p.exp || +c.exp < now || c.org !== orgIdOf(p.org)) return { tier: "free", error: "bad seat" };
  if (!(await verify(unb64(p.org), m.csig, new TextEncoder().encode(seatText({ ...c, exp: +c.exp }))))) return { tier: "free", error: "bad seat" };
  if (plans.revokedSet.has(c.org + ":" + c.cid)) return { tier: "free", error: "removed" };
  if ((plans.revokedOrg || []).includes(c.org)) return { tier: "free", error: "rekeyed" }; // an old firm key (only seats signed with the new one count)
  const key = c.org + ":" + c.seat, cur = seatsInUse.get(key);
  if (cur && cur.id !== ws.uid && now - cur.t < 864e5 && !plans.revokedSet.has(c.org + ":" + cur.cid)) return { tier: "free", error: "seat in use" };
  seatsInUse.set(key, { id: ws.uid, cid: c.cid, t: now });
  return { tier: "plus", work: true, exp: +c.exp, org: c.org, role: "member", seat: c.seat };
}
setInterval(() => { const now = Date.now(); for (const [k, v] of seatsInUse) if (now - v.t > 864e5) seatsInUse.delete(k); redeemFails.clear(); }, 3600e3);
const limitsOf = (tier) => (tier === "plus" || tier === "work" ? LIMITS.plus : LIMITS.free);
// stats for the owner's admin panel: counts only
const bump = (o, k) => { o[k] = (o[k] || 0) + 1; };
// ---- money ledger and daily totals: amounts and counts only, never an ID, name or payment detail ----
const istDay = (t = Date.now()) => new Date(t + 5.5 * 3600e3).toISOString().slice(0, 10);
function ledger(e) { plans.ledger = plans.ledger || []; plans.ledger.push({ t: Date.now(), ...e }); if (plans.ledger.length > 20000) plans.ledger.splice(0, plans.ledger.length - 20000); }
function dayRec() {
  const d = (plans.daily = plans.daily || {}), k = istDay();
  if (!d[k]) { d[k] = { ids: 0, peak: 0, env: 0, calls: 0 }; for (const old of Object.keys(d).sort().slice(0, -120)) delete d[old]; }
  return d[k];
}
let dailyDirty = false;

// ---- owner alerts to the owner's phone (ntfy app): server events only, never user content ----
const ALERT_FILE = path.join(STATE_DIR, "alerts.json"), alertLast = new Map();
const alertCfg = () => { try { const j = JSON.parse(fs.readFileSync(ALERT_FILE, "utf8")); return j && /^[A-Za-z0-9_-]{20,64}$/.test(j.topic) ? j : null; } catch { return null; } };
const NTFY = process.env.NTFY_BASE || "https://ntfy.sh"; // tests point this at a stand-in
function alert(title, msg, { prio = 3, tag = "bell", key = "", every = 0, action = "" } = {}) {
  const c = alertCfg(); if (!c) return false;
  if (key && every) { const l = alertLast.get(key) || 0; if (Date.now() - l < every) return false; alertLast.set(key, Date.now()); }
  if (c.mute && c.mute[tag]) return false;
  for (const topic of [c.topic, c.backup].filter((t) => /^[A-Za-z0-9_-]{20,64}$/.test(t || ""))) try { // the owner's phone, plus a backup person if set
    const body = String(msg).slice(0, 1000), u = new URL(NTFY), mod = u.protocol === "http:" ? http : https;
    const req = mod.request({ host: u.hostname, port: u.port || undefined, path: "/" + topic, method: "POST", timeout: 10000,
      headers: { Title: String(title).replace(/[^\x20-\x7e]/g, "").slice(0, 120), Priority: String(prio), Tags: tag, ...(action ? { Actions: action } : {}), "Content-Length": Buffer.byteLength(body) } });
    req.on("error", () => {}); req.on("timeout", () => req.destroy()); req.end(body);
  } catch {}
  return true;
}

// ---- reports & grievances inbox (IT Rules 2021: acknowledge in 24 h, resolve in 15 days) ----
const REPORT_CATS = { abuse: "Abuse or harassment", child: "Child safety", scam: "Scam or fraud", privacy: "Privacy or data request (DPDP)", security: "Security vulnerability", payment: "Payment or refund", bug: "Something isn't working", other: "Something else" };
// ---- Private server (invite-only), for families and firms running their own Raazdar ----
// When on, a NEW ID can only sign up with a one-time invite code made in the owner panel. The server keeps only
// a hash of each code, the owner's own label ("Ravi, CFO") and whether it was used: never which ID used it.
const isPrivate = () => !!(plans && plans.priv && plans.priv.on);
const PRIV_MARK = path.join(STATE_DIR, "private.on"); // read by deploy scripts (e.g. no search-engine pings)
function privMark() { try { if (isPrivate()) fs.writeFileSync(PRIV_MARK, "1"); else fs.rmSync(PRIV_MARK, { force: true }); } catch {} }
const invHash = (code) => createHash("sha256").update("rz-invite:" + String(code || "").trim().toUpperCase()).digest("hex");
function inviteFor(code) { const h = invHash(code), v = plans && plans.invites && Object.hasOwn(plans.invites, h) ? plans.invites[h] : null; return v && !v.used && !v.revoked && !invPending.has(h) && v.exp > Date.now() ? [h, v] : null; }
const inviteTries = new Map(); setInterval(() => inviteTries.clear(), 3600e3).unref(); // WRONG codes per hour (RAM only, never logged)
const invPending = new Set(); // invites being used right now: the same code sent by several sign-ups at once lets only one in (security fix, Dec 2026)
// Membership survives reboots and a move to a standby server: the server keeps scrambled fingerprints of member
// and staff IDs (on disk, in plans.json) so their apps can register again by themselves. Never names, never invites.
const memHash = (id) => createHash("sha256").update("rz-member:" + (plans && plans.mac || "") + ":" + id).digest("base64url").slice(0, 22);
function memberAdd(id, staff) { plans.priv = plans.priv || { on: false, name: "" }; const h = memHash(id); plans.priv.members = [...new Set([...(plans.priv.members || []), h])]; if (staff) plans.priv.staff = [...new Set([...(plans.priv.staff || []), h])]; }
// RZ-3556B6: an admin who is removed or banned loses the role, and the invite codes they made stop working
function adminGone(id) { if (!plans.priv) return; plans.priv.admins = (plans.priv.admins || []).filter((x) => x !== id); const h = memHash(id); for (const v of Object.values(plans.invites || {})) if (v.byH === h && !v.used) v.revoked = true; }
function memberDrop(id) { if (!plans.priv) return; const h = memHash(id); plans.priv.members = (plans.priv.members || []).filter((x) => x !== h); plans.priv.staff = (plans.priv.staff || []).filter((x) => x !== h); }
// signed requests seen recently (no replays). Each is kept until it is too old to be accepted anyway (ts must be within
// 120 s), so there is no moment when a captured request can be sent again (bug bounty RZ-B4EEE3: the set used to be
// emptied every 5 minutes, and a request replayed just after that ran twice).
const famSeen = new Map(); setInterval(() => { const cut = Date.now() - 300e3; for (const [k, t] of famSeen) if (t < cut) famSeen.delete(k); }, 30e3).unref();
const isMember = (id) => !!(plans.priv && (plans.priv.members || []).includes(memHash(id)));
const wasStaff = (id) => !!(plans.priv && (plans.priv.staff || []).includes(memHash(id)));
// ---- Legacy letters: sealed letters released to named heirs if the writer stops opening Raazdar ----
// Each letter is encrypted on the writer's phone to one heir's identity key: this server can't read it and
// doesn't know who wrote it. It keeps only: the sealed letters, the heirs' IDs, the check-in period, the last
// check-in time and a hash of the writer's secret token. Kept on disk (plans.json) so a reboot can't lose them.
const LEG_MAX_VAULTS = 5000, LEG_TOTAL = +process.env.LEGACY_TOTAL_BYTES || 150 * 1024 * 1024, LEG_BLOB = 96 * 1024, LEG_DAY = +process.env.LEGACY_DAY_MS || 864e5; // LEGACY_DAY_MS only shortens "a day" for tests
const legRate = new Map(); setInterval(() => legRate.clear(), 3600e3).unref(); // new or changed vaults per hour (RAM only, never logged)
const legBytes = () => { let n = 0; for (const v of Object.values((plans && plans.legacy) || {})) for (const it of v.items || []) n += it.blob.length; for (const l of Object.values((plans && plans.legacyOut) || {})) for (const x of l) n += x.blob.length; return n; }; // released letters still waiting count too
const legTok = (t) => createHash("sha256").update("rz-legacy:" + String(t || "")).digest("hex");
function legacyTick() {
  if (!plans || !plans.legacy) return; const now = Date.now(); let changed = false;
  for (const [vid, v] of Object.entries(plans.legacy)) {
    if (now - v.last < v.every * LEG_DAY) continue;
    plans.legacyOut = plans.legacyOut || {};
    for (const it of v.items) (plans.legacyOut[it.to] = plans.legacyOut[it.to] || []).push({ lid: crypto.randomBytes(9).toString("hex"), blob: it.blob, t: now });
    delete plans.legacy[vid]; changed = true;
    for (const it of v.items) for (const ws of online.get(it.to) || []) legacyPush(ws, it.to);
  }
  for (const [to, list] of Object.entries(plans.legacyOut || {})) { const keep = list.filter((x) => now - x.t < 400 * 864e5); if (keep.length !== list.length) { changed = true; if (keep.length) plans.legacyOut[to] = keep; else delete plans.legacyOut[to]; } }
  if (changed) savePlans();
}
setInterval(legacyTick, Math.min(3600e3, LEG_DAY / 10)).unref();
function legacyPush(ws, id) { const l = plans && plans.legacyOut && plans.legacyOut[id]; if (l && l.length) try { ws.send(JSON.stringify({ t: "legacy", items: l.map((x) => ({ lid: x.lid, blob: x.blob })) })); } catch {} }
const reportRate = new Map(); // RAM only, cleared hourly: limits spam, never logged
setInterval(() => reportRate.clear(), 3600e3).unref();
function reportsPrune() { const r = plans.reports || {}, cut = Date.now() - 180 * 864e5; for (const [k, v] of Object.entries(r)) if (["resolved", "closed"].includes(v.status) && (v.doneAt || v.t) < cut) delete r[k]; }


// ---------- automatic payments (Razorpay Payment Links) ----------
// Switched on only when RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET are set. The buyer pays on Razorpay's own
// page (no payment scripts on our site), comes back to /paid, and gets a voucher code on screen. We keep
// "payment reference -> code" for 7 days only, so a refresh shows the same code; it is never linked to an ID.
const RZP = { id: process.env.RAZORPAY_KEY_ID || "", secret: process.env.RAZORPAY_KEY_SECRET || "" };
const PRICE_BASE = { "plus-1": +process.env.PRICE_PLUS_1 || 79, "plus-12": +process.env.PRICE_PLUS_12 || 699, "work-1": +process.env.PRICE_WORK_1 || 249, "work-12": +process.env.PRICE_WORK_12 || 2399 };
// Founding offer for firms (Work): a lower price until FOUNDING_UNTIL (default 31 March 2027). Firms that buy
// at the founding price keep it on renewal: the owner issues their renewal at that price from the owner panel.
const FOUNDING_UNTIL = Date.parse((process.env.FOUNDING_UNTIL || "2027-03-31") + "T23:59:59+05:30") || 0;
const FOUNDING = { "work-1": +process.env.PRICE_WORK_F1 || 199, "work-12": +process.env.PRICE_WORK_F12 || 1899 };
const PRICE = Object.create(null); // no inherited names ("constructor", "toString") can pass as a plan
const refreshPrice = () => Object.assign(PRICE, PRICE_BASE, Date.now() <= FOUNDING_UNTIL ? FOUNDING : {});
refreshPrice(); setInterval(refreshPrice, 3600e3).unref();
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const payRefs = new Map(); // ref -> {plan, seats, t}
const buyRate = { t: 0, n: 0 }, BUY_PER_MIN = +process.env.BUY_PER_MIN || 30, PAYREFS_MAX = 20000; // each /buy creates a Razorpay link: cap the flood (security fix, Dec 2026)
function rzp(method, pathName, body) {
  return new Promise((resolve, reject) => {
    const data = body ? JSON.stringify(body) : "";
    // family 4: call Razorpay over IPv4 only, because its IP whitelist takes IPv4 addresses
    const req = https.request({ host: "api.razorpay.com", family: 4, path: "/v1" + pathName, method, timeout: 15000, auth: RZP.id + ":" + RZP.secret,
      headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(data) } }, (res) => {
      let out = ""; res.on("data", (c) => { out += c; if (out.length > 1e6) req.destroy(); });
      res.on("end", () => { try { const j = JSON.parse(out); res.statusCode < 300 ? resolve(j) : reject(new Error((j.error && j.error.description) || "payment error")); } catch (e) { reject(e); } });
    });
    req.on("error", reject); req.on("timeout", () => req.destroy(new Error("timeout"))); req.end(data);
  });
}
function payPage(res, title, bodyHtml, code = 200) {
  res.writeHead(code, { "Content-Type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><link rel="icon" href="/icon.svg"><title>${title} | Raazdar</title><link rel="stylesheet" href="/admin/style.css"><link rel="stylesheet" href="/pay.css"></head><body><main><header><b>Raazdar</b> <span>${title}</span></header><section class="card">${bodyHtml}</section></main></body></html>`);
}
setInterval(() => { const now = Date.now(); for (const [k, v] of payRefs) if (now - v.t > 86400e3) payRefs.delete(k); if (plans && plans.orders) { for (const [k, v] of Object.entries(plans.orders)) if (now - v.t > 7 * 864e5) { (plans.doneRefs = plans.doneRefs || {})[refKey(k)] = Math.floor(v.t / 864e5); delete plans.orders[k]; } } if (plans && plans.doneRefs) for (const [k, d] of Object.entries(plans.doneRefs)) if (now - d * 864e5 > 1100 * 864e5) delete plans.doneRefs[k]; }, 3600e3);
const refKey = (ref) => createHash("sha256").update("rzref|" + ref).digest("hex").slice(0, 20); // payments whose code was already made (kept ~3 years; no amounts, no IDs)
// ---------- HTTP ----------
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".webmanifest": "application/manifest+json", ".png": "image/png", ".jpg": "image/jpeg", ".webp": "image/webp", ".json": "application/json", ".txt": "text/plain; charset=utf-8", ".xml": "application/xml; charset=utf-8" };
function headers(res, host) {
  const h = /^[a-z0-9.-]+(:\d+)?$/i.test(host || "") ? host : "";
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(self), microphone=(self), geolocation=(), interest-cohort=()");
  res.setHeader("Content-Security-Policy", `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src blob:; connect-src 'self'${h ? ` ws://${h} wss://${h}` : ""}; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`);
  res.setHeader("Cache-Control", "no-store");
  res.removeHeader("X-Powered-By");
}
const SITE_PAGES = { "/private": "private.html", "/": "index.html", "/features": "features.html", "/security": "security.html", "/quantum": "quantum.html", "/download": "download.html", "/faq": "faq.html",
  "/privacy": "privacy.html", "/terms": "terms.html", "/contact": "contact.html", "/signin": "signin.html",
  "/about": "about.html", "/transparency": "transparency.html", "/changelog": "changelog.html", "/press": "press.html",
  "/hi": "hi-index.html", "/hi/faq": "hi-faq.html", "/hi/privacy": "hi-privacy.html", "/plus": "plus.html", "/pricing": "plus.html", "/work": "for-business.html",
  "/whatsapp-alternative": "whatsapp-alternative.html", "/scam-check": "scam-check.html", "/for-business": "for-business.html", "/whitepaper": "whitepaper.html", "/law-enforcement": "law-enforcement.html", "/child-safety": "child-safety.html", "/report": "report.html", "/status": "status.html", "/bug-bounty": "bug-bounty.html", "/audit": "audit.html" };
// Operator details (company, grievance officer…) live in public/site/config.json and fill {{TOKENS}} in the pages.
function siteConfig() { try { return JSON.parse(fs.readFileSync(path.join(PUBLIC_DIR, "site", "config.json"), "utf8")); } catch { return {}; } }
function sendFile(res, file, code = 200) {
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404); return res.end(); }
    const type = MIME[path.extname(file)] || "application/octet-stream";
    if (file.endsWith(".html") && file.includes(path.sep + "site" + path.sep)) {
      const cfg = siteConfig(), esc = (v) => String(v).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
      buf = Buffer.from(buf.toString("utf8").replace(/\{\{([A-Z_]+)\}\}/g, (m, k) => (k in cfg ? esc(cfg[k]) : m)));
    }
    res.writeHead(code, { "Content-Type": type }); res.end(buf);
  });
}
function sendJson(res, code, obj) { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(obj)); }
const BODY_MAX = Math.min(64, Math.max(16, Math.round(RAM_MB * 0.04))) * 1048576; let bodyBytes = 0;
function readBody(req, limit = 8192) {
  return new Promise((resolve, reject) => {
    let size = 0, done = false, chunks = [];
    const fail = (code, msg) => { if (done) return; done = true; chunks = null; const e = new Error(msg); e.code = code; reject(e); };
    // RZ-ABCE40: half-received bodies share one budget too, so many slow uploads can't fill the memory
    let held = 0; const free = () => { bodyBytes -= held; held = 0; };
    req.on("data", (c) => { if (done) return; size += c.length; if (size > limit) { free(); fail(413, "big"); req.pause(); } else if (bodyBytes + c.length > BODY_MAX) { free(); fail(503, "busy"); req.destroy(); } else { chunks.push(c); held += c.length; bodyBytes += c.length; } });
    req.on("end", () => { free(); if (done) return; done = true; let v; try { v = JSON.parse(Buffer.concat(chunks).toString() || "{}"); } catch (e) { e.code = 400; return reject(e); } chunks = null; resolve(v && typeof v === "object" && !Array.isArray(v) ? v : {}); });
    // security fix (Dec 2026): a sender who hangs up halfway used to leave the half-received body (up to 1.2 MB) in memory for good
    req.on("close", () => { free(); fail(400, "closed"); });
    req.on("error", () => { free(); fail(400, "closed"); });
  });
}

const server = http.createServer(async (req, res) => {
  headers(res, req.headers.host);
  metrics.req++; res.on("finish", () => { const c = res.statusCode; if (c >= 500) metrics.e5++; else if (c === 429) metrics.r429++; else if (c >= 400) metrics.e4++; });
  if (!["GET", "HEAD", "POST", "OPTIONS"].includes(req.method)) { threat(req, "unusual method " + String(req.method).slice(0, 10)); res.writeHead(405, { Allow: "GET, POST" }); return res.end(); }
  if (PROBE_QS.test(req.url)) threat(req, "injection probe");
  const url = new URL(req.url, "http://x");
  // The Android app runs its bundled code from its own origin and calls the API cross-origin.
  // The iPhone app does the same from capacitor://localhost.
  const APP_ORIGINS = ["https://appassets.androidplatform.net", "capacitor://localhost"];
  // Signed instant updates: the apps download their own files and the signed manifests (/ota/…) from here.
  const OTA_PATH = (req.method === "GET" || req.method === "OPTIONS") && (/^\/ota\/(android|ios)\.(json|sig|sig2)$/.test(url.pathname) || /^\/ota\/ios\/(index\.html|native-ios\.js)$/.test(url.pathname) || /^\/(index\.html|app\.js|pq\.js|pq2\.js|callshield\.js|qr\.js|style\.css|icon\.svg|icon-(180|192|512)\.png|manifest\.webmanifest|pq\.LICENSE\.txt)$/.test(url.pathname));
  if ((url.pathname.startsWith("/api/") || OTA_PATH) && APP_ORIGINS.includes(req.headers.origin)) {
    res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Upload-Token");
    res.setHeader("Access-Control-Max-Age", "600");
    res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
    if (req.headers["access-control-request-private-network"]) res.setHeader("Access-Control-Allow-Private-Network", "true");
    if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
  }
  try {
    if (req.method === "GET" && url.pathname === "/api/server") { // what the app needs before sign-up
      await plansReady;
      return sendJson(res, 200, { private: isPrivate(), name: isPrivate() ? String(plans.priv.name || "") : "" });
    }
    if (req.method === "POST" && url.pathname === "/api/family") { // the in-app Family console (private servers only)
      await plansReady;
      let b; try { b = await readBody(req, 64 * 1024); } catch { return sendJson(res, 413, { error: "Too large" }); }
      if (!isPrivate()) return sendJson(res, 404, { error: "Not a private server" });
      const id = String(b.id || "").toUpperCase(), ts = +b.ts, op = String(b.op || ""), body = b.body && typeof b.body === "object" ? b.body : {}, u = validId(id) && db.users[id];
      // every request is signed by the member's own identity key: no passwords on phones, and replays are refused
      if (!u || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > 120e3 || typeof b.sig !== "string") return sendJson(res, 401, { error: "Not signed in" });
      if (!(await verify(unb64(u.sign), b.sig, new TextEncoder().encode(`rzfam1|${id}|${ts}|${op}|${JSON.stringify(body)}`)))) return sendJson(res, 401, { error: "Not signed in" });
      { const fk = createHash("sha256").update(`${id}|${ts}|${op}|${JSON.stringify(body)}`).digest("hex"); // an ECDSA signature can be re-encoded, the message can't
        if (famSeen.has(fk)) return sendJson(res, 401, { error: "Not signed in" }); famSeen.set(fk, Date.now()); }
      const P = plans.priv, admin = (P.admins || []).includes(id), now = Date.now();
      if (op === "whoami") return sendJson(res, 200, { admin, name: P.name || "", admins: P.admins || [], notice: plans.notice || "", dir: P.dir || null, rule: P.rule || null, staff: !!u.staff });
      if (!admin) return sendJson(res, 403, { error: "Only family admins can do this" });
      const log = (what) => secLog("family console (" + id.slice(0, 4) + "…): " + what);
      if (op === "status") {
        let g = null; try { g = JSON.parse(fs.readFileSync(path.join(STATE_DIR, "guardian.json"), "utf8")); } catch {}
        const inv = Object.entries(plans.invites || {}).map(([h, v]) => ({ h: h.slice(0, 12), label: v.label, role: v.role || "member", t: v.t, exp: v.exp, status: v.revoked ? "revoked" : v.used ? "used" : v.exp < now ? "expired" : "open" })).sort((a, c) => c.t - a.t).slice(0, 60);
        return sendJson(res, 200, { members: (P.members || []).length, staff: (P.staff || []).length, online: online.size, invites: inv, legacy: Object.keys(plans.legacy || {}).length, removed: (plans.banned || []).length,
          guardian: g ? { t: g.t, ok: g.ok, problems: g.problems || [], late: now - g.t > 15 * 60e3 } : null, version: VERSION });
      }
      if (op === "invite") {
        const days = Math.min(30, Math.max(1, +body.days || 2)), raw = crypto.randomBytes(10).toString("hex").toUpperCase(), code = "RZI-" + raw.match(/.{4}/g).join("-");
        plans.invites = plans.invites || {}; plans.invites[invHash(code)] = { label: String(body.label || "").replace(/[\r\n<>]/g, "").trim().slice(0, 60), t: now, exp: now + days * 864e5, ...(body.role === "staff" ? { role: "staff" } : {}), by: "app", byH: memHash(id) };
        savePlans(); log("invite made (" + (body.role === "staff" ? "staff" : "member") + ")"); return sendJson(res, 200, { code, days });
      }
      if (op === "revoke") { const e = Object.entries(plans.invites || {}).find(([h]) => h.startsWith(String(body.h || "x"))); if (!e) return sendJson(res, 404, { error: "Not found" }); e[1].revoked = true; savePlans(); log("invite cancelled"); return sendJson(res, 200, { ok: true }); }
      if (op === "remove") { // a lost or stolen phone: the ID stops working at once and can't come back
        const tid = String(body.target || "").toUpperCase().trim(); if (!validId(tid) || tid === id) return sendJson(res, 400, { error: "Not a Raazdar ID" });
        if ((P.admins || []).includes(tid)) return sendJson(res, 403, { error: "Remove family admins from the web console" });
        for (const d of Object.keys((db.users[tid] && db.users[tid].devs) || {})) dropQueue(tid + "." + d);
        plans.banned = [...new Set([...(plans.banned || []), tid])]; delete db.users[tid]; dropQueue(tid); save(); memberDrop(tid);
        for (const ws of wss.clients) if (ws.uid === tid) try { ws.close(4003, "removed"); } catch {}
        if (P.dir && Array.isArray(P.dir.entries) && P.dir.entries.some((e) => e.id === tid)) P.dir.stale = true; // the directory still lists them until an admin re-signs it
        savePlans(); log("removed an ID"); alert("A family ID was removed", "A family admin removed an ID from the app (lost or stolen phone).", { tag: "no_entry" }); return sendJson(res, 200, { ok: true });
      }
      if (op === "notice") { plans.notice = String(body.text || "").replace(/[\r\n]+/g, " ").trim().slice(0, 280); savePlans(); log("notice " + (plans.notice ? "set" : "removed")); return sendJson(res, 200, { ok: true }); }
      if (op === "rule") { // family payment rule: payments of this amount or more need this many approvals
        const over = Math.max(0, Math.round(+body.over || 0)), need = Math.max(1, Math.min(5, Math.floor(+body.need || 2)));
        P.rule = over ? { over, need, by: id, t: now } : null; savePlans(); log("payment rule " + (over ? "set" : "removed")); return sendJson(res, 200, { ok: true, rule: P.rule });
      }
      if (op === "dir") { // family directory, signed on the admin's phone; members check the signature themselves
        const d = body.dir; if (!d || !Array.isArray(d.entries) || d.entries.length > 300 || typeof d.sig !== "string" || d.by !== id || !Number.isFinite(+d.ts)) return sendJson(res, 400, { error: "bad request" });
        const entries = d.entries.filter((e) => e && validId(String(e.id || "")) && typeof e.name === "string").map((e) => ({ id: e.id, name: e.name.replace(/[<>\r\n]/g, "").slice(0, 60), role: ["family", "adviser", "staff"].includes(e.role) ? e.role : "family" }));
        if (!(await verify(unb64(u.sign), d.sig, new TextEncoder().encode(`rzdir1|${id}|${+d.ts}|${JSON.stringify(entries)}`)))) return sendJson(res, 400, { error: "Bad signature" });
        P.dir = { entries, ts: +d.ts, by: id, sig: d.sig }; savePlans(); log("directory updated (" + entries.length + ")"); return sendJson(res, 200, { ok: true });
      }
      return sendJson(res, 400, { error: "Unknown action" });
    }
    if (req.method === "POST" && url.pathname === "/api/legacy") {
      await plansReady; plans.legacy = plans.legacy || {};
      let b; try { b = await readBody(req, 1200 * 1024); } catch { return sendJson(res, 413, { error: "Too large" }); }
      const tok = typeof b.token === "string" && /^[A-Za-z0-9_-]{32,64}$/.test(b.token) ? b.token : null; if (!tok) return sendJson(res, 400, { error: "bad request" });
      const v = typeof b.vid === "string" && Object.hasOwn(plans.legacy, b.vid) ? plans.legacy[b.vid] : null, owns = v && crypto.timingSafeEqual(Buffer.from(v.tok), Buffer.from(legTok(tok)));
      if (b.action === "checkin") { if (!owns) return sendJson(res, 404, { error: "gone" }); v.last = Date.now(); savePlans(); return sendJson(res, 200, { next: v.last + v.every * LEG_DAY }); }
      if (b.action === "delete") { if (owns) { delete plans.legacy[b.vid]; savePlans(); } return sendJson(res, 200, { ok: true }); }
      if (b.action !== "put") return sendJson(res, 400, { error: "bad request" });
      // RZ-BB0E7E / AE32C6: storing a letter needs a one-time token from a signed-in ID, and each ID keeps one vault
      const lt = takeToken(req, "legacy"); if (!lt) return sendJson(res, 401, { error: "upload token required" });
      const own = hid(lt.uid);
      const every = [30, 60, 90, 180, 365].includes(+b.every) ? +b.every : 0;
      const items = Array.isArray(b.items) ? b.items.slice(0, 10).filter((it) => it && validId(String(it.to || "")) && db.users[it.to] && typeof it.blob === "string" && it.blob.length <= LEG_BLOB && /^[A-Za-z0-9+/=]+$/.test(it.blob)) : [];
      if (!every || !items.length) return sendJson(res, 400, { error: "Choose at least one heir and a period" });
      if (b.vid && v && !owns) return sendJson(res, 403, { error: "forbidden" });
      if (!v && Object.keys(plans.legacy).length >= LEG_MAX_VAULTS) return sendJson(res, 503, { error: "Please try again later" });
      if (!v && Object.values(plans.legacy).some((x) => x.own === own)) return sendJson(res, 409, { error: "You already have a sealed letter. Change that one." });
      { // security report fix (Dec 2026): vaults need no account, so cap how fast and how much anyone can store
        const ra = String(req.socket.remoteAddress || ""), proxied = /^(127\.|::1$|::ffff:127\.)/.test(ra), key = proxied ? "proxy" : ra, n = (legRate.get(key) || 0) + 1; legRate.set(key, n);
        if (n > (proxied ? +process.env.LEGACY_RATE_PROXY || 120 : 20)) return sendJson(res, 429, { error: "Too many tries. Please try again in an hour." });
        const size = items.reduce((a, it) => a + it.blob.length, 0), old = v ? v.items.reduce((a, it) => a + it.blob.length, 0) : 0;
        if (legBytes() - old + size > LEG_TOTAL) return sendJson(res, 503, { error: "Please try again later" });
      }
      const vid = v ? b.vid : crypto.randomBytes(12).toString("base64url");
      plans.legacy[vid] = { tok: legTok(tok), every, last: Date.now(), own, items: items.map((it) => ({ to: it.to, blob: it.blob })) };
      savePlans(); return sendJson(res, 200, { vid, next: Date.now() + every * LEG_DAY });
    }
    if (req.method === "POST" && url.pathname === "/api/register") {
      const { sign, ecdh, sig, spk, pow, consent, invite, ikem, isig, dsa, dsig } = await readBody(req, 40960);
      await plansReady;
      const signRaw = unb64(sign), ecdhRaw = unb64(ecdh);
      if (signRaw.length !== RAW_LEN || ecdhRaw.length !== RAW_LEN) return sendJson(res, 400, { error: "bad request" });
      if (!(await verify(signRaw, sig, ecdhRaw)) || !(await spkOk(signRaw, spk))) return sendJson(res, 400, { error: "bad request" });
      if (!powOk(sign, pow)) return sendJson(res, 400, { error: "proof of work required", bits: powBits() });
      const id = await idFromSignKey(signRaw);
      if ((plans.banned || []).includes(id)) return sendJson(res, 403, { error: "This ID was removed for breaking Raazdar's terms" });
      if (erased(id)) return sendJson(res, 403, { error: "erased", message: "This ID was erased by its owner and can't be used again." });
      const u = db.users[id];
      if (!u && (Object.keys(db.users).length >= MAX_USERS || memTight())) return sendJson(res, 503, { error: "server full" });
      let inv = null;
      if (!u && isPrivate() && !isMember(id)) {
        // Only WRONG codes count, and behind the proxy everyone shares one address: a few wrong guesses by one person
        // used to lock every real invitee out for an hour (security fix, Dec 2026). Codes are 80-bit, so guessing is hopeless anyway.
        const ra = String(req.socket.remoteAddress || ""), proxied = /^(127\.|::1$|::ffff:127\.)/.test(ra), key = proxied ? "proxy" : ra;
        if ((inviteTries.get(key) || 0) >= (proxied ? +process.env.INVITE_TRIES_PROXY || 300 : 30)) return sendJson(res, 429, { error: "Too many tries. Wait an hour." });
        inv = inviteFor(invite);
        if (!inv) inviteTries.set(key, (inviteTries.get(key) || 0) + 1);
        else { const h = inv[0]; invPending.add(h); res.on("close", () => invPending.delete(h)); } // held until this sign-up finishes
        if (!inv) return sendJson(res, 403, { error: "invite", message: invite ? "That invite code isn't valid, was already used or has expired. Ask for a new one." : "This is a private Raazdar server. You need an invite code to join." });
      }
      // DPDP Act s.6(10): keep a record of which privacy-notice version this anonymous ID consented to, and when
      const rec = consent && typeof consent.v === "string" && /^[\w.-]{1,20}$/.test(consent.v) && Number.isFinite(+consent.ts) && +consent.ts > 1.7e12 && +consent.ts < Date.now() + 864e5 ? { v: consent.v, ts: +consent.ts } : undefined;
      // long-term ML-KEM-1024 identity key (7.12), signed by the identity key: used for letters that must open months later
      const ik = typeof ikem === "string" && typeof isig === "string" && unb64(ikem).length === KEM2_LEN && (await verify(signRaw, isig, concat(new TextEncoder().encode("rzikem1|"), unb64(ikem)))) ? { ikem, isig } : {};
      // post-quantum identity signing key (ML-DSA-87, 7.13), vouched for by the classic identity key
      if (typeof dsa === "string" && typeof dsig === "string" && unb64(dsa).length === DSA_PK_LEN && (await verify(signRaw, dsig, concat(new TextEncoder().encode("rzdsa1|"), unb64(dsa))))) Object.assign(ik, { dsa, dsig });
      if (!u) { metrics.reg++; db.users[id] = { sign, ecdh, sig, spk: pubSpk(spk), ...ik, ...(rec ? { consent: rec } : {}) }; if (plans) { dayRec().ids++; dailyDirty = true; } }
      else if (u.sign === sign) {
        // Security fix (Dec 2026): everything in this request is public (anyone can fetch it from /api/keys), so for an
        // ID the server already knows it must not REPLACE keys, or anyone could roll a user back to an old prekey.
        // Keys change only over the signed-in connection ("spk"); the app re-sends its current prekey when it connects.
        if (!u.spk) u.spk = pubSpk(spk);
        for (const k of ["ikem", "isig", "dsa", "dsig"]) if (ik[k] && !u[k]) u[k] = ik[k];
        if (rec && (!u.consent || rec.ts > u.consent.ts)) u.consent = rec;
      }
      if (inv && inv[1].used && !u) { delete db.users[id]; return sendJson(res, 403, { error: "invite", message: "That invite code was just used. Ask for a new one." }); } // RZ-779DB2: two sign-ups racing for one code
      if (inv) { inv[1].used = Date.now(); if (inv[1].role === "staff") db.users[id].staff = true; memberAdd(id, inv[1].role === "staff"); savePlans(); save(); }
      else if (isPrivate()) { if (!isMember(id)) { memberAdd(id, false); savePlans(); } if (wasStaff(id) && !db.users[id].staff) { db.users[id].staff = true; save(); } } // a member re-registering after a reboot or a move // which ID used which invite is deliberately not recorded; only that a staff invite makes a staff ID
      save();
      return sendJson(res, 200, { id });
    }
    if (req.method === "POST" && url.pathname === "/api/device") { // a linked device registers its own prekey
      const { sign, ecdh, sig, pow, dl, dev, spk } = await readBody(req, 40960);
      await plansReady;
      const signRaw = unb64(sign), ecdhRaw = unb64(ecdh);
      if (signRaw.length !== RAW_LEN || ecdhRaw.length !== RAW_LEN || typeof dev !== "string" || !DEV_RE.test(dev)) return sendJson(res, 400, { error: "bad request" });
      if (!(await verify(signRaw, sig, ecdhRaw)) || !(await devSpkOk(signRaw, spk, dev))) return sendJson(res, 400, { error: "bad request" });
      if (!powOk(sign, pow)) return sendJson(res, 400, { error: "proof of work required", bits: powBits() });
      const id = await idFromSignKey(signRaw);
      if ((plans.banned || []).includes(id)) return sendJson(res, 403, { error: "This ID was removed for breaking Raazdar's terms" });
      if (gone.has(id) || erased(id)) return sendJson(res, 403, { error: "unlinked" });
      if (isPrivate() && !db.users[id] && !isMember(id)) return sendJson(res, 403, { error: "invite", message: "This is a private Raazdar server. Join with an invite first." });
      if (!(await devListOk(signRaw, id, dl))) return sendJson(res, 400, { error: "bad request" });
      let u = db.users[id];
      if (u && u.sign !== sign) return sendJson(res, 400, { error: "bad request" });
      if (u && u.dl && +dl.ts < +u.dl.ts) dl.devs = u.dl.devs; // the server already has a newer list
      if (!dl.devs.includes(dev) || (u && u.dl && !u.dl.devs.includes(dev)) || (u && (u.devGone || []).includes(dev))) return sendJson(res, 403, { error: "unlinked" });
      if (!u) { // the server restarted (RAM only): the device brings the ID back until the main phone reconnects
        if (Object.keys(db.users).length >= MAX_USERS || memTight()) return sendJson(res, 503, { error: "server full" });
        u = db.users[id] = { sign, ecdh, sig, spk: null };
      }
      setDevList(u, id, dl);
      if (!(u.devs && u.devs[dev] && u.devs[dev].spk)) { u.devs[dev] = { spk: pubSpk(spk) }; save(); } // same rule as /api/register: no replayed prekeys
      return sendJson(res, 200, { id, dev });
    }
    if (req.method === "POST" && url.pathname === "/api/report") { // reports & grievances from the website or the app
      await plansReady;
      // Behind our own proxy (Caddy) client IPs are deliberately removed, so everyone arrives as 127.0.0.1.
      // There we use one shared hourly bucket with a higher cap instead of a per-person one. Nothing is logged.
      const ra = String(req.socket.remoteAddress || ""), proxied = /^(127\.|::1$|::ffff:127\.)/.test(ra);
      const ip = proxied ? "proxy" : ra;
      let b; try { b = await readBody(req, 16384); } catch { return sendJson(res, 400, { error: "Too long" }); }
      { // RZ-196DD6: only well-formed reports count toward the hourly limit, and child-safety reports have their own
        const ok = typeof b.text === "string" && b.text.trim().length >= 10, key = ip + (b.cat === "child" ? "!" : "");
        const n = (reportRate.get(key) || 0) + (ok ? 1 : 0); reportRate.set(key, n);
        if (n > (proxied ? (b.cat === "child" ? 300 : 60) : (b.cat === "child" ? 20 : 6))) return sendJson(res, 429, { error: "Too many reports from here. Please try again in an hour, or email us." });
      }
      if (b.website) return sendJson(res, 200, { ticket: "RZ-000000" }); // honeypot field: bots fill it, people never see it
      const cat = typeof b.cat === "string" && Object.hasOwn(REPORT_CATS, b.cat) ? b.cat : "other", text = String(b.text || "").replace(/\r/g, "").trim().slice(0, 6000);
      const about = String(b.about || "").toUpperCase().trim(), contact = String(b.contact || "").trim().slice(0, 120);
      if (text.length < 10) return sendJson(res, 400, { error: "Please tell us a little more about what happened" });
      if (about && !validId(about)) return sendJson(res, 400, { error: "That doesn't look like a Raazdar ID (XXXX-XXXX-XXXX-XXXX)" });
      plans.reports = plans.reports || {};
      if (Object.values(plans.reports).filter((r) => r.status === "new").length > 2000) return sendJson(res, 503, { error: "Please email us instead" });
      let ticket; do { ticket = "RZ-" + crypto.randomBytes(4).toString("hex").toUpperCase().slice(0, 6); } while (plans.reports[ticket]);
      const token = crypto.randomBytes(12).toString("base64url");
      plans.reports[ticket] = { t: Date.now(), cat, about, text, contact, src: b.src === "app" ? "app" : "web", status: "new", notes: [], reply: "", tok: createHash("sha256").update(token).digest("hex") };
      reportsPrune(); savePlans();
      alert(cat === "child" ? "URGENT: child safety report" : "New report: " + REPORT_CATS[cat], `Ticket ${ticket}${about ? " about an ID" : ""}. Open the owner panel → Reports.`, { prio: cat === "child" ? 5 : cat === "security" || cat === "privacy" ? 4 : 3, tag: cat === "child" ? "rotating_light" : "inbox_tray" });
      return sendJson(res, 200, { ticket, token });
    }
    if (req.method === "POST" && url.pathname === "/api/report/status") { // the reporter checks progress with their ticket + private token
      await plansReady;
      let b; try { b = await readBody(req, 1024); } catch { return sendJson(res, 400, { error: "bad request" }); }
      const r = plans.reports && plans.reports[String(b.ticket || "").toUpperCase().trim()];
      const ok = r && typeof b.token === "string" && crypto.timingSafeEqual(Buffer.from(r.tok), Buffer.from(createHash("sha256").update(b.token).digest("hex")));
      if (!ok) return sendJson(res, 404, { error: "No report with that ticket and key" });
      return sendJson(res, 200, { status: r.status, at: r.t, reply: r.reply || "", updated: r.doneAt || r.ackAt || r.t });
    }
    if (req.method === "POST" && url.pathname === "/api/blob") {
      const tok = takeToken(req, "blob"); if (!tok) return sendJson(res, 401, { error: "upload token required" });
      // Bug bounty fix (Dec 2026): never trust the stated size. A chunked upload has no Content-Length, and
      // parallel uploads used to all pass the check before any of them was counted. Now the most this upload
      // could be (its Content-Length, or the per-file cap when none is given) is RESERVED against both the
      // person's daily allowance and the shared store before the body is read, and settled to the real size after.
      const cl = req.headers["content-length"], lim = limitsOf(tok.tier), max = Math.min(BLOB_MAX, lim.blob + 64);
      const len = cl !== undefined ? +cl : max;
      if (!Number.isFinite(len) || len < 0) return sendJson(res, 400, { error: "bad request" });
      if (len > max) { const e = new Error("big"); e.code = 413; throw e; }
      const use = useOf(tok.uid); if (use.bytes + len > lim.daily) return sendJson(res, 429, { error: "daily limit" });
      if (blobBytes + len > BLOB_TOTAL || memTight()) return sendJson(res, 503, { error: "busy" });
      // RZ-305786: one ID may hold only part of the shared store at a time (free 1/8, paid 1/3), so one account can't fill it
      let mine = 0; for (const x of blobs.values()) if (x.own === tok.uid && x.exp > Date.now()) mine += x.buf.length;
      if (mine + len > BLOB_TOTAL / (tok.tier === "free" ? 8 : 3)) return sendJson(res, 429, { error: "Too many large files waiting. Try again when some have been downloaded." });
      use.bytes += len; blobBytes += len; // reserved
      let buf;
      try { buf = await readRaw(req, len); } catch (e) { use.bytes -= len; blobBytes -= len; throw e; }
      if (buf.length < 28) { use.bytes -= len; blobBytes -= len; return sendJson(res, 400, { error: "bad request" }); }
      use.bytes += buf.length - len; blobBytes += buf.length - len; // settle to the real size
      const id = randomId().replace(/[+/=]/g, "").slice(0, 32);
      blobs.set(id, { buf, exp: Date.now() + BLOB_TTL, left: 64, own: tok.uid });
      return sendJson(res, 200, { id });
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/blob/")) {
      const id = url.pathname.slice(10), b = blobs.get(id);
      if (!b || b.exp < Date.now()) return sendJson(res, 404, { error: "expired" });
      if (--b.left <= 0) { blobs.delete(id); blobBytes -= b.buf.length; }
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": b.buf.length }); return res.end(b.buf);
    }
    // ---- owner's admin panel (/admin). Shows counts only: this server holds no user identities. ----
    const adminPath = url.pathname === "/admin" || url.pathname === "/admin/" || /^\/admin\/[a-z]+\.(js|css)$/.test(url.pathname) || url.pathname.startsWith("/api/admin/");
    if (adminPath && adminPrivate() && !req.socket.rzAdmin) { res.writeHead(404, { "Content-Type": "text/plain" }); return res.end("Not found"); } // private mode: only the owner's own devices (Tailscale) see the panel
    if (url.pathname === "/admin" || url.pathname === "/admin/") {
      res.setHeader("X-Robots-Tag", "noindex, nofollow");
      return sendFile(res, path.join(__dirname, "admin", "index.html"));
    }
    if (req.method === "GET" && /^\/admin\/[a-z]+\.(js|css)$/.test(url.pathname)) return sendFile(res, path.join(__dirname, url.pathname));
    // One tap on "That wasn't me" in a sign-in alert: everyone is signed out and the admin key is replaced (not shown).
    // Passkeys still work, so the real owner can sign straight back in; the intruder's session and the old key are dead.
    if (req.method === "POST" && url.pathname === "/api/owner-panic") {
      const t = String(url.searchParams.get("t") || ""), v = panicTokens.get(t);
      if (!v || v.exp < Date.now()) return sendJson(res, 404, { error: "This link has expired" });
      panicTokens.clear(); const n = adminSessions.size; adminSessions.clear();
      try { fs.writeFileSync(ADMIN_FILE, crypto.randomBytes(24).toString("base64url") + "\n", { mode: 0o600 }); } catch {}
      if (v.ip) secAppend("threats.log", `${new Date().toISOString()} ${v.ip} owner panel sign-in rejected by the owner`);
      secLog("owner panel: 'That wasn't me' tapped: " + n + " session(s) ended, admin key replaced" + (v.ip ? ", " + v.ip + " reported to Sentry" : ""));
      alert("Owner panel secured", "Everyone was signed out and the admin key was replaced." + (passkeys().length ? " Sign in with your passkey (Face ID)." : " On the server run: cat /var/lib/raazdar/admin.key") + (v.ip ? " The address that signed in will be blocked." : ""), { prio: 4, tag: "lock" });
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname.startsWith("/api/admin/")) {
      await plansReady;
      if (req.method !== "POST" || req.headers.origin && req.headers.origin !== "https://" + (req.headers.host || "") && req.headers.origin !== "http://" + (req.headers.host || "")) return sendJson(res, 403, { error: "forbidden" });
      const now = Date.now();
      const op0 = url.pathname.slice(11), tok = String(req.headers["x-admin-session"] || ""), sess = tok && adminSessions.get(tok);
      const lk = lockOf(req), pks = passkeys(), rp = adminRp(req);
      // Once any passkey exists, the key alone opens nothing. One exception: the private door (Tailscale), on an address
      // that has no passkey yet, so the owner can move there and add one (only their own devices can reach that door).
      const pkOn = pks.length > 0 && !(req.socket.rzAdmin && !(rp && pks.some((k) => k.rp === rp.rpId)));
      // wrong tries lock out only the address that made them, never an owner who is already signed in
      if (lk.until > now && !(sess && sess.exp > now)) return sendJson(res, 429, { error: "Too many wrong tries from this address. Try again in 15 minutes." });
      const fail = (what, msg) => {
        threat(req, "owner panel " + what); // Sentry blocks addresses that keep trying
        if (now - lk.t > 15 * 60e3) { lk.t = now; lk.n = 0; }
        if (++lk.n >= 8 && lk.until <= now) { lk.until = now + 15 * 60e3; alert("Someone is guessing your admin key", "8 wrong tries from one address in 15 minutes. That address is locked out and Sentry will block it. You can still sign in as normal. " + (pks.length ? "Your passkey keeps the panel safe even if the key leaked." : "Turn on a passkey (Face ID) in the owner panel: Security & server."), { prio: 4, tag: "warning", key: "lock", every: 60 * 60e3 }); }
        secLog("owner panel: " + what + " from " + (clientIp(req) || (req.socket.rzAdmin ? "a private device" : "a hidden address")) + (lk.until > now ? " (that address is locked out for 15 min)" : ""));
        return sendJson(res, 401, { error: msg });
      };
      const newSession = (how) => {
        const t = randomId().replace(/[+/=]/g, ""); adminSessions.set(t, { exp: now + ADMIN_IDLE, born: now, step: how === "passkey" ? now : 0 });
        const ip = clientIp(req); secLog("owner panel: signed in with " + how + " from " + (ip || (req.socket.rzAdmin ? "a private device" : "?"))); trustIp(req);
        const pt = crypto.randomBytes(24).toString("base64url"); panicTokens.set(pt, { exp: now + 24 * 3600e3, ip }); for (const [k, v] of panicTokens) if (v.exp < now) panicTokens.delete(k);
        const host = process.env.PUBLIC_HOST || "raazdar.app";
        alert("Owner panel sign-in", "Someone signed in to the owner panel with " + (how === "passkey" ? "a passkey" : how) + (req.socket.rzAdmin ? " from one of your private devices" : "") + ". If this wasn't you, tap \"That wasn't me\": everyone is signed out and the key is changed.", { tag: "key", action: `http, That wasn't me, https://${host}/api/owner-panic?t=${pt}, method=POST, clear=true` });
        return t;
      };
      // ---- passkey sign-in (before any key): the browser proves it holds a passkey made for this address ----
      if (op0 === "pk_login_begin" || op0 === "pk_login_finish") {
        const b = await readBody(req, 16 * 1024);
        if (!rp) return sendJson(res, 400, { error: "Open the panel by its name, not by an IP address" });
        const mine = pks.filter((k) => k.rp === rp.rpId);
        if (op0 === "pk_login_begin") return sendJson(res, 200, mine.length ? { challenge: paChallenge("login", rp), rpId: rp.rpId, allow: mine.map((k) => k.id) } : { none: true, any: pks.length > 0 });
        const cred = mine.find((k) => k.id === String(b.id || ""));
        if (!cred) return fail("unknown passkey", "That passkey isn't registered here");
        let c = ""; try { c = JSON.parse(WA.unb64u(b.clientDataJSON).toString("utf8")).challenge; } catch {}
        if (!paTake(c, "login", rp)) return fail("expired passkey challenge", "That took too long. Try again.");
        try { cred.signCount = WA.verifyAssertion(b, cred, { challenge: c, origin: rp.origin, rpId: rp.rpId }); } catch (e) { return fail("passkey check failed", "Passkey check failed: " + e.message); }
        cred.last = now; savePasskeys(pks.map((k) => (k.id === cred.id ? cred : k)));
        return sendJson(res, 200, { session: newSession("passkey"), twoStep: true, passkey: true, idleMin: ADMIN_IDLE / 60e3 });
      }
      if (sess && sess.exp > now && now - (sess.born || now) > 12 * 3600e3) adminSessions.delete(tok); // signed in at most 12 hours in a row
      let authed = !!(sess && sess.exp > now && adminSessions.has(tok));
      if (authed) sess.exp = now + ADMIN_IDLE; // sliding 30-minute idle timeout
      else if (req.headers["x-admin-key"]) {
        let key = ""; try { key = fs.readFileSync(ADMIN_FILE, "utf8").trim(); } catch {}
        const given = Buffer.from(String(req.headers["x-admin-key"] || "").trim()), want = Buffer.from(key);
        const keyOk = !!key && given.length === want.length && crypto.timingSafeEqual(given, want), tsec = totpSecret();
        if (!keyOk) return fail("wrong key", "Wrong admin key");
        if (pkOn) { // a leaked key opens nothing
          secLog("owner panel: right key but passkeys are on, from " + (clientIp(req) || "?"));
          return sendJson(res, 401, { error: "passkey", msg: "This panel opens with your passkey (Face ID). Lost your phone? On the server run: raazdar-admin reset-passkeys" });
        }
        if (op0 !== "login" && !tsec) authed = true; // scripts may still use the key directly while no passkey or 6-digit code is set
        else if (op0 !== "login") return sendJson(res, 401, { error: "Signed out. Please sign in again." });
        else if (tsec && !totpOk(tsec, req.headers["x-admin-otp"])) { // wrong codes count too, or a stolen key could guess all 1,000,000 codes
          if (!req.headers["x-admin-otp"]) return sendJson(res, 401, { error: "otp" });
          return fail("right key but wrong 6-digit code", "Wrong 6-digit code");
        }
        else return sendJson(res, 200, { session: newSession(tsec ? "the key and the 6-digit code" : "the admin key"), twoStep: !!tsec, idleMin: ADMIN_IDLE / 60e3 });
      }
      if (!authed) return sendJson(res, 401, { error: "Signed out. Please sign in again." }); // a tab whose session ended; not a guess
      // risky actions need a fresh Face ID check (once a passkey exists), so a stolen session alone can't do damage
      if (pkOn && STEPUP_OPS.has(op0) && !(sess && sess.step && now - sess.step < STEPUP_MS)) return sendJson(res, 403, { error: "stepup" });
      const body = await readBody(req, 64 * 1024); // signed-in owner only; an email reply can be several KB
      const op = op0;
      if (op === "logout") { adminSessions.delete(tok); return sendJson(res, 200, { ok: true }); }
      if (op === "history") return sendJson(res, 200, { points: adminHistory });
      // ---- passkeys: list, add (Face ID on this device), remove; and the Face ID check before risky actions ----
      if (op === "pk_list") return sendJson(res, 200, { passkeys: passkeys().map((k) => ({ id: k.id, name: k.name, rp: k.rp, added: k.added, last: k.last || null, here: !!rp && k.rp === rp.rpId })), here: rp && rp.rpId, private: adminPrivate() });
      if (op === "pk_begin_add" || op === "stepup_begin") {
        if (!rp) return sendJson(res, 400, { error: "Open the panel by its name, not by an IP address" });
        const all = passkeys(), mine = all.filter((k) => k.rp === rp.rpId);
        if (op === "stepup_begin") return sendJson(res, 200, mine.length ? { challenge: paChallenge("stepup", rp, tok), rpId: rp.rpId, allow: mine.map((k) => k.id) } : { none: true });
        if (all.length >= 10) return sendJson(res, 400, { error: "10 passkeys is the most. Remove an old one first." });
        let uid = ""; try { uid = fs.readFileSync(PASSKEY_FILE + ".user", "utf8").trim(); } catch {}
        if (!/^[A-Za-z0-9_-]{22,}$/.test(uid)) { uid = crypto.randomBytes(16).toString("base64url"); fs.writeFileSync(PASSKEY_FILE + ".user", uid, { mode: 0o600 }); }
        return sendJson(res, 200, { challenge: paChallenge("add", rp, tok), rp: { id: rp.rpId, name: "Raazdar owner panel" }, user: { id: uid, name: "owner@" + rp.rpId, displayName: "Raazdar owner" }, exclude: mine.map((k) => k.id) });
      }
      if (op === "stepup_finish") {
        const mine = passkeys().filter((k) => rp && k.rp === rp.rpId), cred = mine.find((k) => k.id === String(body.id || ""));
        let c = ""; try { c = JSON.parse(WA.unb64u(body.clientDataJSON).toString("utf8")).challenge; } catch {}
        if (!cred || !paTake(c, "stepup", rp, tok)) return sendJson(res, 400, { error: "That took too long. Try again." });
        try { cred.signCount = WA.verifyAssertion(body, cred, { challenge: c, origin: rp.origin, rpId: rp.rpId }); } catch (e) { return sendJson(res, 400, { error: "Passkey check failed: " + e.message }); }
        cred.last = now; savePasskeys(passkeys().map((k) => (k.id === cred.id ? cred : k))); if (sess) sess.step = now;
        return sendJson(res, 200, { ok: true, minutes: STEPUP_MS / 60e3 });
      }
      if (op === "pk_add") {
        let c = ""; try { c = JSON.parse(WA.unb64u(body.clientDataJSON).toString("utf8")).challenge; } catch {}
        if (!rp || !paTake(c, "add", rp, tok)) return sendJson(res, 400, { error: "That took too long. Try again." });
        let k; try { k = WA.verifyRegistration(body, { challenge: c, origin: rp.origin, rpId: rp.rpId }); } catch (e) { return sendJson(res, 400, { error: "Couldn't add the passkey: " + e.message }); }
        const all = passkeys(); if (all.some((x) => x.id === k.id)) return sendJson(res, 400, { error: "That passkey is already added" });
        const name = String(body.name || "").replace(/[^\p{L}\p{N} .,'()-]/gu, "").trim().slice(0, 40) || "Passkey " + (all.length + 1);
        all.push({ ...k, rp: rp.rpId, name, added: now }); savePasskeys(all); if (sess) sess.step = now;
        secLog("owner panel: passkey added (" + name + ")"); alert("Passkey added to the owner panel", `"${name}" can now open the owner panel. If this wasn't you, run on the server: raazdar-admin reset-passkeys`, { prio: 4, tag: "key" });
        return sendJson(res, 200, { ok: true, count: all.length, first: all.length === 1 });
      }
      if (op === "pk_remove") {
        const all = passkeys(), k = all.find((x) => x.id === String(body.id || "")); if (!k) return sendJson(res, 404, { error: "No such passkey" });
        savePasskeys(all.filter((x) => x !== k)); secLog("owner panel: passkey removed (" + k.name + ")");
        alert("Passkey removed from the owner panel", `"${k.name}" can no longer open the owner panel.` + (all.length === 1 ? " No passkeys are left: the admin key opens the panel again." : ""), { prio: 4, tag: "key" });
        return sendJson(res, 200, { ok: true, count: all.length - 1 });
      }
      if (op === "reports") { // the inbox: newest first, with deadlines
        const list = Object.entries(plans.reports || {}).map(([k, v]) => ({ ticket: k, t: v.t, cat: v.cat, catName: REPORT_CATS[v.cat], about: v.about, text: v.text, contact: v.contact, src: v.src, status: v.status, notes: v.notes || [], reply: v.reply || "", ackAt: v.ackAt || null, doneAt: v.doneAt || null, mail: v.mail ? { from: v.mail.from, name: v.mail.name, subject: v.mail.subject } : null, thread: v.thread || [], draft: v.draft || "" }));
        list.sort((a, b) => b.t - a.t); return sendJson(res, 200, { reports: list });
      }
      if (op === "report_update") {
        const r = plans.reports && plans.reports[String(body.ticket || "")]; if (!r) return sendJson(res, 404, { error: "No such ticket" });
        if (["new", "ack", "resolved", "closed"].includes(body.status) && body.status !== r.status) {
          r.status = body.status; if (body.status === "ack" && !r.ackAt) r.ackAt = Date.now(); if (["resolved", "closed"].includes(body.status)) r.doneAt = Date.now();
          secLog(`owner panel: report ${String(body.ticket)} marked ${body.status}`);
        }
        if (typeof body.reply === "string") r.reply = body.reply.slice(0, 2000);
        if (typeof body.note === "string" && body.note.trim()) r.notes.push({ t: Date.now(), n: body.note.trim().slice(0, 1000) });
        savePlans(); return sendJson(res, 200, { ok: true });
      }
      if (op === "mail_send") { // the owner approved a reply: the Mail Desk agent sends it from the privacy address
        const t = String(body.ticket || ""), r = plans.reports && Object.hasOwn(plans.reports, t) ? plans.reports[t] : null;
        if (!r || !r.mail) return sendJson(res, 404, { error: "That ticket didn't come by email" });
        const text = String(body.text || "").replace(/\r/g, "").trim().slice(0, 16000); if (text.length < 5) return sendJson(res, 400, { error: "Write the reply first" });
        const id = crypto.randomBytes(6).toString("hex"), subj = r.mail.subject.replace(TICKET_RE, "").replace(/^\s*(re|fwd?):\s*/i, "").trim();
        mdWrite("out", `${t}-${id}.json`, { ticket: t, id, to: r.mail.from, subject: `Re: ${subj || "your message"} [${t}]`, text, inReplyTo: r.mail.last || "", refs: (r.mail.ids || []).slice(-10) });
        r.thread = r.thread || []; r.thread.push({ t: Date.now(), dir: "out", id, text, pending: true }); r.draft = "";
        if (["ack", "resolved", "closed"].includes(body.status) && body.status !== r.status) { r.status = body.status; if (body.status === "ack" && !r.ackAt) r.ackAt = Date.now(); if (["resolved", "closed"].includes(body.status)) r.doneAt = Date.now(); }
        secLog(`owner panel: email reply on ${t} approved`); savePlans(); return sendJson(res, 200, { ok: true });
      }
      if (op === "report_delete") { if (plans.reports) delete plans.reports[String(body.ticket || "")]; secLog("owner panel: report deleted " + String(body.ticket || "")); savePlans(); return sendJson(res, 200, { ok: true }); }
      if (op === "alerts") { // phone alerts: show setup, create/remove the private topic, send a test
        let c = alertCfg();
        if (body.action === "create") { c = { topic: "raazdar-" + crypto.randomBytes(18).toString("base64url"), mute: {} }; fs.writeFileSync(ALERT_FILE, JSON.stringify(c), { mode: 0o600 }); secLog("owner panel: phone alerts turned on"); }
        if (body.action === "remove") { try { fs.unlinkSync(ALERT_FILE); } catch {} c = null; secLog("owner panel: phone alerts turned off"); }
        if (body.action === "mute" && c && typeof body.tag === "string") { c.mute = c.mute || {}; c.mute[body.tag] = !!body.on; fs.writeFileSync(ALERT_FILE, JSON.stringify(c), { mode: 0o600 }); }
        if (body.action === "backup_on" && c) { c.backup = "raazdar-" + crypto.randomBytes(18).toString("base64url"); fs.writeFileSync(ALERT_FILE, JSON.stringify(c), { mode: 0o600 }); secLog("owner panel: backup alert person added"); }
        if (body.action === "backup_off" && c) { delete c.backup; fs.writeFileSync(ALERT_FILE, JSON.stringify(c), { mode: 0o600 }); secLog("owner panel: backup alert person removed"); }
        if (body.action === "test" && c) alert("Raazdar test alert", "Phone alerts are working. You'll get alerts for new reports, low memory or disk, a locked owner panel and a daily summary.", { tag: "white_check_mark" });
        return sendJson(res, 200, c ? { on: true, url: "https://ntfy.sh/" + c.topic, topic: c.topic, mute: c.mute || {}, backup: c.backup ? "https://ntfy.sh/" + c.backup : "" } : { on: false });
      }
      if (op === "analytics") { // daily totals (counts only) + Work organisations active today
        const orgs = new Set(); for (const k of seatsInUse.keys()) orgs.add(k.split(":")[0]);
        return sendJson(res, 200, { daily: plans.daily || {}, orgs: orgs.size, seats: seatsInUse.size });
      }
      if (op === "money") return sendJson(res, 200, { ledger: plans.ledger || [], prices: PRICE, payments: !!(RZP.id && RZP.secret), seller: (() => { const c = siteConfig(); return { name: c.COMPANY || "", address: c.ADDRESS || "", email: c.EMAIL || "", gstin: c.GSTIN || "" }; })() });
      if (op === "refund") { // refund a payment: cancel what it bought first, then return the money
        const pid = String(body.pid || "").trim(), code = String(body.code || "").trim(), force = body.force === true, manual = body.manual === true;
        let o = null, ref = null;
        for (const [k, v] of Object.entries(plans.orders || {})) if (pid && v.pid === pid) { o = v; ref = k; }
        if (!manual && !/^pay_[A-Za-z0-9]{6,30}$/.test(pid)) return sendJson(res, 400, { error: "Enter the Razorpay payment ID (starts with pay_)" });
        if (o && o.refunded) return sendJson(res, 409, { error: "Already refunded" });
        let plan = o ? o.plan : String(body.plan || ""), amt = o ? o.amt : Math.round(+body.amt || 0), note = "";
        if (!PRICE[plan]) return sendJson(res, 400, { error: o ? "Unknown plan" : "Order not found (older than 7 days or paid offline). Choose the plan and amount to record it" });
        const v = code ? readCode(code) : null;
        if (code && !v) return sendJson(res, 400, { error: "That code isn't valid" });
        const revokeFrom = (sp) => { const h = plans.passOf && plans.passOf[sp]; if (h) { plans.revokedPass = [...new Set([...(plans.revokedPass || []), h])].slice(-20000); note = "code used: its plan was cancelled"; } }; // RZ-1464BB
        if (v && plans.spentSet.has(v.spent)) { if (!force) return sendJson(res, 409, { error: "That code was already used, so it isn't refundable under the 7-day unused rule. Tick 'refund anyway' to override" }); revokeFrom(v.spent); }
        else if (v) { plans.spentSet.add(v.spent); note = "code cancelled"; }
        else if (o && !o.blind && o.code) { const w = readCode(o.code); if (w && plans.spentSet.has(w.spent) && !force) return sendJson(res, 409, { error: "This Work code was already used. Tick 'refund anyway' to override" }); if (w && plans.spentSet.has(w.spent)) revokeFrom(w.spent); else if (w) { plans.spentSet.add(w.spent); note = "code cancelled"; } }
        else if (o && o.blind && !o.issued) note = "code never made";
        else if (o && o.blind && o.issued && !force) return sendJson(res, 409, { error: "This Plus code was already made in the buyer's browser, and we can't see it (blind code). Ask the buyer to send the code so it can be cancelled, or tick 'refund anyway'" });
        else if (!o && !force && !manual) return sendJson(res, 409, { error: "Order not found. Paste the buyer's code to cancel it, or tick 'refund anyway'" });
        if (!manual) { if (!RZP.id || !RZP.secret) return sendJson(res, 400, { error: "Razorpay isn't connected; record it as a manual refund instead" });
          try { await rzp("POST", "/payments/" + encodeURIComponent(pid) + "/refund", { speed: "normal", notes: { reason: "Raazdar refund" } }); } catch (e) { return sendJson(res, 502, { error: "Razorpay: " + e.message }); } }
        if (o) o.refunded = true;
        ledger({ k: "refund", plan, amt: -Math.abs(amt), n: 1, via: manual ? String(body.via || "manual").slice(0, 20) : "razorpay" });
        savePlans(); return sendJson(res, 200, { ok: true, plan, amt, note: note || (force ? "refunded anyway" : "") });
      }
      if (op === "record") { // a sale paid outside Razorpay (UPI, bank transfer, cash) or an invoice, for the books
        const plan = String(body.plan || ""), n = Math.max(1, Math.min(5000, Math.floor(+body.n || 1))), amt = Math.round(+body.amt || 0);
        if (!PRICE[plan] || !(amt > 0 && amt < 1e8)) return sendJson(res, 400, { error: "Check the plan and amount" });
        const e = { k: "manual", plan, amt, n, via: String(body.via || "upi").replace(/[^a-z ]/gi, "").slice(0, 20) };
        if (body.invoice) { const now = new Date(Date.now() + 5.5 * 3600e3), fy = now.getUTCMonth() >= 3 ? now.getUTCFullYear() : now.getUTCFullYear() - 1, key = fy + "-" + String((fy + 1) % 100).padStart(2, "0");
          plans.invoiceSeq = plans.invoiceSeq || {}; plans.invoiceSeq[key] = (plans.invoiceSeq[key] || 0) + 1; e.inv = `RZD/${key}/${String(plans.invoiceSeq[key]).padStart(4, "0")}`; }
        ledger(e); savePlans(); return sendJson(res, 200, { ok: true, inv: e.inv || null });
      }
      if (op === "activity") { // the owner panel's own audit trail and blocked logins (server events only, never users)
        let lines = []; try { lines = fs.readFileSync(path.join(SECLOG_DIR, "admin.log"), "utf8").trim().split("\n").slice(-60).reverse(); } catch {}
        return sendJson(res, 200, { lines });
      }
      if (op === "rotatekey") { // new admin key, shown once; every other session is signed out
        const nk = crypto.randomBytes(24).toString("base64url"); fs.writeFileSync(ADMIN_FILE, nk + "\n", { mode: 0o600 });
        for (const k of adminSessions.keys()) if (k !== tok) adminSessions.delete(k);
        secLog("owner panel: admin key changed"); return sendJson(res, 200, { key: nk });
      }
      if (op === "totp_setup") { const sec = b32enc(crypto.randomBytes(20)); return sendJson(res, 200, { secret: sec, uri: `otpauth://totp/Raazdar:owner?secret=${sec}&issuer=Raazdar&digits=6&period=30` }); }
      if (op === "totp_enable") {
        const sec = String(body.secret || ""); if (!/^[A-Z2-7]{32}$/.test(sec) || !totpOk(sec, body.code)) return sendJson(res, 400, { error: "That code didn't match. Check your phone's time and try the newest code" });
        fs.writeFileSync(TOTP_FILE, sec + "\n", { mode: 0o600 }); secLog("owner panel: two-step login turned on"); return sendJson(res, 200, { ok: true });
      }
      if (op === "totp_disable") {
        const tsec = totpSecret(); if (!tsec || !totpOk(tsec, body.code)) return sendJson(res, 400, { error: "Wrong 6-digit code" });
        try { fs.unlinkSync(TOTP_FILE); } catch {} secLog("owner panel: two-step login turned off"); return sendJson(res, 200, { ok: true });
      }
      if (op === "backup") { // business data needed to move servers (used-code list, removed IDs, plan keys, notice). No users, no messages.
        secLog("owner panel: server backup downloaded");
        let raw = ""; try { raw = fs.readFileSync(STATE_FILE, "utf8"); } catch {}
        res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Disposition": `attachment; filename="raazdar-server-backup-${new Date().toISOString().slice(0, 10)}.json"`, "Cache-Control": "no-store" });
        return res.end(raw);
      }
      if (op === "seclogs") { secLog("owner panel: security logs downloaded"); res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Content-Disposition": `attachment; filename="raazdar-security-logs-${new Date().toISOString().slice(0, 10)}.txt"`, "Cache-Control": "no-store" }); return res.end(secLogsText()); }
      if (!["stats", "check", "lookup", "ban", "unban", "history", "activity", "totp_setup", "analytics", "money", "reports", "report_update", "report_delete", "alerts", "legal", "private", "invite_make", "invite_revoke", "sentry", "guardian"].includes(op)) secLog("owner panel: " + op + (op === "vouchers" ? ` (${body.count || "?"} × ${body.tier === "work" ? "work" : "plus"} ${body.months || "?"}m)` : ""));
      if (op === "sentry") { // written every minute by deploy/sentry.py (blocks attackers, watches for tampering, reports)
        let g = null; try { g = JSON.parse(fs.readFileSync(path.join(STATE_DIR, "sentry.json"), "utf8")); } catch {}
        return sendJson(res, 200, { installed: !!g, ...(g || {}) });
      }
      if (op === "guardian") { // status written every 5 minutes by deploy/guardian.sh (the self-repair agent)
        let g = null; try { g = JSON.parse(fs.readFileSync(path.join(STATE_DIR, "guardian.json"), "utf8")); } catch {}
        return sendJson(res, 200, { installed: !!g, ...(g || {}), private: isPrivate() });
      }
      if (op === "stats") {
        let plus = 0, work = 0, sockets = 0; for (const ws of wss.clients) { sockets++; if (ws.tier === "plus") (ws.org ? work++ : plus++); else if (ws.tier === "work") work++; }
        return sendJson(res, 200, {
          version: VERSION, private: isPrivate() ? { name: String(plans.priv.name || "") } : null, uptime: Math.round(process.uptime()), users: Object.keys(db.users).length, online: online.size, sockets,
          onlinePlus: plus, onlineWork: work, queueMB: +(queueBytes / 1048576).toFixed(1), filesMB: +(blobBytes / 1048576).toFixed(1), files: blobs.size,
          ramMB: Math.round(process.memoryUsage().rss / 1048576), ramTotalMB: Math.round(os.totalmem() / 1048576), load: os.loadavg()[0].toFixed(2),
          issued: plans.issued, redeemed: plans.redeemed, paid: plans.paid || {}, payments: !!(RZP.id && RZP.secret), used: plans.spentSet.size, revoked: plans.revokedSet.size, notice: plans.notice || "",
          limits: LIMITS, calls: !!(process.env.TURN_SECRET && process.env.TURN_HOST),
          caps: { users: MAX_USERS, sockets: MAX_CONNS, queueMB: Math.round(GLOBAL_QUEUE_BYTES / 1048576), filesMB: Math.round(BLOB_TOTAL / 1048576) }, freeMB: Math.round(memAvailable() / 1048576), tight: memTight(),
          disk: diskInfo(), twoStep: !!totpSecret(), passkeys: passkeys().length, adminPrivate: adminPrivate(), alerts: !!alertCfg(),
          reports: (() => { const r = Object.values(plans.reports || {}), open = r.filter((x) => !["resolved", "closed"].includes(x.status)); return { open: open.length, fresh: r.filter((x) => x.status === "new").length, overdue: open.filter((x) => Date.now() - x.t > 15 * 864e5).length, child: open.filter((x) => x.cat === "child").length }; })(), banned: (plans.banned || []).length, linked: Object.values(db.users).reduce((n, u) => n + (u.dl ? u.dl.devs.length : 0), 0), node: process.version, persistent: !!persistent,
        });
      }
      if (op === "vouchers") {
        const tier = body.tier === "work" ? "work" : "plus", months = Math.floor(+body.months), count = Math.floor(+body.count), seats = tier === "work" ? Math.floor(+body.seats) : 0;
        if (!(months >= 1 && months <= 36) || !(count >= 1 && count <= 200) || (tier === "work" && !(seats >= 1 && seats <= 5000))) return sendJson(res, 400, { error: "Check the numbers" });
        const codes = []; for (let i = 0; i < count; i++) codes.push(makeVoucher(tier, months, seats));
        plans.issued[`${tier}-${months}m`] = (plans.issued[`${tier}-${months}m`] || 0) + count; savePlans();
        return sendJson(res, 200, { codes, tier, months, seats });
      }
      if (op === "setup_make") { // a firm setup link: a Work code + the firm's name and rules, valid for a few days
        const months = Math.floor(+body.months), seats = Math.floor(+body.seats), hours = Math.floor(+body.hours) || 72, name = String(body.name || "").replace(/[\r\n<>]/g, "").trim().slice(0, 40);
        if (!name || !(months >= 1 && months <= 36) || !(seats >= 1 && seats <= 5000) || !(hours >= 1 && hours <= 720)) return sendJson(res, 400, { error: "Check the firm name and numbers" });
        const code = makeVoucher("work", months, seats), v = readCode(code), key = crypto.randomBytes(9).toString("base64url"), now2 = Date.now();
        plans.setups = plans.setups || {};
        for (const [k, x] of Object.entries(plans.setups)) if (now2 - x.made > 400 * 864e5) { plans.spentSet.add(x.spent); delete plans.setups[k]; } // keep about a year; the code itself dies with its record (bug bounty RZ-B4EEE3: an expired setup code redeemed again once its record was gone)
        plans.setups[key] = { name, seats, months, made: now2, exp: now2 + hours * 36e5, spent: v.spent };
        plans.issued[`work-${months}m`] = (plans.issued[`work-${months}m`] || 0) + 1;
        secLog(`owner panel: setup link made for a ${seats}-seat firm`); savePlans();
        return sendJson(res, 200, { code, exp: plans.setups[key].exp, key });
      }
      if (op === "setups") {
        const now2 = Date.now(), list = Object.entries(plans.setups || {}).map(([key, x]) => ({ key, name: x.name, seats: x.seats, months: x.months, made: x.made, exp: x.exp, status: plans.spentSet.has(x.spent) ? (x.cancelled ? "cancelled" : "used") : now2 > x.exp ? "expired" : "waiting" }));
        list.sort((a, b) => b.made - a.made); return sendJson(res, 200, { setups: list });
      }
      if (op === "setup_cancel") {
        const x = (plans.setups || {})[String(body.key || "")]; if (!x) return sendJson(res, 404, { error: "No such setup link" });
        if (!plans.spentSet.has(x.spent)) { plans.spentSet.add(x.spent); x.cancelled = true; }
        secLog("owner panel: setup link cancelled"); savePlans(); return sendJson(res, 200, { ok: true });
      }
      if (op === "check") {
        const v = readCode(body.code); if (!v) return sendJson(res, 200, { valid: false });
        const { spent, ...info } = v; return sendJson(res, 200, { valid: true, ...info, used: plans.spentSet.has(spent) });
      }
      if (op === "cancel") { // block an unused code (refund, leaked code)
        const v = readCode(body.code); if (!v) return sendJson(res, 400, { error: "Not a valid code" });
        plans.spentSet.add(v.spent); savePlans(); return sendJson(res, 200, { ok: true });
      }
      if (op === "private") { // invite-only mode on/off and the server's display name
        plans.priv = plans.priv || { on: false, name: "" };
        if (typeof body.on === "boolean") { plans.priv.on = body.on; if (body.on) for (const [id, u] of Object.entries(db.users)) memberAdd(id, !!u.staff); }
        if (typeof body.name === "string") plans.priv.name = body.name.replace(/[\r\n<>]/g, "").trim().slice(0, 60);
        if (Array.isArray(body.admins)) {
          const list = [...new Set(body.admins.map((x) => String(x).toUpperCase().trim()).filter(validId))].slice(0, 10);
          const unknown = list.filter((x) => !(plans.priv.admins || []).includes(x) && !db.users[x] && !isMember(x)); // a typo would make a "ghost" admin
          if (unknown.length) return sendJson(res, 400, { error: "Nobody with the ID " + unknown[0] + " has joined this server. Check it on their phone: You → Copy ID" });
          for (const was of plans.priv.admins || []) if (!list.includes(was)) adminGone(was);
          plans.priv.admins = list; savePlans(); secLog("owner panel: family admins set (" + plans.priv.admins.length + ")");
        }
        if (typeof body.on === "boolean" || typeof body.name === "string") { savePlans(); privMark(); secLog("owner panel: private server " + (plans.priv.on ? "on" : "off")); }
        const now = Date.now(), list = Object.entries(plans.invites || {}).map(([h, v]) => ({ h: h.slice(0, 12), label: v.label, role: v.role || "member", t: v.t, exp: v.exp, used: v.used || 0, revoked: !!v.revoked, status: v.revoked ? "revoked" : v.used ? "used" : v.exp < now ? "expired" : "open" })).sort((a, b) => b.t - a.t);
        return sendJson(res, 200, { on: plans.priv.on, name: plans.priv.name, admins: plans.priv.admins || [], rule: plans.priv.rule || null, dirCount: plans.priv.dir ? plans.priv.dir.entries.length : 0, members: Object.keys(db.users).length, staff: Object.values(db.users).filter((u) => u.staff).length, legacy: Object.keys(plans.legacy || {}).length, invites: list });
      }
      if (op === "invite_make") {
        const n = Math.min(50, Math.max(1, +body.count || 1)), days = Math.min(90, Math.max(1, +body.days || 7)), label = String(body.label || "").replace(/[\r\n<>]/g, "").trim().slice(0, 60);
        plans.invites = plans.invites || {}; const codes = [];
        for (let i = 0; i < n; i++) {
          const raw = crypto.randomBytes(10).toString("hex").toUpperCase(), code = "RZI-" + raw.match(/.{4}/g).join("-");
          plans.invites[invHash(code)] = { label: n > 1 && label ? label + " " + (i + 1) : label, t: Date.now(), exp: Date.now() + days * 864e5, ...(body.role === "staff" ? { role: "staff" } : {}) }; codes.push(code);
        }
        for (const [h, v] of Object.entries(plans.invites)) if ((v.used || v.revoked || v.exp < Date.now()) && Date.now() - v.t > 180 * 864e5) delete plans.invites[h];
        savePlans(); secLog(`owner panel: ${n} invite(s) made, ${days} days`);
        return sendJson(res, 200, { codes, days });
      }
      if (op === "invite_revoke") {
        const e = Object.entries(plans.invites || {}).find(([h]) => h.startsWith(String(body.h || "x")));
        if (!e) return sendJson(res, 404, { error: "Not found" });
        e[1].revoked = true; savePlans(); secLog("owner panel: invite revoked"); return sendJson(res, 200, { ok: true });
      }
      if (op === "legal") { // register of letters sent to police/agencies: reference, date, agency, law, outcome. Never user IDs.
        plans.legal = plans.legal || [];
        if (body.action === "add") {
          const OUT = ["ack", "disclose", "nodata", "clarify", "preserve", "takedown", "decline"], cl = (v, n) => String(v || "").replace(/[\r\n]+/g, " ").trim().slice(0, n);
          const d = new Date(Date.now() + 5.5 * 3600e3), fy = d.getUTCMonth() >= 3 ? d.getUTCFullYear() : d.getUTCFullYear() - 1, key = fy + "-" + String((fy + 1) % 100).padStart(2, "0");
          plans.legalSeq = plans.legalSeq || {}; plans.legalSeq[key] = (plans.legalSeq[key] || 0) + 1;
          const e = { ref: `RZD/LR/${key}/${String(plans.legalSeq[key]).padStart(4, "0")}`, t: Date.now(), agency: cl(body.agency, 120), law: cl(body.law, 80), outcome: OUT.includes(body.outcome) ? body.outcome : "ack", theirRef: cl(body.theirRef, 80), n: Math.min(50, Math.max(0, Number(body.n) || 0)) };
          plans.legal.push(e); if (plans.legal.length > 5000) plans.legal.shift(); savePlans(); secLog("owner panel: agency letter " + e.ref + " (" + e.outcome + ")");
          return sendJson(res, 200, e);
        }
        if (body.action === "verify") { const r = plans.legal.find((x) => x.ref === String(body.ref || "").trim().toUpperCase()); return sendJson(res, 200, { found: !!r, entry: r || null }); }
        return sendJson(res, 200, { list: plans.legal.slice(-300).reverse() });
      }
      if (op === "lookup") { // everything that exists for one ID: for answering a lawful request (see docs/legal)
        const id = String(body.id || "").toUpperCase().trim(); if (!validId(id)) return sendJson(res, 400, { error: "Not a Raazdar ID" });
        const u = db.users[id], q = [id, ...Object.keys((u && u.devs) || {}).map((d) => id + "." + d)].flatMap((a) => db.queue[a] || []);
        secLog("owner panel: lookup " + id);
        return sendJson(res, 200, { id, registered: !!u, removed: (plans.banned || []).includes(id), online: online.has(id),
          consent: u && u.consent ? { version: u.consent.v, at: new Date(u.consent.ts).toISOString() } : null,
          keys: u ? { sign: u.sign, ecdh: u.ecdh } : null, waitingMessages: q.length, linkedDevices: u && u.dl ? u.dl.devs.length : 0, notifications: !!(u && u.push), staff: !!(u && u.staff), checkedAt: new Date().toISOString() });
      }
      if (op === "ban" || op === "unban") { // remove an ID that broke the terms (e.g. a child-safety report); it can't sign up again
        const id = String(body.id || "").toUpperCase().trim(); if (!validId(id)) return sendJson(res, 400, { error: "Not a Raazdar ID" });
        plans.banned = (plans.banned || []).filter((x) => x !== id);
        if (op === "ban") {
          for (const d of Object.keys((db.users[id] && db.users[id].devs) || {})) dropQueue(id + "." + d);
          plans.banned.push(id); delete db.users[id]; dropQueue(id); save(); memberDrop(id); adminGone(id);
          for (const ws of wss.clients) if (ws.uid === id) try { ws.close(4003, "removed"); } catch {}
        }
        if (op === "unban" && isPrivate()) memberAdd(id, false); // allowed back into the family server
        savePlans(); secLog(`owner panel: ${op} ${id}`); return sendJson(res, 200, { ok: true, banned: plans.banned.length });
      }
      if (op === "notice") { plans.notice = String(body.text || "").replace(/[<>]/g, "").slice(0, 280); savePlans(); return sendJson(res, 200, { ok: true, notice: plans.notice }); }
      return sendJson(res, 404, { error: "unknown" });
    }
    if (req.method === "GET" && url.pathname === "/api/notice") { await plansReady; return sendJson(res, 200, { notice: plans.notice || "" }); }
    if (req.method === "GET" && url.pathname === "/api/vkeys") { // public keys for blind codes (also published on /whitepaper)
      await plansReady; const o = {};
      for (const [pl, v] of Object.entries(plans.vk)) o[pl] = { K: v.K, fp: VOPRF.fingerprint(v.K) };
      return sendJson(res, 200, o);
    }
    if (req.method === "POST" && url.pathname === "/api/issue") { // sign a blinded token for one paid order, once
      await plansReady;
      let body; try { body = await readBody(req, 2048); } catch { return sendJson(res, 400, { error: "bad request" }); }
      const o = plans.orders && typeof body.ref === "string" && plans.orders[body.ref];
      if (!o || !o.blind) return sendJson(res, 404, { error: "Unknown order" });
      if (o.refunded) return sendJson(res, 410, { error: "This order was refunded" });
      if (o.issued) return sendJson(res, 409, { error: "This order's code was already issued" });
      if (typeof body.B !== "string" || !/^[0-9a-f]{98}$/.test(body.B)) return sendJson(res, 400, { error: "bad request" });
      let ev; try { ev = VOPRF.evaluate(plans.vk[o.plan].k, body.B, (k) => crypto.randomBytes(k)); } catch { return sendJson(res, 400, { error: "bad request" }); }
      o.issued = true; savePlans(); // from here on, nothing links this order to the code the buyer's browser makes
      return sendJson(res, 200, ev);
    }
    if (req.method === "GET" && url.pathname === "/buy") { // start a payment, or fall back to the configured link
      const plan = String(url.searchParams.get("plan") || ""), seats = Math.max(1, Math.min(500, Math.floor(+url.searchParams.get("seats") || 1)));
      if (!PRICE[plan]) return sendJson(res, 400, { error: "bad plan" });
      if (RZP.id && RZP.secret) { const t = Date.now(); if (t - buyRate.t > 60e3) { buyRate.t = t; buyRate.n = 0; } if (++buyRate.n > BUY_PER_MIN || payRefs.size >= PAYREFS_MAX) { res.setHeader("Retry-After", "60"); return payPage(res, "Payment", "<p>Lots of people are buying right now. Please try again in a minute.</p>", 429); } }
      if (!RZP.id || !RZP.secret) { const to = String(siteConfig().PAY_URL || "/contact"); res.writeHead(302, { Location: /^(https:|mailto:|upi:|\/)/.test(to) ? to : "/contact" }); return res.end(); }
      await plansReady;
      const ref = "rz" + crypto.randomBytes(9).toString("hex"), work = plan.startsWith("work"), amount = PRICE[plan] * (work ? seats : 1) * 100;
      // the return address is fixed, never taken from the request: a crafted Host header used to send the buyer (and the
      // signed payment result) to someone else's site (RZ-AFF296)
      const host = /^[a-z0-9.-]+$/i.test(process.env.PUBLIC_HOST || "") ? process.env.PUBLIC_HOST : "raazdar.app";
      try {
        const link = await rzp("POST", "/payment_links", { amount, currency: "INR", reference_id: ref, description: work ? `Raazdar Work · ${seats} seat${seats > 1 ? "s" : ""} · ${plan.endsWith("12") ? "12" : "1"} month${plan.endsWith("12") ? "s" : ""}` : `Raazdar Plus · ${plan.endsWith("12") ? "12 months" : "1 month"}`,
          notes: { plan, seats: String(seats) }, callback_url: `https://${host}/paid`, callback_method: "get", reminder_enable: false });
        payRefs.set(ref, { plan, seats, t: Date.now() });
        res.writeHead(302, { Location: link.short_url }); return res.end();
      } catch (e) { return payPage(res, "Payment", `<p>Couldn't start the payment right now. Please try again in a minute.</p><p><a href="/plus">Back</a></p>`, 502); }
    }
    if (req.method === "GET" && url.pathname === "/paid") { // Razorpay sends the buyer back here
      await plansReady;
      const q = (k) => String(url.searchParams.get(k) || "");
      const pid = q("razorpay_payment_id"), lid = q("razorpay_payment_link_id"), ref = q("razorpay_payment_link_reference_id"), st = q("razorpay_payment_link_status"), sig = q("razorpay_signature");
      const want = RZP.secret && crypto.createHmac("sha256", RZP.secret).update(`${lid}|${ref}|${st}|${pid}`).digest("hex");
      if (!want || !sig || want.length !== sig.length || !crypto.timingSafeEqual(Buffer.from(want), Buffer.from(sig)) || st !== "paid")
        return payPage(res, "Payment", `<p>We couldn't confirm this payment. If money left your account, write to us with the payment ID <code>${esc(pid.slice(0, 40))}</code> and we'll send your code.</p>`, 400);
      plans.orders = plans.orders || {};
      let o = Object.hasOwn(plans.orders, ref) ? plans.orders[ref] : null;
      plans.doneRefs = plans.doneRefs || {};
      // Security fix (Dec 2026): the signed return link never expires but orders are deleted after 7 days, so opening the
      // same link again used to make a brand-new code. A payment makes exactly one code, ever.
      const used = () => payPage(res, "Payment", `<p>The code for this payment was already made when you first came back from the payment page. If you lost it, write to us with the payment ID <code>${esc(pid.slice(0, 40))}</code>.</p>`, 410);
      if (!o && Object.hasOwn(plans.doneRefs, refKey(ref))) return used();
      if (!o) {
        let info = payRefs.get(ref);
        if (!info) { try { const l = await rzp("GET", "/payment_links/" + encodeURIComponent(lid)); info = { plan: l.notes.plan, seats: +l.notes.seats || 1 }; } catch {} }
        if (Object.hasOwn(plans.orders, ref)) o = plans.orders[ref]; // the same return link opened in two tabs at once: show the one code
        else if (Object.hasOwn(plans.doneRefs, refKey(ref))) return used();
        if (!o) {
          if (!info || !PRICE[info.plan]) return payPage(res, "Payment", `<p>Payment received, but we couldn't match it. Write to us with payment ID <code>${esc(pid.slice(0, 40))}</code>.</p>`, 500);
          const [tier, m] = info.plan.split("-");
          // Plus: a blind code made in the buyer's browser (we never see it). Work: an invoiced office code.
          o = plans.orders[ref] = tier === "plus" ? { blind: true, issued: false, plan: info.plan, seats: 1, t: Date.now() }
            : { code: makeVoucher(tier, +m, info.seats), plan: info.plan, seats: info.seats, t: Date.now() };
          plans.doneRefs[refKey(ref)] = Math.floor(Date.now() / 864e5);
          o.pid = pid; o.amt = PRICE[info.plan] * (tier === "work" ? info.seats : 1); // for refunds within 7 days; deleted with the order
          ledger({ k: "online", plan: info.plan, amt: o.amt, n: 1, seats: o.seats });
          plans.issued[`${tier}-${m}m`] = (plans.issued[`${tier}-${m}m`] || 0) + 1; bump(plans.paid = plans.paid || {}, info.plan); savePlans();
        }
      }
      const work = o.plan.startsWith("work");
      if (o.blind) return payPage(res, "Thank you", `<h1>Payment received ✓</h1>
        <div id="issue" data-ref="${esc(ref)}" data-plan="${esc(o.plan)}"><p>Making your private Raazdar Plus code on this device…</p></div>
        <noscript><p>Please turn on JavaScript: your code is made on your own device so that we never see it.</p></noscript>
        <p class="muted">Your browser makes this code itself and our server only signs it blind, so we can't link it to your payment, even if we wanted to. <a href="/whitepaper#codes">How this works</a></p>
        <script src="/rzvoprf.js"></script><script src="/pay.js"></script>`);
      return payPage(res, "Thank you", `<h1>Payment received ✓</h1><p>Your Raazdar ${work ? `Work code (${o.seats} seat${o.seats > 1 ? "s" : ""})` : "Plus code"}:</p>
        <p class="paycode">${o.code}</p>
        <p><b>Save it now</b> (screenshot or copy). Then open Raazdar → <b>You → Raazdar Plus</b>, paste the code and tap <b>Redeem</b>.</p>
        <p class="muted">This code isn't linked to your Raazdar ID. Keep it private: anyone with the code can use it once.</p><p><a href="/app">Open Raazdar</a></p>`);
    }
    if (req.method === "GET" && url.pathname === "/healthz") { // uptime check: says only "ok", nothing about users
      const okMem = !memTight();
      return sendJson(res, okMem ? 200 : 503, { ok: okMem });
    }
    if (req.method === "GET" && url.pathname === "/api/status") { // public status page: only coarse health, nothing about users
      res.setHeader("Cache-Control", "no-store");
      return sendJson(res, 200, { messaging: !memTight(), calls: !!(process.env.TURN_SECRET && process.env.TURN_HOST), push: !!(vapid && vapid.pub), upH: Math.floor((Date.now() - STARTED) / 3600e3) });
    }
    if (req.method === "GET" && url.pathname.startsWith("/dl/")) return dlRedirect(res, url.pathname.slice(4)); // direct app downloads
    if (req.method === "GET" && url.pathname === "/api/vapid") return sendJson(res, 200, { key: vapid.pub });
    if (req.method === "GET" && url.pathname === "/api/pass-key") { // public key that signs Plus/Work passes: lets anyone check a Work confidentiality record
      await plansReady; return sendJson(res, 200, { key: { kty: "EC", crv: plans.jwk.crv, x: plans.jwk.x, y: plans.jwk.y } });
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/wake/")) return wakeOpen(req, res, url.pathname.slice(10));
    if (req.method === "GET" && url.pathname === "/.well-known/assetlinks.json") { // raazdar.app/app links open in the Android app
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "max-age=3600" });
      return res.end(JSON.stringify([{ relation: ["delegate_permission/common.handle_all_urls"], target: { namespace: "android_app", package_name: "app.raazdar", sha256_cert_fingerprints: ANDROID_CERTS } }]));
    }
    if (req.method === "GET" && url.pathname === "/.well-known/security.txt") { // RFC 9116: how to report a vulnerability
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "max-age=86400" });
      return res.end("Contact: mailto:privacy@raazdar.app\nExpires: 2027-11-30T00:00:00.000Z\nPreferred-Languages: en, hi\nPolicy: https://raazdar.app/bug-bounty\nAcknowledgments: https://raazdar.app/bug-bounty#thanks\nCanonical: https://raazdar.app/.well-known/security.txt\n");
    }
    if (req.method === "POST" && url.pathname === "/api/move") {
      const tok = takeToken(req, "move"); if (!tok) return sendJson(res, 401, { error: "upload token required" });
      const use = useOf(tok.uid); if (++use.moves > limitsOf(tok.tier).moves) return sendJson(res, 429, { error: "daily limit" });
      const { blob } = await readBody(req, MOVE_MAX + 1024);
      if (typeof blob !== "string" || !blob.length || blob.length > MOVE_MAX || !/^[A-Za-z0-9+/=]+$/.test(blob)) return sendJson(res, 400, { error: "bad request" });
      if (moveBytes + blob.length > MOVE_TOTAL) return sendJson(res, 503, { error: "busy" });
      let mine = 0; for (const x of moves.values()) if (x.own === tok.uid && x.exp > Date.now()) mine++;
      if (mine >= 2) return sendJson(res, 429, { error: "A move link is already waiting. Use it, or wait 10 minutes." }); // RZ-593201
      const token = randomId().replace(/[+/=]/g, "").slice(0, 32);
      moves.set(token, { blob, exp: Date.now() + MOVE_TTL, own: tok.uid }); moveBytes += blob.length;
      return sendJson(res, 200, { token, ttl: MOVE_TTL });
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/move/")) {
      const token = url.pathname.slice(10), m = moves.get(token);
      if (!m || m.exp < Date.now()) return sendJson(res, 404, { error: "expired" });
      moves.delete(token); moveBytes -= m.blob.length; // one time only
      return sendJson(res, 200, { blob: m.blob });
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/keys/")) {
      const id = decodeURIComponent(url.pathname.slice(10)).toUpperCase();
      await plansReady;
      if (validId(id) && ((plans.banned || []).includes(id) || erased(id))) return sendJson(res, 410, { error: "removed" }); // contacts' apps stop accepting its messages (RZ-AA2EBD)
      const u = validId(id) && db.users[id];
      if (!u) return sendJson(res, 404, { error: "not found" });
      const devs = {};
      if (u.dl) for (const d of u.dl.devs) if (u.devs && u.devs[d] && u.devs[d].spk) devs[d] = u.devs[d].spk;
      return sendJson(res, 200, { id, sign: u.sign, ecdh: u.ecdh, sig: u.sig, spk: u.spk || null, ...(u.ikem ? { ikem: u.ikem, isig: u.isig } : {}), ...(u.dsa ? { dsa: u.dsa, dsig: u.dsig } : {}), ...(u.dl ? { dl: u.dl, devs } : {}), ...(mainKey(id) ? { mk: mainKey(id) } : {}), ...(u.staff ? { staff: true } : {}) });
    }
    // Panic. POST /wipe tells the browser to delete EVERYTHING this site stored (storage, cache, cookies,
    // service workers). It needs a custom header, which other websites cannot send (VAPT fix H14), so a
    // malicious link can no longer wipe someone's account. GET /wipe is just the blank landing page.
    if (url.pathname === "/wipe") {
      if (req.method === "POST") {
        const site = req.headers["sec-fetch-site"];
        if (req.headers["x-gc-wipe"] !== "1" || (site && site !== "same-origin")) { res.writeHead(403); return res.end(); }
        res.setHeader("Clear-Site-Data", '"cache", "cookies", "storage"');
        res.writeHead(204); return res.end();
      }
      res.writeHead(200, { "Content-Type": MIME[".html"] });
      return res.end(url.searchParams.has("home")
        ? '<!doctype html><meta http-equiv="refresh" content="0;url=/app"><title>Raazdar</title>'
        : '<!doctype html><meta name="viewport" content="width=device-width"><title>New Tab</title>');
    }
    // Website pages live in public/site/; the messenger itself is at /app.
    const route = url.pathname.replace(/\/+$/, "") || "/";
    if (isPrivate()) { // a family's private server: never listed by search engines, and opens straight into the app
      res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
      if (route === "/robots.txt") { res.writeHead(200, { "Content-Type": "text/plain" }); return res.end("User-agent: *\nDisallow: /\n"); }
      if (route === "/" || route === "/sitemap.xml" || route === "/llms.txt" || route === "/llms-full.txt") { res.writeHead(302, { Location: "/app" }); return res.end(); }
    }
    if (route === "/app") return sendFile(res, path.join(PUBLIC_DIR, "index.html"));
    if (SITE_PAGES[route]) return sendFile(res, path.join(PUBLIC_DIR, "site", SITE_PAGES[route]));
    const file = path.normalize(path.join(PUBLIC_DIR, url.pathname));
    if (!file.startsWith(PUBLIC_DIR + path.sep)) { threat(req, "path traversal"); res.writeHead(403); return res.end(); }
    fs.readFile(file, (err, buf) => {
      if (err) { if (PROBE_PATH.test(url.pathname)) threat(req, "scanner probe " + url.pathname.slice(0, 40)); return sendFile(res, path.join(PUBLIC_DIR, "site", "404.html"), 404); }
      res.writeHead(200, { "Content-Type": MIME[path.extname(file)] || "application/octet-stream" });
      res.end(buf);
    });
  } catch (e) {
    const big = e && e.code === 413;
    if (big) res.setHeader("Connection", "close");
    sendJson(res, big ? 413 : 400, { error: big ? "too large" : "bad request" });
  }
});

// ---------- WebSocket ----------
// Two kinds of sockets, same endpoint:
//  * an INBOX socket proves it owns an ID (signs a challenge) and receives that ID's envelopes;
//  * a DROP socket never identifies itself and only posts sealed envelopes to an ID.
// The app sends through a drop socket, so the server cannot link a message to its sender.
const wss = new WebSocketServer({
  server, path: "/ws", maxPayload: MAX_ENV + 4096,
  verifyClient: (_info, done) => done(wss.clients.size < MAX_CONNS && !(wss.clients.size > 200 && memTight()), 503, "busy"), // refuse at the handshake (VAPT fix W08)
});
const online = new Map();
const deliver = (id, obj) => { const s = JSON.stringify(obj); for (const ws of online.get(id) || []) if (ws.readyState === 1) ws.send(s); };
const randomId = () => b64(webcrypto.getRandomValues(new Uint8Array(32)));

// ---------- post-quantum channel inside the connection (7.13) ----------
// Browsers can only use ML-KEM-768 in HTTPS today. So every app connection also sets up its own channel with a
// fresh ML-KEM-1024 key made for that connection only (NSA CNSA 2.0 level): after one exchange, every frame in
// both directions is AES-256-GCM encrypted with keys only this connection has, numbered so nothing can be
// replayed or reordered. It protects what HTTPS protects (which ID you are, who your messages are for, when),
// at the 1024 level, even against someone recording traffic for a future quantum computer. Older apps skip it.
let KEMSRV = null;
import("@noble/post-quantum/ml-kem.js").then((m) => { KEMSRV = m.ml_kem1024; }).catch(() => {});
const tunIv = (n) => { const b = Buffer.alloc(12); b.writeBigUInt64BE(n, 4); return b; };
function tunnelUp(ws, ctB64) {
  const ct = unb64(String(ctB64 || "")); if (ct.length !== 1568 || !ws.kemSk) return false;
  const ss = KEMSRV.decapsulate(ct, ws.kemSk); ws.kemSk.fill(0); ws.kemSk = null;
  const salt = Buffer.from(ws.nonce), kr = Buffer.from(crypto.hkdfSync("sha384", ss, salt, "rz-ws1 c2s", 32)), ks = Buffer.from(crypto.hkdfSync("sha384", ss, salt, "rz-ws1 s2c", 32)); ss.fill(0);
  let cr = 0n, cs = 0n; const raw = ws.send.bind(ws);
  ws.tunOpen = (buf) => { const n = cr++, d = crypto.createDecipheriv("aes-256-gcm", kr, tunIv(n)); d.setAuthTag(buf.subarray(buf.length - 16)); return Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]).toString("utf8"); };
  ws.send = (str) => { const n = cs++, c = crypto.createCipheriv("aes-256-gcm", ks, tunIv(n)); raw(Buffer.concat([c.update(Buffer.from(String(str), "utf8")), c.final(), c.getAuthTag()])); };
  ws.tun = true; return true;
}
// RZ-ABCE40: a message sent all but its last byte used to sit in memory uncounted (200 sockets x 6 MB killed a 1 GB server).
// Every byte received but not yet part of a finished message now counts against one shared budget; when it is used up,
// the socket holding the most unfinished bytes is closed. Normal traffic finishes its messages and never gets near it.
const INFLIGHT_MAX = +process.env.INFLIGHT_MAX || Math.min(256, Math.max(48, Math.round(RAM_MB * 0.12))) * 1048576;
let inflight = 0; const halfSent = new Set();
function inflightTrack(ws, sock) {
  sock.rzIn = 0; halfSent.add(sock);
  const done = () => { inflight -= sock.rzIn; sock.rzIn = 0; };
  sock.on("data", (b) => {
    sock.rzIn += b.length; inflight += b.length;
    if (inflight <= INFLIGHT_MAX) return;
    let worst = sock; for (const x of halfSent) if (x.rzIn > worst.rzIn) worst = x;
    inflight -= worst.rzIn; worst.rzIn = 0; halfSent.delete(worst); worst.destroy();
  });
  ws.on("message", done); ws.on("ping", done); ws.on("pong", done);
  sock.on("close", () => { if (halfSent.delete(sock)) done(); });
}
wss.on("connection", (ws, req) => {
  try { inflightTrack(ws, req.socket); } catch {}
  ws.host = String((req && req.headers && req.headers.host) || "").toLowerCase().slice(0, 200); // the address the app connected to
  ws.nonce = randomId(); ws.uid = null; ws.bucket = { t: Date.now(), n: 0 }; ws.last = Date.now();
  let pk = null; if (KEMSRV) { try { const kp = KEMSRV.keygen(); ws.kemSk = kp.secretKey; pk = b64(kp.publicKey); } catch {} }
  ws.send(JSON.stringify({ t: "challenge", nonce: ws.nonce, ...(pk ? { pk } : {}) }));

  ws.on("message", async (raw, isBinary) => { try { await onFrame(ws, raw, isBinary); } catch { /* never let one bad frame take the server down (VAPT fix W09) */ } });
  async function onFrame(ws, raw, isBinary) {
    const now = Date.now(); ws.last = now;
    if (now - ws.bucket.t > 5000) ws.bucket = { t: now, n: 0 };
    if (++ws.bucket.n > 40) return; // flood: silently drop
    if (ws.tun) { if (!isBinary) return; try { raw = ws.tunOpen(raw); } catch { return ws.close(); } } // inside the channel only sealed frames count
    else if (isBinary) return;
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (!m || typeof m !== "object" || Array.isArray(m)) return;
    if (m.t === "pq") { if (!ws.tun && !ws.uid && KEMSRV) { try { if (!tunnelUp(ws, m.ct)) ws.close(); } catch { ws.close(); } } return; }

    if (m.t === "auth") {
      await plansReady; // the main-phone pins live in the state file
      const id = String(m.id || "").toUpperCase();
      const u = validId(id) && db.users[id];
      // v3 binds the answer to this server's address, so a server you visit can't pass your answer on to another (RZ-0541D1).
      // An ID that has signed in with v3 is never accepted with the older form again.
      const a3 = m.v === 3, msg = a3 ? `gc3-auth:${ws.host}|${ws.nonce}` : "gc2-auth:" + ws.nonce;
      if (!u || (!a3 && u.a3) || !(await verify(unb64(u.sign), m.sig, new TextEncoder().encode(msg)))) return ws.send(JSON.stringify({ t: "error", error: "auth failed" }));
      if (a3 && !u.a3) { u.a3 = true; save(); }
      const dev = m.dev ? String(m.dev) : "";
      if (dev && !(DEV_RE.test(dev) && u.devs && u.devs[dev])) return ws.send(JSON.stringify({ t: "error", error: "auth failed" })); // unknown or unlinked device
      const mk = !dev && mainKey(id); // the main phone of an ID with linked devices also proves it holds the main-phone key
      if (mk && !(await verify(unb64(mk), m.msig, new TextEncoder().encode(`gc3-main:${ws.host}|${ws.nonce}`)))) return ws.send(JSON.stringify({ t: "error", error: "main key" }));
      const addr = dev ? id + "." + dev : id;
      if (ws.addr && ws.addr !== addr && online.has(ws.addr)) { online.get(ws.addr).delete(ws); if (!online.get(ws.addr).size) online.delete(ws.addr); } // audit L2
      if (ws.uid !== id) { ws.tier = "free"; ws.org = null; ws.tierExp = 0; ws.seatKey = null; } // a plan belongs to the ID that showed it
      ws.uid = id; ws.dev = dev; ws.addr = addr; ws.nonce = randomId(); // the same signed answer can't be used again on this connection
      if (!online.has(addr)) online.set(addr, new Set());
      online.get(addr).add(ws);
      const mine = dev ? u.devs[dev].spk : u.spk;
      ws.send(JSON.stringify({ t: "ready", spk: mine && mine.id, ep: db.epoch, ...(dev ? {} : { mk: !!mk, ...(u.devGone && u.devGone.length ? { devGone: u.devGone } : {}) }), ...(u.dl ? { dl: u.dl } : {}), ...(u.staff ? { staff: true, server: isPrivate() ? String(plans.priv.name || "") : "" } : {}) }));
      for (const q of db.queue[addr] || []) { if (ws.bufferedAmount > 64 * 1024 * 1024) break; ws.send(JSON.stringify({ t: "msg", mid: q.mid, env: q.env })); } // a slow reader can't make the server buffer without end
      await plansReady; legacyPush(ws, id); // legacy letters released to this person
      return;
    }

    if (m.t === "legacyack" && ws.uid && Array.isArray(m.lids)) { // the heir's app has opened and saved them
      const l = plans && plans.legacyOut && plans.legacyOut[ws.uid]; if (!l) return;
      const keep = l.filter((x) => !m.lids.includes(x.lid)); if (keep.length) plans.legacyOut[ws.uid] = keep; else delete plans.legacyOut[ws.uid];
      savePlans(); return;
    }
    if (m.t === "drop") { // anonymous: no sender recorded anywhere
      const [toId, toDev] = String(m.to || "").split(".");
      const to = toDev ? toId.toUpperCase() + "." + toDev : toId.toUpperCase(), tu = validId(toId.toUpperCase()) && db.users[toId.toUpperCase()];
      if (!tu || (toDev ? !(DEV_RE.test(toDev) && tu.devs && tu.devs[toDev]) : !tu.spk) || typeof m.env !== "string" || m.env.length > MAX_ENV || typeof m.mid !== "string" || !/^[A-Za-z0-9_-]{8,40}$/.test(m.mid)) {
        return ws.send(JSON.stringify({ t: "error", error: "not delivered", mid: m.mid }));
      }
      const q = (db.queue[to] = db.queue[to] || []);
      if (!q.some((x) => x.mid === m.mid)) {
        // VAPT fix W06: never evict waiting messages. A full queue or a burst refuses NEW drops
        // ("busy"); the sender's app keeps the message and retries later.
        const r = dropRate.get(to) || { t: now, n: 0 }; if (now - r.t > 60000) { r.t = now; r.n = 0; }
        const qBytes = q.reduce((n, x) => n + x.env.length, 0);
        // Shared store (RZ-9806B0, 4325C7, B6E565, CCC4A8): anonymous senders can't be told apart, so big envelopes may use
        // only 60% of it, and ordinary messages (and anything for someone online now, which is fetched in seconds) keep the rest.
        const big = m.env.length > 256 * 1024, cap = online.has(to) ? GLOBAL_QUEUE_BYTES * 1.1 : big ? GLOBAL_QUEUE_BYTES * 0.6 : GLOBAL_QUEUE_BYTES;
        const conn = (ws.dropBytes = (ws.dropBytes || 0) + m.env.length) > DROP_CONN_BYTES && !online.has(to); // one connection: at most ~1/4 of the store for people who are offline
        if (++r.n > DROPS_PER_MIN || (!online.has(to) && memTight()) || q.length >= MAX_QUEUE || qBytes + m.env.length > MAX_QUEUE_BYTES || (big ? bigBytes : queueBytes) + m.env.length > cap || queueBytes + m.env.length > GLOBAL_QUEUE_BYTES * 1.1 || conn) {
          ws.dropBytes -= m.env.length;
          dropRate.set(to, r); return ws.send(JSON.stringify({ t: "error", error: "busy", mid: m.mid }));
        }
        dropRate.set(to, r);
        q.push({ mid: m.mid, env: m.env, exp: now + QUEUE_TTL }); queueBytes += m.env.length; if (big) bigBytes += m.env.length; save();
        if (plans) { dayRec().env++; dailyDirty = true; }
        deliver(to, { t: "msg", mid: m.mid, env: m.env });
        if (!online.has(to) && !toDev) sendPush(to, m.ring === 1);
      }
      return ws.send(JSON.stringify({ t: "queued", mid: m.mid }));
    }

    if (!ws.uid) return;
    if (m.t === "ack") { // recipient has it: destroy the server copy
      const q = db.queue[ws.addr];
      if (q) { const i = q.findIndex((x) => x.mid === m.mid); if (i >= 0) { unq(q[i].env.length); q.splice(i, 1); if (!q.length) delete db.queue[ws.addr]; save(); } }
      return;
    }
    if (m.t === "uptoken") { // one-time upload permission for a large file ("blob") or a device move ("move")
      const kind = m.kind === "move" ? "move" : m.kind === "legacy" ? "legacy" : "blob", token = randomId().replace(/[+/=]/g, "").slice(0, 32);
      // security fix (Dec 2026): unused tokens used to pile up without limit (memory exhaustion)
      let mine = 0; for (const x of upTokens.values()) if (x.uid === ws.uid && x.exp > Date.now()) mine++;
      if (mine >= UP_PER_ID || upTokens.size >= UP_TOTAL) return ws.send(JSON.stringify({ t: "uptoken", kind, error: "busy" }));
      const live = ws.tier && ws.tier !== "free" && ws.tierUid === ws.uid && +ws.tierExp > Date.now() && !(ws.seatKey && plans.revokedSet.has(ws.seatKey));
      if (!live && ws.tier && ws.tier !== "free") ws.tier = "free"; // expired or removed while connected
      upTokens.set(token, { uid: ws.uid, kind, tier: live ? ws.tier : "free", exp: Date.now() + 10 * 60 * 1000 });
      return ws.send(JSON.stringify({ t: "uptoken", kind, token }));
    }
    if (m.t === "turn") { // short-lived relay credentials for calls, only for signed-in IDs
      if (plans) { dayRec().calls++; dailyDirty = true; }
      const secret = process.env.TURN_SECRET, host = process.env.TURN_HOST;
      if (secret && host) {
        // Each ID gets its own relay user name (a daily pseudonym, not the ID), so the relay's per-user limit applies per
        // person instead of to everyone together: one account can no longer take every relay slot (RZ-E6F937, RZ-C1C2F7).
        const who = crypto.createHmac("sha256", Buffer.from(plans.mac, "base64")).update("turn|" + ws.uid + "|" + new Date().toISOString().slice(0, 10)).digest("base64url").slice(0, 12);
        const username = Math.floor(Date.now() / 1000 + 6 * 3600) + ":" + who;
        const credential = crypto.createHmac("sha1", secret).update(username).digest("base64");
        return ws.send(JSON.stringify({ t: "turn", relay: true, iceServers: [{ urls: [`turn:${host}:3478?transport=udp`, `turn:${host}:3478?transport=tcp`, ...(/^\d{2,5}$/.test(process.env.TURN_TLS_PORT || "") ? [`turns:${host}:${process.env.TURN_TLS_PORT}?transport=tcp`] : [])], username, credential }] }));
      }
      if (process.env.CALLS_INSECURE_TEST === "1") return ws.send(JSON.stringify({ t: "turn", relay: false, iceServers: [] })); // local testing only
      return ws.send(JSON.stringify({ t: "turn", error: "calls not set up" }));
    }
    if (m.t === "push") { // opt-in wake-up notifications; null = turn off
      const u = db.users[ws.uid]; if (!u) return;
      if (m.endpoint === null) { delete u.push; delete u.pushKeys; } else if (validPushUrl(String(m.endpoint || ""))) {
        u.push = String(m.endpoint);
        const k = m.keys || {};
        if (typeof k.p256dh === "string" && typeof k.auth === "string" && k.p256dh.length < 120 && k.auth.length < 40) u.pushKeys = { p256dh: k.p256dh, auth: k.auth }; else delete u.pushKeys;
        if (typeof m.pk === "string" && unb64(m.pk).length === 32) u.pushK = m.pk; else delete u.pushK; // inner AES-256 key (7.13)
      }
      save(); return;
    }
    if (m.t === "wake") { // Android app: ring when closed (null = off). Only a hash of the secret is kept.
      const u = db.users[ws.uid]; if (!u) return;
      if (m.token === null) { const c = u.wake && wakeConns.get(u.wake); if (c) try { c.end(); } catch {} delete u.wake; wakeIdx.t = 0; }
      else if (WAKE_RE.test(String(m.token || ""))) { u.wake = wakeHash(String(m.token)); wakeIdx.t = 0; }
      save(); return;
    }
    if (m.t === "spk") { // rotate signed prekey (forward secrecy)
      const u = db.users[ws.uid];
      if (u && (await devSpkOk(unb64(u.sign), m.spk, ws.dev))) {
        if (ws.dev) { if (u.devs && u.devs[ws.dev]) u.devs[ws.dev].spk = pubSpk(m.spk); } else u.spk = pubSpk(m.spk);
        save();
      }
      return;
    }
    if (m.t === "devs") { // a new signed list of this ID's linked devices (add or remove a device)
      const u = db.users[ws.uid]; if (!u) return;
      if (ws.dev) return ws.send(JSON.stringify({ t: "devs", ok: false, dl: u.dl || null })); // only the main phone manages devices
      let ok = await devListOk(unb64(u.sign), ws.uid, m.dl);
      const pin = mainKey(ws.uid);
      if (ok && pin) ok = await verify(unb64(pin), m.msig, devsMsg(ws.uid, m.dl));
      else if (ok && typeof m.mk === "string" && unb64(m.mk).length === RAW_LEN && (await verify(unb64(m.mk), m.msig, devsMsg(ws.uid, m.dl)))) {
        plans.mk = plans.mk || {}; plans.mk[hid(ws.uid)] = m.mk; savePlans(); // first device list from an updated main phone: pin its key
      }
      ok = ok && setDevList(u, ws.uid, m.dl);
      if (ok) save();
      return ws.send(JSON.stringify({ t: "devs", ok: !!ok, dl: u.dl || null }));
    }
    if (m.t === "pass") { // show a Plus/Work pass; the answer says which plan this connection gets
      await plansReady;
      const r = await planFor(ws, m).catch(() => ({ tier: "free" }));
      ws.tier = r.tier; ws.org = r.org; ws.tierExp = r.exp || 0; ws.tierUid = ws.uid; ws.seatKey = r.work && m.cert ? r.org + ":" + m.cert.cid : null;
      // a pass from before 7.13 that is still good: hand back the same pass with its keyed hash added
      if (r.tier !== "free" && m.pass && typeof m.pass.mac !== "string") { const { id, tier, exp, seats, org } = m.pass; r.upgraded = await signPass({ id, tier, exp: +exp, ...(seats !== undefined ? { seats } : {}), ...(org !== undefined ? { org } : {}) }); }
      return ws.send(JSON.stringify({ t: "plan", ...r }));
    }
    if (m.t === "redeem") { // turn a voucher code into a pass for this ID
      await plansReady;
      const now = Date.now(), f = redeemFails.get(ws.uid) || { n: 0 };
      if (f.n >= 10) return ws.send(JSON.stringify({ t: "redeemed", error: "Too many wrong codes. Try again in an hour" }));
      const v = readCode(m.code);
      if (!v) { f.n++; redeemFails.set(ws.uid, f); return ws.send(JSON.stringify({ t: "redeemed", error: "That code isn't valid. Check it and try again" })); }
      const sk = v.spent;
      // blind Plus codes rest on P-384 maths; whatever happens to that, codes can never be redeemed beyond the number paid for
      if (v.blind && (plans.redeemed[`plus-${v.months}m`] || 0) >= (plans.issued[`plus-${v.months}m`] || 0)) return ws.send(JSON.stringify({ t: "redeemed", error: "This code can't be checked right now. Write to us and we'll sort it out" }));
      if (plans.spentSet.has(sk) || redeeming.has(sk)) return ws.send(JSON.stringify({ t: "redeemed", error: "This code has already been used" }));
      redeeming.add(sk);
      try {
      const su = Object.values(plans.setups || {}).find((x) => x.spent === sk); // a firm setup link stops working when it expires
      if (su && now > su.exp) return ws.send(JSON.stringify({ t: "redeemed", error: "This setup link has expired. Ask Raazdar for a new one" }));
      let orgPub;
      if (v.tier === "work") { orgPub = orgKeyOk(m.org) ? m.org : null; if (!orgPub) return ws.send(JSON.stringify({ t: "redeemed", error: "bad request" })); }
      // RZ-09A1DC: check the code fits this account BEFORE it is spent
      if (v.tier === "work" && m.coadmin) return ws.send(JSON.stringify({ t: "redeemed", error: "Only your organisation's owner can use a Work code. Give it to them: it is still unused." }));
      const held = m.cur && (await passOk(m.cur)) && m.cur.id === ws.uid && +m.cur.exp > now ? m.cur : null;
      if (held && held.tier === "work" && v.tier === "plus" && !m.force) return ws.send(JSON.stringify({ t: "redeemed", error: "This is a Plus code and you have a Work plan, which already includes Plus. The code is still unused: give it to someone else.", plusOnWork: true }));
      // renewing: time is added to a valid pass of the same kind (and a Work pass keeps its organisation)
      let base = now, seats = v.seats;
      const cur = held && held.tier === v.tier ? held : null;
      if (cur) {
        base = +cur.exp;
        if (v.tier === "work") {
          orgPub = cur.org; const have = Math.max(0, (cur.seats || 1) - 1); // the pass counts the owner too (RZ-8ED0E5, F1908B, CEFC7E, FE8C8F)
          if (v.seats < have) return ws.send(JSON.stringify({ t: "redeemed", error: `This code covers ${v.seats} colleague${v.seats === 1 ? "" : "s"}, but your organisation has ${have}. Use a code for at least ${have}: this one is still unused.` }));
        }
      }
      const p = { id: ws.uid, tier: v.tier, exp: Math.round(base + v.months * MONTH), ...(v.tier === "work" ? { seats: seats + 1, org: orgPub } : {}) }; // +1: the admin's own seat
      plans.spentSet.add(sk); bump(plans.redeemed, `${v.tier}-${v.months}m`);
      const signed = await signPass(p); plans.passOf = plans.passOf || {}; plans.passOf[sk] = passHash(signed); savePlans(); // so a refund can cancel the pass
      return ws.send(JSON.stringify({ t: "redeemed", pass: signed }));
      } finally { redeeming.delete(sk); }
    }
    if (m.t === "orgrekey") { // the owner gives the firm a new key after an admin leaves (RZ-821609): the old key stops counting
      await plansReady;
      const p = m.pass;
      if (!(await passOk(p)) || p.id !== ws.uid || p.tier !== "work" || !p.org || +p.exp <= Date.now() || !orgKeyOk(m.npub) || m.npub === p.org) return ws.send(JSON.stringify({ t: "orgrekeyed", error: "bad request" }));
      const old = orgIdOf(p.org);
      if (!(await verify(unb64(p.org), m.osig, new TextEncoder().encode(`rzrekey1|${old}|${m.npub}`)))) return ws.send(JSON.stringify({ t: "orgrekeyed", error: "bad request" }));
      plans.revokedOrg = [...new Set([...(plans.revokedOrg || []), old])].slice(-20000);
      plans.revokedPass = [...new Set([...(plans.revokedPass || []), passHash(p)])].slice(-20000);
      const np = await signPass({ id: p.id, tier: "work", exp: +p.exp, seats: p.seats, org: m.npub }); savePlans();
      return ws.send(JSON.stringify({ t: "orgrekeyed", pass: np }));
    }
    if (m.t === "revoke") { // Work admin removes a colleague's seat (stored only as org + random certificate number)
      await plansReady;
      const p = m.pass;
      if (!(await passOk(p)) || p.tier !== "work" || !p.org || typeof m.cid !== "string" || !/^[A-Za-z0-9_-]{8,32}$/.test(m.cid)) return ws.send(JSON.stringify({ t: "revoked", error: "bad request" }));
      const org = orgIdOf(p.org);
      if ((plans.revokedOrg || []).includes(org)) return ws.send(JSON.stringify({ t: "revoked", error: "not an admin" }));
      // the owner (pass holder) may revoke directly; co-admins prove they hold the organisation key
      if (p.id !== ws.uid && !(await verify(unb64(p.org), m.osig, new TextEncoder().encode(`rzrevoke1|${org}|${m.cid}`)))) return ws.send(JSON.stringify({ t: "revoked", error: "not an admin" })); plans.revokedSet.add(org + ":" + m.cid);
      for (const [k, v] of seatsInUse) if (k.startsWith(org + ":") && v.cid === m.cid) seatsInUse.delete(k);
      savePlans(); return ws.send(JSON.stringify({ t: "revoked", cid: m.cid }));
    }
    if (m.t === "delete_account") {
      const u = db.users[ws.uid];
      if (ws.dev) { // a linked device erasing itself removes only itself
        if (u && u.devs) delete u.devs[ws.dev]; if (u) u.devGone = [...new Set([...(u.devGone || []), ws.dev])].slice(-8); dropQueue(ws.addr); save();
        ws.send(JSON.stringify({ t: "deleted" })); return ws.close();
      }
      for (const d of Object.keys((u && u.devs) || {})) dropQueue(ws.uid + "." + d);
      for (const ws2 of wss.clients) if (ws2.uid === ws.uid && ws2.dev) try { ws2.close(4004, "unlinked"); } catch {}
      if (u && u.dl) { gone.set(ws.uid, Date.now()); for (const [k, t] of gone) if (Date.now() - t > 30 * 864e5) gone.delete(k); }
      plans.mk = plans.mk || {}; plans.mk[hid(ws.uid)] = [Date.now()]; savePlans(); // erased for good: nobody can bring this ID back (not even with its public keys)
      for (const [k, b] of blobs) if (b.own === ws.uid) { blobBytes -= b.buf.length; blobs.delete(k); } // its uploaded files go too (RZ-9B3554)
      for (const [k, t] of upTokens) if (t.uid === ws.uid) upTokens.delete(k);
      delete db.users[ws.uid]; dropQueue(ws.uid); save(); wakeIdx.t = 0;
      ws.send(JSON.stringify({ t: "deleted" })); ws.close();
    }
  }

  ws.on("close", () => {
    if (ws.addr && online.has(ws.addr)) { online.get(ws.addr).delete(ws); if (!online.get(ws.addr).size) online.delete(ws.addr); }
  });
  ws.on("error", () => {});
});
setInterval(() => {
  const now = Date.now();
  wss.clients.forEach((ws) => {
    if (!ws.uid && now - (ws.last || 0) > IDLE_MS) return ws.terminate(); // silent anonymous sockets
    if (ws.readyState === 1) ws.ping();
  });
}, 25000);
process.on("unhandledRejection", () => {}); // defence in depth: never crash on a stray promise

server.listen(PORT, HOST, () => {
  // The only log line. No requests, IDs or addresses are ever logged.
  console.log(`Raazdar v5 listening on ${HOST}:${PORT} (storage: ${persistent ? "disk" : "RAM only"})`);
});
if (ADMIN_PORT) { // the owner panel's private door, reached through Tailscale (see ADMIN_PORT): the panel and nothing else
  const adm = http.createServer((req, res) => {
    req.socket.rzAdmin = true; const p = new URL(req.url, "http://x").pathname;
    if (p === "/admin" || p === "/admin/" || /^\/admin\/[a-z]+\.(js|css)$/.test(p) || p.startsWith("/api/admin/") || p === "/icon.svg" || p === "/qr.js") return server.emit("request", req, res);
    if (p === "/") { res.writeHead(302, { Location: "/admin" }); return res.end(); }
    res.writeHead(404, { "Content-Type": "text/plain" }); res.end("Not found");
  });
  adm.on("error", () => {}); adm.listen(ADMIN_PORT, "127.0.0.1");
}
if (ONION_PORT) { // the same app for Tor, on its own port (see ONION_PORT)
  const onion = http.createServer((req, res) => { req.socket.rzOnion = true; server.emit("request", req, res); });
  onion.on("upgrade", (req, socket, head) => {
    req.socket.rzOnion = true;
    if (new URL(req.url, "http://x").pathname !== "/ws") return socket.destroy();
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
  });
  onion.on("error", () => {}); // port taken: the main port keeps working
  onion.listen(ONION_PORT, HOST);
}
