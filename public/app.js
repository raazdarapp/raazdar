// Raazdar client. All cryptography runs here, on the user's device.
//
// Encryption is HYBRID: classic + post-quantum. To read a message an attacker must break BOTH.
//   classic:       ECDH/ECDSA P-384, HKDF-SHA-384, AES-256-GCM   (NSA CNSA suite)
//   post-quantum:  ML-KEM-1024 (NIST FIPS 203; 768 with older apps)-> safe against "harvest now, decrypt later"
//
// Message protocol (X3DH-style prekeys + Signal-style sealed sender):
//  * Each user has an identity signing key, an identity DH key, and a signed prekey (P-384 + ML-KEM-768 + ML-KEM-1024)
//    that rotates every 24 h. Old prekeys are destroyed after 9 days -> forward secrecy.
//  * Every message uses a fresh ephemeral key E and a fresh ML-KEM encapsulation (ss):
//      outer key = HKDF(DH(E,SPK) || ss)                     -> hides the sender's ID from the server
//      inner key = HKDF(DH(E,SPK) || DH(IKd_sender,SPK) || ss) -> proves the sender to the recipient
//  * Everything is padded to fixed sizes; dummy "cover traffic" hides when you really talk.
// Device storage: two identical-looking encrypted vault slots in IndexedDB. One is your account;
// the other is random noise — or a hidden DECOY account opened by a different passcode.
"use strict";
// Apple's WebKit (Onion Browser / every iPhone browser) hides crypto.subtle on http://….onion pages,
// although Tor already encrypts and authenticates .onion connections. There we use our bundled,
// audited implementation (pq.js), which is byte-for-byte compatible with the browser's own.
const IS_ONION = /\.onion$/i.test(location.hostname);
const APP_VER = "Raazdar 7.18.1"; // the one place the version lives (server, update script and error screen read it); bump sw.js cache too
const BUILTIN_CRYPTO = !crypto.subtle && IS_ONION && !!(self.PQ && self.PQ.subtle);
const subtle = crypto.subtle || (BUILTIN_CRYPTO ? self.PQ.subtle : undefined);
const $ = (s) => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();

const CURVE = "P-384";
const ECDSA = { name: "ECDSA", namedCurve: CURVE }, ECDH = { name: "ECDH", namedCurve: CURVE }, SIG = { name: "ECDSA", hash: "SHA-384" };
const PBKDF2_ITER = 600000;
const SPK_ROTATE = 24 * 3600e3, SPK_KEEP = 9 * 24 * 3600e3;
const PAD_BUCKETS = [1024, 4096, 16384, 65536, 262144, 524288, 1048576, 2097152, 3145728, 4194304];
const VAULT_BUCKET = 65536;
const autoLockMs = () => { const m = S && S.settings ? S.settings.autolock : undefined; return m === 0 ? Infinity : (m || 3) * 60e3; }; // chosen in You → Unlock & auto-lock
const MAX_FAILS = 10;
const MIN_PASS = 10;
// VAPT fix K2: a stolen vault can be attacked offline, so refuse passcodes that are short or trivially guessable
function weakPass(p) {
  if (p.length < MIN_PASS) return `Use at least ${MIN_PASS} characters — a few random words is best`;
  if (/^(.)\1+$/.test(p) || /^(0123456789|1234567890|qwertyuiop|password|asdfghjkl)/i.test(p)) return "Too easy to guess — try a few random words";
  if (new Set(p).size < 5) return "Too repetitive — try a few random words";
  return "";
}
const MAX_PHOTO = 420 * 1024;
const MAX_ENV = 6 * 1024 * 1024; // must match the server
const MAX_FILE = () => (STORAGE_MODE === "indexeddb" ? 2 * 1048576 : 400 * 1024); // small vault when the browser only allows localStorage
const MAX_VOICE_S = 120;
const INLINE_MAX = 1024 * 1024, BIG_MAX = 64 * 1024 * 1024; // bigger files go through the encrypted media store

// ---------------- byte helpers ----------------
const b64 = (buf) => { const a = buf instanceof Uint8Array ? buf : new Uint8Array(buf); let s = ""; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = (s) => { const bin = atob(s); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; };
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const rid = (n = 12) => b64(rand(n)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const B32 = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function base32(bytes) { let bits = 0, val = 0, out = ""; for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) % B32.length]; bits -= 5; } } return out; }
async function idFromSignKey(raw) { const h = new Uint8Array(await subtle.digest("SHA-384", raw)); return base32(h.slice(0, 10)).slice(0, 16).match(/.{4}/g).join("-"); }
// 16 characters ≈ 79 bits: forging a key that matches someone's ID is out of reach (VAPT fix K1)
const ID_RE = /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/;
const ID_FIND = /[A-Z2-9]{4}-?[A-Z2-9]{4}-?[A-Z2-9]{4}-?[A-Z2-9]{4}/;
const GID_RE = /^G[A-Za-z0-9_-]{8,24}$/, MID_RE = /^[A-Za-z0-9_-]{4,40}$/; // VAPT fix C02/C03
const safeMid = (x) => (typeof x === "string" && MID_RE.test(x) ? x : rid(12));

// Proof-of-work for signup (VAPT fix W07): makes creating accounts in bulk expensive.
// A small, allocation-free SHA-256 core: also used for the vault key on phones whose browser
// hides WebCrypto (Onion Browser), where every hash runs in plain JavaScript, often without JIT.
const SHA_K = Int32Array.from([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const SHA_IV = Int32Array.from([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
// compress one 64-byte block (first 16 words of W) into state H, in place
function shaBlock(H, W) {
  for (let i = 16; i < 64; i++) { const a = W[i - 15], b = W[i - 2]; W[i] = ((((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) + W[i - 16] + (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10)) + W[i - 7]) | 0; }
  let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + SHA_K[i] + W[i]) | 0;
    const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
}
// hash bytes `m` continuing from state H (already absorbed `done` bytes); returns new state
function shaFinish(H0, m, done) {
  const H = Int32Array.from(H0), W = new Int32Array(64), l = m.length, nb = ((l + 9 + 63) >> 6) << 6, p = new Uint8Array(nb);
  p.set(m); p[l] = 0x80; const bits = (done + l) * 8; p[nb - 4] = bits >>> 24; p[nb - 3] = bits >>> 16; p[nb - 2] = bits >>> 8; p[nb - 1] = bits;
  for (let o = 0; o < nb; o += 64) { for (let i = 0; i < 16; i++) W[i] = (p[o + 4 * i] << 24) | (p[o + 4 * i + 1] << 16) | (p[o + 4 * i + 2] << 8) | p[o + 4 * i + 3]; shaBlock(H, W); }
  return H;
}
function shaAbsorb(m) { // hash the whole 64-byte blocks of m; returns [state, leftover bytes]
  const H = Int32Array.from(SHA_IV), W = new Int32Array(64), full = m.length & ~63;
  for (let o = 0; o < full; o += 64) { for (let i = 0; i < 16; i++) W[i] = (m[o + 4 * i] << 24) | (m[o + 4 * i + 1] << 16) | (m[o + 4 * i + 2] << 8) | m[o + 4 * i + 3]; shaBlock(H, W); }
  return [H, m.subarray(full), full];
}
const sha256 = (m) => Array.from(shaFinish(SHA_IV, m, 0), (x) => x >>> 0);
let powStop = false;
async function solvePow(sign, bits) {
  const [mid, rest, done] = shaAbsorb(enc.encode("gc-pow:" + sign + ":")); // hash the fixed prefix only once
  const tail = new Uint8Array(rest.length + 16); tail.set(rest);
  for (let n = 0; ; n++) {
    const ns = n.toString(36); for (let i = 0; i < ns.length; i++) tail[rest.length + i] = ns.charCodeAt(i);
    const h = shaFinish(mid, tail.subarray(0, rest.length + ns.length), done)[0];
    if ((h >>> (32 - bits)) === 0) return ns;
    if ((n & 4095) === 4095) { await sleep(0); if (powStop) throw new Error("stopped"); } // keep the page responsive
  }
}
// PBKDF2-HMAC-SHA-256, 32-byte output (gives exactly the same result as WebCrypto's PBKDF2)
async function pbkdf2s256(pass, salt, iter) {
  let key = pass.length > 64 ? Uint8Array.from(sha256(pass).flatMap((x) => [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255])) : pass;
  const kp = new Uint8Array(64); kp.set(key);
  const pad = (v) => shaAbsorb(kp.map((x) => x ^ v))[0];
  const IP = pad(0x36), OP = pad(0x5c), W = new Int32Array(64), I = new Int32Array(8), O = new Int32Array(8), T = new Int32Array(8);
  const hmacWords = (U) => { // U (8 words, 32-byte message) -> HMAC, in place
    I.set(IP); W.fill(0); W.set(U); W[8] = 0x80000000 | 0; W[15] = 768; shaBlock(I, W);
    O.set(OP); W.fill(0); W.set(I); W[8] = 0x80000000 | 0; W[15] = 768; shaBlock(O, W); U.set(O);
  };
  const s1 = concat(salt, new Uint8Array([0, 0, 0, 1]));
  const inner = shaFinish(IP, s1, 64), U = new Int32Array(8);
  const outer = shaFinish(OP, Uint8Array.from(Array.from(inner).flatMap((x) => [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255])), 64);
  U.set(outer); T.set(U);
  for (let i = 1; i < iter; i++) { hmacWords(U); for (let j = 0; j < 8; j++) T[j] ^= U[j]; if ((i & 1023) === 0) await sleep(0); }
  return Uint8Array.from(Array.from(T).flatMap((x) => [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255]));
}

// ---------------- native Android app bridge (absent in a browser) ----------------
// In the Android app the code is bundled INSIDE the app (never downloaded), and the server
// address is configured once. In a browser, the server is wherever the page came from.
const NATIVE = window.GhostNative || null;
const IOS_APP = (() => { try { return !!(NATIVE && NATIVE.platform && NATIVE.platform() === "ios"); } catch { return false; } })(); // the iPhone app (bundled code, no /app or /wipe pages inside it)
const BASE = () => (NATIVE ? String(NATIVE.server() || "").replace(/\/+$/, "") : location.origin);
window.ghostMeshReceive = (to, mid, env) => { if (S && !wiping && to === S.me.id) onEnvelope({ mid, env }, true); };

// ---------------- crypto primitives ----------------
const importPub = (raw, alg, usages = []) => subtle.importKey("raw", raw, alg, false, usages);
const dh = async (priv, pub) => new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, priv, 384));
async function hkdf(ikm, salt, info) {
  const k = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey({ name: "HKDF", hash: "SHA-384", salt, info: enc.encode(info) }, k, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
const aesEnc = async (key, iv, data, aad) => new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, ...(aad ? { additionalData: aad } : {}) }, key, data));
const aesDec = async (key, iv, data, aad) => new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv, ...(aad ? { additionalData: aad } : {}) }, key, data));
// pad to a size bucket (padding lives INSIDE the encryption, so zeros are fine)
function padTo(data, size) { const o = new Uint8Array(size); new DataView(o.buffer).setUint32(0, data.length); o.set(data, 4); return o; }
function pad(str) { const d = enc.encode(str), need = d.length + 4; return padTo(d, PAD_BUCKETS.find((b) => b >= need) || Math.ceil(need / 65536) * 65536); }
function unpadBytes(b) { const n = new DataView(b.buffer, b.byteOffset).getUint32(0); return b.subarray(4, 4 + n); }
const unpad = (b) => dec.decode(unpadBytes(b));
async function randomBytes(n) { // fast, indistinguishable from ciphertext
  const k = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  return aesEnc(k, rand(12), new Uint8Array(Math.max(0, n - 16)));
}

// ---------------- small settings (localStorage) ----------------
const LS = {
  get: (k) => { try { return localStorage.getItem("gc3_" + k); } catch { return null; } },
  set: (k, v) => { try { localStorage.setItem("gc3_" + k, v); return true; } catch { return false; } },
  del: (k) => { try { localStorage.removeItem("gc3_" + k); } catch {} },
};

// ---------------- vault slots (IndexedDB) ----------------
const IDB = {
  db: null,
  open() {
    if (this.db) return Promise.resolve(this.db);
    return new Promise((res, rej) => {
      const r = indexedDB.open("gc", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => { this.db = r.result; res(this.db); }; r.onerror = () => rej(r.error);
    });
  },
  async get(k) { const db = await this.open(); return new Promise((res, rej) => { const r = db.transaction("kv").objectStore("kv").get(k); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); },
  async set(k, v) { const db = await this.open(); return new Promise((res, rej) => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").put(v, k); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }); },
};
// Some privacy browsers (Onion Browser on iPhone) switch IndexedDB off. Then the (already
// encrypted) vault is kept in localStorage, or — if that's blocked too — only in memory.
const MEM = new Map();
let STORAGE_MODE = window.indexedDB ? "indexeddb" : "local";
const FALLBACK = {
  async get(k) {
    if (STORAGE_MODE === "memory") return MEM.get(k);
    try { const v = localStorage.getItem("gc3_vault_" + k); return v ? fromB64Blob(v) : undefined; } catch { STORAGE_MODE = "memory"; return MEM.get(k); }
  },
  async set(k, v) {
    if (STORAGE_MODE !== "memory") { try { localStorage.setItem("gc3_vault_" + k, toB64Blob(v)); return; } catch { STORAGE_MODE = "memory"; } }
    MEM.set(k, v);
  },
};
if (!window.indexedDB) { IDB.get = FALLBACK.get; IDB.set = FALLBACK.set; }
// Large-file ciphertext (still encrypted; its key lives only inside the locked vault)
const MEDIA_MEM = new Map();
IDB.del = async function (k) { if (!window.indexedDB) return; const db = await this.open(); return new Promise((res) => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").delete(k); t.oncomplete = t.onerror = () => res(); }); };
const IDB_RAW = { get: IDB.get.bind(IDB), set: IDB.set.bind(IDB), del: (k) => IDB.del(k) };
async function mediaGet(id) { if (STORAGE_MODE === "indexeddb") { try { return await IDB_RAW.get("m:" + id); } catch {} } return MEDIA_MEM.get(id); }
async function mediaPut(id, ct) { MEDIA_MEM.set(id, ct); if (STORAGE_MODE === "indexeddb") { try { await IDB_RAW.set("m:" + id, ct); MEDIA_MEM.delete(id); } catch {} } }
let S = null, vaultKey = null, vaultSalt = null, slot = "a"; // S = decrypted state, memory only
const otherSlot = () => (slot === "a" ? "b" : "a");
// Vault key settings. Normal browsers: PBKDF2-SHA-384, 600k rounds (WebCrypto, fast).
// Built-in crypto (Onion Browser): PBKDF2-SHA-256 with rounds tuned to ~3 s on this phone,
// because plain JavaScript there can be 50–100× slower and 600k rounds would take minutes.
// Since 7.12 every new or re-locked vault uses Argon2id (46 MiB, 1 pass: OWASP's first recommendation). It needs
// a lot of memory per guess, so a stolen phone, laptop or backup file can't be attacked cheaply with graphics
// cards the way PBKDF2 can. Older vaults still open and are moved to Argon2id at the next unlock.
const A2 = { m: 47104, t: 1 };
const A2_OK = () => !!(self.PQ2 && self.PQ2.argon2id);
const a2Valid = (a) => !!a && Number.isInteger(a.m) && Number.isInteger(a.t) && a.m >= 8192 && a.m <= 262144 && a.t >= 1 && a.t <= 8; // a hostile backup can't make us allocate gigabytes
const kdfId = (k) => (k && k.a2 ? `a2:${k.a2.m}:${k.a2.t}` : `p:${k && k.iter}:${k && k.h}`);
let vaultKdf = A2_OK() ? { a2: { ...A2 } } : { iter: PBKDF2_ITER, h: "SHA-384" };
async function localKdf() {
  if (A2_OK()) return { a2: { ...A2 } };
  if (!BUILTIN_CRYPTO) return { iter: PBKDF2_ITER, h: "SHA-384" };
  const t = performance.now(); await pbkdf2s256(enc.encode("calibrate"), rand(16), 3000); const ms = Math.max(1, performance.now() - t);
  return { iter: Math.min(PBKDF2_ITER, Math.max(20000, Math.round((3000 * 3000) / ms / 1000) * 1000)), h: "SHA-256" };
}
async function deriveVaultKey(pass, salt, iter, h = "SHA-384", a2 = null) {
  if (a2) {
    if (!a2Valid(a2) || !A2_OK()) throw new Error("unsupported vault");
    const raw = await self.PQ2.argon2id(enc.encode(pass.normalize("NFKC")), salt, { m: a2.m, t: a2.t, p: 1, dkLen: 32 });
    try { return await subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]); } finally { raw.fill(0); }
  }
  if (h === "SHA-256" && BUILTIN_CRYPTO) return subtle.importKey("raw", await pbkdf2s256(enc.encode(pass.normalize("NFKC")), salt, iter), { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const base = await subtle.importKey("raw", enc.encode(pass.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey({ name: "PBKDF2", salt, iterations: iter, hash: h }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function sealVault(state = S, key = vaultKey, salt = vaultSalt, kdf = vaultKdf) {
  const data = enc.encode(JSON.stringify(state)), iv = rand(12);
  const ct = await aesEnc(key, iv, padTo(data, Math.ceil((data.length + 4) / VAULT_BUCKET) * VAULT_BUCKET), enc.encode("gc3-vault"));
  return kdf.a2 ? { v: 3, salt, a2: { ...kdf.a2 }, iv, ct } : { v: 3, salt, iter: kdf.iter, h: kdf.h, iv, ct };
}
async function openVault(blob, pass) {
  const kdf = blob.a2 ? { a2: { m: blob.a2.m, t: blob.a2.t } } : { iter: blob.iter, h: blob.h || "SHA-384" };
  const key = await deriveVaultKey(pass, blob.salt, kdf.iter, kdf.h, kdf.a2);
  const pt = await aesDec(key, blob.iv, blob.ct, enc.encode("gc3-vault")); // throws on wrong passcode / dummy slot
  return { state: JSON.parse(dec.decode(unpadBytes(pt))), key, salt: blob.salt, kdf };
}
const dummyLike = async (ctLen) => ({ v: 3, salt: rand(16), ...(vaultKdf.a2 ? { a2: { ...vaultKdf.a2 } } : { iter: vaultKdf.iter, h: vaultKdf.h }), iv: rand(12), ct: await randomBytes(ctLen) });
async function writeVault() {
  const blob = await sealVault();
  if (!S || wiping) return;
  if (WIN.passive || WIN.leaving) return;
  await IDB.set(slot, blob); winSay({ t: "saved" });
  // keep the empty slot the same size as the real one, so nobody can tell which slot is used
  if (S && S.settings.other === "dummy") await IDB.set(otherSlot(), await dummyLike(blob.ct.length));
}
let saveT = null, saving = Promise.resolve();
function persist() {
  if (WIN.passive || WIN.leaving) return; // a view-only window never writes; the live window does
  clearTimeout(saveT);
  saveT = setTimeout(() => { saving = saving.then(() => (S && !wiping ? writeVault() : null)).catch(() => toast("Couldn't save — device storage full?")); }, 250);
}
async function flush() { clearTimeout(saveT); await saving; if (S && !wiping && !WIN.passive && !WIN.leaving) await writeVault(); }
const toB64Blob = (b) => JSON.stringify({ v: 3, salt: b64(b.salt), ...(b.a2 ? { a2: { m: b.a2.m, t: b.a2.t } } : { iter: b.iter, ...(b.h && b.h !== "SHA-384" ? { h: b.h } : {}) }), iv: b64(b.iv), ct: b64(b.ct) });
const fromB64Blob = (s) => { const j = JSON.parse(s); return { v: 3, salt: unb64(j.salt), ...(j.a2 ? { a2: { m: +j.a2.m, t: +j.a2.t } } : { iter: j.iter, h: j.h === "SHA-256" ? "SHA-256" : "SHA-384" }), iv: unb64(j.iv), ct: unb64(j.ct) }; };

// ---------------- identity & prekeys ----------------
let K = null; // live keys: {sign, ecdh, spk: Map(id -> {ecdh, kem, kem2})}
// ML-KEM-1024 (NSA CNSA 2.0 level) since 7.12, alongside ML-KEM-768 for older apps. The two are told apart by
// size (1024: public key and ciphertext 1568 bytes, secret key 3168), so old and new phones keep talking.
const K1024 = () => !!(self.PQ2 && self.PQ2.kem1024);
const kemBy = (n) => (n === 1568 || n === 3168 ? self.PQ2.kem1024 : PQ.kem);
const kemEnc = (pk) => kemBy(pk.length).encapsulate(pk);
// ML-DSA-87 (NSA CNSA 2.0 signatures) since 7.13: every account gets a post-quantum signing key next to its P-384
// key. It co-signs prekeys, the list of linked devices and the start of every conversation. Once a contact's
// ML-DSA key has been seen it is pinned: a missing or different one is treated as tampering.
const D87 = () => !!(self.PQ2 && self.PQ2.dsa87);
const dsaSign = (msg) => b64(self.PQ2.dsa87.sign(msg, unb64(S.me.dsaPriv)));
const dsaOk = (sigB64, msg, pkB64) => { try { return typeof sigB64 === "string" && self.PQ2.dsa87.verify(unb64(sigB64), msg, unb64(pkB64)); } catch { return false; } };
const spkMsg3 = (p) => concat(enc.encode("rzspk3|" + p.id), unb64(p.pub), unb64(p.kem), p.kem2 ? unb64(p.kem2) : new Uint8Array(0));
const kemDec = (ct, sk) => { if ((ct.length === 1568) !== (sk.length === 3168)) throw new Error("kem mismatch"); return kemBy(sk.length).decapsulate(ct, sk); };
async function genSpk(dev = (S && S.me && S.me.dev) || "") {
  const kp = await subtle.generateKey(ECDH, true, ["deriveBits"]);
  const pub = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const pq = PQ.kem.keygen();
  const id = dev + rid(9); // a linked device's prekeys carry its name, so they can't be passed off as another device's
  const sig = await subtle.sign(SIG, K.sign, concat(enc.encode(id), pub, pq.publicKey));
  const out = { id, priv: await subtle.exportKey("jwk", kp.privateKey), pub: b64(pub), kem: b64(pq.publicKey), kemPriv: b64(pq.secretKey), sig: b64(sig), created: Date.now() };
  if (K1024()) { // a second, stronger post-quantum key, signed together with everything above
    const q2 = self.PQ2.kem1024.keygen();
    out.kem2 = b64(q2.publicKey); out.kem2Priv = b64(q2.secretKey);
    out.sig2 = b64(await subtle.sign(SIG, K.sign, concat(enc.encode("rzspk2|" + id), pub, pq.publicKey, q2.publicKey)));
  }
  if (D87() && S && S.me && S.me.dsaPriv) out.sig3 = dsaSign(spkMsg3(out)); // post-quantum co-signature
  return out;
}
const spkPublic = (s) => ({ id: s.id, pub: s.pub, kem: s.kem, sig: s.sig, ...(s.kem2 ? { kem2: s.kem2, sig2: s.sig2 } : {}), ...(s.sig3 ? { sig3: s.sig3 } : {}) });
async function newIdentity(name) {
  const s = await subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  const e = await subtle.generateKey(ECDH, true, ["deriveBits"]);
  const signPub = new Uint8Array(await subtle.exportKey("raw", s.publicKey)), ecdhPub = new Uint8Array(await subtle.exportKey("raw", e.publicKey));
  K = { sign: s.privateKey, ecdh: e.privateKey, spk: new Map() };
  const me = {
    name, id: await idFromSignKey(signPub),
    signPriv: await subtle.exportKey("jwk", s.privateKey), ecdhPriv: await subtle.exportKey("jwk", e.privateKey),
    signPub: b64(signPub), ecdhPub: b64(ecdhPub), sig: b64(await subtle.sign(SIG, s.privateKey, ecdhPub)),
  };
  const state = { v: 4, me, spks: [], contacts: {}, msgs: {}, outbox: [], settings: { burnRemote: true, cover: true } };
  state.spks.push(await genSpk());
  return state;
}
async function loadKeys() {
  K = {
    sign: await subtle.importKey("jwk", S.me.signPriv, ECDSA, false, ["sign"]),
    ecdh: await subtle.importKey("jwk", S.me.ecdhPriv, ECDH, false, ["deriveBits"]),
    spk: new Map(),
  };
  if (S.me.mkPriv && !S.me.dev) K.mk = await subtle.importKey("jwk", S.me.mkPriv, ECDSA, false, ["sign"]);
}
// Main-phone key (Dec 2026): linked devices share the identity key, so it can't prove "this is the main phone".
// The main phone has a second key that is never copied to linked devices. The server requires it to sign in as the
// main phone and to change the device list, and contacts' apps require it on conversations the main phone starts,
// so a removed device can't put itself back or pose as the main phone.
async function ensureMk() {
  if (!S || myDev() || K.mk) return;
  const kp = await subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  S.me.mkPriv = await subtle.exportKey("jwk", kp.privateKey); S.me.mkPub = b64(new Uint8Array(await subtle.exportKey("raw", kp.publicKey)));
  K.mk = await subtle.importKey("jwk", S.me.mkPriv, ECDSA, false, ["sign"]); persist();
}
const mkSign = async (bytes) => b64(await subtle.sign(SIG, K.mk, bytes));
const devsMsg = (dl) => enc.encode(`rzdevs1|${S.me.id}|${+dl.ts}|${dl.devs.join(",")}`);
async function devsFrame(dl) { // the main phone's key vouches for every device list it sends (and pins itself the first time)
  if (!myDev()) await ensureMk();
  return JSON.stringify({ t: "devs", dl, ...(K.mk ? { mk: S.me.mkPub, msig: await mkSign(devsMsg(dl)) } : {}) });
}
async function mkOk(pub, sigB64, bytes) { try { return await subtle.verify(SIG, await importPub(unb64(pub), ECDSA, ["verify"]), unb64(sigB64 || ""), bytes); } catch { return false; } }
async function spkPriv(id) {
  if (K.spk.has(id)) return K.spk.get(id);
  const s = S.spks.find((x) => x.id === id); if (!s) return null;
  const k = { ecdh: await subtle.importKey("jwk", s.priv, ECDH, false, ["deriveBits"]), kem: unb64(s.kemPriv), ...(s.kem2Priv ? { kem2: unb64(s.kem2Priv) } : {}) };
  K.spk.set(id, k); return k;
}
async function ensureDsa(state) { // the post-quantum identity signing key, vouched for by the P-384 identity key
  if (state.me.dsa || !D87() || state.me.dev) return false;
  const kp = self.PQ2.dsa87.keygen(), sk = await subtle.importKey("jwk", state.me.signPriv, ECDSA, false, ["sign"]);
  state.me.dsa = b64(kp.publicKey); state.me.dsaPriv = b64(kp.secretKey);
  state.me.dsig = b64(await subtle.sign(SIG, sk, concat(enc.encode("rzdsa1|"), kp.publicKey)));
  if (state === S) persist();
  return true;
}
async function ensureIkem(state) { // long-term ML-KEM-1024 identity key, signed by the identity key (letters that open months later)
  if (state.me.ikem || !K1024() || state.me.dev) return;
  const kp = self.PQ2.kem1024.keygen(), sk = await subtle.importKey("jwk", state.me.signPriv, ECDSA, false, ["sign"]);
  state.me.ikem = b64(kp.publicKey); state.me.ikemPriv = b64(kp.secretKey);
  state.me.isig = b64(await subtle.sign(SIG, sk, concat(enc.encode("rzikem1|"), kp.publicKey)));
  if (state === S) persist();
}
async function register(state = S) {
  if (state.me.dev) return registerDevice(state);
  await ensureIkem(state);
  if ((await ensureDsa(state)) && state === S) {
    const s2 = await genSpk(); S.spks.push(s2); persist(); // a fresh prekey, co-signed with the new key
    if (S.dl && S.dl.devs && S.dl.devs.length) setTimeout(async () => { try { const dl = await signDevList(S.dl.devs); if ((await sendDevs(dl)).ok) { S.dl = dl; persist(); } } catch {} }, 4000); // and the device list
  }
  const cur = state.spks[state.spks.length - 1];
  if (!state.me.pow) { state.me.pow = await solvePow(state.me.signPub, 18); if (state === S) persist(); } // solved once per account
  const send = () => fetch(BASE() + "/api/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sign: state.me.signPub, ecdh: state.me.ecdhPub, sig: state.me.sig, spk: spkPublic(cur), ...(state.me.ikem ? { ikem: state.me.ikem, isig: state.me.isig } : {}), ...(state.me.dsa ? { dsa: state.me.dsa, dsig: state.me.dsig } : {}), pow: state.me.pow, ...(state.me.consent ? { consent: state.me.consent } : {}), ...(obInvite ? { invite: obInvite } : {}) }) });
  let r = await send(), j = await r.json().catch(() => ({}));
  if (r.status === 400 && j.bits) { await sleep(0); state.me.pow = await solvePow(state.me.signPub, j.bits); if (state === S) persist(); r = await send(); j = await r.json().catch(() => ({})); }
  if (r.status === 503) throw new Error("The server is full right now — try again later");
  if (r.status === 403 && j.error === "invite") { showInviteBox(true); const e = new Error(j.message || "This is a private server. You need an invite code."); e.invite = true; throw e; }
  if (r.status === 429) throw new Error(j.error || "Too many tries. Wait a while.");
  if (!r.ok || j.id !== state.me.id) throw new Error("Couldn't reach the server");
}
async function registerDevice(state = S) { // linked device: register this device's own prekey under the shared ID
  const cur = state.spks[state.spks.length - 1];
  if (!state.me.pow) { state.me.pow = await solvePow(state.me.signPub, 18); if (state === S) persist(); }
  const send = () => fetch(BASE() + "/api/device", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ sign: state.me.signPub, ecdh: state.me.ecdhPub, sig: state.me.sig, pow: state.me.pow, dl: state.dl, dev: state.me.dev, spk: spkPublic(cur) }) });
  let r = await send(), j = await r.json().catch(() => ({}));
  if (r.status === 400 && j.bits) { state.me.pow = await solvePow(state.me.signPub, j.bits); if (state === S) persist(); r = await send(); j = await r.json().catch(() => ({})); }
  if (r.status === 403 && j.error === "unlinked") { if (state === S) unlinkedHere(); throw new Error("This device was unlinked"); }
  if (r.status === 503) throw new Error("The server is full right now — try again later");
  if (!r.ok || j.id !== state.me.id) throw new Error("Couldn't reach the server");
  if (state === S && S.me.fresh) { delete S.me.fresh; persist(); setTimeout(announceDevices, 1500); } // just linked: contacts' apps start sealing for this device
}
async function maintainKeys() {
  const now = Date.now(); let changed = false;
  const cur = S.spks[S.spks.length - 1];
  if (!cur || now - cur.created > SPK_ROTATE || (K1024() && !cur.kem2) || (D87() && S.me.dsaPriv && !cur.sig3)) { // also right away when this phone can add the ML-KEM-1024 key
    const s = await genSpk(); S.spks.push(s); changed = true;
    if (ready) inbox.send(JSON.stringify({ t: "spk", spk: spkPublic(s) }));
  }
  const before = S.spks.length;
  S.spks = S.spks.filter((s, i) => i === S.spks.length - 1 || now - s.created < SPK_KEEP); // destroy old prekeys
  if (S.spks.length !== before) { K.spk.clear(); changed = true; }
  if (changed) persist();
}

// ---------------- contacts' keys (verified) ----------------
async function fetchVerifiedKeys(id) {
  const r = await fetch(BASE() + "/api/keys/" + encodeURIComponent(id));
  if (r.status === 410) { const e = new Error("This ID was removed"); e.removed = true; throw e; }
  if (!r.ok) throw new Error("No user with that ID");
  const k = await r.json();
  const signRaw = unb64(k.sign);
  if ((await idFromSignKey(signRaw)) !== id) throw new Error("Key mismatch — possible tampering");
  const sk = await importPub(signRaw, ECDSA, ["verify"]);
  if (!(await subtle.verify(SIG, sk, unb64(k.sig), unb64(k.ecdh)))) throw new Error("Bad identity signature — possible tampering");
  let dsa = null; // their post-quantum signing key, if they have one, vouched for by their identity key
  try { if (D87() && typeof k.dsa === "string" && unb64(k.dsa).length === 2592 && (await subtle.verify(SIG, sk, unb64(k.dsig || ""), concat(enc.encode("rzdsa1|"), unb64(k.dsa))))) dsa = k.dsa; } catch {}
  const pinned = (S && (S.contacts[id] || (S.hidden || {})[id] || {}).dsa) || (S && id === S.me.id ? S.me.dsa : null);
  if (pinned && dsa !== pinned) throw new Error(dsa ? "This contact's post-quantum identity key changed — possible tampering, not sending" : "This contact's post-quantum identity key went missing — possible tampering, not sending");
  const spkGood = async (p, dev) => !!p && !!p.kem && typeof p.id === "string" && (dev ? p.id.length === 18 && p.id.startsWith(dev) : p.id.length === 12) && (await subtle.verify(SIG, sk, unb64(p.sig), concat(enc.encode(p.id), unb64(p.pub), unb64(p.kem))));
  const kem2Of = async (p) => { // the ML-KEM-1024 key, only if it's signed together with the rest of the prekey
    try { if (!K1024() || typeof p.kem2 !== "string" || typeof p.sig2 !== "string") return null; const q2 = unb64(p.kem2); if (q2.length !== 1568) return null;
      return (await subtle.verify(SIG, sk, unb64(p.sig2), concat(enc.encode("rzspk2|" + p.id), unb64(p.pub), unb64(p.kem), q2))) ? p.kem2 : null; } catch { return null; }
  };
  const pick = async (p) => { const k2 = await kem2Of(p); return { id: p.id, pub: p.pub, kem: p.kem, ...(k2 ? { kem2: k2 } : {}) }; };
  const pq3 = (p, need) => (!dsa ? true : p.sig3 ? dsaOk(p.sig3, spkMsg3({ ...p, kem2: p.kem2 && unb64(p.kem2).length === 1568 ? p.kem2 : null }), dsa) : !need); // ML-DSA co-signature
  // linked devices: only devices in the list signed by their identity key, each with its own signed prekey
  const devs = {}; let dlTs = 0;
  if (k.dl && Array.isArray(k.dl.devs) && k.dl.devs.length <= 4 && k.dl.devs.every((d) => DEV_RE.test(d)) &&
      (await subtle.verify(SIG, sk, unb64(k.dl.sig || ""), enc.encode(`rzdevs1|${id}|${+k.dl.ts}|${k.dl.devs.join(",")}`))) &&
      (!dsa || !k.dl.devs.length || dsaOk(k.dl.ds, enc.encode(`rzdevs1|${id}|${+k.dl.ts}|${k.dl.devs.join(",")}`), dsa))) { // with an ML-DSA key, the device list must be co-signed too
    dlTs = +k.dl.ts;
    for (const d of k.dl.devs) { const p = (k.devs || {})[d]; if ((await spkGood(p, d)) && pq3(p, false)) devs[d] = await pick(p); } // computers linked before 7.13 have no ML-DSA key
  }
  const main = k.spk && (await spkGood(k.spk, "")) && pq3(k.spk, true) ? await pick(k.spk) : null;
  if (k.spk && !main) throw new Error("Bad prekey signature — possible tampering");
  if (!main && !Object.keys(devs).length) throw new Error("Bad prekey signature — possible tampering");
  let ikem = null;
  try { if (K1024() && typeof k.ikem === "string" && unb64(k.ikem).length === 1568 && (await subtle.verify(SIG, sk, unb64(k.isig || ""), concat(enc.encode("rzikem1|"), unb64(k.ikem))))) ikem = k.ikem; } catch {}
  const pinMk = S && (id === S.me.id ? S.me.mkPub : (S.contacts[id] || (S.hidden || {})[id] || {}).mk);
  const mk = typeof k.mk === "string" && unb64(k.mk).length === 97 ? k.mk : null;
  if (pinMk && mk && mk !== pinMk) throw new Error("This contact's main-phone key changed — possible tampering, not sending");
  return { sign: k.sign, ecdh: k.ecdh, spk: main, devs, dlTs, spkAt: Date.now(), staff: !!k.staff, ...(ikem ? { ikem } : {}), ...(dsa ? { dsa } : {}), ...(mk || pinMk ? { mk: pinMk || mk } : {}) };
}
async function refreshKeys(c, force) {
  if (force || (!c.spk && !c.devs) || Date.now() - (c.spkAt || 0) > 10 * 60e3) {
    const k = await fetchVerifiedKeys(c.id);
    if (k.sign !== c.sign || k.ecdh !== c.ecdh) throw new Error("This contact's identity changed — not sending");
    if ((c.k2 || (c.spk && c.spk.kem2)) && k.spk && !k.spk.kem2) throw new Error("This contact's stronger post-quantum key went missing — possible tampering, not sending");
    if (k.spk && k.spk.kem2) c.k2 = true;
    if (k.dsa) c.dsa = k.dsa;
    if (k.mk && !c.mk && c.id !== S.me.id) c.mk = k.mk; // pinned on first sight; a different one is refused above
    if (k.ikem) { if (c.ikem && c.ikem !== k.ikem) throw new Error("This contact's identity changed — not sending"); c.ikem = k.ikem; }
    c.spk = k.spk; c.spkAt = k.spkAt; c.staff = k.staff;
    if (k.dlTs >= (c.dlTs || 0)) { c.devs = k.devs; c.dlTs = k.dlTs; } // never accept an older device list
    if (c.id !== S.me.id) persist();
  }
}
async function freshSpk(c) { await refreshKeys(c); if (!c.spk) throw new Error("No main device"); return c.spk; }
/** Every device of a contact that gets its own sealed copy: [{dev:"", spk}, {dev:"abc123", spk}, …] */
async function targetsOf(c) {
  await refreshKeys(c);
  const t = []; if (c.spk) t.push({ dev: "", spk: c.spk });
  for (const [d, spk] of Object.entries(c.devs || {})) t.push({ dev: d, spk });
  return t;
}
const DEV_RE = /^[a-z0-9]{6}$/;
const myDev = () => (S && S.me.dev) || "";
const addrOf = (id, dev) => (dev ? id + "." + dev : id);
const selfContact = () => { const s = S.spks[S.spks.length - 1]; return { id: S.me.id, sign: S.me.signPub, ecdh: S.me.ecdhPub, spk: { id: s.id, pub: s.pub, kem: s.kem, ...(s.kem2 && K1024() ? { kem2: s.kem2 } : {}) }, spkAt: Date.now() }; };

// ---------------- Double Ratchet (Signal-style: a new key for EVERY message) ----------------
// Each contact pair keeps a ratchet session. Every message advances a chain (new message key,
// old one destroyed) and every reply performs a fresh Diffie-Hellman step. Result:
//  * forward secrecy per message  — stealing today's keys can't decrypt yesterday's messages
//  * post-compromise security     — after a stolen key, the chat "heals" within one round trip
// The session is started from the hybrid (P-384 + ML-KEM-1024, or 768 with older apps) prekey handshake, and every message
// still travels inside the post-quantum sealed-sender envelope.
async function hmac48(key, byte) { const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-384" }, false, ["sign"]); return new Uint8Array(await subtle.sign("HMAC", k, new Uint8Array([byte]))); }
async function kdfCK(ckB64) { const ck = unb64(ckB64); return [b64((await hmac48(ck, 2)).slice(0, 32)), (await hmac48(ck, 1)).slice(0, 32)]; } // [next chain, message key]
async function hkdfBits(ikm, salt, info, bits) { const k = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]); return new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-384", salt, info: enc.encode(info) }, k, bits)); }
async function kdfRK(rkB64, dhOut) { const o = await hkdfBits(dhOut, unb64(rkB64), "gc4-ratchet", 512); return [b64(o.slice(0, 32)), b64(o.slice(32))]; }
async function genDH() { const kp = await subtle.generateKey(ECDH, true, ["deriveBits"]); return { pub: b64(await subtle.exportKey("raw", kp.publicKey)), priv: await subtle.exportKey("jwk", kp.privateKey) }; }
async function dhJ(privJwk, pubB64) { return dh(await subtle.importKey("jwk", privJwk, ECDH, false, ["deriveBits"]), await importPub(unb64(pubB64), ECDH)); }
const mkKey = (mk) => subtle.importKey("raw", mk, "AES-GCM", false, ["encrypt", "decrypt"]);
const MAX_SKIP = 300;
const locks = {};
function withLock(id, fn) { const p = (locks[id] || Promise.resolve()).then(fn, fn); locks[id] = p.catch(() => {}); return p; }
const sessFor = (cid) => (S.sessions = S.sessions || {})[cid] || (S.sessions[cid] = { active: null, s: {} });
async function skipKeys(st, until) {
  if (!st.CKr) return;
  if (until - st.Nr > MAX_SKIP) throw new Error("too many skipped");
  while (st.Nr < until) { const [ck, mk] = await kdfCK(st.CKr); st.CKr = ck; st.skipped[st.DHr + "|" + st.Nr] = b64(mk); st.Nr++; }
  const ks = Object.keys(st.skipped); if (ks.length > 500) for (const k of ks.slice(0, ks.length - 500)) delete st.skipped[k];
}
// ---- Sparse post-quantum ratchet (the "triple ratchet") ----
// About once an hour (or every 50 messages) in an active chat, each phone advertises a fresh ML-KEM-1024 (768 with older apps)
// key in its message headers. The other phone encapsulates a new secret to it at its next ratchet step and
// mixes that secret into the root key, together with the Diffie-Hellman output. So even a future quantum
// computer that breaks every P-384 key can't follow the chat, and a stolen session "heals" against it too.
// Only used once the other side has advertised a key, so older apps keep working unchanged.
const PQ_EVERY_MS = 60 * 60e3, PQ_EVERY_MSGS = 50;
function pqDue(st) { return !st.kemAd && (Date.now() - (st.pqAt || st.created || 0) > PQ_EVERY_MS || (st.pqN || 0) >= PQ_EVERY_MSGS); }
function pqAdvertise(st) { // start offering a fresh KEM key in our headers (ML-KEM-1024 once the other phone has said it can)
  const kp = st.k2 && K1024() ? self.PQ2.kem1024.keygen() : PQ.kem.keygen();
  st.kemS = { id: rid(6), ek: b64(kp.publicKey), dk: b64(kp.secretKey) }; st.kemAd = true;
}
function pqNoteHeader(st, h) { // remember the peer's newest advertised KEM key
  if (h.k2 === 1) st.k2 = true; // they understand ML-KEM-1024
  if (h.kek && typeof h.kek.id === "string" && typeof h.kek.ek === "string" && (!st.kemR || st.kemR.id !== h.kek.id)) st.kemR = { id: h.kek.id, ek: h.kek.ek, used: false };
}
async function ratchetStep(st, theirDh, kctIn) {
  st.PN = st.Ns; st.Ns = 0; st.Nr = 0; st.DHr = theirDh;
  let ssIn = new Uint8Array(0);
  if (kctIn && st.kemS && kctIn.id === st.kemS.id && st.kemS.dk) { // they mixed a PQ secret into this chain
    ssIn = kemDec(unb64(kctIn.ct), unb64(st.kemS.dk));
    delete st.kemS.dk; st.kemAd = false; st.pqAt = Date.now(); st.pqN = 0; // key used once, then destroyed
  } else if (kctIn) { const e = new Error("unknown pq key"); e.pq = true; throw e; }
  [st.RK, st.CKr] = await kdfRK(st.RK, concat(await dhJ(st.DHs.priv, st.DHr), ssIn));
  st.DHs = await genDH();
  let ssOut = new Uint8Array(0); st.kemCt = null;
  if (st.kemR && !st.kemR.used) { // they offered a fresh KEM key: mix a new PQ secret into our sending chain
    const { cipherText, sharedSecret } = kemEnc(unb64(st.kemR.ek));
    ssOut = sharedSecret; st.kemCt = { id: st.kemR.id, ct: b64(cipherText) }; st.kemR.used = true; st.pqAt = Date.now(); st.pqN = 0;
  }
  [st.RK, st.CKs] = await kdfRK(st.RK, concat(await dhJ(st.DHs.priv, st.DHr), ssOut));
}
const initMsg = (from, to, i) => concat(enc.encode(`rzinit1|${from}>${to}|${i.spk}|`), unb64(i.e), unb64(i.q));
const x3dhSK = (dh1, dh2, ss, ephRaw) => hkdfBits(concat(dh1, dh2, ss), ephRaw, "gc4-x3dh", 256);

// ---------------- seal / unseal (hybrid PQ sealed sender + ratchet) ----------------
// mode "x": one-shot (cover traffic to yourself).  mode "r": ratchet message to a contact.
async function seal(c, body, tgt) {
  const dev = tgt ? tgt.dev : "", spk = tgt ? tgt.spk : await freshSpk(c), skey = addrOf(c.id, dev);
  const spkPub = await importPub(unb64(spk.pub), ECDH);
  const eph = await subtle.generateKey(ECDH, false, ["deriveBits"]);
  const ephRaw = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const { cipherText: kct, sharedSecret: ss } = kemEnc(unb64(spk.kem2 && K1024() ? spk.kem2 : spk.kem));
  const dh1 = await dh(eph.privateKey, spkPub);
  const route = S.me.id + ">" + c.id;
  let inner;
  if (c.id === S.me.id && dev === myDev()) { // cover traffic to this same device
    const dh2 = await dh(K.ecdh, spkPub), iv = rand(12);
    const ct = await aesEnc(await hkdf(concat(dh1, dh2, ss), ephRaw, "gc3-inner|" + route), iv, enc.encode(JSON.stringify(body)), enc.encode(route));
    inner = { m: "x", iv: b64(iv), ct: b64(ct) };
  } else {
    inner = await withLock(skey, async () => { // one session per pair of devices
      const ss_ = sessFor(skey);
      let st = ss_.active && ss_.s[ss_.active];
      if (!st) { // start a new session from this envelope's handshake
        const sk = await x3dhSK(dh1, await dh(K.ecdh, spkPub), ss, ephRaw);
        const init = { spk: spk.id, e: b64(ephRaw), q: b64(kct) };
        if (D87() && S.me.dsaPriv) init.ds = dsaSign(initMsg(S.me.id, c.id, init)); // post-quantum proof that this conversation really starts from us
        if (!myDev() && K.mk) init.mks = await mkSign(initMsg(S.me.id, c.id, init)); // ...and that it starts from my main phone, not a linked device posing as it
        st = { sid: rid(9), RK: b64(sk), DHs: await genDH(), DHr: spk.pub, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: {}, init, created: Date.now() };
        [st.RK, st.CKs] = await kdfRK(st.RK, await dhJ(st.DHs.priv, st.DHr));
        ss_.s[st.sid] = st; ss_.active = st.sid;
      }
      const [ck, mk] = await kdfCK(st.CKs); st.CKs = ck;
      if (pqDue(st)) pqAdvertise(st);
      st.pqN = (st.pqN || 0) + 1;
      const h = { sid: st.sid, dh: st.DHs.pub, n: st.Ns, pn: st.PN, ...(st.init ? { init: st.init } : {}),
        ...(st.kemAd && st.kemS ? { kek: { id: st.kemS.id, ek: st.kemS.ek } } : {}), ...(st.kemCt ? { kct: st.kemCt } : {}), ...(K1024() ? { k2: 1 } : {}) };
      st.Ns++;
      const iv = rand(12);
      const ct = await aesEnc(await mkKey(mk), iv, enc.encode(JSON.stringify(body)), enc.encode(route + JSON.stringify(h)));
      persist();
      return { m: "r", h, iv: b64(iv), ct: b64(ct) };
    });
  }
  const outerKey = await hkdf(concat(dh1, ss), ephRaw, "gc3-outer");
  const iv1 = rand(12);
  const outer = await aesEnc(outerKey, iv1, pad(JSON.stringify({ from: S.me.id, ...(myDev() ? { fd: myDev() } : {}), ...inner })), concat(ephRaw, kct));
  return JSON.stringify({ v: 4, spk: spk.id, e: b64(ephRaw), q: b64(kct), iv: b64(iv1), ct: b64(outer) });
}
async function unseal(envStr) {
  const env = JSON.parse(envStr);
  const priv = await spkPriv(env.spk); if (!priv) throw new Error("expired prekey");
  const ephRaw = unb64(env.e), kct = unb64(env.q);
  const ss = kct.length === 1568 ? (priv.kem2 ? kemDec(kct, priv.kem2) : (() => { throw new Error("no 1024 key"); })()) : kemDec(kct, priv.kem);
  const dh1 = await dh(priv.ecdh, await importPub(ephRaw, ECDH));
  const outer = JSON.parse(unpad(await aesDec(await hkdf(concat(dh1, ss), ephRaw, "gc3-outer"), unb64(env.iv), unb64(env.ct), concat(ephRaw, kct))));
  const from = String(outer.from || ""), fd = outer.fd === undefined ? "" : String(outer.fd);
  if (!ID_RE.test(from) || (fd && !DEV_RE.test(fd))) throw new Error("bad sender");
  const skey = addrOf(from, fd), own = from === S.me.id;
  const route = from + ">" + S.me.id;
  if (outer.m === "x") {
    if (!own || fd !== myDev()) throw new Error("one-shot only for self");
    const dh2 = await dh(priv.ecdh, await importPub(unb64(S.me.ecdhPub), ECDH));
    JSON.parse(dec.decode(await aesDec(await hkdf(concat(dh1, dh2, ss), ephRaw, "gc3-inner|" + route), unb64(outer.iv), unb64(outer.ct), enc.encode(route))));
    return { self: true };
  }
  if (outer.m !== "r" || (own && fd === myDev())) throw new Error("bad mode");
  const known = own ? { sign: S.me.signPub, ecdh: S.me.ecdhPub } : S.contacts[from] || (S.hidden || {})[from];
  const keys = known || (await fetchVerifiedKeys(from));
  if (!own && known && !known.removed && Date.now() - (known.spkAt || 0) > 10 * 60e3) { // now and then: is this ID still on the server? (RZ-AA2EBD)
    try { await refreshKeys(known); } catch (e) { if (e && e.removed) { known.removed = true; persist(); } }
  }
  if (!own && known && known.removed) throw new Error("removed ID"); // removed by the server's owner or the family admin: its messages and approvals no longer count
  if (fd) { // a linked device: only devices in the owner's current signed list may write (a removed one is refused)
    if (own) { if (!(S.dl && S.dl.devs.includes(fd))) throw new Error("removed device"); }
    else if (!(keys.devs || {})[fd]) { if (known) await refreshKeys(known, true).catch(() => {}); if (!((known || keys).devs || {})[fd]) throw new Error("removed device"); }
  }
  const h = outer.h || {};
  const body = await withLock(skey, async () => {
    const ss_ = sessFor(skey);
    let st = ss_.s[h.sid] ? structuredClone(ss_.s[h.sid]) : null;
    if (!st) {
      if (!h.init) { const e = new Error("unknown session"); e.heal = skey; throw e; }
      const sp = S.spks.find((x) => x.id === h.init.spk); if (!sp) { const e = new Error("expired prekey"); e.heal = skey; throw e; }
      if ((S.seenInit || []).includes(String(h.init.e).slice(0, 44))) throw new Error("replayed first message"); // RZ-2E5DB8: an old first message can't start the chat again
      if (keys.dsa && D87() && !dsaOk(h.init.ds, initMsg(from, S.me.id, h.init), keys.dsa)) throw new Error("session start not signed by their post-quantum key"); // pinned ML-DSA key: the start must be co-signed
      const mkPin = !fd ? (own ? S.me.mkPub : keys.mk) : null; // a conversation "from the main phone" must be signed with its main-phone key
      if (mkPin && !(await mkOk(mkPin, h.init.mks, initMsg(from, S.me.id, h.init)))) throw new Error("session start not signed by their main phone");
      const p0 = await spkPriv(sp.id), e0 = unb64(h.init.e);
      const sk = await x3dhSK(await dh(p0.ecdh, await importPub(e0, ECDH)), await dh(p0.ecdh, await importPub(unb64(keys.ecdh), ECDH)), (() => { const q = unb64(h.init.q); if (q.length === 1568) { if (!p0.kem2) throw new Error("no 1024 key"); return kemDec(q, p0.kem2); } return kemDec(q, p0.kem); })(), e0);
      st = { sid: h.sid, RK: b64(sk), DHs: { pub: sp.pub, priv: sp.priv }, DHr: null, CKs: null, CKr: null, Ns: 0, Nr: 0, PN: 0, skipped: {}, created: Date.now() };
    }
    let mk = null; const sk = h.dh + "|" + h.n;
    if (st.skipped[sk]) { mk = unb64(st.skipped[sk]); delete st.skipped[sk]; }
    else {
      pqNoteHeader(st, h);
      if (h.dh !== st.DHr) { await skipKeys(st, h.pn); await ratchetStep(st, h.dh, h.kct); }
      await skipKeys(st, h.n);
      const [ck, m2] = await kdfCK(st.CKr); st.CKr = ck; st.Nr++; mk = m2;
    }
    let pt;
    try { pt = await aesDec(await mkKey(mk), unb64(outer.iv), unb64(outer.ct), enc.encode(route + JSON.stringify(h))); }
    catch { throw new Error("bad message"); } // replay or forgery: drop silently, never reset the session
    if (h.init && !(S.seenInit || []).includes(String(h.init.e).slice(0, 44))) S.seenInit = [...(S.seenInit || []), String(h.init.e).slice(0, 44)].slice(-500);
    delete st.init;               // they replied on it: stop sending the handshake
    ss_.s[st.sid] = st; ss_.active = st.sid; // the session we last heard on becomes the one we send on
    const ids = Object.keys(ss_.s); // keep only the 3 newest sessions
    if (ids.length > 3) ids.sort((a, b) => ss_.s[a].created - ss_.s[b].created).slice(0, ids.length - 3).forEach((id) => delete ss_.s[id]);
    persist();
    return JSON.parse(dec.decode(pt));
  });
  const isNew = !known;
  return { from, fd, own, keys, body, isNew };
}
// A session broke (e.g. restored an old backup): drop it and start fresh so the chat heals.
const healAt = {};
async function heal(skey) {
  if (!S || Date.now() - (healAt[skey] || 0) < 60e3) return; healAt[skey] = Date.now();
  const cid = skey.split(".")[0];
  if (cid === S.me.id) { if (S.sessions && S.sessions[skey]) S.sessions[skey].active = null; return; } // own devices re-handshake on the next sync
  const c = S.contacts[cid] || (S.hidden || {})[cid]; if (!c) return;
  // VAPT fix C05: anyone can forge the outer "from" field, so never delete sessions here.
  // Keep them (in-flight messages still decrypt) and simply open a new one alongside.
  if (S.sessions && S.sessions[skey]) S.sessions[skey].active = null;
  post(c, { k: "heal", mid: rid() }).catch(() => {});
}

// A message from another of MY devices (linked devices).
async function onOwnDevice(fd, body) {
  const k = body.k;
  if (k === "glinks") { // group invite links made or cancelled on my other device
    const g = (S.groups || {})[body.gid]; if (!g || g.admin !== S.me.id || !body.links || typeof body.links !== "object") return;
    const off = [...new Set([...(g.linksOff || []), ...(Array.isArray(body.off) ? body.off.filter((x) => typeof x === "string") : [])])].slice(-50);
    const links = {}; for (const [t, l] of Object.entries(body.links)) if (/^[A-Za-z0-9_-]{8,40}$/.test(t) && l && Number.isFinite(+l.x) && !off.includes(t)) links[t] = { t: +l.t || 0, x: +l.x, used: Math.max(+l.used || 0, ((g.links || {})[t] || {}).used || 0), max: Math.min(+l.max || 0, GLINK_MAX) };
    g.links = links; g.linksOff = off; persist(); return;
  }
  if (k === "sent") { // I sent a message from my other device: show it here too
    const to = String(body.to || ""), m = body.msg;
    if (!m || typeof m !== "object" || !(ID_RE.test(to) || isGroup(to)) || to === S.me.id) return;
    let c = conv(to);
    if (!c && !isGroup(to)) { // a chat I started on the other device
      const keys = body.keys && typeof body.keys.sign === "string" ? body.keys : null;
      const k2 = await fetchVerifiedKeys(to).catch(() => null); if (!k2 || (keys && (k2.sign !== keys.sign || k2.ecdh !== keys.ecdh))) return;
      if (S.hidden && S.hidden[to]) delete S.hidden[to];
      c = S.contacts[to] = { id: to, ...k2, name: cleanName(body.cname, 30), timer: 0, unread: 0, added: Date.now() };
    }
    if (!c) return;
    const mid = safeMid(m.mid); const list = msgs(to); if (list.some((x) => x.mid === mid)) return;
    const msg = { ...m, mid, me: true, status: "sent", ts: Number.isFinite(+m.ts) ? +m.ts : Date.now() };
    delete msg.from; list.push(msg);
    c.last = { text: preview(msg), ts: msg.ts, me: true }; c.request = false;
    persist(); renderList(); if (current === to) renderMessages();
    return;
  }
  if (k === "gstate") { // a group I created or changed on my other device
    if (!isGroup(body.gid) || body.admin !== S.me.id || !Array.isArray(body.members)) return;
    S.groups = S.groups || {}; const g = S.groups[body.gid];
    if (!g && !(await gidBound(body.gid, S.me.id, body.gn))) return;
    if (g && (+body.v || 0) <= (g.v || 0)) return;
    const members = body.members.filter((x) => ID_RE.test(x)).slice(0, 256), name = cleanName(body.name, 40) || "Group";
    if (!g) { S.groups[body.gid] = { gid: body.gid, ...(typeof body.gn === "string" ? { gn: body.gn } : {}), name, members, admin: S.me.id, timer: +body.timer || 0, v: +body.v || 0, unread: 0, added: Date.now(), ann: !!body.ann, ...(Array.isArray(body.admins) ? { admins: body.admins.filter((x) => ID_RE.test(x)).slice(0, 20) } : {}) }; sysMsg(body.gid, `You created "${name}"`); }
    else Object.assign(g, { name, members, timer: +body.timer || 0, v: +body.v || 0 });
    for (const id of members) if (id !== S.me.id) ensurePeer(id).catch(() => {});
    persist(); renderList(); if (current === body.gid) renderMessages(); return;
  }
  if (k === "callans") { if (call && call.id === String(body.id || "") && !call.t0 && !call.out) endCall("Answered on another device"); return; }
  if (k === "devwipe" && !fd && myDev()) { unlinkedHere(); return; } // my main phone pressed panic
}
async function unlinkedHere() { // this linked device was removed, or the main phone was erased: erase this copy
  if (wiping) return; wiping = true;
  await localErase(); toast("This device was unlinked and erased");
  setTimeout(() => location.replace(NATIVE ? "/index.html" : "/app"), 1200);
}

// ---------------- network ----------------
let inbox = null, drop = null, ready = false, dropReady = false, retry = 1000, devsWait = null;
const wsUrl = () => BASE().replace(/^http/, "ws") + "/ws";
// Post-quantum channel (7.13): the server offers a fresh ML-KEM-1024 key for this connection only; we encapsulate
// a secret to it, and from then on every frame both ways is AES-256-GCM encrypted and numbered (see server.js).
const tunIv = (n) => { const b = new Uint8Array(12); new DataView(b.buffer).setBigUint64(4, n); return b; };
async function tunnelUp(ws, m) {
  if (!K1024() || typeof m.pk !== "string") return false;
  const pk = unb64(m.pk); if (pk.length !== 1568) return false;
  const { cipherText, sharedSecret } = kemEnc(pk);
  ws.send(JSON.stringify({ t: "pq", ct: b64(cipherText) }));
  const base = await subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveKey"]); sharedSecret.fill(0);
  const kd = (info) => subtle.deriveKey({ name: "HKDF", hash: "SHA-384", salt: enc.encode(m.nonce), info: enc.encode(info) }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const [ks, kr] = await Promise.all([kd("rz-ws1 c2s"), kd("rz-ws1 s2c")]);
  let cs = 0n, cr = 0n, q = Promise.resolve(); const raw = ws.send.bind(ws);
  ws.send = (str) => { const n = cs++; q = q.then(async () => { if (ws.readyState === 1) raw(new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: tunIv(n) }, ks, enc.encode(str)))); }).catch(() => {}); };
  ws.tunOpen = (buf) => { const n = cr++; return subtle.decrypt({ name: "AES-GCM", iv: tunIv(n) }, kr, buf).then((b) => dec.decode(b)); };
  ws.tun = true; return true;
}
// frames are opened strictly in order (each has the next number); anything that doesn't open closes the connection
function tunRead(ws, handler) {
  let rq = Promise.resolve();
  return (ev) => {
    if (ws.tun) { if (typeof ev.data === "string") return; rq = rq.then(() => ws.tunOpen(ev.data)).then((t) => handler(JSON.parse(t)), () => { try { ws.close(); } catch {} }); }
    else if (typeof ev.data === "string") { let m; try { m = JSON.parse(ev.data); } catch { return; } rq = rq.then(() => handler(m)); }
  };
}
let mkWarned = false;
function mainKeyLost() { // this copy has the ID's keys but not its main-phone key (an old backup, or a removed device)
  try { inbox.onclose = null; inbox.close(); } catch {} ready = false; setConn(); // stop here: no reconnect loop
  if (mkWarned) return; mkWarned = true;
  modal("This copy can't sign in as the main phone", `<p>Since this ID linked a computer, the server only lets in the phone that holds its <b>main-phone key</b>. This copy doesn't have it: it was probably restored from a backup made before the device was linked, or it is a device that was removed.</p>
    <p class="small">Open Raazdar on your main phone, or restore a newer encrypted backup made on it. If that phone is lost, make a new Raazdar ID and share it with your contacts.</p>`, [["OK", () => {}]]);
}
function connect() {
  if (!S) return;
  inbox = new WebSocket(wsUrl()); inbox.binaryType = "arraybuffer";
  const me = inbox;
  inbox.onmessage = tunRead(me, async (m) => {
    if (m.t === "challenge") {
      try { await tunnelUp(me, m); } catch {}
      const host = new URL(wsUrl()).host.toLowerCase(); // signed together with the challenge: only this server can use the answer
      const sig = await subtle.sign(SIG, K.sign, enc.encode(`gc3-auth:${host}|${m.nonce}`));
      const msig = !myDev() && K.mk ? await mkSign(enc.encode(`gc3-main:${host}|${m.nonce}`)) : null;
      inbox.send(JSON.stringify({ t: "auth", v: 3, id: S.me.id, sig: b64(sig), ...(myDev() ? { dev: myDev() } : {}), ...(msig ? { msig } : {}) }));
    } else if (m.t === "legacy" && Array.isArray(m.items)) { legacyReceive(m.items);
    } else if (m.t === "ready") {
      ready = true; retry = 1000; setConn();
      const cur = S.spks[S.spks.length - 1];
      if (m.spk !== cur.id) inbox.send(JSON.stringify({ t: "spk", spk: spkPublic(cur) }));
      if (!!S.staffMode !== !!m.staff) { S.staffMode = !!m.staff; S.staffServer = m.server || ""; persist(); staffBanner(); }
      syncPush(); wakeSync(); sendPass();
      if (typeof m.ep === "string") { if (S.srvEp && S.srvEp !== m.ep) resendUnconfirmed(); if (S.srvEp !== m.ep) { S.srvEp = m.ep; persist(); } }
      if (S.dl && Array.isArray(m.devGone) && !myDev() && m.devGone.some((d) => S.dl.devs.includes(d))) { // a device unlinked itself: take it off the signed list
        const dl = await signDevList(S.dl.devs.filter((d) => !m.devGone.includes(d))); S.dl = dl; persist(); inbox.send(await devsFrame(dl)); setTimeout(announceDevices, 1500);
      } else if (S.dl && (!m.dl || +m.dl.ts < +S.dl.ts || (m.mk === false && S.dl.devs.length))) inbox.send(await devsFrame(S.dl)); // after a server restart, or to pin the main-phone key
      else if (m.dl && (!S.dl || +m.dl.ts > +S.dl.ts)) { S.dl = { ts: +m.dl.ts, devs: m.dl.devs, sig: m.dl.sig }; persist(); }
    } else if (m.t === "msg") onEnvelope(m);
    else if (m.t === "plan" || m.t === "redeemed" || m.t === "revoked" || m.t === "orgrekeyed") onPlanFrame(m);
    else if (m.t === "turn") { const w = turnWait; turnWait = null; if (w) w(m); }
    else if (m.t === "uptoken") { const w = upWait; upWait = null; if (w) w(m.token); }
    else if (m.t === "deleted") { if (onDeleted) onDeleted(); }
    else if (m.t === "devs") { const w = devsWait; devsWait = null; if (w) w(m); }
    else if (m.t === "error" && m.error === "main key") mainKeyLost();
    else if (m.t === "error" && m.error === "auth failed") register().then(() => inbox.close()).catch(() => {}); // RAM-only server restarted
  });
  inbox.onclose = (ev) => {
    if (ev && ev.code === 4004 && myDev()) return unlinkedHere(); // removed from the main phone
    ready = false; setConn(); if (S && !wiping) setTimeout(connect, retry + Math.random() * 1000); retry = Math.min(retry * 2, 8000); }; // jitter: thousands of phones don't reconnect at the same instant
}
function connectDrop() {
  drop = new WebSocket(wsUrl()); drop.binaryType = "arraybuffer";
  const me = drop;
  drop.onmessage = tunRead(me, async (m) => {
    if (m.t === "challenge") { try { await tunnelUp(me, m); } catch {} if (drop === me) { dropReady = true; setConn(); flushOutbox(); } return; }
    if (!S) return;
    const i = S.outbox.findIndex((o) => o.mid === m.mid); if (i < 0) return;
    if (m.t === "error" && m.error === "busy") { clearTimeout(retryT); retryT = setTimeout(flushOutbox, 30e3 + Math.random() * 30e3); return; }
    const o = S.outbox[i];
    if (m.t === "queued" && o.k) { o.h = 1; o.nd = 0; if (!o.q) { o.q = Date.now(); if (o.local) setStatus(o.conv || o.to, o.local, "sent"); } persist(); return; } // keep it until their phone confirms (7.14)
    if (m.t === "error" && o.q) { o.h = 0; o.nd = 1; persist(); waitRetry(); return; } // after a server crash their ID isn't back yet: try again later
    S.outbox.splice(i, 1);
    if (o.local) setStatus(o.conv || o.to, o.local, m.t === "queued" ? "sent" : "failed");
    persist();
  });
  drop.onclose = () => { dropReady = false; setConn(); if (S && !wiping) setTimeout(connectDrop, 1500 + Math.random() * 2000); };
}
let retryT = null;
const dropSend = (o) => drop.send(JSON.stringify({ t: "drop", to: o.to, mid: o.mid, env: o.env, ...(o.ring && Date.now() - o.ring < 40e3 ? { ring: 1 } : {}) }));
function flushOutbox() {
  if (!dropReady || !S) return;
  // never let one oversized message block the queue (the server would drop the connection)
  for (const o of S.outbox.filter((x) => x.env.length > MAX_ENV)) { S.outbox.splice(S.outbox.indexOf(o), 1); if (o.local) setStatus(o.conv || o.to, o.local, "failed"); persist(); }
  trimKept();
  S.outbox.filter((o) => !o.h && !o.nd).forEach(dropSend); // ones the server already holds aren't sent again
  if (S.outbox.some((o) => o.nd)) waitRetry();
}
// No lost messages (7.14): a chat message stays on this phone until the other phone's delivery
// receipt arrives, not just until the server takes it. If the server lost its queue (crash or
// reboot: its "epoch" changed), everything not yet confirmed is quietly sent again. Their app
// ignores repeats (each copy can be opened only once). Kept for 7 days at most, 5 re-sends.
const KEEP_MS = 7 * 864e5, KEEP_BYTES = 25e6;
function trimKept() {
  if (!S) return; const now = Date.now(); let bytes = 0, cut = false;
  for (let i = S.outbox.length - 1; i >= 0; i--) {
    const o = S.outbox[i]; if (!o.q) continue;
    bytes += o.env.length;
    // a kept copy of a message since deleted for everyone, or past its disappearing time, is never sent again (RZ-70EB3A)
    const key = o.k || o.local, lm = key && o.conv ? (S.msgs[o.conv] || []).find((x) => x.mid === key) : undefined, gone = key && o.conv && (!lm || lm.deleted || (lm.exp && lm.exp < now));
    if (gone || now - o.q > KEEP_MS || (o.r || 0) > 5 || bytes > KEEP_BYTES) { S.outbox.splice(i, 1); cut = true; }
  }
  if (cut) persist();
}
function resendUnconfirmed() {
  if (!S) return; let n = 0; trimKept();
  for (const o of S.outbox) if (o.q) { o.h = 0; o.nd = 0; o.r = (o.r || 0) + 1; n++; }
  if (n) { persist(); flushOutbox(); }
}
let ndT = null;
function waitRetry(now) { // the person's phone hasn't come back to the server yet: try every few minutes
  if (ndT && !now) return; clearTimeout(ndT);
  ndT = setTimeout(() => { ndT = null; if (!S || !dropReady) return; trimKept(); const w = S.outbox.filter((o) => o.nd); if (w.length) { w.forEach((o) => { o.nd = 0; dropSend(o); }); } }, now ? 0 : 120e3 + Math.random() * 120e3);
}
function confirmKept(cid, mid, from) { // their receipt arrived: forget the kept copies for that person
  if (!S) return; const before = S.outbox.length;
  S.outbox = S.outbox.filter((o) => !(o.k === mid && o.conv === cid && o.to.split(".")[0] === from));
  return before !== S.outbox.length;
}
function setConn() { const c = $("#conn"); if (!c) return; const on = ready && dropReady; c.classList.toggle("off", !on); c.title = on ? "Connected" : "Connecting…"; }

// Cover traffic: at random moments, send yourself a dummy message. It looks exactly like a
// real one to the server (same padding, same path), so your real activity hides in the noise.
let noiseT = null;
function scheduleNoise() {
  clearTimeout(noiseT);
  noiseT = setTimeout(async () => {
    try {
      if (S && !wiping && S.settings.cover !== false && dropReady && ready) {
        const me = selfContact();
        dropSend({ to: addrOf(S.me.id, myDev()), mid: rid(16), env: await seal(me, { k: "noise", n: rid(8) }, { dev: myDev(), spk: me.spk }) });
      }
    } catch {}
    scheduleNoise();
  }, 15e3 + Math.random() * 75e3);
}

// ---------------- messaging (1-to-1 and groups) ----------------
// A conversation id is either a contact ID (XXXX-XXXX-XXXX) or a group id ("G…").
// Groups are end-to-end encrypted by "fan-out": each message is sealed separately for every member
// through that member's own ratchet session, so the server can't even tell a group exists.
const msgs = (id) => (S.msgs[id] = S.msgs[id] || []);
const isGroup = (id) => typeof id === "string" && GID_RE.test(id);
const conv = (id) => (isGroup(id) ? (S.groups || {})[id] : S.contacts[id]);
const peer = (id) => S.contacts[id] || (S.hidden || {})[id];
// Names and file names from other people lose invisible and direction-changing characters (security fix, Dec 2026):
// U+202E etc. make "invoice\u202Efdp.apk" display as "invoicekpa.pdf", and a name can be made to read as someone else's.
const HIDDEN_CH = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u180e\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\uffa0]/g;
const cleanName = (v, n) => String(v || "").replace(HIDDEN_CH, "").replace(/\s+/g, " ").trim().slice(0, n);
// A name from a signed directory (the family's, or the firm's set by its admin) wins over the name a sender picks for
// themselves, so nobody can pose as a family member or colleague by choosing their name (RZ-CC3A6F)
const orgDirName = (id) => (S && S.org && S.org.dir && typeof S.org.dir[id] === "string" ? S.org.dir[id] : "");
const displayName = (c) => (c.gid ? c.name || "Group" : c.customName || dirName(c.id) || orgDirName(c.id) || c.name || "Anonymous " + c.id.slice(0, 4));
const memberName = (id) => (id === S.me.id ? "You" : peer(id) ? displayName(peer(id)) : dirName(id) || "Anonymous " + id.slice(0, 4));
const dirName = (id) => { const e = FAM && FAM.dirOk && FAM.dir.entries.find((x) => x.id === id); return e ? e.name : ""; };
const callTitle = (m) => (m.cst === "missed" ? "Missed " + (m.video ? "video" : "voice") + " call" : m.video ? "Video call" : "Voice call");
const callSub = (m) => ({ ok: fmtCallDur(m.dur || 0), noanswer: "No answer", declined: "Declined", busy: "Busy", cancelled: "Cancelled", missed: "Tap to call back" }[m.cst] || "");
const preview = (m) => (m.deleted ? "Message deleted" : m.kind === "call" ? (m.video ? "🎥 " : "📞 ") + callTitle(m) : m.kind === "img" ? (m.once ? "📷 View-once photo" : "📷 Photo") : m.kind === "file" ? "📄 " + (m.name || "File") : m.kind === "voice" ? "🎤 Voice message (" + fmtDur(m.dur || 0) + ")" : m.kind === "poll" ? "📊 Poll: " + m.q : m.kind === "pay" ? "💸 Payment approval: " + payAmt(m) + " to " + m.payee : m.kind === "contact" ? "👤 Contact: " + (m.cname || m.cid) : m.text);
async function ensurePeer(id) {
  if (id === S.me.id || peer(id)) return peer(id);
  S.hidden = S.hidden || {};
  S.hidden[id] = { id, ...(await fetchVerifiedKeys(id)), name: "" };
  return S.hidden[id];
}
const others = (g) => g.members.filter((x) => x !== S.me.id);
async function post(c, body, local, convId) {
  if (S.guest && body && body.k !== "noise") body = { ...body, gst: 1 };
  // one separately sealed copy for each of their devices (main phone + linked devices)
  const tg = await targetsOf(c); if (!tg.length) throw new Error("No device to send to");
  let first = true;
  for (const t of tg) {
    const o = { to: addrOf(c.id, t.dev), mid: rid(16), env: await seal(c, body, t), local: first ? local : null, conv: convId || c.id, ...(local ? { k: local } : {}) };
    if (body && ((body.k === "call" && body.t === "offer") || (body.k === "gcall" && body.t === "ring"))) o.ring = Date.now(); // a closed phone rings instead of "New message"
    if (o.env.length > MAX_ENV) throw new Error("Too large to send");
    first = false;
    S.outbox.push(o); persist();
    if (dropReady) dropSend(o);
    if (!t.dev && window.GhostNative && GhostNative.meshSend) try { GhostNative.meshSend(o.to, o.mid, o.env); } catch {} // offline Bluetooth path (main phones only)
  }
}
// ---- linked devices: keep my other devices in step ----
let selfKeysC = null;
async function myOtherDevices() {
  if (!S.dl || !S.dl.devs.length) return [];
  selfKeysC = selfKeysC || { id: S.me.id, sign: S.me.signPub, ecdh: S.me.ecdhPub };
  const missing = S.dl.devs.some((d) => d !== myDev() && !(selfKeysC.devs || {})[d]) || (myDev() && !selfKeysC.spk);
  await refreshKeys(selfKeysC, missing && Date.now() - (selfKeysC.forced || 0) > 30e3 && (selfKeysC.forced = Date.now()));
  return (await targetsOf(selfKeysC)).filter((t) => t.dev !== myDev());
}
async function syncSelf(body) { // e.g. "I sent this message": sealed for each of my other devices
  try {
    if (!S || !S.dl || !S.dl.devs.length) return;
    for (const t of await myOtherDevices()) {
      const o = { to: addrOf(S.me.id, t.dev), mid: rid(16), env: await seal(selfKeysC, { ...body, mid: body.mid || rid() }, t), local: null, conv: null };
      if (o.env.length > MAX_ENV) continue;
      // not straight after the real message: back to back, the two drops told the server who sent it (RZ-1F345A)
      S.outbox.push(o); persist(); setTimeout(() => { if (dropReady && S && S.outbox.includes(o)) dropSend(o); }, 2000 + Math.random() * 18000);
    }
  } catch {}
}
async function fanout(g, body, local) { // send to every other member of a group
  await Promise.all(others(g).map(async (id) => { try { await post(await ensurePeer(id), body, local, g.gid); } catch {} }));
}
async function sendBody(id, local, body, msg) {
  const c = conv(id); if (!c) return;
  if (c.ann && c.admin !== S.me.id && !(c.admins || []).includes(S.me.id)) return toast("Only the admin can post in this channel");
  msgs(id).push(msg);
  c.last = { text: preview(msg), ts: msg.ts, me: true }; c.request = false; persist();
  renderMessages(); renderList();
  try {
    if (isGroup(id)) { if (!others(c).length) setStatus(id, local, "sent"); await fanout(c, { ...body, gid: id }, local); }
    else await post(c, body, local);
    syncSelf({ k: "sent", to: id, msg: { ...msg, status: "sent" }, ...(isGroup(id) ? {} : { cname: c.name || "", keys: { sign: c.sign, ecdh: c.ecdh } }) });
  } catch (e) { setStatus(id, local, "failed"); toast(e.message); }
}
// a pending reply belongs to the chat it was started in: a broadcast or another chat never carries it (RZ-72527E)
function takeReply(to) { const r = replyTo; if (!r || (to && r.cid && r.cid !== to)) return {}; cancelReply(); const { cid, ...rest } = r; return { re: rest }; }
async function sendText(text) { return sendTextTo(current, text, takeReply(current)); }
async function sendTextTo(id, text, re = {}) {
  const c = conv(id); if (!c) return;
  const ts = Date.now(), local = rid(12), timer = timerFor(c);
  const men = c.gid ? mentionsIn(c, text) : [];
  await sendBody(id, local, { k: "text", mid: local, text, name: S.me.name, ts, timer, ...re, ...(men.length ? { men } : {}) }, { mid: local, me: true, text, ts, status: "sending", exp: timer ? ts + timer : 0, ...re });
}
async function sendKind(id, kind, fields) { // files and voice messages
  const c = conv(id); if (!c) return;
  const ts = Date.now(), local = rid(12), timer = timerFor(c), re = takeReply(id);
  const { name: fname, got, ...rest } = fields; // "name" in the wire format is the sender's nickname
  await sendBody(id, local, { k: kind, mid: local, ...rest, ...(fname ? { fname } : {}), name: S.me.name, ts, timer, ...re }, { mid: local, me: true, kind, ...fields, ts, status: "sending", exp: timer ? ts + timer : 0, ...re });
}
async function sendCtl(id, body) { // reactions & deletions: no bubble of their own
  const c = conv(id); if (!c) return;
  try { if (isGroup(id)) await fanout(c, { ...body, gid: id }); else await post(c, body); } catch (e) { toast(e.message); }
}
async function sendPhoto(id, photo, once) {
  const c = conv(id); if (!c) return;
  const ts = Date.now(), local = rid(12), timer = timerFor(c);
  const body = { k: "img", mid: local, data: photo.data, w: photo.w, h: photo.h, once, name: S.me.name, ts, timer };
  await sendBody(id, local, body, { mid: local, me: true, kind: "img", once, data: once ? null : photo.data, w: photo.w, h: photo.h, ts, status: "sending", exp: timer ? ts + timer : 0 });
}

// group admin actions — only the admin's group "state" messages are accepted by members
async function pushGroupState(g, extraTo = []) {
  g.v = (g.v || 0) + 1;
  const st = { k: "gstate", gid: g.gid, ...(g.gn ? { gn: g.gn } : {}), name: g.name, members: g.members, admin: g.admin, timer: g.timer || 0, v: g.v, name_: S.me.name, ...(g.ann ? { ann: 1, admins: g.admins || [g.admin] } : {}), ...(g.org ? { org: g.org } : {}) };
  await Promise.all([...new Set([...others(g), ...extraTo])].map(async (id) => { try { await post(await ensurePeer(id), { ...st, name: g.name, mid: rid() }, null, g.gid); } catch {} }));
  syncSelf({ ...st, name: g.name, mid: rid() });
}
// A group's ID is bound to the ID of the person who made it (RZ-4B232A): a member who isn't the admin can't make a
// newly added member's app believe they are. Older groups (13-character IDs) keep working as before.
const gidFor = async (admin, gn) => "G" + toB64u(new Uint8Array(await subtle.digest("SHA-256", enc.encode(`rzgid1|${admin}|${gn}`)))).slice(0, 16);
async function gidBound(gid, admin, gn) { return gid.length !== 17 || (typeof gn === "string" && /^[A-Za-z0-9_-]{8,24}$/.test(gn) && (await gidFor(admin, gn)) === gid); }
async function createGroup(name, ids, ann) {
  for (const id of ids) await ensurePeer(id);
  const gn = rid(12), gid = await gidFor(S.me.id, gn);
  S.groups = S.groups || {};
  const g = (S.groups[gid] = { gid, gn, name, members: [S.me.id, ...ids], admin: S.me.id, timer: 0, v: 0, unread: 0, added: Date.now(), ...(ann ? { ann: true } : {}) });
  msgs(gid).push({ mid: rid(), sys: true, text: `You created "${name}"`, ts: Date.now() });
  persist(); await pushGroupState(g); renderList(); openChat(gid);
}
const sysMsg = (id, text) => msgs(id).push({ mid: rid(), sys: true, text, ts: Date.now() });

async function onEnvelope(m, viaMesh) {
  let res;
  try { res = await unseal(m.env); }
  catch (e) { if (!viaMesh) inbox.send(JSON.stringify({ t: "ack", mid: m.mid })); if (e && e.heal) heal(e.heal); return; }
  if (!viaMesh) inbox.send(JSON.stringify({ t: "ack", mid: m.mid }));
  if (res.self) return; // cover traffic: discard
  const { from, keys, body } = res;
  const k = body.k;
  if (res.own) return onOwnDevice(res.fd, body);
  const nm = cleanName(typeof body.name_ === "string" ? body.name_ : typeof body.name === "string" ? body.name : "", 30);
  // group traffic doesn't create a 1-to-1 chat; it only remembers the member's keys
  if ((S.blocked || {})[from] && k !== "burn") return; // blocked: silently discard
  const groupish = ["gstate", "gleave"].includes(k) || (body.gid && isGroup(body.gid));
  let c = peer(from);
  // someone we only know from a group writes to us directly: give them a (request) chat instead of dropping it
  if (c && !groupish && !S.contacts[from] && S.hidden && S.hidden[from]) {
    c = S.contacts[from] = { ...S.hidden[from], name: S.hidden[from].name || "", request: true, timer: 0, unread: 0, added: Date.now() }; delete S.hidden[from];
  }
  if (!c) {
    if (groupish) { S.hidden = S.hidden || {}; c = S.hidden[from] = { id: from, ...keys, name: "" }; }
    else c = S.contacts[from] = { id: from, ...keys, name: "", request: true, timer: 0, unread: 0, added: Date.now() };
  }
  if (nm && !(groupish && k === "gstate")) c.name = nm.slice(0, 30);
  if (k === "gstate" && body.name_) c.name = cleanName(body.name_, 30);
  if (body.gst && !c.guest) c.guest = true; // they joined from a guest link
  if (k === "heal") { if (body.devs) await refreshKeys(c, true).catch(() => {}); persist(); return; } // devs: their linked devices changed
  if (k === "call") { if (!(body.gid && isGroup(body.gid))) onCallSignal(c, body); persist(); return; }
  if (k === "gcall") { onGroupCallSignal(from, body).catch(() => {}); return; }
  if (k === "burn") { // their panic button: erase them everywhere
    delete S.contacts[from]; delete S.msgs[from]; if (S.hidden) delete S.hidden[from]; if (S.sessions) for (const key of Object.keys(S.sessions)) if (key === from || key.startsWith(from + ".")) delete S.sessions[key];
    for (const g of Object.values(S.groups || {})) { S.msgs[g.gid] = msgs(g.gid).filter((x) => x.from !== from); g.members = g.members.filter((x) => x !== from); }
    if (current === from) closeChat(); persist(); renderList(); if (current) renderMessages(); return;
  }
  if (k === "org") { await onOrgMsg(from, c, body); persist(); return; }
  const cid = body.gid && isGroup(body.gid) ? body.gid : from;
  if (k === "gjoin") { if (!(S.blocked || {})[from]) await onGroupJoin(from, c, body); persist(); return; }
  if (k === "gjoinno") { if (S.joining && S.joining[body.gid] && S.joining[body.gid].a === from) { delete S.joining[body.gid]; persist(); toast(body.full ? "That group is full" : "That invite link has expired or was cancelled. Ask for a new one"); } return; }
  if (k === "rcpt") { for (const id of [].concat(body.mids || []).slice(0, 50)) if (typeof id === "string" && MID_RE.test(id)) { markDelivered(cid, id, from); confirmKept(cid, id, from); } persist(); return; }

  if (k === "gstate") {
    S.groups = S.groups || {};
    const g = S.groups[body.gid];
    // a firm's announcement channel: the firm's owner may correct it even if another admin made it, and an admin who was
    // removed from the firm can no longer change it (RZ-7F38AA)
    const firmAnn = g && g.ann && S.org && S.org.ann === g.gid, byOwner = firmAnn && from === S.org.admin && body.admin === g.admin;
    if (!isGroup(body.gid) || !Array.isArray(body.members) || body.members.length > 256 || (body.admin !== from && !byOwner)) return;
    if (g && g.admin !== from && !byOwner) return;            // only the admin may change a group
    if (!g && !(await gidBound(body.gid, body.admin, body.gn))) return; // a new group must come from the admin its ID names
    if (firmAnn && !byOwner && from !== S.org.admin && !(S.org.admins || []).includes(from)) return; // no longer one of the firm's admins
    if (g && (+body.v || 0) <= (g.v || 0)) return; // stale
    const members = body.members.filter((x) => ID_RE.test(x)).slice(0, 256);
    if (!members.includes(S.me.id)) { if (g) { sysMsg(g.gid, "You were removed from this group"); g.members = []; g.removed = true; } persist(); renderList(); if (current === body.gid) renderMessages(); return; }
    const name = cleanName(body.name, 40) || "Group", timer = TIMERS.some((t) => t[0] === +body.timer) ? +body.timer : 0;
    if (!g) {
      S.groups[body.gid] = { gid: body.gid, name, members, admin: from, timer, v: +body.v, unread: 1, request: !S.contacts[from] && !(S.org && S.org.admin === from) && !(S.joining && S.joining[body.gid] && S.joining[body.gid].a === from), added: Date.now(), ann: !!body.ann, admins: Array.isArray(body.admins) ? body.admins.filter((x) => ID_RE.test(x)).slice(0, 20) : undefined, ...(typeof body.org === "string" ? { org: body.org.slice(0, 20) } : {}) };
      sysMsg(body.gid, `${displayName(c)} added you to "${name}"`);
    } else {
      const added = members.filter((x) => !g.members.includes(x)), gone = g.members.filter((x) => !members.includes(x));
      if (g.name !== name) sysMsg(g.gid, `Group renamed to "${name}"`);
      if (added.length) sysMsg(g.gid, `${added.map(memberName).join(", ")} joined`);
      if (gone.length) sysMsg(g.gid, `${gone.map(memberName).join(", ")} left`);
      if ((g.timer || 0) !== timer) sysMsg(g.gid, timer ? `Disappearing messages: ${timerLabel(timer)}` : "Disappearing messages off");
      Object.assign(g, { name, members, timer, v: +body.v, ann: !!body.ann, admins: Array.isArray(body.admins) ? body.admins.filter((x) => ID_RE.test(x)).slice(0, 20) : undefined });
    }
    for (const id of members) ensurePeer(id).catch(() => {});
    persist(); renderList(); if (current === body.gid) renderMessages(); return;
  }
  if (k === "gleave") {
    const g = isGroup(body.gid) ? (S.groups || {})[body.gid] : null; if (!g || !g.members.includes(from)) return;
    g.members = g.members.filter((x) => x !== from);
    if (g.admin === from) g.admin = g.members[0] || null; // next member becomes admin
    sysMsg(g.gid, `${displayName(c)} left`); persist(); renderList(); if (current === g.gid) renderMessages(); return;
  }

  const target = conv(cid);
  if (!target) return;
  if (isGroup(cid) && !target.members.includes(from)) return; // not a member: ignore
  if (target.ann && from !== target.admin && !(target.admins || []).includes(from) && k !== "react" && k !== "vote" && k !== "payok") return; // announcement channel: only the admin posts
  const list = msgs(cid), mid = safeMid(body.mid);
  if (list.some((x) => x.mid === mid)) { const d = list.find((x) => x.mid === mid); if (d && !d.me && d.from === from && !d.sys) post(c, { k: "rcpt", mids: [mid], ...(isGroup(cid) ? { gid: cid } : {}) }, null, cid).catch(() => {}); return; } // a repeat: confirm again so their phone stops keeping it
  if (k === "pin") { const ref = String(body.ref || ""); if (list.some((x) => x.mid === ref)) { target.pinMsg = body.on ? ref : target.pinMsg === ref ? null : target.pinMsg; persist(); if (current === cid) renderMessages(true); } return; }
  if (k === "edit") {
    const ref = String(body.ref || ""), m = list.find((x) => x.mid === ref);
    if (m && !m.me && m.from === from && typeof m.text === "string" && !m.deleted && Date.now() - m.ts < EDIT_MS + 5 * 60e3) { m.text = String(body.text || "").slice(0, 4000); m.edited = true; persist(); renderList(); if (current === cid) renderMessages(true); }
    return;
  }
  if (k === "vote") { // poll answer: a control message, no bubble
    const ref = String(body.ref || ""), m = list.find((x) => x.mid === ref); if (!m || m.kind !== "poll") return;
    const sel = [...new Set([].concat(body.sel || []).map((x) => Math.floor(+x)).filter((x) => x >= 0 && x < m.opts.length))].slice(0, m.multi ? 10 : 1);
    m.votes = m.votes || {}; if (sel.length) m.votes[from] = sel; else delete m.votes[from];
    persist(); if (current === cid) renderMessages(true); return;
  }
  if (k === "payok") { // payment approval decision: only a named approver (never the requester) counts
    const ref = String(body.ref || ""), m = list.find((x) => x.mid === ref); if (!m || m.kind !== "pay") return;
    if (body.cancel && from === m.from) { m.cancelled = Date.now(); persist(); if (current === cid) renderMessages(true); return; }
    if (!m.approvers.includes(from) || from === m.from || (m.dec || {})[from]) return;
    const mine = await payHash(m);
    m.dec = m.dec || {}; m.dec[from] = { ok: !!body.ok, t: Date.now(), match: body.h === mine, note: String(body.note || "").slice(0, 200) };
    if (!m.dec[from].match) sysMsg(cid, `⚠️ ${memberName(from)} saw different payment details for “${m.payee}”. Don't pay: check with everyone by phone.`);
    persist(); if (current === cid) renderMessages(true); return;
  }
  if (k === "react" || k === "del") {
    const ref = String(body.ref || ""), m = list.find((x) => x.mid === ref); if (!m) return;
    if (k === "react") { const e = String(body.e || "").slice(0, 8); m.rx = m.rx || {}; if (e && !/[<>&"']/.test(e)) m.rx[from] = e; else delete m.rx[from]; }
    else if (!m.me && m.from === from) { // delete for everyone: keep only what's needed to show "deleted" (RZ-A7D065)
      for (const f of Object.keys(m)) if (!["mid", "id", "from", "me", "ts", "exp"].includes(f)) delete m[f]; m.deleted = true;
      const tgt = isGroup(cid) ? (S.groups || {})[cid] : S.contacts[cid] || (S.hidden || {})[cid], lm = [...list].reverse().find((x) => !x.sys);
      if (tgt && lm === m) tgt.last = { text: "Message deleted", ts: m.ts, me: false }; // the chat list doesn't keep showing it
    }
    persist(); renderList(); if (current === cid) renderMessages(true); return;
  }
  // the sender's timer, but never longer than this chat's own (or the office's) disappearing rule here (RZ-E53B97, RZ-D9CF01)
  const chatHere = isGroup(cid) ? (S.groups || {})[cid] : S.contacts[cid] || (S.hidden || {})[cid], mine = chatHere ? timerFor(chatHere) : 0, sent = Math.max(0, +body.timer || 0);
  const ts = Date.now(), timer = sent && mine ? Math.min(sent, mine) : sent || mine, exp = timer ? ts + timer : 0;
  // a reply quote shows OUR copy of the quoted message, not what the sender says it was: a sender could put invented
  // words under "You" or a trusted contact's name, and hide a scam link in the quote (RZ-4F9FA6, RZ-036F7F)
  let re = {};
  if (body.re && typeof body.re === "object") {
    const qm = safeMid(body.re.mid), orig = qm && (S.msgs[cid] || []).find((x) => x.mid === qm || x.id === qm);
    re = orig && !orig.deleted ? { re: { mid: qm, who: orig.me ? S.me.id : orig.from || cid, text: String(orig.text || (orig.kind ? "[" + orig.kind + "]" : "")).slice(0, 140) } } : { re: { mid: qm, who: "", text: "", gone: 1 } };
  }
  const fwd = Math.max(0, Math.min(99, Math.floor(+body.fwd || 0))); if (fwd) re.fwd = fwd; // how many times this was forwarded
  let msg, cleanImg = null;
  const stranger = !!(conv(cid) && conv(cid).request); // someone you haven't added (or a group they put you in)
  if (k === "img" && typeof body.data === "string" && body.data.length < 700000 && !stranger) { // Safe Media: rebuild every photo from its pixels
    cleanImg = await cleanImage(body.data);
    if (list.some((x) => x.mid === mid)) return;
    if (!cleanImg) { list.push({ mid, sys: true, text: `🛡️ Raazdar blocked a damaged or fake photo from ${displayName(c)}. It wasn't a real image.`, ts }); persist(); if (current === cid) renderMessages(); return; }
  }
  if (k === "timer" && !isGroup(cid)) {
    target.timer = TIMERS.some((t) => t[0] === +body.timer) ? +body.timer : 0;
    list.push({ mid, sys: true, text: target.timer ? `${displayName(c)} turned on disappearing messages (${timerLabel(target.timer)})` : `${displayName(c)} turned off disappearing messages`, ts });
  } else if (k === "text") msg = { mid, from, me: false, text: String(body.text || "").slice(0, 4000), ts, exp, ...re, ...(Array.isArray(body.men) && body.men.includes(S.me.id) ? { men: true } : {}) };
  else if (k === "poll" && typeof body.q === "string" && Array.isArray(body.opts) && body.opts.length >= 2 && body.opts.length <= 10)
    msg = { mid, from, me: false, kind: "poll", q: body.q.slice(0, 200), opts: body.opts.map((o) => String(o).slice(0, 100)), multi: !!body.multi, votes: {}, ts, exp, ...re };
  else if (k === "pay" && Number.isFinite(+body.amt) && +body.amt > 0 && typeof body.payee === "string" && Array.isArray(body.approvers))
    msg = { mid, from, me: false, kind: "pay", amt: Math.round(+body.amt * 100) / 100, cur: /^[A-Z]{3}$/.test(body.cur) ? body.cur : "INR", payee: body.payee.replace(/[<>]/g, "").slice(0, 80), acct: String(body.acct || "").replace(/[<>]/g, "").slice(0, 60), why: String(body.why || "").replace(/[<>]/g, "").slice(0, 300), approvers: body.approvers.filter((x) => ID_RE.test(x) && x !== from).slice(0, 10), need: Math.max(1, Math.min(10, Math.floor(+body.need || 1))), by: from, dec: {}, ts, exp: 0, ...re };
  else if (k === "contact" && ID_RE.test(String(body.cid || ""))) msg = { mid, from, me: false, kind: "contact", cid: body.cid, cname: cleanName(body.cname, 40).replace(/[<>]/g, ""), ts, exp, ...re };
  else if (k === "img" && typeof body.data === "string" && body.data.length < 700000) msg = stranger
    // zero-click protection: a stranger's photo isn't even opened by this phone until you choose to look at it
    ? { mid, from, me: false, kind: "img", pend: body.data, once: !!body.once, w: +body.w || 0, h: +body.h || 0, ts, exp, ...re }
    : { mid, from, me: false, kind: "img", data: cleanImg, once: !!body.once, w: +body.w || 0, h: +body.h || 0, ts, exp, ...re };
  else if (k === "file" && body.blob && typeof body.blob === "object" && /^[A-Za-z0-9]{16,40}$/.test(body.blob.id) && unb64(String(body.blob.k || "")).length === 32 && unb64(String(body.blob.iv || "")).length === 12 && /^[0-9a-f]{64}$/.test(body.blob.h))
    msg = { mid, from, me: false, kind: "file", blob: { id: body.blob.id, k: body.blob.k, iv: body.blob.iv, h: body.blob.h }, name: cleanName(String(body.fname || "").replace(/[\\/]/g, "_"), 80) || "file", mime: String(body.mime || "").slice(0, 80), size: Math.min(+body.size || 0, BIG_MAX), ts, exp, ...re };
  else if (k === "file" && typeof body.data === "string" && body.data.length < 2.9e6) { msg = { mid, from, me: false, kind: "file", data: body.data, name: cleanName(String(body.fname || "").replace(/[\\/]/g, "_"), 80) || "file", mime: String(body.mime || "").slice(0, 80), size: +body.size || 0, ts, exp, ...re }; msg.verdict = fileVerdict(unb64(body.data), msg.name); }
  else if (k === "voice" && typeof body.data === "string" && body.data.length < 1.6e6) msg = { mid, from, me: false, kind: "voice", data: body.data, mime: /^audio\/[a-z0-9.+-]{1,30}(;[ a-z0-9=.,"-]{0,60})?$/i.test(String(body.mime || "")) ? String(body.mime) : "audio/mp4", dur: Math.min(600, +body.dur || 0), ts, exp, ...re };
  else return;
  if (msg && msg.kind === "file" && msg.blob && !msg.verdict) { const v = fileVerdict(null, msg.name); if (v.level !== "ok") msg.verdict = v; } // name check now, full check after download
  if (msg && stranger && (msg.pend || msg.data)) { // someone you haven't added: at most 8 MB of photos/files kept until you accept (RZ-C5F7A3)
    const held = (S.msgs[cid] || []).reduce((n, x) => n + (x.me ? 0 : String(x.pend || x.data || "").length), 0), add = String(msg.pend || msg.data).length;
    if (held + add > 8 * 1024 * 1024) { delete msg.pend; delete msg.data; msg.kind = "text"; msg.text = "[A photo or file from someone you haven't added wasn't kept: too much. Accept the chat to receive files.]"; }
  }
  if (msg) {
    list.push(msg); target.last = { text: (isGroup(cid) ? displayName(c) + ": " : "") + preview(msg), ts, me: false };
    if (current !== cid || document.hidden) {
      target.unread = (target.unread || 0) + 1; if (msg.men) target.mention = true;
      if (!isMuted(target) || msg.men) notify(msg.men ? displayName(c) + " mentioned you" : undefined);
    }
    post(c, { k: "rcpt", mids: [mid], ...(isGroup(cid) ? { gid: cid } : {}) }, null, cid).catch(() => {});
  }
  persist(); renderList(); if (current === cid) renderMessages(true);
}
function markDelivered(cid, mid, by) {
  const m = S && msgs(cid).find((x) => x.mid === mid); if (!m || !m.me) return;
  if (isGroup(cid)) {
    m.dl = [...new Set([...(m.dl || []), by])];
    const g = conv(cid); if (g && others(g).every((x) => m.dl.includes(x))) m.status = "delivered";
    else if (m.status !== "delivered") m.status = "sent";
  } else m.status = "delivered";
  if (current === cid) renderMessages();
}
function setStatus(cid, mid, status, quiet) {
  const m = S && msgs(cid).find((x) => x.mid === mid); if (!m || m.status === "delivered") return;
  if (status === "sent" && m.status === "failed") return;
  m.status = status; if (!quiet) persist();
  if (current === cid) renderMessages();
}
function notify(what) {
  if (document.hidden && "Notification" in window && Notification.permission === "granted") {
    try { new Notification("Raazdar", { body: what || "New activity", tag: what ? "gc-call" : "gc", requireInteraction: !!what }); } catch {}
  }
}
function sweep() {
  if (!S) return; const now = Date.now(); let changed = false;
  for (const id of Object.keys(S.msgs)) {
    const list = S.msgs[id], kept = list.filter((m) => !m.exp || m.exp > now);
    if (kept.length !== list.length) {
      S.msgs[id] = kept; changed = true;
      const c = conv(id); const l = [...kept].reverse().find((x) => !x.sys);
      if (c) c.last = l ? { text: preview(l), ts: l.ts, me: l.me } : null;
    }
  }
  if (changed) { persist(); renderList(); if (current) renderMessages(); }
}

// ---------------- photos: re-encoding strips ALL metadata (GPS, camera, time) ----------------
async function processImage(file) {
  if (!file || !file.type.startsWith("image/")) throw new Error("Choose a photo");
  const bmp = await createImageBitmap(file, { imageOrientation: "from-image" });
  let max = 1600, q = 0.78, out = null, w = 0, h = 0;
  for (let i = 0; i < 6; i++) {
    const s = Math.min(1, max / Math.max(bmp.width, bmp.height));
    w = Math.round(bmp.width * s); h = Math.round(bmp.height * s);
    const cv = document.createElement("canvas"); cv.width = w; cv.height = h;
    cv.getContext("2d").drawImage(bmp, 0, 0, w, h);
    out = new Uint8Array(await (await new Promise((r) => cv.toBlob(r, "image/jpeg", q))).arrayBuffer());
    if (out.length <= MAX_PHOTO) break;
    max = Math.round(max * 0.8); q = Math.max(0.5, q - 0.08);
  }
  bmp.close && bmp.close();
  if (out.length > MAX_PHOTO) throw new Error("Photo too large");
  return { data: b64(out), w, h };
}
const urlCache = new Map();
function photoUrl(mid, data) {
  if (!urlCache.has(mid)) urlCache.set(mid, URL.createObjectURL(new Blob([unb64(data)], { type: "image/jpeg" })));
  return urlCache.get(mid);
}
function photoDialog(file) {
  const id = current; if (!conv(id)) return;
  processImage(file).then((photo) => {
    modal("Send photo", `<img class="pv" id="pv" alt="" /><p class="muted small">Location, camera model and time stamps are removed.</p><label class="opt"><input type="checkbox" id="once" /> View once — disappears after it's opened</label>`,
      [["Send", () => sendPhoto(id, photo, $("#once").checked), "primary"], ["Cancel", () => {}]]);
    $("#pv").src = URL.createObjectURL(new Blob([unb64(photo.data)], { type: "image/jpeg" }));
  }).catch((e) => toast(e.message || "Couldn't read photo"));
}
function viewPhoto(mid) {
  const m = msgs(current).find((x) => x.mid === mid); if (!m || !m.data) return;
  const v = $("#viewer"); $("#viewer-img").src = photoUrl(mid, m.data); v.classList.remove("hidden");
  if (m.once && !m.me) { // view-once: gone from storage the moment it opens, not when the viewer is closed (RZ-B63FB3)
    m.data = null; m.opened = true; persist(); flush().catch(() => {});
  }
  v.onclick = () => {
    v.classList.add("hidden"); $("#viewer-img").removeAttribute("src");
    if (m.once && !m.me) { URL.revokeObjectURL(urlCache.get(mid)); urlCache.delete(mid); renderMessages(); }
  };
}

// ---------------- UI ----------------
let current = null;
const colorClass = (id) => "c" + ([...id].reduce((a, ch) => a + ch.charCodeAt(0), 0) % 8);
const initials = (c) => { const n = displayName(c); return n.startsWith("Anonymous") ? "?" : n.trim().slice(0, 1).toUpperCase(); };
const esc = (s) => String(s).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
function fmtTime(ts) { // 10:39 PM · Yesterday · Tuesday · 21/11/26
  const d = new Date(ts), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const t0 = new Date(now); t0.setHours(0, 0, 0, 0); const d0 = new Date(d); d0.setHours(0, 0, 0, 0); const diff = Math.round((t0 - d0) / 864e5);
  if (diff === 1) return "Yesterday";
  if (diff > 1 && diff < 7) return d.toLocaleDateString([], { weekday: "long" });
  return d.toLocaleDateString([], { day: "2-digit", month: "2-digit", year: "2-digit" });
}
function show(id) { for (const s of ["onboard", "lock", "main"]) $("#" + s).classList.toggle("hidden", s !== id); if (id === "lock") setTimeout(() => bioOffer(true), 300); }

// ---- generated avatars: a unique, symmetric pattern derived from the ID (no photos, nothing to leak) ----
const icCache = new Map();
function identicon(key) {
  if (icCache.has(key)) return icCache.get(key);
  const h = sha256(enc.encode("gc-avatar:" + key)), b = h.flatMap((x) => [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255]);
  const hue = Math.round((b[0] / 256) * 360), hue2 = (hue + 25 + (b[1] % 40)) % 360;
  const fg = `hsl(${hue},62%,70%)`, fg2 = `hsl(${hue2},70%,82%)`, bg = `hsl(${hue},28%,15%)`;
  let cells = "";
  for (let y = 0; y < 5; y++) for (let x = 0; x < 3; x++) {
    const bit = (b[2 + y] >> x) & 1; if (!bit) continue;
    const col = (b[8 + y * 3 + x] & 1) ? fg : fg2;
    for (const xx of x === 2 ? [2] : [x, 4 - x]) cells += `<rect x="${1 + xx * 1.2}" y="${1 + y * 1.2}" width="1.05" height="1.05" rx=".28" fill="${col}"/>`;
  }
  const svg = `<svg viewBox="0 0 8 8" xmlns="http://www.w3.org/2000/svg"><rect width="8" height="8" fill="${bg}"/>${cells}</svg>`;
  icCache.set(key, svg); return svg;
}
const avatarHtml = (key, grp) => `<div class="avatar ${grp ? "group" : ""}">${identicon(key)}</div>`;
const IC = { // small line icons
  pin: '<svg viewBox="0 0 24 24"><path d="M9 3h6l-1 6 4 3v2H6v-2l4-3zM12 14v7"/></svg>',
  chev: '<svg class="chev" viewBox="0 0 24 24"><path d="m9 5 7 7-7 7"/></svg>',
  star: '<svg viewBox="0 0 24 24"><path d="m12 3.5 2.6 5.4 5.9.8-4.3 4.1 1 5.8L12 16.8l-5.2 2.8 1-5.8L3.5 9.7l5.9-.8z"/></svg>',
  key: '<svg viewBox="0 0 24 24"><circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M16 7l2.5 2.5M14 9l2 2"/></svg>',
  save: '<svg viewBox="0 0 24 24"><path d="M12 3v12M7 10l5 5 5-5M4 19h16"/></svg>',
  user: '<svg viewBox="0 0 24 24"><circle cx="12" cy="8" r="4"/><path d="M4 21c.8-4.4 4-6.5 8-6.5s7.2 2.1 8 6.5"/></svg>',
  edit: '<svg viewBox="0 0 24 24"><path d="M4 20h4L19.5 8.5a2.8 2.8 0 0 0-4-4L4 16z"/></svg>',
  bell: '<svg viewBox="0 0 24 24"><path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15zM10 21h4"/></svg>',
  shield: '<svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/></svg>',
  share: '<svg viewBox="0 0 24 24"><path d="M12 15V3M7.5 7.5 12 3l4.5 4.5M5 12v7a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-7"/></svg>',
  qr: '<svg viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1.2"/><rect x="14" y="3.5" width="6.5" height="6.5" rx="1.2"/><rect x="3.5" y="14" width="6.5" height="6.5" rx="1.2"/><path d="M14 14h2.5v2.5H14zM18 18h2.5v2.5H18z"/></svg>',
  copy: '<svg viewBox="0 0 24 24"><rect x="8" y="8" width="12" height="12" rx="2.5"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>',
  ghost: '<svg viewBox="0 0 24 24"><path d="M12 3a7 7 0 0 0-7 7v10l2.3-1.8L9.7 20l2.3-1.8 2.3 1.8 2.4-1.8L19 20V10a7 7 0 0 0-7-7z"/><circle cx="9.5" cy="10.5" r=".8"/><circle cx="14.5" cy="10.5" r=".8"/></svg>',
  siren: '<svg viewBox="0 0 24 24"><path d="M7 18v-6a5 5 0 0 1 10 0v6M5 18h14v3H5zM12 3v2M4.5 6l1.4 1.4M19.5 6l-1.4 1.4"/></svg>',
  lock: '<svg viewBox="0 0 24 24"><path d="M7 10V7a5 5 0 0 1 10 0v3"/><rect x="4.5" y="10" width="15" height="11" rx="2.5"/></svg>',
  fire: '<svg viewBox="0 0 24 24"><path d="M12 21c4 0 7-2.8 7-6.8 0-3.9-3-6.2-4.3-9.7-.6 2.4-2 3.6-3.4 4.4C10.6 6.6 9 5 9 3c-3.3 2.6-5 6.1-5 9.6C4 17.6 7.6 21 12 21z"/></svg>',
  bt: '<svg viewBox="0 0 24 24"><path d="m7 7 10 10-5 4V3l5 4L7 17"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.1"/></svg>',
  phone: '<svg viewBox="0 0 24 24"><rect x="6.5" y="2.5" width="11" height="19" rx="3"/><path d="M10.5 18.5h3"/></svg>',
  heart: '<svg viewBox="0 0 24 24"><path d="M12 20s-7.5-4.6-7.5-10A4.5 4.5 0 0 1 12 7a4.5 4.5 0 0 1 7.5 3c0 5.4-7.5 10-7.5 10z"/></svg>',
  download: '<svg viewBox="0 0 24 24"><path d="M12 4v11M7.5 10.5 12 15l4.5-4.5M5 19.5h14"/></svg>',
  ok: '<svg viewBox="0 0 24 24"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
  dot: '<svg viewBox="0 0 24 24"><path d="M12 7v6M12 16.5v.1"/></svg>',
  reply: '<svg viewBox="0 0 24 24"><path d="M10 6 4 12l6 6M4 12h10a6 6 0 0 1 6 6"/></svg>',
  trash: '<svg viewBox="0 0 24 24"><path d="M5 7h14M10 7V5h4v2M7 7l1 12h8l1-12"/></svg>',
  photo: '<svg viewBox="0 0 24 24"><rect x="3.5" y="5" width="17" height="14" rx="3"/><circle cx="9" cy="10" r="1.8"/><path d="m4 17 5-4.5 4 3.5 3-2.5 4 3.5"/></svg>',
  camera: '<svg viewBox="0 0 24 24"><path d="M4 8.5A2.5 2.5 0 0 1 6.5 6h1.8L10 4h4l1.7 2h1.8A2.5 2.5 0 0 1 20 8.5v8a2.5 2.5 0 0 1-2.5 2.5h-11A2.5 2.5 0 0 1 4 16.5z"/><circle cx="12" cy="12.5" r="3.5"/></svg>',
  doc: '<svg viewBox="0 0 24 24"><path d="M6 3h8l5 5v13H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/></svg>',
  play: '<svg viewBox="0 0 24 24"><path d="M7 4.5v15l12.5-7.5z"/></svg>',
  pause: '<svg viewBox="0 0 24 24"><path d="M7 4.5h3.5v15H7zM13.5 4.5H17v15h-3.5z"/></svg>',
  group: '<svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5M16 4.8a3.5 3.5 0 0 1 0 6.4M18.2 14.8c1.9.8 3 2.5 3.3 5.2"/></svg>',
  chat: '<svg viewBox="0 0 24 24"><path d="M4 18.5V7a3 3 0 0 1 3-3h10a3 3 0 0 1 3 3v7a3 3 0 0 1-3 3H8.5z"/></svg>',
  read: '<svg viewBox="0 0 24 24"><path d="m3 12.5 4.5 4.5L17 7.5M11.5 16l1 1L22 7.5"/></svg>',
  timer: '<svg viewBox="0 0 24 24"><circle cx="12" cy="13" r="7.5"/><path d="M12 9v4l2.5 2M9.5 2.5h5"/></svg>',
  bug: '<svg viewBox="0 0 24 24"><rect x="7" y="7" width="10" height="13" rx="5"/><path d="M9 7a3 3 0 0 1 6 0M12 11v9M3 13h4M17 13h4M4 7.5l3 2M20 7.5l-3 2M4 19l3-2M20 19l-3-2"/></svg>',
};
const rowItem = (icon, label, sub, attrs = "", cls = "") =>
  `<button class="row-item menu-item ${cls}" ${attrs}><span class="ri">${IC[icon] || ""}</span><span class="rt">${label}${sub ? `<span class="rs">${sub}</span>` : ""}</span>${cls.includes("danger") ? "" : IC.chev}</button>`;

// ---- tabs ----
let tab = "chats", listFilter = "all";
function setTab(t) {
  tab = t;
  for (const v of ["chats", "calls", "security", "you"]) $("#view-" + v).classList.toggle("hidden", v !== t);
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
  if (t === "you") renderYou(); else if (t === "security") renderSecurity(); else if (t === "calls") { renderCalls(); S.settings.callsSeen = Date.now(); persist(); renderList(); } else renderList();
}
const chatKey = (c) => c.gid || c.id;
// ---- mute & archive ----
const isMuted = (c) => !!(c && c.muteUntil && c.muteUntil > Date.now());
let showArchived = false;
function muteDialog(c) {
  if (isMuted(c)) { delete c.muteUntil; persist(); renderList(); return toast("Notifications on"); }
  menu("Mute notifications", `<p class="muted small">Messages still arrive; your phone just stays quiet. @mentions still notify you.</p>`, [
    ["8 hours", () => setMute(c, 8 * 3600e3)], ["1 week", () => setMute(c, 7 * 864e5)], ["Always", () => setMute(c, 1e15)]]);
}
function setMute(c, ms) { c.muteUntil = ms >= 1e15 ? 9e15 : Date.now() + ms; persist(); renderList(); toast("Muted"); }
function toggleArchive(c) {
  c.archived = !c.archived; persist();
  if (c.archived && current === chatKey(c)) closeChat();
  renderList(); toast(c.archived ? "Chat archived" : "Chat unarchived");
}
function renderList() {
  if (!S) return;
  const q = $("#search").value.trim().toLowerCase();
  const all = [...Object.values(S.contacts), ...Object.values(S.groups || {})];
  const unreadChats = all.filter((c) => c.unread).length, unreadMsgs = all.reduce((n, c) => n + (c.unread || 0), 0);
  $("#unread-n").textContent = unreadChats || ""; renderFolderChips();
  const tb = $("#tab-badge"); tb.textContent = unreadMsgs > 99 ? "99+" : unreadMsgs; tb.classList.toggle("hidden", !unreadMsgs);
  const missed = allCalls().filter((x) => x.m.cst === "missed" && x.m.ts > (S.settings.callsSeen || 0)).length, cbd = $("#calls-badge");
  if (cbd) { cbd.textContent = missed; cbd.classList.toggle("hidden", !missed || tab === "calls"); }
  $("#tab-av").innerHTML = identicon(S.me.id);
  const archived = all.filter((c) => c.archived);
  if (showArchived && !archived.length) showArchived = false;
  const items = all.filter((c) => (q ? true : !!c.archived === showArchived) && (!q || displayName(c).toLowerCase().includes(q) || (c.id || "").toLowerCase().includes(q)) &&
      (listFilter === "all" || (listFilter === "unread" && c.unread) || (listFilter === "groups" && c.gid) || (listFilter === "pinned" && c.pinned) || (listFilter.startsWith("f:") && inFolder(listFilter.slice(2), chatKey(c)))))
    .sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || (b.pinned || 0) - (a.pinned || 0) || (b.last?.ts || b.added || 0) - (a.last?.ts || a.added || 0));
  $("#empty-list").classList.toggle("hidden", all.length > 0);
  const html = items.map((c) => { const key = chatKey(c); return `
    <div class="chat-item ${key === current ? "active" : ""} ${c.unread ? "unread" : ""}" data-id="${esc(key)}">
      ${avatarHtml(key, !!c.gid)}
      <div class="meta">
        <div class="row"><span class="name">${esc(displayName(c))}${(S.blocked || {})[c.id] ? '<span class="tag">BLOCKED</span>' : c.request ? '<span class="tag">NEW</span>' : c.guest ? '<span class="tag">GUEST</span>' : ""}</span><span class="time">${c.last ? fmtTime(c.last.ts) : ""}</span></div>
        <div class="row"><span class="last ${c.last && /^(📞|🎥) Missed/.test(c.last.text) ? "miss" : ""}">${c.last ? (c.last.me && !/^(📞|🎥) /.test(c.last.text) ? "You: " : "") + esc(c.last.text) : '<span class="muted">' + (c.gid ? c.members.length + " members" : esc(c.id)) + "</span>"}</span>
          <span class="icons">${isMuted(c) ? '<span class="mut" title="Muted">🔕</span>' : ""}${c.timer ? IC.timer : ""}${c.pinned ? IC.pin : ""}${c.unread && c.mention ? '<span class="badge at">@</span>' : ""}${c.unread ? `<span class="badge ${isMuted(c) ? "dim" : ""}">${c.unread}</span>` : ""}</span></div>
      </div>
    </div>`; }).join("");
  const archRow = q ? "" : showArchived ? `<button class="arch-row" data-arch="0">← Back to chats</button>`
    : archived.length && listFilter === "all" ? `<button class="arch-row" data-arch="1">🗄️ Archived <span class="muted">${archived.length}</span>${archived.some((c) => c.unread) ? '<span class="badge">' + archived.filter((c) => c.unread).length + "</span>" : ""}</button>` : "";
  $("#chat-list").innerHTML = archRow + (html || (all.length ? `<div class="list-empty">Nothing here${listFilter !== "all" ? " — try “All”" : ""}.</div>` : ""));
}
function chatItemMenu(id) {
  const c = conv(id); if (!c) return;
  menu(displayName(c), "", [
    [c.pinned ? "📌  Unpin chat" : "📌  Pin chat", () => togglePin(c)],
    ["🗂  Add to folder", () => pickFolder(id)],
    [c.unread ? "✓  Mark as read" : "●  Mark as unread", () => { c.unread = c.unread ? 0 : 1; if (!c.unread) c.mention = false; persist(); renderList(); }],
    [isMuted(c) ? "🔔  Unmute" : "🔕  Mute", () => muteDialog(c)],
    [c.archived ? "🗄️  Unarchive" : "🗄️  Archive", () => toggleArchive(c)],
    [c.gid ? "🚪  Leave group" : "🗑️  Delete chat", () => { current = id; c.gid ? leaveGroup(c) : deleteChat(); }, "danger"],
  ]);
}

// ---- You ----
function renderYou() {
  if (!S) return;
  $("#you-body").innerHTML = `
    <div class="me-hero">
      <div class="me-av">${identicon(S.me.id)}</div>
      <button class="me-name" id="you-name">${esc(S.me.name || "Add a nickname")} ${IC.edit}</button>
      <div class="me-id" id="you-id">${S.me.id}</div>
      <div class="me-actions">
        <button id="you-qr">${IC.qr}QR code</button>
        <button id="you-share">${IC.share}Share link</button>
        <button id="you-copy">${IC.copy}Copy ID</button>
      </div>
    </div>
    ${FAM ? `<div class="card-h">Family</div><div class="card">${rowItem("group", esc(FAM.name || "Family"), FAM.admin ? "Directory, notice · manage the family" : "Family directory and notices", 'data-act="family"')}</div>` : ""}
    ${S.guest ? `<div class="notice">👤 Guest account on this device. It erases itself after 30 days without use and has no passcode. <a href="#" data-act="pass">Set a passcode</a> to make it a full account.</div>` : ""}
    ${STORAGE_MODE !== "indexeddb" ? `<div class="notice">⚠️ This browser may erase Raazdar when it closes. Keep an encrypted backup.</div>` : ""}
    <div class="card-h">Plan</div>
    <div class="card">
      ${IOS_APP && planLocal().tier === "free" ? "" : rowItem("star", "Raazdar Plus", esc(planLabel()), 'data-act="plus"')}
      ${rowItem("group", "Organisation (Work)", S.org ? esc((S.org.role === "admin" ? "Admin · " : "Member · ") + S.org.name) : (S.orgInvites && Object.keys(S.orgInvites).length ? "You have an invite" : "For offices, firms and teams"), 'data-act="org"')}
      ${rowItem("heart", "App colour", esc((THEMES.find((t) => t[0] === (S.settings.theme || "gold")) || THEMES[0])[1]), 'data-act="theme"')}
    </div>
    <div class="card-h">Account</div>
    <div class="card">
      ${rowItem("save", "Encrypted backup", S.settings.backupAt ? "Last saved " + fmtTime(S.settings.backupAt) : "Not saved yet", 'data-act="backup"')}
      ${rowItem("phone", "Linked devices", myDev() ? "This is a linked device" : S.dl && S.dl.devs.length ? S.dl.devs.length + " linked · use Raazdar on a computer too" : "Use Raazdar on a computer or tablet too", 'data-act="devices"')}
      ${myDev() ? "" : rowItem("phone", "Move to a new device", "One-time QR link, works once, 10 minutes", 'data-act="move"')}
      ${rowItem("key", "Change passcode", "", 'data-act="pass"')}
      ${rowItem("lock", "Unlock & auto-lock", (bioIsOn() ? BioName() + " on · " : "") + "Locks after " + (S.settings.autolock === 0 ? "you close Raazdar" : (S.settings.autolock || 3) + " min in the background"), 'data-act="unlock"')}
      ${rowItem("save", "Legacy letters", S.legacy && !S.legacy.gone ? "Sealed for " + S.legacy.heirs.length + (S.legacy.heirs.length === 1 ? " person" : " people") : (S.legacyIn || []).length ? "📜 " + S.legacyIn.length + " left for you" : "A sealed letter for the people who matter", 'data-act="legacy"')}
      ${rowItem("user", "My ID & invite link", "", 'data-act="myid"')}
    </div>
    <div class="card-h">Messages</div>
    <div class="card">
      ${rowItem("star", "Starred messages", "", 'data-act="starred"')}
      ${S.guest ? "" : rowItem("share", "Guest link for clients  ✦", "Clients message you with one tap, no app setup", 'data-act="guestlink"')}
      ${rowItem("shield", "Check a message or link", "Is it a scam? Checked on your phone", 'data-act="check"')}
      ${rowItem("bell", "Broadcast", "One message to many, sent privately", 'data-act="broadcast"')}
      ${rowItem("save", "Storage and data", "Space used, clear downloaded files", 'data-act="storage"')}
      ${WAKE_OK() ? rowItem("bell", "Ring when closed", S.settings.wake && !TOR_ON() ? "On · calls ring, never show names or text" : S.settings.wake ? "Paused while Hide my IP is on" : "Off · tap to turn on", 'data-act="notif"') : rowItem("bell", "Notifications", S.settings.push ? "On · never show names or text" : "Off · never show names or text", 'data-act="notif"')}
      ${NATIVE && NATIVE.meshStatus ? rowItem("bt", "Offline Bluetooth mesh", "", 'data-act="mesh"') : ""}
    </div>
    <div class="card-h">About</div>
    <div class="card">
      ${rowItem("shield", "Privacy & your data", "Your rights, consent, grievance officer", 'data-act="privacy"')}
      ${rowItem("info", "Security details", "Encryption, keys and connection", 'data-act="secinfo"')}
      ${rowItem("info", "Help and feedback", "FAQ, contact, what's new", 'data-act="help"')}
      ${rowItem("heart", "Invite a friend", "One tap on WhatsApp", 'data-act="invite"')}
      ${rowItem("download", "Import WhatsApp chat", "Bring your old messages", 'data-act="waimport"')}
    </div>
    <div class="card-h">Sign out</div>
    <div class="card">
      ${rowItem("lock", "Lock (sign out for now)", "Your chats stay here, locked; unlock with your passcode", 'data-act="lock"')}
      ${rowItem("phone", myDev() ? "Sign out and unlink this device" : "Sign out of this device", myDev() ? "Removes Raazdar from this device; your main phone keeps everything" : "Removes this account from this device only; your ID keeps working", 'data-act="signout"', "danger")}
    </div>
    <p class="ver">${APP_VER} · no phone · no email · no logs</p>`;
  $("#you-name").onclick = renameSelf;
  $("#you-qr").onclick = myQrDialog;
  $("#you-share").onclick = shareInvite;
  $("#you-copy").onclick = () => copy(S.me.id, "ID copied");
}
// ---------------- inviting people (one tap to WhatsApp) ----------------
// Raazdar has no phone numbers, so it can't find your friends by itself: the easiest way is to send them
// your link on WhatsApp. The link only carries your anonymous ID.
const publicLink = () => inviteLink().replace(/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?/, "https://raazdar.app");
const inviteText = () => `Let's talk privately on Raazdar 🔒 No phone number needed, and not even Raazdar can read our messages.\nTap to message me: ${publicLink()}`;
// Opens a web page or another app (WhatsApp, browser). Inside the phone apps links need the app's help.
function openExternal(url) {
  try { if (NATIVE && NATIVE.openUrl) { NATIVE.openUrl(url); return; } } catch {}
  window.open(url, "_blank", "noopener");
}
function inviteWhatsApp() { openExternal("https://wa.me/?text=" + encodeURIComponent(inviteText())); }
async function shareInvite() {
  try { if (NATIVE && NATIVE.shareText) { await Promise.resolve(NATIVE.shareText(inviteText())); return; } } catch {}
  if (navigator.share) { try { await navigator.share({ title: "Raazdar", text: inviteText() }); return; } catch (e) { if (e && e.name === "AbortError") return; } }
  copy(inviteText(), "Invite copied. Paste it in any chat");
}
// ---------------- WhatsApp chat import ----------------
// WhatsApp can export a chat (⋮ → More → Export chat). Raazdar reads that file ON THIS PHONE and puts the old
// messages (and photos) into a Raazdar chat you choose. Nothing is uploaded; the history stays on this device.
// Android: Export chat → Raazdar (one tap). iPhone / browser: save the export, then You → Import WhatsApp chat.
async function unzipEntries(u8) { // the small subset of ZIP that WhatsApp uses: stored or deflated files
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength), out = [];
  let e = -1; for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { e = i; break; }
  if (e < 0) throw new Error("This isn't a WhatsApp export file");
  let p = dv.getUint32(e + 16, true); const n = dv.getUint16(e + 10, true);
  for (let k = 0; k < n && p + 46 <= u8.length; k++) {
    if (dv.getUint32(p, true) !== 0x02014b50) break;
    const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true), nl = dv.getUint16(p + 28, true), xl = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true), lo = dv.getUint32(p + 42, true);
    const name = new TextDecoder().decode(u8.subarray(p + 46, p + 46 + nl)); p += 46 + nl + xl + cl;
    if (csize === 0xffffffff || lo + 30 > u8.length || dv.getUint32(lo, true) !== 0x04034b50) continue;
    const start = lo + 30 + dv.getUint16(lo + 26, true) + dv.getUint16(lo + 28, true), raw = u8.subarray(start, start + csize);
    out.push({ name: name.split("/").pop(), get: async () => {
      if (method === 0) return raw;
      if (method !== 8 || !self.DecompressionStream) throw new Error("Unsupported file");
      return new Uint8Array(await new Response(new Blob([raw]).stream().pipeThrough(new DecompressionStream("deflate-raw"))).arrayBuffer());
    } });
  }
  return out;
}
// "02/12/26, 9:41 pm - Rahul: Hi" (Android) or "[02/12/26, 9:41:05 PM] Rahul: Hi" (iPhone), in any date order
function parseWhatsApp(text) {
  const L = String(text).replace(/\r/g, "").replace(/[‎‏‪-‮]/g, "").replace(/[  ]/g, " ").split("\n");
  const re = /^\[?(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{2,4}),?\s+(\d{1,2})[:.](\d{2})(?:[:.](\d{2}))?\s?([ap]\.?\s?m\.?)?\]?\s(?:[-–]\s)?(.*)$/i;
  const rows = []; let a12 = false, b12 = false;
  for (const line of L) {
    const m = line.match(re);
    if (m) { rows.push({ d: [+m[1], +m[2], +m[3]], h: +m[4], mi: +m[5], s: +(m[6] || 0), ap: (m[7] || "").toLowerCase().replace(/[.\s]/g, ""), rest: m[8] }); if (+m[1] > 12) a12 = true; if (+m[2] > 12) b12 = true; }
    else if (rows.length && line) rows[rows.length - 1].rest += "\n" + line; // a message over several lines
  }
  const dayFirst = a12 || !b12; // India and most of the world: day/month
  const out = [];
  for (const r of rows) {
    let [x, y, yr] = r.d; if (yr < 100) yr += 2000;
    const day = dayFirst ? x : y, mon = dayFirst ? y : x; let h = r.h;
    if (r.ap === "pm" && h < 12) h += 12; if (r.ap === "am" && h === 12) h = 0;
    const ts = new Date(yr, mon - 1, day, h, r.mi, r.s).getTime(); if (!isFinite(ts)) continue;
    const i = r.rest.indexOf(": "); if (i < 1 || i > 60) continue; // "Messages are end-to-end encrypted", "X added Y"…
    const who = r.rest.slice(0, i).trim(); let body = r.rest.slice(i + 2);
    const att = body.match(/^<attached:\s*([^>]+)>/i) || body.match(/^(\S+\.\w{2,4}) \(file attached\)/i);
    out.push({ ts, who, text: att ? "" : body, file: att ? att[1].trim() : "", omitted: /^<Media omitted>$|^(image|video|audio|sticker|GIF|document) omitted$/i.test(body.trim()) });
  }
  return out;
}
let waPending = null;
async function waLoad(files) { // files: [{name, bytes}] (a zip, a txt, or a txt plus media files)
  let all = [];
  for (const f of files) {
    if (/\.zip$/i.test(f.name) || (f.bytes[0] === 0x50 && f.bytes[1] === 0x4b)) all = all.concat(await unzipEntries(f.bytes));
    else all.push({ name: f.name, get: async () => f.bytes });
  }
  const txt = all.find((e) => /^_chat\.txt$/i.test(e.name)) || all.find((e) => /\.txt$/i.test(e.name));
  if (!txt) throw new Error("No chat text found. In WhatsApp use Export chat and choose this file");
  const rows = parseWhatsApp(new TextDecoder().decode(await txt.get()));
  if (!rows.length) throw new Error("Couldn't read any messages from this file");
  const media = new Map(all.filter((e) => e !== txt).map((e) => [e.name, e]));
  const names = [...new Set(rows.map((r) => r.who))];
  const title = (txt.name.match(/WhatsApp Chat (?:with|-) (.+)\.txt$/i) || [])[1] || "";
  return { rows, media, names, title };
}
async function waImportDialog(files) {
  if (!S) return;
  let d; try { toast("Reading the WhatsApp chat…"); d = await waLoad(files); } catch (e) { return modal("Import WhatsApp chat", `<p>${esc(e.message || "Couldn't read this file")}</p>`, [["OK", () => {}]]); }
  waPending = d;
  const chats = [...Object.values(S.contacts).filter((c) => !c.hidden && c.id !== S.me.id), ...Object.values(S.groups || {}).filter((g) => !g.removed)]
    .sort((a, b) => ((b.last || {}).ts || 0) - ((a.last || {}).ts || 0));
  const guess = d.names.length === 2 && d.title ? d.names.find((n) => n !== d.title) || "" : "";
  const nPhotos = d.rows.filter((r) => r.file && /\.(jpe?g|png|webp)$/i.test(r.file) && d.media.has(r.file)).length;
  const span = `${new Date(d.rows[0].ts).toLocaleDateString()} – ${new Date(d.rows[d.rows.length - 1].ts).toLocaleDateString()}`;
  modal("Import WhatsApp chat", `<p class="small"><b>${d.rows.length}</b> messages${nPhotos ? ` and <b>${nPhotos}</b> photos` : ""} · ${esc(span)}</p>
    <label class="field"><span>Which name is you?</span><select id="wa-me">${d.names.map((n) => `<option ${n === guess ? "selected" : ""}>${esc(n)}</option>`).join("")}</select></label>
    ${chats.length ? `<label class="field"><span>Put the history in this Raazdar chat</span><select id="wa-to">${chats.map((c) => `<option value="${esc(c.gid || c.id)}">${c.gid ? "👥" : "👤"} ${esc(displayName(c))}</option>`).join("")}</select></label>`
      : `<p class="err">Add the person on Raazdar first, then import their chat into it.</p>`}
    <p class="muted small">The old messages are read and kept on this phone only. Nothing is sent to anyone, and they aren't copied to the other person.</p><p id="wa-err" class="err"></p>`,
    chats.length ? [["Import", async () => { err("#wa-err", "Importing…"); const r = await waImport($("#wa-to").value, $("#wa-me").value); if (r !== true) { err("#wa-err", r); return true; } }, "primary"], ["Cancel", () => { waPending = null; }]] : [["OK", () => {}]]);
}
async function waImport(id, meName) {
  const d = waPending, c = conv(id); if (!d || !c) return "Choose a chat";
  const many = d.names.length > 2 || !!c.gid, out = [];
  let rows = d.rows.slice(-5000); // the most recent 5,000 messages
  const photoRows = new Set(rows.filter((r) => r.file && /\.(jpe?g|png|webp)$/i.test(r.file) && d.media.has(r.file)).slice(-60)); // and their last 60 photos
  for (const r of rows) {
    const me = r.who === meName, base = { mid: "wa" + rid(10), ts: r.ts, me, imp: 1, ...(me ? { status: "read" } : { from: c.gid ? undefined : c.id }), ...(!me && many ? { wn: r.who } : {}) };
    if (photoRows.has(r)) {
      try { const b = await d.media.get(r.file).get(); const ph = await processImage(new Blob([b], { type: "image/" + (/\.png$/i.test(r.file) ? "png" : /\.webp$/i.test(r.file) ? "webp" : "jpeg") })); out.push({ ...base, kind: "img", data: ph.data, w: ph.w, h: ph.h }); continue; } catch {}
    }
    const text = r.text || (r.file ? `📎 ${r.file}` : r.omitted ? "📎 (media not included in the export)" : "");
    if (text) out.push({ ...base, text: text.slice(0, 4000) });
  }
  if (!out.length) return "Nothing to import";
  const list = msgs(id), first = out[0].ts, last = out[out.length - 1].ts;
  list.push({ mid: rid(), sys: true, text: `📥 ${out.length} messages imported from WhatsApp (${new Date(first).toLocaleDateString()} – ${new Date(last).toLocaleDateString()}). They're kept on this phone only.`, ts: first - 1 }, ...out);
  list.sort((a, b) => a.ts - b.ts);
  const l = [...list].reverse().find((x) => !x.sys); if (l) c.last = { text: preview(l), ts: l.ts, me: l.me };
  waPending = null; persist(); renderList();
  openChat(c.gid || c.id); toast(`Imported ${out.length} messages`);
  return true;
}
function waPickFile() {
  const inp = document.createElement("input"); inp.type = "file"; inp.multiple = true; inp.accept = ".zip,.txt,application/zip,text/plain,image/*";
  inp.onchange = async () => { const fs = [...inp.files]; if (!fs.length) return; waImportDialog(await Promise.all(fs.map(async (f) => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })))); };
  inp.click();
}
function waHowDialog() {
  modal("Import a WhatsApp chat", `<p class="small">Bring your old messages over. They're read on this phone and stay here.</p>
    <ol class="small plist"><li>In WhatsApp, open the chat</li><li>Tap <b>⋮</b> (or the name on iPhone) → <b>More</b> → <b>Export chat</b></li><li>Choose <b>Include media</b> for photos${IOS_APP ? "" : NATIVE ? "" : ", or Without media"}</li>
    ${NATIVE && !IOS_APP ? `<li>Pick <b>Raazdar</b> from the list. That's it.</li>` : `<li>Choose <b>Save to Files</b>, then come back here and tap <b>Choose the file</b></li>`}</ol>`,
    [...(NATIVE && !IOS_APP ? [] : [["Choose the file", () => { waPickFile(); }, "primary"]]), ...(NATIVE && !IOS_APP ? [["Choose a saved file", () => { waPickFile(); }]] : []), ["Close", () => {}]]);
}
// Android: something shared to Raazdar (a WhatsApp export, or some text). It waits until Raazdar is unlocked.
let shareWaiting = false;
window.onShareIn = () => { shareWaiting = true; takeShareIn(); };
function takeShareIn() {
  if (!shareWaiting || !S || !NATIVE || !NATIVE.takeShare) return;
  let j = null; try { j = JSON.parse(NATIVE.takeShare() || "null"); } catch {}
  shareWaiting = false; if (!j) return;
  const files = (j.files || []).map((f) => ({ name: String(f.name || "file"), bytes: unb64(f.b64 || "") }));
  if (files.length) return waImportDialog(files);
  if (j.text) forwardDialog({ text: String(j.text).slice(0, 4000), me: true });
}
function inviteDialog() {
  modal("Invite a friend", `<p class="small">Raazdar has no phone numbers, so friends can't find you by themselves. Send them your link: one tap opens WhatsApp with the message ready.</p>
    <div class="qr">${self.QR ? QR(inviteLink(), "#141210") : ""}</div><p class="muted small center">Or let them scan this. It contains only your anonymous ID.</p>`,
    [["🟢  Invite on WhatsApp", () => { inviteWhatsApp(); }, "primary"], ["Share another way", () => { shareInvite(); return true; }], ["Copy link", () => { copy(publicLink(), "Link copied"); return true; }], ["Close", () => {}]]);
}
function myQrDialog() {
  modal("Scan to chat with me", `<div class="qr">${self.QR ? QR(inviteLink(), "#141210") : ""}</div><div class="idbox">${S.me.id}</div><p class="muted small center">Anyone who scans this can message you. It contains only your anonymous ID.</p>`,
    [["Share link", () => { shareInvite(); return true; }, "primary"], ["Copy ID", () => { copy(S.me.id); return true; }], ["Close", () => {}]]);
}
function starredDialog() {
  const out = [];
  for (const [cid, list] of Object.entries(S.msgs)) for (const m of list) if (m.star && !m.sys) out.push({ cid, m });
  out.sort((a, b) => b.m.ts - a.m.ts);
  modal("Starred messages", out.length ? out.map(({ cid, m }) => `<div class="starred-item" data-c="${esc(cid)}" data-m="${esc(m.mid)}"><b>${esc(conv(cid) ? displayName(conv(cid)) : "Chat")} · ${fmtTime(m.ts)}</b><div>${esc(preview(m))}</div></div>`).join("") : `<p class="muted">Long-press any message and choose <b>Star</b> to keep it here.</p>`, [["Close", () => {}]]);
  document.querySelectorAll(".starred-item").forEach((el) => el.onclick = () => { closeModal(); setTab("chats"); openChat(el.dataset.c); jumpTo(el.dataset.m); });
}

// ---- Security center ----
// ---- scam protection: screen sharing / remote control / apps that can read the screen ----
window.onScreenRecording = (on) => {
  let b = $("#rec-warn");
  if (!b) { b = document.createElement("div"); b.id = "rec-warn"; b.className = "rec-warn hidden"; b.innerHTML = `⚠️ <b>Your screen is being recorded or shared.</b> If someone asked you to share your screen, stop now. Raazdar blacks out its own screen, but scammers use screen-sharing to steal OTPs and bank details.<button aria-label="Dismiss">✕</button>`; document.body.appendChild(b); b.querySelector("button").onclick = () => b.classList.add("hidden"); }
  b.classList.toggle("hidden", !on);
};
function deviceScan() { try { return NATIVE && NATIVE.safetyScan ? JSON.parse(NATIVE.safetyScan()) : null; } catch { return null; } }
function scamCard() {
  const d = deviceScan(), rows = [];
  if (d) {
    rows.push(d.remote.length ? `<div class="check todo"><span class="ck">${IC.dot}</span><span class="ct">Remote-control app installed: ${d.remote.map(esc).join(", ")}<small>Scammers ask people to install these to take over their phone. If you didn't install it yourself for a reason you trust, uninstall it.</small></span></div>`
      : `<div class="check ok"><span class="ck">${IC.ok}</span><span class="ct">No remote-control apps<small>No AnyDesk, TeamViewer, RustDesk or similar found</small></span></div>`);
    rows.push(d.a11y.length ? `<div class="check todo"><span class="ck">${IC.dot}</span><span class="ct">Apps that can read and tap your screen: ${d.a11y.map(esc).join(", ")}<small>Banking malware abuses this "Accessibility" permission. If you don't recognise an app, turn it off in Settings → Accessibility, or uninstall it.</small></span></div>`
      : `<div class="check ok"><span class="ck">${IC.ok}</span><span class="ct">No apps reading your screen<small>No accessibility services are switched on</small></span></div>`);
    rows.push(d.recordingSupported ? `<div class="check ${d.recording ? "todo" : "ok"}"><span class="ck">${d.recording ? IC.dot : IC.ok}</span><span class="ct">${d.recording ? "Your screen is being recorded or shared right now" : "Screen-share alarm is on"}<small>Raazdar warns you the moment anyone records or shares your screen</small></span></div>` : "");
  } else rows.push(`<div class="check ok"><span class="ck">${IC.ok}</span><span class="ct">${IS_IOS ? "iPhone screen-share tip" : "Scam checks"}<small>${IS_IOS ? "If a red bar or recording dot appears at the top of your iPhone screen, your screen is being recorded or shared. Raazdar hides its content, but stop sharing if a stranger asked you to. Never install apps or \"profiles\" sent in a chat." : "The Raazdar Android app also checks for remote-control apps, screen-reading apps and screen sharing."}</small></span></div>`);
  return `<div class="card-h">Scam protection</div><div class="card">${rows.join("")}
    <div class="check ok"><span class="ck">${IC.ok}</span><span class="ct">Safe Media shield<small>Disguised apps blocked, photos rebuilt, strangers' files locked until you accept</small></span></div></div>`;
}
function renderSecurity() {
  if (!S) return;
  const checks = [
    [true, "End-to-end encrypted", "Post-quantum, sealed sender, new key for every message"],
    [true, "Locked vault", "Everything on this device is encrypted with your passcode"],
    [!!S.settings.backupAt, "Encrypted backup saved", "So you can recover if this device is lost", "backup", "Back up"],
    [!!LS.get("duress"), "Duress passcode", "A second passcode that silently erases everything", "panic", "Set up"],
    [(+LS.get("autoerase") || 0) > 0, "Auto-erase", "Wipe the app if it isn't unlocked for a while", "panic", "Turn on"],
    [S.settings.burnRemote !== false, "Remote erase", "Panic also asks contacts' apps to delete your chats", "panic", "Turn on"],
    [IP_HIDDEN(), IP_HIDDEN() ? "Hidden connection (Tor)" : "Fast connection", IP_HIDDEN() ? "Your IP address is hidden from the server" : TOR_OK() ? "Messages are encrypted, but the server can see your IP. Turn on \"Hide my IP\" to hide it." : IS_IOS ? "Messages are encrypted, but the server can see your IP. To hide it on iPhone, open our .onion address in the free Onion Browser app." : "Messages are encrypted, but the server can see your IP. Use the .onion address in Tor Browser to hide it.", TOR_OK() ? "tor" : "", "Turn on"],
  ];
  if (IS_IOS && !NATIVE && !STANDALONE) checks.push([false, "Add Raazdar to your Home Screen", "On iPhone, Safari can erase a website's saved data if you don't open it for a while. From the Home Screen, Raazdar keeps your data, opens full-screen and can show notifications.", "a2hs", "How"]);
  const scored = checks.slice(0, 6), ok = scored.filter((c) => c[0]).length, pct = Math.round((ok / scored.length) * 100), C = 2 * Math.PI * 30; // the connection type is shown, not scored
  $("#sec-body").innerHTML = `
    <div class="shield-card">
      <div class="score"><svg viewBox="0 0 74 74"><circle cx="37" cy="37" r="30" stroke="#2a2a2f" stroke-width="7" fill="none"/><circle cx="37" cy="37" r="30" stroke="url(#sg)" stroke-width="7" fill="none" stroke-linecap="round" stroke-dasharray="${(C * pct) / 100} ${C}"/><defs><linearGradient id="sg"><stop offset="0" stop-color="#f3dc9b"/><stop offset="1" stop-color="#a7843c"/></linearGradient></defs></svg><b>${pct}</b></div>
      <div><h3>${pct >= 85 ? "Fortress mode" : pct >= 60 ? "Well protected" : "Basic protection"}</h3><p>${ok} of ${scored.length} protections active. Finish the rest for maximum safety.</p></div>
    </div>
    <div class="card">${checks.map(([on, t, d, act, btn]) => `<div class="check ${on ? "ok" : "todo"}"><span class="ck">${on ? IC.ok : IC.dot}</span><span class="ct">${t}<small>${d}</small></span>${!on && act ? `<button data-act="${act}">${btn}</button>` : ""}</div>`).join("")}</div>
    ${scamCard()}
    <div class="card-h">Protection</div>
    <div class="card">
      ${rowItem("siren", "Panic settings", "Duress passcode, auto-erase, wipe gestures", 'data-act="panic"')}
      ${rowItem("ghost", "Stealth", "Decoy account, cover traffic", 'data-act="stealth"')}
      ${TOR_OK() ? rowItem("shield", "Hide my IP (Tor)", TOR_ON() ? "On · calls turn it off just for the call" : "Off · the server can see your IP", 'data-act="tor"') : IOS_TOR_OK() ? rowItem("shield", "Hide my IP (Tor)", "Use Raazdar through Onion Browser on this iPhone", 'data-act="iostor"') : ""}
      ${rowItem("shield", "Security details", "", 'data-act="secinfo"')}
      ${rowItem("lock", "Lock now", "", 'data-act="lock"')}
    </div>
    <div class="card">${rowItem("fire", "Erase everything", "Instantly destroys this account and all chats", 'data-act="wipe"', "danger")}</div>`;
}
const ACTIONS = { family: () => familyDialog(), unlock: () => unlockDialog(), legacy: () => legacyDialog(), backup: () => backupDialog(), pass: () => passDialog(), myid: () => myIdDialog(), starred: () => starredDialog(), notif: () => enableNotifs(), mesh: () => meshDialog(), tor: () => torDialog(), iostor: () => iosTorDialog(), signout: () => signOutDialog(), a2hs: () => a2hsDialog(), devices: () => devicesDialog(),
  secinfo: () => securityDialog(), privacy: () => privacyDialog(), move: () => moveDialog(), invite: () => inviteDialog(), waimport: () => waHowDialog(), panic: () => panicSettings(), stealth: () => stealthDialog(), lock: () => lockNow(), wipe: () => wipeDialog(),
  broadcast: () => broadcastDialog(), check: () => checkTextDialog(), guestlink: () => guestLinkDialog(), storage: () => storageDialog(), help: () => helpDialog(),
  plus: () => planDialog(), org: () => { const inv = Object.keys(S.orgInvites || {}); if (!S.org && inv.length) return orgInviteDialog(inv[0]); orgDialog(); }, theme: () => themeDialog() };
for (const id of ["#you-body", "#sec-body"]) $(id).addEventListener("click", (e) => { const b = e.target.closest("[data-act]"); if (b && ACTIONS[b.dataset.act]) ACTIONS[b.dataset.act](); });

function headerFor(c) {
  const key = chatKey(c);
  const av = $("#chat-avatar"); av.className = "avatar" + (c.gid ? " group" : ""); av.innerHTML = identicon(key);
  $("#chat-name").textContent = displayName(c);
  if (!c.gid && c.verified && c.verified === c.sign) { const v = document.createElement("span"); v.className = "verified"; v.title = "Safety number verified"; v.textContent = " ✓"; $("#chat-name").appendChild(v); }
  $("#btn-call").classList.toggle("hidden", !!(c.gid && (c.ann || c.removed))); $("#btn-vcall").classList.toggle("hidden", !!(c.gid && (c.ann || c.removed)));
  const tmr = timerFor(c), ext = S.org && S.org.policy && S.org.policy.external && !c.gid && !isColleague(c.id);
  if (!c.gid && isColleague(c.id)) { const o = document.createElement("span"); o.className = "tag org"; o.textContent = "🏢 " + S.org.name; $("#chat-name").appendChild(o); }
  if (ext) { const o = document.createElement("span"); o.className = "tag ext"; o.textContent = "External"; $("#chat-name").appendChild(o); }
  if (!c.gid && c.staff) { const o = document.createElement("span"); o.className = "tag staff"; o.textContent = "Staff"; o.title = "Joined with a staff invite on this private server"; $("#chat-name").appendChild(o); }
  $("#chat-sub").textContent = (c.ann ? "📢 Announcements · " : "") + (c.gid ? c.members.map(memberName).join(", ") : c.id) + (tmr ? " · ⏱ " + timerLabel(tmr) : "");
}
function openChat(id) {
  if (current !== id) { endSelect(); cancelReply(); closeFind(); seen = new Set(); seenFor = null; }
  const c = conv(id); if (!c) return;
  if (current !== id) { const real = msgs(id).filter((m) => !m.sys && !m.me); unreadN = Math.min(c.unread || 0, real.length); unreadMark = unreadN ? real[real.length - unreadN].mid : null; }
  current = id; c.unread = 0; c.mention = false; persist();
  $("#main").classList.add("in-chat"); $("#no-chat").classList.add("hidden"); $("#chat").classList.remove("hidden");
  renderMessages(); renderList();
  const ud = $("#unread-div"); if (ud) ud.scrollIntoView({ block: "start" });
  if (matchMedia("(min-width: 800px)").matches) $("#msg-input").focus();
}
function closeChat() { endSelect(); current = null; cancelReply(); closeFind(); stopVoice(); $("#main").classList.remove("in-chat"); $("#chat").classList.add("hidden"); $("#no-chat").classList.remove("hidden"); renderList(); }
const TICK = { sending: "🕓", sent: "✓", delivered: "✓✓", failed: "⚠" };
const fmtSize = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");
const fmtDur = (s) => Math.floor(s / 60) + ":" + String(Math.floor(s % 60)).padStart(2, "0");
function waveBars(m) { // stable pseudo-waveform from the audio bytes
  const d = m.data || ""; let out = "";
  for (let i = 0; i < 28; i++) { const c = d.charCodeAt(Math.floor((i + 1) * d.length / 30)) || 70; out += `<i class="h${(c * 37 + i * 13) % 9}"></i>`; }
  return out;
}
// ---------------- Safe Media shield ----------------
// Scam apps arrive as "Wedding Invitation.apk", "Bank KYC.pdf.apk" or files whose name lies about what they are.
// Everything here runs on the phone after decryption: the server never sees the files.
const BIDI = /[‪-‮⁦-⁩‎‏؜]/g;
const DANGER_EXT = /\.(apk|apks|xapk|apkm|aab|exe|msi|msix|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|jar|lnk|dll|cpl|reg|sh|run|bin|dmg|pkg|ipa|iso|img|appx)$/i;
const MACRO_EXT = /\.(docm|xlsm|pptm|dotm|xltm|xlam|ppsm)$/i;
const EXT_TYPES = { jpg: ["jpeg"], jpeg: ["jpeg"], png: ["png"], gif: ["gif"], webp: ["webp"], heic: ["mp4"], pdf: ["pdf"], mp4: ["mp4"], mov: ["mp4"], m4a: ["mp4"], m4v: ["mp4"], "3gp": ["mp4"], webm: ["webm"], mp3: ["mp3", "unknown"], docx: ["docx", "zip"], xlsx: ["xlsx", "zip"], pptx: ["pptx", "zip"], zip: ["zip", "docx", "xlsx", "pptx"], doc: ["office-legacy"], xls: ["office-legacy"], ppt: ["office-legacy"], txt: ["unknown"], csv: ["unknown"], rar: ["rar"], "7z": ["7z"] };
const APPISH = { "android-app": "an Android app (APK)", "android-code": "Android app code", "windows-app": "a Windows program", "linux-app": "a Linux program", "mac-app": "a Mac program", "java-app": "a Java program", script: "a script", webpage: "a web page" };
const latin1 = (b, n) => new TextDecoder("latin1").decode(b.subarray(0, Math.min(b.length, n || 4e6)));
function sniff(b) { // what the file really is, from its first bytes, whatever its name says
  const at = (o, sig) => b.length >= o + sig.length && sig.every((x, i) => b[o + i] === x);
  if (at(0, [0x4d, 0x5a])) return "windows-app";
  if (at(0, [0x7f, 0x45, 0x4c, 0x46])) return "linux-app";
  if (at(0, [0xcf, 0xfa, 0xed, 0xfe]) || at(0, [0xce, 0xfa, 0xed, 0xfe]) || at(0, [0xfe, 0xed, 0xfa, 0xcf])) return "mac-app";
  if (at(0, [0x64, 0x65, 0x78, 0x0a])) return "android-code";
  if (at(0, [0x50, 0x4b, 0x03, 0x04]) || at(0, [0x50, 0x4b, 0x05, 0x06])) {
    const t = latin1(b);
    if (/AndroidManifest\.xml|classes\d*\.dex/.test(t)) return "android-app";
    if (/vbaProject\.bin/.test(t)) return "office-macro";
    if (/META-INF\/MANIFEST\.MF/.test(t) && /\.class/.test(t)) return "java-app";
    if (/\[Content_Types\]\.xml/.test(t)) return /word\//.test(t) ? "docx" : /xl\//.test(t) ? "xlsx" : /ppt\//.test(t) ? "pptx" : "zip";
    return "zip";
  }
  if (at(0, [0xd0, 0xcf, 0x11, 0xe0])) return "office-legacy";
  if (at(0, [0x25, 0x50, 0x44, 0x46])) return "pdf";
  if (at(0, [0xff, 0xd8, 0xff])) return "jpeg";
  if (at(0, [0x89, 0x50, 0x4e, 0x47])) return "png";
  if (at(0, [0x47, 0x49, 0x46, 0x38])) return "gif";
  if (at(0, [0x52, 0x49, 0x46, 0x46]) && at(8, [0x57, 0x45, 0x42, 0x50])) return "webp";
  if (at(4, [0x66, 0x74, 0x79, 0x70])) return "mp4";
  if (at(0, [0x1a, 0x45, 0xdf, 0xa3])) return "webm";
  if (at(0, [0x49, 0x44, 0x33]) || at(0, [0xff, 0xfb])) return "mp3";
  if (at(0, [0x52, 0x61, 0x72, 0x21])) return "rar";
  if (at(0, [0x37, 0x7a, 0xbc, 0xaf])) return "7z";
  const head = latin1(b, 1024).replace(/^﻿/, "").trimStart().toLowerCase();
  if (head.startsWith("#!") || head.startsWith("@echo") || /^(set |dim |function |var |const |powershell)/.test(head)) return "script";
  if (/^<(\?xml[^>]*>\s*<)?(!doctype html|html|script|svg|iframe|head|body)/.test(head)) return "webpage";
  return "unknown";
}
function fileVerdict(bytes, name) {
  const n = String(name || ""), ext = (n.split(".").pop() || "").toLowerCase(), real = bytes ? sniff(bytes) : "unknown";
  if (BIDI.test(n)) { BIDI.lastIndex = 0; return { level: "danger", block: true, why: "The file name uses hidden characters to fake its type. This is a known trick." }; }
  const lies = EXT_TYPES[ext] && real !== "unknown" && !EXT_TYPES[ext].includes(real);
  if (APPISH[real]) return lies ? { level: "danger", block: true, why: `Disguised file: it's named like a .${ext} but it's really ${APPISH[real]}. This is how scam "invitation" apps work.` }
    : { level: "danger", why: `This is ${APPISH[real]}. Apps sent in chats (invitations, bank or KYC "updates", job offers) are how phones get hacked. Don't install it.` };
  if (DANGER_EXT.test(n)) return { level: "danger", why: "This kind of file can install or run programs on your device. Don't open it unless you asked for it." };
  if (real === "office-macro" || MACRO_EXT.test(n)) return { level: "danger", why: "This document contains macros (hidden programs). If you open it, never click \"Enable content\"." };
  if (lies) return { level: "danger", block: true, why: `The file is named .${ext} but its contents are something else (${real}). It's disguised.` };
  if (real === "pdf" && /\/JavaScript|\/JS\s*[(<]|\/Launch|\/EmbeddedFile|\/RichMedia/.test(latin1(bytes))) return { level: "warn", why: "This PDF contains scripts or attached files. Open it only if you trust the sender." };
  if (/^(zip|rar|7z)$/.test(real)) return { level: "warn", why: "Compressed folder. Check what's inside before opening anything, and never install apps from it." };
  if (real === "office-legacy") return { level: "warn", why: "Older Office file. If it asks you to enable macros or editing, don't." };
  return { level: "ok", why: "" };
}
async function revealPhoto(m) { // a stranger's photo: checked and rebuilt from its pixels only now, when you asked to see it
  if (m.pend) {
    const clean = await cleanImage(m.pend); delete m.pend;
    if (!clean) { m.kind = "text"; m.sys = true; m.text = "🛡️ Raazdar blocked this photo: it wasn't a real image (it may have been built to attack phones)."; persist(); return renderMessages(true); }
    m.data = clean;
  }
  m.revealed = true; persist(); renderMessages(true);
}
async function cleanImage(data) { // decode the pixels and draw a brand-new JPEG: anything hidden in or after the image is thrown away
  try {
    const bytes = unb64(data), real = sniff(bytes);
    if (!/^(jpeg|png|webp|gif)$/.test(real)) return null;
    const blob = new Blob([bytes], { type: "image/" + real }), url = URL.createObjectURL(blob);
    const img = await new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = no; i.src = url; });
    URL.revokeObjectURL(url);
    const w = img.naturalWidth, h = img.naturalHeight; if (!w || !h || w * h > 40e6) return null;
    const sc = Math.min(1, 2048 / Math.max(w, h)), cv = document.createElement("canvas");
    cv.width = Math.max(1, Math.round(w * sc)); cv.height = Math.max(1, Math.round(h * sc));
    const ctx = cv.getContext("2d"); ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, cv.width, cv.height); ctx.drawImage(img, 0, 0, cv.width, cv.height);
    const out = await new Promise((r) => cv.toBlob(r, "image/jpeg", 0.86));
    return out ? b64(new Uint8Array(await out.arrayBuffer())) : null;
  } catch { return null; }
}
const RISKY_LINK = /(https?:\/\/|www\.|\b[a-z0-9-]+\.(apk|xyz|top|click|link|info|ru|cn|tk|ml|ga|cf|gq|zip|mov)\b|bit\.ly|tinyurl|t\.co\/|is\.gd|cutt\.ly|rb\.gy|xn--)/i;
function shieldLine(m) {
  const v = m.verdict; if (!v || v.level === "ok") return "";
  return `<div class="mshield s-${v.level}">${v.level === "danger" ? "⛔" : "⚠️"} ${esc(v.why)}</div>`;
}
const IC_CALLV = '<svg viewBox="0 0 24 24"><rect x="2.5" y="6" width="13" height="12" rx="3"/><path d="m15.5 10.5 5-3v9l-5-3"/></svg>';
const IC_CALLP = '<svg viewBox="0 0 24 24"><path d="M5 4h3.5l1.8 4.4-2.3 1.4a11 11 0 0 0 6.2 6.2l1.4-2.3L20 15.5V19a1.5 1.5 0 0 1-1.6 1.5A16.5 16.5 0 0 1 3.5 5.6 1.5 1.5 0 0 1 5 4z"/></svg>';
function bubbleBody(m) {
  if (m.deleted) return `<span class="deleted">This message was deleted</span>`;
  if (m.kind === "call") return `<button class="callrow ${m.cst === "missed" ? "miss" : ""}" data-callback="${m.video ? "video" : "voice"}"><span class="cico">${m.video ? IC_CALLV : IC_CALLP}<i>${m.me ? "↗" : "↙"}</i></span><span class="ctx"><b>${callTitle(m)}</b><span>${callSub(m)}</span></span></button>`;
  if (m.kind === "file") {
    const ext = (String(m.name || "").split(".").pop() || "FILE").slice(0, 4).toUpperCase();
    if (m.blob && m.got && /^video\//.test(m.mime || "") && (m.me || (m.verdict && m.verdict.level === "ok"))) return `<video class="video" data-vid="${esc(m.mid)}" controls playsinline preload="metadata"></video><button class="filecard slim" data-file="${esc(m.mid)}"><span class="fn">${esc(m.name || "video")}</span><span class="fs">${fmtSize(m.size || 0)} · save</span></button>`;
    const lvl = m.verdict ? m.verdict.level : "", from = !m.me && conv(current) && conv(current).request;
    const act = m.verdict && m.verdict.block ? "blocked" : from ? "accept the chat to open" : m.blob && !m.got ? "tap to download and check" : "tap to save";
    return `<button class="filecard ${lvl ? "f-" + lvl : ""}" data-file="${esc(m.mid)}"><span class="fi">${esc(ext)}</span><span><span class="fn">${esc((m.name || "file").replace(BIDI, "�"))}</span><span class="fs">${fmtSize(m.size || 0)} · ${act}</span></span></button>${shieldLine(m)}`;
  }
  if (m.kind === "voice") return `<div class="voice" data-voice="${esc(m.mid)}"><button class="play" data-play="${esc(m.mid)}" aria-label="Play">${playing === m.mid ? IC.pause : IC.play}</button><div class="wave">${waveBars(m)}</div><span class="vd">${fmtDur(m.dur || 0)}</span><button class="spd" data-spd="1" aria-label="Playback speed">${voiceRate}×</button></div>`;
  if (m.kind === "poll") {
    const votes = m.votes || {}, mine = votes[S.me.id] || [], tally = m.opts.map((_, i) => Object.values(votes).filter((v) => v.includes(i)).length);
    const voters = Object.keys(votes).length, top = Math.max(1, ...tally);
    return `<div class="poll"><b class="pq">📊 ${esc(m.q)}</b><span class="muted small">${m.multi ? "Select one or more" : "Select one"}</span>${m.opts.map((o, i) =>
      `<button class="popt ${mine.includes(i) ? "on" : ""}" data-poll="${esc(m.mid)}" data-i="${i}"><span class="pbar" data-w="${Math.round((tally[i] / top) * 100)}"></span><span class="pck">${mine.includes(i) ? "✓" : ""}</span><span class="pt">${esc(o)}</span><span class="pc">${tally[i] || ""}</span></button>`).join("")}<span class="muted small pv">${voters} ${voters === 1 ? "vote" : "votes"}${voters ? ` · <button class="linkish" data-pollwho="${esc(m.mid)}">See votes</button>` : ""}</span></div>`;
  }
  if (m.kind === "pay") return payCard(m);
  if (m.kind === "contact") return `<div class="ccard"><span class="cav">${identicon(m.cid)}</span><span class="cinfo"><b>${esc(m.cname || "Raazdar contact")}</b><span class="mono small muted">${esc(m.cid)}</span></span><button class="btn-sm" data-addc="${esc(m.cid)}">${m.cid === S.me.id ? "You" : "Message"}</button></div>`;
  if (m.kind !== "img" && !m.me && m.text && !m.revealed && (m.scam === undefined ? (m.scam = scamCheck(m.text).level === "danger") : m.scam)) return esc(m.text) + `<button class="mshield s-danger scam-tag" data-scam="${esc(m.mid)}">🛑 This looks like a scam. Tap to see why.</button>`;
  if (m.kind !== "img") return mentionHtml(esc(m.text)) + (!m.me && conv(current) && conv(current).request && RISKY_LINK.test(m.text || "") ? `<div class="mshield s-warn">⚠️ This message from someone you haven't added contains a link. Scammers use fake invitations, prizes and bank alerts. Don't open it or share codes.</div>` : "");
  if (m.pend) return `<button class="once open" data-reveal="${esc(m.mid)}">🛡️ Photo from someone you haven't added. It hasn't been opened. Tap to check it and view</button>`;
  if (!m.me && !m.revealed && conv(current) && conv(current).request && m.data && !m.once) return `<button class="once open" data-reveal="${esc(m.mid)}">🛡️ Photo from someone you haven't added · tap to view</button>`;
  if (m.data && !m.once) return `<img class="photo" src="${esc(photoUrl(m.mid, m.data))}" data-mid="${esc(m.mid)}" alt="Photo" />`;
  if (m.me) return `<span class="once">📷 View-once photo</span>`;
  if (m.data) return `<button class="once open" data-mid="${esc(m.mid)}">📷 View-once photo · tap to open</button>`;
  return `<span class="once muted">📷 Opened</span>`;
}
let findQ = "", seen = new Set(), seenFor = null, unreadMark = null, unreadN = 0;
function dayLabel(ts) { // Today · Yesterday · Wednesday · 21 Nov 2026
  const d = new Date(ts), t = new Date(); t.setHours(0, 0, 0, 0); const d0 = new Date(d); d0.setHours(0, 0, 0, 0);
  const diff = Math.round((t - d0) / 864e5);
  if (diff === 0) return "Today"; if (diff === 1) return "Yesterday";
  if (diff > 1 && diff < 7) return d.toLocaleDateString([], { weekday: "long" });
  return d.toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
}
function renderMessages(keepScroll) {
  const c = S && conv(current); if (!c) return;
  headerFor(c);
  const grp = !!c.gid, box = $("#messages"), prev = box.scrollTop, atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 80;
  let html = `<div class="sys">🔒 Post-quantum, sealed-sender encryption. The server can't read these messages or see who sent them.</div>`;
  if (c.request) html += `<div class="sys request-box">🛡️ ${grp ? "Someone you haven't added put you in this group." : "Someone you haven't added messaged you."} They only know your anonymous ID. Until you accept, their photos are hidden and their files stay locked.<br><b>Be careful:</b> fake wedding invitations, bank/KYC alerts, prizes and job offers are common scams. Never install an app sent in a chat.<span class="req-actions"><button class="btn primary small" data-req="accept">Accept</button><button class="btn ghost small" data-req="block">${grp ? "Leave" : "Block"}</button></span></div>`;
  if (c.removed) html += `<div class="sys">You're no longer a member of this group.</div>`;
  if (c.ann) html += `<div class="sys">📢 Announcement channel: ${c.admin === S.me.id ? "only you can post here" : "only the admin can post here"}.</div>`;
  if (inOrgChat(c) && S.org.policy && (S.org.policy.timer || S.org.policy.noForward || S.org.policy.noSave)) html += `<div class="sys">🏢 ${esc(S.org.name)} office rules apply in this chat.</div>`;
  if (!c.gid && S.org && S.org.policy && S.org.policy.external && !isColleague(c.id) && c.id !== S.me.id) html += `<div class="sys ext-warn">⚠️ External: this person is not in ${esc(S.org.name)}. Be careful with anyone claiming to be a colleague or your boss.</div>`;
  if (!rec) $("#composer").classList.toggle("hidden", !!(c.ann && c.admin !== S.me.id && !(c.admins || []).includes(S.me.id)));
  const pm = c.pinMsg && msgs(current).find((x) => x.mid === c.pinMsg && !x.deleted); let pb = $("#pin-bar");
  if (pm) {
    if (!pb) { pb = document.createElement("button"); pb.id = "pin-bar"; pb.className = "pin-bar"; $("#messages").before(pb); }
    pb.innerHTML = `${IC.pin}<span><b>Pinned message</b>${esc(preview(pm)).slice(0, 90)}</span>`; pb.onclick = () => jumpTo(pm.mid);
  } else if (pb) pb.remove();
  if (!grp && (S.blocked || {})[c.id]) html += `<div class="sys">You blocked this contact. Unblock from the ⋮ menu to receive their messages.</div>`;
  let lastDay = "", hits = 0;
  const q = findQ.toLowerCase();
  for (const m of msgs(current)) {
    if (q && (m.sys || !String(m.kind === "file" ? m.name : m.text || "").toLowerCase().includes(q))) continue;
    hits++;
    const day = new Date(m.ts).toDateString();
    if (day !== lastDay) { html += `<div class="day">${dayLabel(m.ts)}</div>`; lastDay = day; }
    if (m.mid === unreadMark && unreadN) html += `<div class="unread-div" id="unread-div">${unreadN} unread message${unreadN > 1 ? "s" : ""}</div>`;
    if (m.sys) { html += `<div class="sys">${esc(m.text)}</div>`; continue; }
    const tick = m.me && !m.deleted ? `<span class="tick ${m.status}">${TICK[m.status] || ""}</span>` : "";
    const who = m.wn && !m.me ? `<span class="who">${esc(m.wn)}</span>` : grp && !m.me && m.from ? `<span class="who ${colorClass(m.from)}t">${esc(memberName(m.from))}</span>` : "";
    const quote = m.re && !m.deleted ? (m.re.gone ? `<span class="quote"><i class="muted">Replying to a message that isn't on this device</i></span>` : `<span class="quote" data-jump="${esc(m.re.mid)}"><b>${esc(m.re.who === S.me.id ? "You" : memberName(m.re.who))}</b>${esc(m.re.text)}</span>`) : "";
    const fresh = seenFor === current && !seen.has(m.mid); seen.add(m.mid);
    html += `<div class="msg ${m.me ? "me" : "them"} ${m.men && !m.me ? "ment-me" : ""} ${m.kind === "img" && !m.deleted ? "img" : ""} ${fresh ? "pop" : ""} ${selecting && selected.has(m.mid) ? "picked" : ""}" data-m="${esc(m.mid)}">${who}${m.fwd && !m.deleted ? `<div class="fwd">${m.fwd >= 5 ? "↪↪ Forwarded many times" : "↪ Forwarded"}</div>` : ""}${quote}${bubbleBody(m)}<span class="foot">${m.edited && !m.deleted ? `<span class="edited">Edited</span>` : ""}${m.star ? `<span class="star-ico">${IC.star}</span>` : ""}${m.exp ? "⏱" : ""}${new Date(m.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}${tick}</span></div>`;
    const rx = Object.entries(m.rx || {});
    if (rx.length) {
      const counts = {}; for (const [, e] of rx) counts[e] = (counts[e] || 0) + 1;
      html += `<div class="rx">${Object.entries(counts).map(([e, n]) => `<span class="${m.rx[S.me.id] === e ? "mine" : ""}">${esc(e)}${n > 1 ? " " + n : ""}</span>`).join("")}</div>`;
    }
  }
  seenFor = current;
  if (q) $("#find-n").textContent = hits ? hits + " found" : "No matches";
  box.innerHTML = html;
  box.querySelectorAll(".pbar[data-w]").forEach((b) => (b.style.width = b.dataset.w + "%"));
  if (box.querySelector("video[data-vid]")) hydrateVideos();
  box.scrollTop = keepScroll && !atBottom ? prev : box.scrollHeight;
  if (keepScroll && !atBottom) { const n = msgs(current).length; if (n > lastCount && lastCount) newBelow += n - lastCount; } else newBelow = 0;
  lastCount = msgs(current).length; syncJump();
}
let newBelow = 0, lastCount = 0;
function syncJump() {
  const box = $("#messages"), b = $("#jump-down"); if (!b) return;
  const far = box.scrollHeight - box.scrollTop - box.clientHeight > 300;
  b.classList.toggle("hidden", !far); if (!far) newBelow = 0;
  b.querySelector("span").textContent = newBelow ? newBelow : ""; b.classList.toggle("has-n", !!newBelow);
}
function jumpTo(mid) {
  const el = document.querySelector(`.msg[data-m="${CSS.escape(mid)}"]`); if (!el) return toast("Message no longer available");
  el.scrollIntoView({ block: "center", behavior: "smooth" }); el.classList.add("hl"); setTimeout(() => el.classList.remove("hl"), 1400);
}
$("#messages").addEventListener("click", (e) => {
  if (longFired) return;
  if (selecting) { const mm = e.target.closest(".msg"); if (mm) { e.preventDefault(); e.stopPropagation(); toggleSel(mm.dataset.m); } return; }
  const j = e.target.closest("[data-jump]"); if (j) return jumpTo(j.dataset.jump);
  const p = e.target.closest("[data-play]"); if (p) return toggleVoice(p.dataset.play);
  if (e.target.closest("[data-spd]")) { voiceRate = voiceRate === 1 ? 1.5 : voiceRate === 1.5 ? 2 : 1; $("#player").playbackRate = voiceRate; document.querySelectorAll("[data-spd]").forEach((b) => (b.textContent = voiceRate + "×")); return; }
  const pl = e.target.closest("[data-poll]"); if (pl) return votePoll(pl.dataset.poll, +pl.dataset.i);
  const pa = e.target.closest("[data-pay]"); if (pa) return payAction(pa.dataset.pay, pa.dataset.act);
  const pw = e.target.closest("[data-pollwho]"); if (pw) return pollVotesDialog(pw.dataset.pollwho);
  const ad = e.target.closest("[data-addc]"); if (ad) { const id = ad.dataset.addc; if (id === S.me.id) return; if (S.contacts[id]) return openChat(id); return addContact(id).catch((er) => toast(er.message)); }
  const sc = e.target.closest("[data-scam]"); if (sc) { const m = msgs(current).find((x) => x.mid === sc.dataset.scam); if (m) scamDialog(m); return; }
  const cb = e.target.closest("[data-callback]"); if (cb) { const c = conv(current); if (c && !c.gid) { if (TOR_ON() && !IS_ONION) return torCallOffer(cb.dataset.callback === "video"); if (!CALL_OK()) return toast(CALL_OFF_MSG()); startCall(cb.dataset.callback === "video"); } return; }
  const rv = e.target.closest("[data-reveal]"); if (rv) { const m = msgs(current).find((x) => x.mid === rv.dataset.reveal); if (m) revealPhoto(m); return; }
  const rq = e.target.closest("[data-req]"); if (rq) { const c = conv(current); if (!c) return; if (rq.dataset.req === "accept") { c.request = false; persist(); renderList(); renderMessages(true); toast("Accepted"); } else if (c.gid) leaveGroup(c); else toggleBlock(c.id); return; }
  const f = e.target.closest("[data-file]"); if (f) return saveFile(f.dataset.file);
  const t = e.target.closest("[data-mid]"); if (t) viewPhoto(t.dataset.mid);
});

function noSpell(root = document) {
  root.querySelectorAll("input, textarea").forEach((e) => { e.spellcheck = false; e.setAttribute("autocorrect", "off"); e.setAttribute("autocapitalize", e.id === "add-id" || e.id === "gids" ? "characters" : "off"); if (e.type !== "password") e.setAttribute("autocomplete", "off"); });
}
function modal(title, bodyHtml, actions = []) {
  $("#modal-title").textContent = title; $("#modal-body").innerHTML = bodyHtml; noSpell($("#modal-body"));
  const a = $("#modal-actions"); a.innerHTML = "";
  for (const [label, fn, cls] of actions) {
    const b = document.createElement("button"); b.className = "btn " + (cls || "ghost"); b.textContent = label;
    b.onclick = async () => { b.disabled = true; const keep = await fn(); b.disabled = false; if (keep !== true) closeModal(); };
    a.appendChild(b);
  }
  $("#modal").classList.remove("hidden"); $("#modal").dataset.t = String(Date.now());
}
function menu(title, sub, items) {
  modal(title, sub, []);
  const a = $("#modal-actions");
  for (const [l, fn, cls] of items) { const b = document.createElement("button"); b.className = "menu-item " + (cls || ""); b.textContent = l; b.onclick = () => { closeModal(); fn(); }; a.appendChild(b); }
}
function closeModal() { $("#modal").classList.add("hidden", "tall"); $("#modal").classList.remove("tall", "over-call"); $("#modal-body").innerHTML = ""; }
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal" && Date.now() - (+$("#modal").dataset.t || 0) > 600) closeModal(); }); // Android turns the finger lift after a long-press into a tap: don't let it close the menu it just opened
let toastT;
// ---- when something breaks (7.14.1) ----
// A bug inside the app used to fail silently (the button just did nothing). Now the person is told, and the
// last few errors are kept IN MEMORY ONLY (never saved, never sent) so they can choose to include them in
// "Report a problem". They contain the error text and code line, never messages or keys.
const ERRS = []; let errToastAt = 0;
function noteErr(msg, where) {
  ERRS.push({ t: new Date().toISOString().slice(11, 19), m: String(msg || "error").replace(/[A-Za-z0-9+/=_-]{40,}/g, "…").slice(0, 160), w: String(where || "").slice(0, 60) });
  if (ERRS.length > 10) ERRS.shift();
}
window.addEventListener("error", (e) => {
  const f = String(e.filename || ""); if (!/\/(app|pq|pq2|qr|callshield|rzvoprf)\.js/.test(f) || /ResizeObserver/.test(e.message || "")) return;
  noteErr(e.message, f.split("/").pop() + ":" + e.lineno);
  if (Date.now() - errToastAt > 15000 && $("#toast")) { errToastAt = Date.now(); toast("That didn't work. Please try again"); }
});
window.addEventListener("unhandledrejection", (e) => { const r = e.reason; if (r && r.name === "AbortError") return; noteErr((r && (r.message || r.name)) || r, "async"); });
function problemDialog() {
  modal("Report a problem", `<p class="small">Tell us what went wrong. This goes to our team without your Raazdar ID or your messages.</p>
    <textarea id="pb-what" rows="4" placeholder="What did you do, and what happened?"></textarea>
    <label class="opt"><input type="checkbox" id="pb-tech" ${ERRS.length ? "checked" : ""} /> Include technical details (app version, device type${ERRS.length ? `, the last ${ERRS.length} error${ERRS.length > 1 ? "s" : ""}` : ""})</label>
    <details class="small muted"><summary>What's included</summary><pre id="pb-pre" class="small"></pre></details>`,
    [["Send", async () => {
      const what = $("#pb-what").value.trim(); if (what.length < 10) { toast("Please tell us a little more"); return true; }
      const text = what + ($("#pb-tech").checked ? "\n\n--- technical ---\n" + techInfo() : "");
      try {
        const r = await fetch(BASE() + "/api/report", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cat: "bug", text: text.slice(0, 6000), src: "app" }) });
        const j = await r.json().catch(() => ({})); if (!r.ok || !j.ticket) throw new Error(j.error || "Couldn't send");
        modal("Thank you ✓", `<p>Ticket <b>${esc(j.ticket)}</b>. We reply within 24 hours.</p><p class="small">Check progress at raazdar.app/report with this private key:</p><textarea class="keybox" rows="2" readonly>${esc(j.token)}</textarea>`, [["Copy", () => { copy(j.ticket + " " + j.token, "Copied"); return true; }, "primary"], ["Close", () => {}]]);
        return true;
      } catch { copy(text, "Couldn't reach us. The report is copied: paste it in an email to privacy@raazdar.app"); }
    }, "primary"], ["Cancel", () => {}]]);
  const pre = $("#pb-pre"); if (pre) pre.textContent = techInfo();
}
function techInfo() {
  const ua = navigator.userAgent, dev = /Android/.test(ua) ? "Android" : /iP(hone|ad)/.test(ua) ? "iPhone/iPad" : /Mac/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "other";
  const br = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "other";
  return [APP_VER, `${dev} · ${br}${typeof NATIVE !== "undefined" && NATIVE ? " · app" : " · web"}${typeof IS_ONION !== "undefined" && IS_ONION ? " · Tor" : ""}`, `online: ${navigator.onLine ? "yes" : "no"} · server: ${typeof ready !== "undefined" && ready ? "connected" : "not connected"}`, ...ERRS.map((e) => `${e.t} ${e.w} ${e.m}`)].join("\n");
}
function toast(t) { const el = $("#toast"); el.textContent = t; el.classList.remove("hidden"); clearTimeout(toastT); toastT = setTimeout(() => el.classList.add("hidden"), 2600); }
async function copy(text, msg = "Copied") {
  try { await navigator.clipboard.writeText(text); return toast(msg); } catch {}
  try { // fallback for pages the browser doesn't consider "secure" (iPhone .onion)
    const t = document.createElement("textarea"); t.value = text; t.setAttribute("readonly", ""); t.className = "offscreen";
    document.body.appendChild(t); t.select(); t.setSelectionRange(0, text.length);
    const ok = document.execCommand("copy"); t.remove(); toast(ok ? msg : "Select the text and copy it");
  } catch { toast("Select the text and copy it"); }
}
const TIMERS = [[0, "Off"], [30e3, "30 seconds"], [300e3, "5 minutes"], [3600e3, "1 hour"], [86400e3, "24 hours"], [604800e3, "7 days"]];
const timerLabel = (ms) => (TIMERS.find((t) => t[0] === ms) || [0, Math.round(ms / 60000) + " min"])[1];
const err = (id, t) => { const e = $(id); if (e) e.textContent = t; return true; };


// ---------------- message actions: long-press / right-click ----------------
let longFired = false;
function onLongPress(root, selector, cb) {
  let t = null, sx = 0, sy = 0;
  root.addEventListener("pointerdown", (e) => {
    const el = e.target.closest(selector); if (!el || e.button > 0) return;
    longFired = false; sx = e.clientX; sy = e.clientY;
    clearTimeout(t); t = setTimeout(() => { longFired = true; if (navigator.vibrate) navigator.vibrate(12); cb(el); }, 430);
  });
  const cancel = () => clearTimeout(t);
  root.addEventListener("pointerup", () => { cancel(); setTimeout(() => (longFired = false), 50); });
  root.addEventListener("pointercancel", cancel);
  root.addEventListener("pointermove", (e) => { if (Math.abs(e.clientX - sx) + Math.abs(e.clientY - sy) > 10) cancel(); });
  root.addEventListener("contextmenu", (e) => { const el = e.target.closest(selector); if (el) { e.preventDefault(); cb(el); } });
}
const REACTS = ["👍", "❤️", "😂", "😮", "😢", "🙏"];
const MORE_EMOJI = ["😀","😁","🤣","😊","😍","😘","😎","🤔","😴","😡","😭","😱","🥳","🤝","👏","🙌","💪","🔥","✨","🎉","💯","✅","❌","👀","💔","🤗","🙄","😇","🤦","🤷","👌","✌️","🌹","🎂","☕","🍛","🇮🇳","🕉️","🪔","🙂"];
const EDIT_MS = 15 * 60e3; // like WhatsApp: your own text can be edited for 15 minutes
const canForward = (m) => !m.deleted && !m.once && (m.text || (m.kind === "img" && m.data) || m.kind === "voice" || (m.kind === "file" && (m.data || m.blob)));
function msgMenu(mid) {
  const id = current, m = msgs(id).find((x) => x.mid === mid); if (!m || m.sys) return;
  if (selecting) return toggleSel(mid);
  const mine = (m.rx || {})[S.me.id], c = conv(id);
  if (m.kind === "call") return menu("", `<div class="preview-msg">${esc(preview(m))}</div>`, [["🗑️  Delete", () => deleteSheet([m]), "danger"], ["☑️  Select", () => startSelect(mid)]]);
  const items = [];
  if (!m.deleted) items.push(["↩️  Reply", () => startReply(m)]);
  if (canForward(m)) items.push(["↪️  Forward", () => forwardDialog(m)]);
  if (!m.deleted && m.text) items.push(["📋  Copy", () => copy(m.text, "Copied")]);
  if (!m.deleted && m.kind !== "voice") items.push(["🛡️  Is this safe?", () => scamDialog(m)]); // on every message, sent or received (check before you forward)
  if (m.me && !m.imp && !m.deleted && m.text && !m.kind && Date.now() - m.ts < EDIT_MS && !(c && c.ann && c.admin !== S.me.id)) items.push(["✏️  Edit", () => startEdit(m)]);
  items.push(["🗑️  Delete", () => deleteSheet([m]), "danger"]);
  items.push(["⋯  More…", () => menu("", `<div class="preview-msg">${esc(preview(m))}</div>`, [
    ["‹  Back", () => msgMenu(mid), "back"],
    ...(!m.deleted ? [[c && c.pinMsg === m.mid ? "📌  Unpin" : "📌  Pin", () => pinMsg(id, m)]] : []),
    ["ℹ️  Info", () => msgInfo(m)],
    ...(!m.deleted ? [["⏰  Remind me  ✦", () => remindDialog(m)]] : []),
    ...(!m.deleted ? [[m.star ? "☆  Unstar" : "⭐  Star", () => { m.star = !m.star; persist(); renderMessages(true); }]] : []),
    ...(!m.deleted && m.kind === "file" ? [["⬇️  Save file", () => saveFile(m.mid)]] : []),
    ["☑️  Select", () => startSelect(mid)],
    ["🗑️  Delete", () => deleteSheet([m]), "danger"]])]);
  menu("", `${m.deleted ? "" : `<div class="emoji-row">${REACTS.map((e) => `<button data-e="${e}" class="${mine === e ? "on" : ""}">${e}</button>`).join("")}<button class="emo-more" aria-label="More reactions">＋</button></div>`}<div class="preview-msg">${esc(preview(m))}</div>`, items);
  document.querySelectorAll(".emoji-row button[data-e]").forEach((b) => b.onclick = () => { closeModal(); react(id, m, b.dataset.e); });
  const more = document.querySelector(".emo-more");
  if (more) more.onclick = () => { modal("React", `<div class="emo-grid">${MORE_EMOJI.map((e) => `<button data-e="${e}">${e}</button>`).join("")}</div>`, [["Close", () => {}]]); document.querySelectorAll(".emo-grid button").forEach((b) => (b.onclick = () => { closeModal(); react(id, m, b.dataset.e); })); };
}
// ---- delete sheet: "for everyone" only when every chosen message is yours
function deleteSheet(list) {
  const id = current, all = list.every((m) => m.me && !m.deleted && m.kind !== "call" && !m.imp); // imported WhatsApp history exists only on this phone
  modal(list.length > 1 ? `Delete ${list.length} messages?` : "Delete message?", "", [
    ...(all ? [["Delete for everyone", () => { for (const m of list) deleteForAll(id, m); endSelect(); }, "danger"]] : []),
    ["Delete for me", () => { for (const m of list) removeMsg(id, m.mid); endSelect(); }, "danger"], ["Cancel", () => {}]]);
}
// ---- edit
let editing = null;
function startEdit(m) {
  cancelReply(); editing = m; const i = $("#msg-input");
  $("#rb-who").textContent = "Editing message"; $("#rb-text").textContent = m.text.slice(0, 140); $("#reply-bar").classList.remove("hidden");
  i.value = m.text; i.focus(); syncComposer();
}
async function sendEdit(text) {
  const m = editing, id = current; editing = null; cancelReply(); if (!m || text === m.text) return;
  if (Date.now() - m.ts > EDIT_MS) return toast("Messages can only be edited for 15 minutes");
  m.text = text; m.edited = true; persist(); renderMessages(true); renderList();
  sendCtl(id, { k: "edit", mid: rid(), ref: m.mid, text, name: S.me.name });
}
// ---- pin (for both people / the whole group)
function pinMsg(id, m) {
  const c = conv(id); if (!c) return; const on = c.pinMsg !== m.mid;
  c.pinMsg = on ? m.mid : null; persist(); renderMessages(true);
  sendCtl(id, { k: "pin", mid: rid(), ref: m.mid, on, name: S.me.name }); toast(on ? "Pinned for everyone in this chat" : "Unpinned");
}
function msgInfo(m) {
  const c = conv(current), t = (x) => new Date(x).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  let body = `<div class="preview-msg">${esc(preview(m))}</div><div class="card">`;
  if (m.me) {
    body += rowItem("ok", "Sent", t(m.ts));
    if (c && c.gid) { const dl = m.dl || []; body += rowItem("read", `Delivered to ${dl.length} of ${others(c).length}`, esc(dl.map(memberName).join(", ")) || "Not yet"); }
    else body += rowItem("read", "Delivered", m.status === "delivered" ? "Yes, to their device" : m.status === "failed" ? "Not sent" : "Not yet");
  } else body += rowItem("ok", "Received", t(m.ts));
  if (m.edited) body += rowItem("edit", "Edited", "");
  if (m.exp) body += rowItem("timer", "Disappears", t(m.exp));
  body += `</div><p class="muted small mt">Raazdar shows when a message reached the other phone, never when it was read. That keeps your reading habits private.</p>`;
  modal("Message info", body, [["Close", () => {}]]);
}
// ---- select several messages
let selecting = false; const selected = new Set();
function startSelect(mid) { selecting = true; selected.clear(); if (mid) selected.add(mid); $("#chat").classList.add("selecting"); renderMessages(true); syncSelBar(); }
function endSelect() { if (!selecting) return; selecting = false; selected.clear(); $("#chat").classList.remove("selecting"); renderMessages(true); syncSelBar(); }
function toggleSel(mid) { if (selected.has(mid)) selected.delete(mid); else selected.add(mid); const el = document.querySelector(`.msg[data-m="${CSS.escape(mid)}"]`); if (el) el.classList.toggle("picked", selected.has(mid)); syncSelBar(); }
function syncSelBar() {
  let bar = $("#sel-bar");
  if (!selecting) { if (bar) bar.remove(); return; }
  if (!bar) {
    bar = document.createElement("div"); bar.id = "sel-bar"; bar.className = "sel-bar";
    bar.innerHTML = `<button class="icon" id="sel-x" aria-label="Cancel">✕</button><span id="sel-n" class="flex1"></span><button class="icon" id="sel-star" aria-label="Star">${IC.star}</button><button class="icon" id="sel-fwd" aria-label="Forward">${IC.reply}</button><button class="icon danger" id="sel-del" aria-label="Delete">${IC.trash}</button>`;
    $("#chat").appendChild(bar);
    $("#sel-x").onclick = endSelect;
    $("#sel-del").onclick = () => { const l = msgs(current).filter((m) => selected.has(m.mid)); if (l.length) deleteSheet(l); };
    $("#sel-star").onclick = () => { const l = msgs(current).filter((m) => selected.has(m.mid) && !m.deleted); const on = !l.every((m) => m.star); l.forEach((m) => (m.star = on)); persist(); toast(on ? "Starred" : "Unstarred"); endSelect(); };
    $("#sel-fwd").onclick = () => { // the same blocks as forwarding one message (RZ-27C440)
      if (staffBlock("Forwarding")) return;
      if (!selected.size) return;
      const cc = conv(current); if (cc && cc.request && msgs(current).some((m) => selected.has(m.mid) && !m.me)) return toast("Accept this chat before forwarding its messages");
      const l = msgs(current).filter((m) => selected.has(m.mid) && canForward(m) && !m.pend && !(m.verdict && m.verdict.level === "danger"));
      if (!l.length) return toast("Nothing here can be forwarded"); forwardMany(l); };
  }
  $("#sel-n").textContent = selected.size + " selected";
}
function forwardMany(list) {
  if (orgRule(conv(current), "noForward")) return toast("Your organisation doesn't allow forwarding from work chats");
  const chats = [...Object.values(S.contacts).filter((c) => !c.hidden && !(S.blocked || {})[c.id] && c.id !== S.me.id), ...Object.values(S.groups || {}).filter((g) => !g.removed && !(g.ann && g.admin !== S.me.id))]
    .sort((a, b) => ((b.last || {}).ts || 0) - ((a.last || {}).ts || 0)).slice(0, 30);
  menu(`Forward ${list.length} to…`, "", chats.map((c) => [`${c.gid ? "👥" : "👤"}  ${displayName(c)}`, async () => { endSelect(); for (const m of list) await sendForward(c.gid || c.id, m); }]));
}
// Forwarding: the count travels inside the encrypted message, so "Forwarded many times" works without the server knowing anything.
function forwardDialog(m) {
  if (staffBlock("Forwarding")) return;
  if (m && m.pend) return toast("Open the photo first, so Raazdar can check it");
  if (orgRule(conv(current), "noForward")) return toast("Your organisation doesn't allow forwarding from work chats");
  if (m.verdict && m.verdict.level === "danger") return toast("Dangerous files can't be forwarded");
  if (!m.me && conv(current) && conv(current).request) return toast("Accept this chat before forwarding its messages");
  const chats = [...Object.values(S.contacts).filter((c) => !c.hidden && !(S.blocked || {})[c.id] && c.id !== S.me.id), ...Object.values(S.groups || {}).filter((g) => !g.removed)]
    .sort((a, b) => ((b.last || {}).ts || 0) - ((a.last || {}).ts || 0)).slice(0, 30);
  if (!chats.length) return toast("No chats to forward to");
  menu("Forward to…", (m.fwd || 0) + 1 >= 5 ? `<p class="muted small">This has been forwarded many times. Check it's true before sharing it further.</p>` : "", chats.map((c) => [`${c.gid ? "👥" : "👤"}  ${displayName(c)}`, () => sendForward(c.gid || c.id, m)]));
}
async function sendForward(id, m) {
  const fwd = Math.min(99, (m.fwd || 0) + 1), c = conv(id); if (!c) return;
  if (m.text) { const ts = Date.now(), local = rid(12), timer = timerFor(c); await sendBody(id, local, { k: "text", mid: local, text: m.text, name: S.me.name, ts, timer, fwd }, { mid: local, me: true, text: m.text, ts, status: "sending", exp: timer ? ts + timer : 0, fwd }); }
  else if (m.kind === "img") await sendKind(id, "img", { data: m.data, w: m.w, h: m.h, fwd });
  else if (m.kind === "voice") await sendKind(id, "voice", { data: m.data, mime: m.mime, dur: m.dur, fwd });
  else if (m.blob) await sendKind(id, "file", { blob: m.blob, name: m.name, mime: m.mime, size: m.size, got: !!m.got, fwd });
  else await sendKind(id, "file", { data: m.data, name: m.name, mime: m.mime, size: m.size, fwd });
  toast(`Forwarded to ${displayName(c)}`);
}
function react(id, m, e) {
  m.rx = m.rx || {};
  const next = m.rx[S.me.id] === e ? "" : e;
  if (next) m.rx[S.me.id] = next; else delete m.rx[S.me.id];
  persist(); renderMessages(true);
  sendCtl(id, { k: "react", mid: rid(), ref: m.mid, e: next, name: S.me.name });
}
function removeMsg(id, mid) {
  S.msgs[id] = msgs(id).filter((x) => x.mid !== mid);
  const c = conv(id), l = [...S.msgs[id]].reverse().find((x) => !x.sys); if (c) c.last = l ? { text: preview(l), ts: l.ts, me: l.me } : null;
  persist(); renderMessages(true); renderList();
}
function deleteForAll(id, m) {
  for (const f of ["text", "data", "name", "kind", "re", "rx", "once", "dur", "size", "mime", "blob", "got"]) delete m[f];
  m.deleted = true; persist(); renderMessages(true); renderList();
  sendCtl(id, { k: "del", mid: rid(), ref: m.mid, name: S.me.name });
}
let replyTo = null;
function startReply(m) {
  if (editing) { editing = null; $("#msg-input").value = ""; }
  replyTo = { mid: m.mid, who: m.me ? S.me.id : m.from || current, text: preview(m).slice(0, 140), cid: current };
  $("#rb-who").textContent = replyTo.who === S.me.id ? "Replying to yourself" : "Replying to " + memberName(replyTo.who);
  $("#rb-text").textContent = replyTo.text; $("#reply-bar").classList.remove("hidden"); $("#msg-input").focus();
}
function cancelReply() { replyTo = null; const r = $("#reply-bar"); if (r) r.classList.add("hidden"); if (typeof editing !== "undefined" && editing) { editing = null; const i = $("#msg-input"); i.value = ""; syncComposer(); } }

// ---------------- in-chat search ----------------
function openFind() { $("#find-bar").classList.remove("hidden"); $("#find-input").value = ""; $("#find-n").textContent = ""; $("#find-input").focus(); }
function closeFind() { findQ = ""; const f = $("#find-bar"); if (f) f.classList.add("hidden"); if (current && S) renderMessages(); }

// ---------------- polls, contact cards, @mentions ----------------
let voiceRate = 1;
function pollDialog() {
  const c = conv(current); if (!c) return;
  modal("Create poll", `<input id="pl-q" maxlength="200" placeholder="Ask a question" />
    <div id="pl-opts">${[1, 2, 3].map((i) => `<input class="pl-o" maxlength="100" placeholder="Option ${i}" />`).join("")}</div>
    <button type="button" class="linkish" id="pl-add">+ Add option</button>
    <label class="opt"><input type="checkbox" id="pl-multi" /> Allow more than one answer</label><p id="pl-err" class="err"></p>`,
    [["Send poll", () => {
      const q = $("#pl-q").value.trim(), opts = [...document.querySelectorAll(".pl-o")].map((i) => i.value.trim()).filter(Boolean);
      if (!q) return err("#pl-err", "Write a question");
      if (opts.length < 2) return err("#pl-err", "Add at least two options");
      sendKind(current, "poll", { q, opts: [...new Set(opts)].slice(0, 10), multi: $("#pl-multi").checked, votes: {} });
    }, "primary"], ["Cancel", () => {}]]);
  $("#pl-add").onclick = () => { const n = document.querySelectorAll(".pl-o").length; if (n >= 10) return; const i = document.createElement("input"); i.className = "pl-o"; i.maxLength = 100; i.placeholder = "Option " + (n + 1); $("#pl-opts").appendChild(i); i.focus(); };
  $("#pl-q").focus();
}
function votePoll(mid, i) {
  const m = msgs(current).find((x) => x.mid === mid); if (!m || m.kind !== "poll") return;
  m.votes = m.votes || {}; const cur = m.votes[S.me.id] || [];
  const sel = m.multi ? (cur.includes(i) ? cur.filter((x) => x !== i) : [...cur, i]) : cur.includes(i) ? [] : [i];
  if (sel.length) m.votes[S.me.id] = sel; else delete m.votes[S.me.id];
  persist(); renderMessages(true); sendCtl(current, { k: "vote", mid: rid(), ref: mid, sel });
}
function pollVotesDialog(mid) {
  const m = msgs(current).find((x) => x.mid === mid); if (!m) return;
  const v = m.votes || {};
  modal("Votes", m.opts.map((o, i) => { const who = Object.keys(v).filter((id) => v[id].includes(i)); return `<p class="small"><b>${esc(o)}</b> · ${who.length}<br><span class="muted">${who.map((id) => esc(id === S.me.id ? "You" : memberName(id))).join(", ") || "No votes"}</span></p>`; }).join(""), [["Close", () => {}]]);
}
// ---------------- staff accounts (private servers) ----------------
// An ID that joined a private server with a staff invite: family members' apps show a verified "Staff" label,
// and the staff member's own app can't forward, save files, start groups or message people who haven't
// messaged them first. (These limits live in the app; give staff only the access they need.)
function staffBlock(what) { if (!S || !S.staffMode) return false; toast(what + " is switched off for staff accounts"); return true; }
function staffBanner() {
  let b = $("#staff-banner");
  if (!S || !S.staffMode) { if (b) b.remove(); return; }
  if (!b) { b = document.createElement("div"); b.id = "staff-banner"; b.className = "staff-banner"; const l = $("#list-pane"); if (l) l.prepend(b); }
  b.textContent = "👔 Staff account" + (S.staffServer ? " · " + S.staffServer : "") + ". Forwarding, saving files and new chats are limited.";
}

// ---------------- Family console (private servers) ----------------
// Family admins (chosen in the web console) run the family from their phone. Every request is signed with this
// phone's identity key, so no admin password is ever stored here. Everyone on a private server sees the family
// directory, which a family admin signs on their own phone; this app checks that signature itself.
var FAM = null; // var: read by displayName() from anywhere
async function famCall(op, body = {}) {
  const ts = Date.now(), sig = b64(new Uint8Array(await subtle.sign(SIG, K.sign, enc.encode(`rzfam1|${S.me.id}|${ts}|${op}|${JSON.stringify(body)}`))));
  const r = await fetch(BASE() + "/api/family", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: S.me.id, ts, op, body, sig }) });
  const j = await r.json().catch(() => ({})); if (!r.ok) { const e = new Error(j.error || "Couldn't reach the server"); e.status = r.status; throw e; } return j;
}
async function famLoad() {
  if (!S) return;
  try {
    const sv = await (await fetch(BASE() + "/api/server")).json(); if (!sv.private) { FAM = null; return; }
    const w = await famCall("whoami"); w.dirOk = false;
    if (w.dir && w.dir.entries && (w.admins || []).includes(w.dir.by)) {
      try { const k = w.dir.by === S.me.id ? { sign: S.me.signPub } : await fetchVerifiedKeys(w.dir.by);
        w.dirOk = await subtle.verify(SIG, await importPub(unb64(k.sign), ECDSA, ["verify"]), unb64(w.dir.sig), enc.encode(`rzdir1|${w.dir.by}|${+w.dir.ts}|${JSON.stringify(w.dir.entries)}`)); } catch {}
    }
    FAM = w; renderList(); renderYou();
  } catch { /* not a member yet, or offline: try again next time */ }
}
const ROLE = { family: "Family", adviser: "Adviser", staff: "Staff" };
const FAM_IC = { // gold line icons, matching the rest of Raazdar
  invite: '<svg viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1.2"/><rect x="14" y="3.5" width="6.5" height="6.5" rx="1.2"/><rect x="3.5" y="14" width="6.5" height="6.5" rx="1.2"/><path d="M14 14h2.5v2.5M20.5 14v6.5H14M17.5 17.5h.01"/></svg>',
  members: '<svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18 14.8c2 .6 3.2 2.3 3.5 5.2"/></svg>',
  dir: '<svg viewBox="0 0 24 24"><path d="M6 3.5h11.5a1.5 1.5 0 0 1 1.5 1.5v14a1.5 1.5 0 0 1-1.5 1.5H6a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2z"/><circle cx="11.5" cy="10" r="2.5"/><path d="M7.5 16.5c.6-2 2.1-3 4-3s3.4 1 4 3M4 7.5h2M4 12h2M4 16.5h2"/></svg>',
  remove: '<svg viewBox="0 0 24 24"><rect x="6.5" y="2.5" width="11" height="19" rx="2.5"/><path d="M11 18.5h2M9.5 8.5l5 5M14.5 8.5l-5 5"/></svg>',
  notice: '<svg viewBox="0 0 24 24"><path d="M4 10v4a1 1 0 0 0 1 1h2l7 4.5v-15L7 9H5a1 1 0 0 0-1 1z"/><path d="M17.5 9a4 4 0 0 1 0 6M7 15l1.2 5"/></svg>',
  rule: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M9 8h6M9 11h6M13.5 8c1.8 0 2 3 0 3H9.5l4.5 5"/></svg>',
  health: '<svg viewBox="0 0 24 24"><path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m8.8 12 2.2 2.2 4.2-4.4"/></svg>',
};
function familyDialog() {
  if (!FAM) return;
  const d = FAM.dirOk ? FAM.dir.entries : [], me = S.me.id;
  const group = (r) => d.filter((e) => e.role === r && e.id !== me);
  const rows = (list) => list.map((e) => `<button class="famp" data-fdm="${esc(e.id)}"><span class="cav">${identicon(e.id)}</span><span><b>${esc(e.name)}</b><span class="muted small mono">${esc(e.id)}</span></span><span class="tag ${e.role}">${ROLE[e.role]}</span></button>`).join("");
  const dirHtml = FAM.dir && !FAM.dirOk ? `<p class="mshield s-warn">⚠️ The family directory's signature didn't check out, so it isn't shown. Ask a family admin to sign it again.</p>`
    : d.length ? ["family", "adviser", "staff"].map((r) => group(r).length ? `<h4 class="mt">${{ family: "Family", adviser: "Advisers", staff: "Staff" }[r]}</h4>${rows(group(r))}` : "").join("") + `<p class="muted small">✓ Signed by ${esc(memberName(FAM.dir.by))} on ${new Date(FAM.dir.ts).toLocaleDateString("en-IN")}</p>`
    : `<p class="muted small">No family directory yet.${FAM.admin ? " Create it below." : " A family admin can create one."}</p>`;
  const adm = FAM.admin ? `<h4 class="mt">Manage the family</h4><div class="famgrid">${[["invite", "Invite in person", "Show a QR code to scan"], ["members", "Invites & members", "Who has joined"], ["dir", "Family directory", "Names and roles, signed"], ["remove", "Lost phone", "Remove an ID at once"], ["notice", "Family notice", "A banner for everyone"], ["rule", "Payment rule", "Approvals for large sums"], ["health", "Server health", "Checked every 5 minutes"]]
      .map(([k, t, sub]) => `<button data-fa="${k}"><span class="fai">${FAM_IC[k]}</span><b>${esc(t)}</b><small>${esc(sub)}</small></button>`).join("")}</div>` : "";
  modal(FAM.name || "Family", `<p class="muted small">Private Raazdar server · only invited people can join.${FAM.rule ? ` Payments of ${esc(payAmt({ amt: FAM.rule.over, cur: "INR" }))} or more need ${FAM.rule.need} approvals.` : ""}</p>${FAM.notice ? `<div class="paystate">📢 ${esc(FAM.notice)}</div>` : ""}${dirHtml}${adm}`, [["Close", () => {}]]);
  document.querySelectorAll("[data-fdm]").forEach((b) => (b.onclick = async () => { closeModal(); try { await addContact(b.dataset.fdm); } catch (e) { toast(e.message); } }));
  const A = { invite: famInvite, members: famMembers, dir: famDirectory, remove: famRemove, notice: famNotice, rule: famRule, health: famHealth };
  document.querySelectorAll("[data-fa]").forEach((b) => (b.onclick = () => A[b.dataset.fa]()));
}
const famErr = (e) => toast(e.status === 403 ? "Only family admins can do this" : e.message);
function famInvite() {
  modal("Invite in person", `<p class="small">Make a one-time invite and let the new person scan it from your screen. Nothing is sent anywhere.</p>
    <input id="fi-label" maxlength="60" placeholder="Their name (only admins see it), e.g. Ravi" />
    <select id="fi-role" class="mt"><option value="family">Family member</option><option value="adviser">Adviser (CA, lawyer, banker)</option><option value="staff">Staff (driver, house or office staff)</option></select>
    <select id="fi-days" class="mt"><option value="1">Valid for 1 day</option><option value="2" selected>Valid for 2 days</option><option value="7">Valid for 7 days</option></select><p id="fi-err" class="err"></p>`,
    [["Make invite", async () => {
      try {
        const role = $("#fi-role").value, j = await famCall("invite", { label: $("#fi-label").value.trim(), role: role === "staff" ? "staff" : "member", days: +$("#fi-days").value });
        const link = BASE() + "/app#join=" + j.code;
        modal("Scan to join " + (FAM.name || ""), `<div class="qr">${self.QR ? QR(link, "#141210") : ""}</div><p class="small center">Open the camera on the new person's phone and scan this. Works once, for ${j.days} day${j.days > 1 ? "s" : ""}.</p><p class="muted small center mono">${esc(j.code)}</p>${role === "staff" ? `<p class="small center">They'll join as <b>Staff</b>.</p>` : ""}`,
          [["Copy link", () => { copy(link, "Link copied. Send it only to them, privately"); return true; }], ["Done", () => {}, "primary"]]);
        return true; // keep the QR window open
      } catch (e) { return err("#fi-err", e.status === 403 ? "Only family admins can invite" : e.message); }
    }, "primary"], ["Cancel", () => {}]]);
}
async function famMembers() {
  try {
    const s = await famCall("status"), st = { open: "Waiting", used: "Joined", expired: "Expired", revoked: "Cancelled" };
    modal("Invites & members", `<div class="paykv"><span>Members</span><b>${s.members}</b><span>Staff</span><b>${s.staff}</b><span>Online now</span><b>${s.online}</b><span>Removed IDs</span><b>${s.removed}</b></div>
      <h4 class="mt">Recent invites</h4>${s.invites.length ? s.invites.map((i) => `<div class="famrow2"><span><b>${esc(i.label || "Invite")}</b> <span class="muted small">${i.role === "staff" ? "Staff · " : ""}${new Date(i.t).toLocaleDateString("en-IN")}</span></span><span class="small">${st[i.status]}${i.status === "open" ? ` <button class="linkish" data-frv="${esc(i.h)}">Cancel</button>` : ""}</span></div>`).join("") : `<p class="muted small">No invites yet.</p>`}`, [["Close", () => {}]]);
    document.querySelectorAll("[data-frv]").forEach((b) => (b.onclick = async () => { try { await famCall("revoke", { h: b.dataset.frv }); toast("Invite cancelled"); famMembers(); } catch (e) { famErr(e); } }));
  } catch (e) { famErr(e); }
}
function famRemove() {
  const d = FAM.dirOk ? FAM.dir.entries.filter((e) => e.id !== S.me.id && !(FAM.admins || []).includes(e.id)) : [];
  modal("Lost or stolen phone", `<p class="small">Removing an ID stops it at once on every device and it can never be used again. Then invite the person again on their new phone.</p>
    ${d.length ? `<select id="fr-pick"><option value="">Choose a person…</option>${d.map((e) => `<option value="${esc(e.id)}">${esc(e.name)} · ${ROLE[e.role]}</option>`).join("")}</select><p class="muted small center">or</p>` : ""}
    <input id="fr-id" maxlength="19" placeholder="Their Raazdar ID" class="mono" />
    <input id="fr-ok" class="mt" placeholder="Type REMOVE to confirm" /><p id="fr-err" class="err"></p>`,
    [["Remove ID", async () => {
      const id = (($("#fr-pick") && $("#fr-pick").value) || $("#fr-id").value).toUpperCase().trim();
      if (!ID_RE.test(id)) return err("#fr-err", "Choose a person or type their ID");
      if ($("#fr-ok").value.trim().toUpperCase() !== "REMOVE") return err("#fr-err", "Type REMOVE to confirm");
      try { await famCall("remove", { target: id }); toast("Removed. Invite them again on their new phone"); } catch (e) { return err("#fr-err", e.message); }
    }, "danger"], ["Cancel", () => {}]]);
}
function famNotice() {
  modal("Family notice", `<p class="small">A banner on everyone's Raazdar, e.g. “New numbers for the drivers from Monday”. Leave empty to remove it.</p><textarea id="fn-t" rows="3" maxlength="280">${esc(FAM.notice || "")}</textarea><p id="fn-err" class="err"></p>`,
    [["Save", async () => { try { await famCall("notice", { text: $("#fn-t").value }); FAM.notice = $("#fn-t").value.trim(); toast(FAM.notice ? "Notice posted" : "Notice removed"); } catch (e) { return err("#fn-err", e.message); } }, "primary"], ["Cancel", () => {}]]);
}
function famRule() {
  const r = FAM.rule || { over: 500000, need: 2 };
  modal("Family payment rule", `<p class="small">Every payment approval of this amount or more must ask for this many approvals. Everyone's app shows the rule and won't send a request that breaks it.</p>
    <label class="small">Amount (₹) and above</label><input id="fp-over" inputmode="numeric" value="${FAM.rule ? r.over : 500000}" />
    <label class="small mt">Approvals needed</label><select id="fp-need">${[1, 2, 3, 4, 5].map((n) => `<option${n === r.need ? " selected" : ""}>${n}</option>`).join("")}</select><p id="fp-err" class="err"></p>`,
    [["Save rule", async () => { try { const j = await famCall("rule", { over: +String($("#fp-over").value).replace(/[₹,\s]/g, ""), need: +$("#fp-need").value }); FAM.rule = j.rule; toast("Payment rule saved"); } catch (e) { return err("#fp-err", e.message); } }, "primary"],
     ...(FAM.rule ? [["Remove rule", async () => { try { await famCall("rule", { over: 0 }); FAM.rule = null; toast("Rule removed"); } catch (e) { famErr(e); } }, "danger"]] : []), ["Cancel", () => {}]]);
}
function famDirectory() {
  const cur = FAM.dirOk ? FAM.dir.entries : [], have = new Map(cur.map((e) => [e.id, e]));
  const people = [...new Map([[S.me.id, { id: S.me.id, name: S.me.name || "Me" }], ...cur.map((e) => [e.id, e]), ...Object.values(S.contacts).filter((c) => !c.request).map((c) => [c.id, { id: c.id, name: c.customName || c.name || "" }])]).values()];
  modal("Family directory", `<p class="small">Who's in the family, with their names and roles. You sign it on this phone; everyone's app checks your signature, so nobody can sneak in a fake “cousin”. People appear here once they're in your contacts.</p>
    ${people.map((p, i) => { const e = have.get(p.id); return `<div class="famedit"><label class="opt"><input type="checkbox" data-fdi="${i}"${e || p.id === S.me.id ? " checked" : ""} /></label><input data-fdn="${i}" maxlength="60" value="${esc((e && e.name) || p.name || "")}" placeholder="Name" /><select data-fdr="${i}">${Object.entries(ROLE).map(([k, v]) => `<option value="${k}"${(e ? e.role : contactStaff(p.id) ? "staff" : "family") === k ? " selected" : ""}>${v}</option>`).join("")}</select></div>`; }).join("")}<p id="fd-err" class="err"></p>`,
    [["Sign and publish", async () => {
      const entries = people.map((p, i) => ({ on: $(`[data-fdi="${i}"]`).checked, id: p.id, name: $(`[data-fdn="${i}"]`).value.replace(/[<>\r\n]/g, "").trim().slice(0, 60), role: $(`[data-fdr="${i}"]`).value }))
        .filter((e) => e.on && e.name).map(({ id, name, role }) => ({ id, name, role }));
      if (!entries.length) return err("#fd-err", "Add at least one person with a name");
      const ts = Date.now(), sig = b64(new Uint8Array(await subtle.sign(SIG, K.sign, enc.encode(`rzdir1|${S.me.id}|${ts}|${JSON.stringify(entries)}`))));
      try { await famCall("dir", { dir: { entries, ts, by: S.me.id, sig } }); await famLoad(); toast("Family directory signed and published ✓"); } catch (e) { return err("#fd-err", e.message); }
    }, "primary"], ["Cancel", () => {}]]);
  $("#modal").classList.add("tall");
}
const contactStaff = (id) => !!((S.contacts[id] || (S.hidden || {})[id] || {}).staff);
async function famHealth() {
  try {
    const s = await famCall("status"), g = s.guardian;
    modal("Server health", `<div class="paystate">${!g ? "The Guardian isn't reporting yet. Ask your IT person to run ghostchat-update once." : g.late ? "⚠️ The server hasn't reported for a while. Is it switched on?" : g.ok ? "✓ All good. The Guardian checked the server " + Math.max(1, Math.round((Date.now() - g.t) / 60e3)) + " min ago." : "⚠️ Needs attention: " + esc(g.problems.join("; "))}</div>
      <div class="paykv mt"><span>Members</span><b>${s.members}</b><span>Legacy letters waiting</span><b>${s.legacy}</b><span>Version</span><b>${esc(s.version || "")}</b></div><p class="muted small">The Guardian repairs the server by itself every 5 minutes and alerts your IT person about anything it can't fix.</p>`, [["Close", () => {}]]);
  } catch (e) { famErr(e); }
}

// ---------------- legacy letters ----------------
// A letter for named heirs, released only if you stop opening Raazdar for the period you choose. Each copy is
// sealed on this phone to one heir's identity key and signed with yours, so the server can't read it and the heir
// can tell it's really from you. Opening Raazdar checks in automatically and pushes the release date back.
const LEG_PERIODS = [[30, "30 days"], [60, "60 days"], [90, "90 days"], [180, "6 months"], [365, "1 year"]];
async function legacySeal(heir, payload) {
  const c = S.contacts[heir] || (S.hidden || {})[heir]; if (!c || !c.ecdh) throw new Error("Add each heir as a contact first");
  try { await refreshKeys(c, true); } catch {}
  const eph = await subtle.generateKey(ECDH, true, ["deriveBits"]), ephRaw = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
  const d = await dh(eph.privateKey, await importPub(unb64(c.ecdh), ECDH));
  // hybrid since 7.12: P-384 plus the heir's ML-KEM-1024 identity key, so a letter stored for months stays post-quantum
  const q = c.ikem && K1024() ? kemEnc(unb64(c.ikem)) : null;
  const salt = rand(32), iv = rand(12), key = await hkdf(q ? concat(d, q.sharedSecret) : d, salt, (q ? "raazdar-legacy-v2|" : "raazdar-legacy-v1|") + heir);
  const ct = await aesEnc(key, iv, enc.encode(JSON.stringify(payload)), enc.encode("raazdar-legacy|" + heir));
  return btoa(JSON.stringify({ e: b64(ephRaw), s: b64(salt), iv: b64(iv), c: b64(ct), ...(q ? { q: b64(q.cipherText) } : {}) }));
}
async function legacyOpen(blob) {
  const o = JSON.parse(atob(blob)), d = await dh(K.ecdh, await importPub(unb64(o.e), ECDH));
  if (o.q && !S.me.ikemPriv) throw new Error("This letter needs this account's post-quantum key");
  const key = await hkdf(o.q ? concat(d, kemDec(unb64(o.q), unb64(S.me.ikemPriv))) : d, unb64(o.s), (o.q ? "raazdar-legacy-v2|" : "raazdar-legacy-v1|") + S.me.id);
  const p = JSON.parse(new TextDecoder().decode(await aesDec(key, unb64(o.iv), unb64(o.c), enc.encode("raazdar-legacy|" + S.me.id))));
  const signRaw = unb64(p.signPub), body = JSON.stringify([p.from, p.name, p.text, p.at, p.to]);
  const ok = p.to === S.me.id && (await idFromSignKey(signRaw)) === p.from && (await subtle.verify(SIG, await importPub(signRaw, ECDSA, ["verify"]), unb64(p.sig), enc.encode(body)));
  return { ...p, ok };
}
async function legacySave(text, heirs, every) {
  const at = Date.now(), items = [];
  for (const to of heirs) {
    const body = JSON.stringify([S.me.id, S.me.name || "", text, at, to]);
    const sig = b64(new Uint8Array(await subtle.sign(SIG, K.sign, enc.encode(body))));
    items.push({ to, blob: await legacySeal(to, { from: S.me.id, name: S.me.name || "", text, at, to, signPub: S.me.signPub, sig }) });
  }
  const L = S.legacy || {}, token = L.token || b64(rand(32)).replace(/[+/=]/g, (ch) => ({ "+": "-", "/": "_", "=": "" }[ch]));
  const r = await fetch(BASE() + "/api/legacy", { method: "POST", headers: { "Content-Type": "application/json", "X-Upload-Token": await uploadToken("legacy") }, body: JSON.stringify({ action: "put", vid: L.vid, token, every, items }) });
  const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.error || "Couldn't reach the server");
  S.legacy = { vid: j.vid, token, every, heirs, text, next: j.next, saved: at }; persist();
}
async function legacyCheckin() {
  if (!S || !S.legacy || !S.legacy.vid) return;
  try {
    const r = await fetch(BASE() + "/api/legacy", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "checkin", vid: S.legacy.vid, token: S.legacy.token }) });
    const j = await r.json().catch(() => ({}));
    if (r.ok) { S.legacy.next = j.next; persist(); }
    else if (r.status === 404) { S.legacy.gone = true; persist(); } // already released, or the server lost it
  } catch {}
}
async function legacyReceive(items) {
  const got = [];
  for (const it of items) {
    try { const p = await legacyOpen(it.blob); S.legacyIn = S.legacyIn || []; if (!S.legacyIn.some((x) => x.at === p.at && x.from === p.from)) S.legacyIn.push({ from: p.from, name: p.name, text: p.text, at: p.at, ok: p.ok, got: Date.now() }); got.push(it.lid);
      const c = S.contacts[p.from]; if (c) sysMsg(p.from, "📜 " + (c.name || p.name || "They") + " left you a legacy letter. Open it from You → Legacy letters.");
    } catch { got.push(it.lid); } // not for this key: drop it
  }
  persist(); if (got.length) try { inbox.send(JSON.stringify({ t: "legacyack", lids: got })); } catch {}
  if (S.legacyIn && S.legacyIn.length) toast("📜 You received a legacy letter. Open You → Legacy letters");
}
function legacyDialog() {
  const L = S.legacy, inn = S.legacyIn || [], people = Object.values(S.contacts).filter((c) => !c.request);
  const recv = inn.length ? `<h4 class="mt">Letters left for you</h4>${inn.map((x, i) => `<button class="btn ghost full mt" data-leg="${i}">📜 From ${esc(x.name || x.from)} · ${new Date(x.at).toLocaleDateString("en-IN")}${x.ok ? " ✓" : " ⚠️"}</button>`).join("")}` : "";
  const mine = L && !L.gone ? `<div class="paystate">Sealed for ${L.heirs.map((h) => esc(memberName(h))).join(", ")}. Released if you don't open Raazdar for ${esc(LEG_PERIODS.find((p) => p[0] === L.every)[1])}${L.next ? " (not before " + new Date(L.next).toLocaleDateString("en-IN", { day: "numeric", month: "long", year: "numeric" }) + ")" : ""}.</div><p class="muted small">Opening Raazdar checks in automatically and moves the date forward.</p>`
    : L && L.gone ? `<p class="small">Your earlier letter was released or is no longer on the server. You can write a new one.</p>` : "";
  modal("Legacy letters", `<p class="small">Leave a sealed letter for the people who matter: where documents are kept, wishes, passwords to a safe deposit. It's released to them only if you stop opening Raazdar for the period you choose. Nobody, including the server, can read it before then, and they'll know it's really from you.</p>${mine}
    <textarea id="lg-text" rows="6" maxlength="20000" placeholder="Write your letter…">${esc(L && !L.gone ? L.text : "")}</textarea>
    <p class="small mt"><b>Who receives it?</b></p><div id="lg-who">${people.length ? people.map((c) => `<label class="opt"><input type="checkbox" value="${esc(c.id)}"${L && !L.gone && L.heirs.includes(c.id) ? " checked" : ""} /> ${esc(displayName(c))}</label>`).join("") : `<p class="muted small">Add your heirs as contacts first.</p>`}</div>
    <label class="small">Release if I don't open Raazdar for <select id="lg-every">${LEG_PERIODS.map(([d, l]) => `<option value="${d}"${(L && !L.gone ? L.every : 90) === d ? " selected" : ""}>${l}</option>`).join("")}</select></label>
    <p class="muted small">Choose a period longer than you'd ever go without opening Raazdar. Each heir must be on this server.</p><p id="lg-err" class="err"></p>${recv}`,
    [["Seal and save", async () => {
      const text = $("#lg-text").value.trim(), heirs = [...document.querySelectorAll("#lg-who input:checked")].map((i) => i.value);
      if (text.length < 5) return err("#lg-err", "Write your letter first");
      if (!heirs.length) return err("#lg-err", "Choose at least one person");
      err("#lg-err", "Sealing…");
      try { await legacySave(text, heirs, +$("#lg-every").value); toast("Legacy letter sealed ✓"); } catch (e) { return err("#lg-err", e.message); }
    }, "primary"], ...(L && !L.gone ? [["Delete my letter", async () => {
      try { await fetch(BASE() + "/api/legacy", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "delete", vid: L.vid, token: L.token }) }); } catch {}
      delete S.legacy; persist(); toast("Legacy letter deleted");
    }, "danger"]] : []), ["Close", () => {}]]);
  document.querySelectorAll("[data-leg]").forEach((b) => (b.onclick = () => { const x = inn[+b.dataset.leg];
    modal("Letter from " + (x.name || x.from), `${x.ok ? `<p class="small leg-ok">✓ Signed by ${esc(x.from)}</p>` : `<p class="err">⚠️ The signature didn't check out. Treat this letter with caution.</p>`}<p class="muted small">Written ${new Date(x.at).toLocaleString("en-IN")}</p><div class="rep-text legtext">${esc(x.text)}</div>`, [["Close", () => {}]]); }));
}

// ---------------- payment approvals (two-person rule for large payments) ----------------
// A request names the payee, amount and approvers. Each approver must confirm it by phone or in person and
// approve; the requester can never approve their own request. Every phone turns the exact details into
// 4 pictures: if anyone was sent different details (a fake or altered request) the pictures differ and the
// approval is flagged. Raazdar never moves money: the payment itself is made through the bank as usual.
const payAmt = (m) => (m.cur === "INR" ? "₹" + Number(m.amt).toLocaleString("en-IN", { maximumFractionDigits: 2 }) : m.cur + " " + Number(m.amt).toLocaleString("en-IN"));
async function payHash(m) {
  const canon = JSON.stringify(["raazdar-pay-v1", m.mid, m.by || m.from || S.me.id, +m.amt, m.cur, m.payee, m.acct, m.why, [...m.approvers].sort(), m.need]);
  return b64(new Uint8Array(await subtle.digest("SHA-256", enc.encode(canon))));
}
async function payPics(m) { const h = unb64(await payHash(m)); return [0, 1, 2, 3].map((i) => CALL_EMOJI[h[i] & 63]).join(" "); }
function payState(m) {
  const d = m.dec || {}, oks = Object.keys(d).filter((x) => d[x].ok && d[x].match), no = Object.keys(d).filter((x) => !d[x].ok), bad = Object.keys(d).filter((x) => !d[x].match);
  if (m.cancelled) return { k: "cancel", t: "Cancelled by the requester" };
  if (bad.length) return { k: "bad", t: "⚠️ Details don't match on every phone. Don't pay" };
  if (no.length) return { k: "no", t: "Rejected by " + no.map((x) => (x === S.me.id ? "you" : memberName(x))).join(", ") };
  if (oks.length >= m.need) return { k: "ok", t: `Approved (${oks.length} of ${m.need})` };
  return { k: "wait", t: `Waiting: ${oks.length} of ${m.need} approval${m.need > 1 ? "s" : ""}` };
}
function payCard(m) {
  const st = payState(m), me = S.me.id, by = m.me ? me : m.from, d = (m.dec || {})[me];
  const canAct = st.k === "wait" && m.approvers.includes(me) && by !== me && !d;
  setTimeout(() => payPics(m).then((p) => { const e = document.querySelector(`[data-paypics="${CSS.escape(m.mid)}"]`); if (e) e.textContent = p; }), 0);
  return `<div class="paycard pay-${st.k}"><b class="pq">💸 Payment approval</b><div class="payamt">${esc(payAmt(m))}</div>
    <div class="paykv"><span>To</span><b>${esc(m.payee)}</b>${m.acct ? `<span>Account</span><b>${esc(m.acct)}</b>` : ""}${m.why ? `<span>For</span><b>${esc(m.why)}</b>` : ""}<span>Asked by</span><b>${by === me ? "You" : esc(memberName(by))}</b><span>Approvers</span><b>${m.approvers.map((x) => (x === me ? "You" : esc(memberName(x)))).join(", ")}</b></div>
    <div class="paypics"><span class="muted small">Check pictures</span><b data-paypics="${esc(m.mid)}">…</b></div>
    <div class="paystate">${esc(st.t)}</div>${FAM && FAM.rule && m.amt >= FAM.rule.over && m.need < FAM.rule.need ? `<div class="mshield s-warn">⚠️ The family rule asks for ${FAM.rule.need} approvals at this amount; this request asks for ${m.need}.</div>` : ""}
    ${canAct ? `<div class="payacts"><button class="btn-sm" data-pay="${esc(m.mid)}" data-act="ok">Approve</button><button class="btn-sm danger" data-pay="${esc(m.mid)}" data-act="no">Reject</button></div>` : ""}
    <div class="payacts"><button class="linkish" data-pay="${esc(m.mid)}" data-act="rec">Record</button>${by === me && st.k === "wait" ? `<button class="linkish" data-pay="${esc(m.mid)}" data-act="cancel">Cancel request</button>` : ""}</div></div>`;
}
function payDialog() {
  const c = conv(current); if (!c) return;
  const members = isGroup(current) ? c.members.filter((x) => x !== S.me.id) : [current];
  modal("Payment approval", `<p class="small muted">Ask for approval before a payment is made. Approvers confirm with you by phone or in person, then approve here. Raazdar doesn't move money: once approved, pay through your bank as usual.</p>
    <input id="py-amt" inputmode="decimal" placeholder="Amount in ₹, e.g. 500000" />
    <input id="py-payee" class="mt" maxlength="80" placeholder="Pay to (name of person or company)" />
    <input id="py-acct" class="mt" maxlength="60" placeholder="Bank account or UPI (e.g. HDFC ••4417)" />
    <input id="py-why" class="mt" maxlength="300" placeholder="What it's for" />
    <p class="small mt"><b>Who must approve?</b></p><div id="py-who">${members.map((x) => `<label class="opt"><input type="checkbox" value="${esc(x)}" checked /> ${esc(memberName(x))}</label>`).join("")}</div>
    ${FAM && FAM.rule ? `<p class="small famrule">Family rule: payments of ${esc(payAmt({ amt: FAM.rule.over, cur: "INR" }))} or more need ${FAM.rule.need} approvals.</p>` : ""}
    <label class="small">Approvals needed <select id="py-need">${members.map((_, i) => `<option value="${i + 1}"${i + 1 === Math.min(2, members.length) ? " selected" : ""}>${i + 1}</option>`).join("")}</select></label>
    <p id="py-err" class="err"></p>`,
    [["Send for approval", () => {
      const amt = +String($("#py-amt").value).replace(/[₹,\s]/g, ""), payee = $("#py-payee").value.trim(), who = [...document.querySelectorAll("#py-who input:checked")].map((i) => i.value), need = +$("#py-need").value;
      if (!(amt > 0)) return err("#py-err", "Enter the amount");
      if (!payee) return err("#py-err", "Who is the payment to?");
      if (!who.length) return err("#py-err", "Choose at least one approver");
      if (need > who.length) return err("#py-err", "You need at least as many approvers as approvals");
      if (FAM && FAM.rule && amt >= FAM.rule.over && need < FAM.rule.need) return err("#py-err", `The family rule needs ${FAM.rule.need} approvals for this amount. Choose more approvers${isGroup(current) ? "" : " (ask in a family group)"}`);
      const clean = (v, n) => v.replace(/[<>]/g, "").slice(0, n); // exactly as every receiving phone stores it, so the pictures match
      sendKind(current, "pay", { amt: Math.round(amt * 100) / 100, cur: "INR", payee: clean(payee, 80), acct: clean($("#py-acct").value.trim(), 60), why: clean($("#py-why").value.trim(), 300), approvers: who, need, by: S.me.id, dec: {} });
    }, "primary"], ["Cancel", () => {}]]);
}
async function payAction(mid, act) {
  const m = msgs(current).find((x) => x.mid === mid); if (!m || m.kind !== "pay") return;
  if (act === "rec") return payRecord(m);
  if (act === "cancel") { m.cancelled = Date.now(); persist(); renderMessages(true); return sendCtl(current, { k: "payok", mid: rid(), ref: mid, cancel: true }); }
  const pics = await payPics(m), by = m.me ? S.me.id : m.from;
  if (act === "no") return modal("Reject this payment?", `<p>${esc(payAmt(m))} to <b>${esc(m.payee)}</b></p><input id="pr-note" maxlength="200" placeholder="Reason (optional)" />`,
    [["Reject", async () => { const h = await payHash(m); m.dec = m.dec || {}; m.dec[S.me.id] = { ok: false, t: Date.now(), match: true, note: $("#pr-note").value }; persist(); renderMessages(true); sendCtl(current, { k: "payok", mid: rid(), ref: mid, ok: false, h, note: $("#pr-note").value }); }, "danger"], ["Cancel", () => {}]]);
  modal("Approve this payment?", `<p class="payamt">${esc(payAmt(m))}</p><p>To <b>${esc(m.payee)}</b>${m.acct ? " · " + esc(m.acct) : ""}${m.why ? "<br>For: " + esc(m.why) : ""}</p>
    <p class="small">Check pictures: <b class="paypics-b">${pics}</b><br><span class="muted">Ask ${esc(memberName(by))} to read their pictures to you. They must match exactly.</span></p>
    <label class="opt"><input type="checkbox" id="pa-call" /> I confirmed this payment with ${esc(memberName(by))} by phone or in person, and the pictures match</label>
    <input id="pa-amt" class="mt" inputmode="decimal" placeholder="Type the amount again to approve" /><p id="pa-err" class="err"></p>`,
    [["Approve", async () => {
      if (!$("#pa-call").checked) return err("#pa-err", "Confirm with them by phone or in person first. Fake requests are common");
      if (+String($("#pa-amt").value).replace(/[₹,\s]/g, "") !== +m.amt) return err("#pa-err", "The amount doesn't match");
      const h = await payHash(m); m.dec = m.dec || {}; m.dec[S.me.id] = { ok: true, t: Date.now(), match: true };
      persist(); renderMessages(true); sendCtl(current, { k: "payok", mid: rid(), ref: mid, ok: true, h }); toast("Approved");
    }, "primary"], ["Cancel", () => {}]]);
}
async function payRecord(m) {
  const by = m.me ? S.me.id : m.from, d = m.dec || {}, st = payState(m), fmt = (t) => new Date(t).toLocaleString("en-IN");
  const txt = [`Raazdar payment approval record`, `Amount: ${payAmt(m)}`, `Pay to: ${m.payee}`, m.acct ? `Account: ${m.acct}` : "", m.why ? `For: ${m.why}` : "", `Asked by: ${by === S.me.id ? "me" : memberName(by)} (${by}) on ${fmt(m.ts)}`, `Approvals needed: ${m.need}`,
    ...m.approvers.map((x) => `${memberName(x)} (${x}): ${d[x] ? (d[x].ok ? "approved" : "rejected") + " on " + fmt(d[x].t) + (d[x].match ? "" : " (DETAILS DIFFERED)") + (d[x].note ? " · " + d[x].note : "") : "no answer yet"}`),
    `Status: ${st.t}`, `Check pictures: ${await payPics(m)}`, `Fingerprint: ${await payHash(m)}`].filter(Boolean).join("\n");
  modal("Approval record", `<textarea class="keybox" rows="10" readonly>${esc(txt)}</textarea><p class="muted small">Keep this with the payment voucher for your accounts.</p>`, [["Copy", () => { copy(txt, "Copied"); return true; }, "primary"], ["Close", () => {}]]);
}

function shareContactDialog() {
  const list = Object.values(S.contacts).filter((c) => c.id !== current);
  menu("Share a contact", `<p class="muted small">Sends their Raazdar ID and the nickname you gave them. Nothing else.</p>`,
    [["👤  My own ID", () => sendKind(current, "contact", { cid: S.me.id, cname: S.me.name || "" })],
     ...list.slice(0, 50).map((c) => [displayName(c), () => sendKind(current, "contact", { cid: c.id, cname: displayName(c) })])]);
}
const memberLabel = (id) => (id === S.me.id ? S.me.name : memberName(id)) || id.slice(0, 4);
function mentionsIn(g, text) { // which members were @mentioned by name
  return (g.members || []).filter((id) => id !== S.me.id && new RegExp("(^|\\s)@" + memberLabel(id).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?=\\s|$|[,.!?])", "i").test(text));
}
function mentionHtml(h) { return h.replace(/(^|\s)(@[^\s@,.!?]{1,30}(?: [^\s@,.!?]{1,20})?)/g, (x, a, b) => a + '<b class="mention">' + b + "</b>"); }
function mentionBar() { // suggest group members while typing "@…"
  const c = conv(current), inp = $("#msg-input"); let bar = $("#mention-bar");
  const mm = c && c.gid && inp.value.slice(0, inp.selectionStart).match(/(^|\s)@([^\s@]{0,20})$/);
  if (!mm) { if (bar) bar.remove(); return; }
  const q = mm[2].toLowerCase(), opts = c.members.filter((id) => id !== S.me.id && memberLabel(id).toLowerCase().includes(q)).slice(0, 6);
  if (!opts.length) { if (bar) bar.remove(); return; }
  if (!bar) { bar = document.createElement("div"); bar.id = "mention-bar"; bar.className = "mention-bar"; $("#composer").before(bar); }
  bar.innerHTML = opts.map((id) => `<button type="button" data-men="${esc(id)}">${identicon(id)}<span>${esc(memberLabel(id))}</span></button>`).join("");
  bar.querySelectorAll("[data-men]").forEach((b) => (b.onclick = () => {
    const pos = inp.selectionStart, before = inp.value.slice(0, pos).replace(/@([^\s@]{0,20})$/, "@" + memberLabel(b.dataset.men) + " ");
    inp.value = before + inp.value.slice(pos); inp.focus(); inp.selectionStart = inp.selectionEnd = before.length; bar.remove(); syncComposer();
  }));
}

// ---------------- attach: photo, camera, file ----------------
function attachSheet() {
  modal("", `<div class="attach-grid">
      <button data-a="photo"><span class="ai">${IC.photo}</span>Photo</button>
      <button data-a="camera"><span class="ai">${IC.camera}</span>Camera</button>
      <button data-a="video"><span class="ai">${IC.play}</span>Video</button>
      <button data-a="file"><span class="ai">${IC.doc}</span>Document</button>
      <button data-a="sched"><span class="ai">${IC.timer}</span>Schedule</button>
      <button data-a="poll"><span class="ai">📊</span>Poll</button>
      <button data-a="pay"><span class="ai">💸</span>Payment approval</button>
      <button data-a="contact"><span class="ai">👤</span>Contact</button>
    </div><p class="muted small center mt">Photos are cleaned of location and camera data. Files and videos up to ${fmtSize(BIG_MAX)}.</p>`, [["Cancel", () => {}]]);
  document.querySelectorAll(".attach-grid button").forEach((b) => b.onclick = () => {
    closeModal(); if (b.dataset.a === "sched") return scheduleDialog(); if (b.dataset.a === "poll") return pollDialog(); if (b.dataset.a === "pay") return payDialog(); if (b.dataset.a === "contact") return shareContactDialog(); const f = $("#file");
    const d = $("#file-doc");
    if (b.dataset.a === "file" || b.dataset.a === "video") { if (b.dataset.a === "video") d.setAttribute("accept", "video/*"); else d.removeAttribute("accept"); return d.click(); }
    if (b.dataset.a === "camera") f.setAttribute("capture", "environment"); else f.removeAttribute("capture");
    f.click();
  });
}
// Removes a JPEG's metadata blocks (EXIF and XMP with GPS, camera and times in APP1, IPTC in APP13, comments) without
// re-encoding the picture. Colour profiles (APP2) and Adobe colour data (APP14) stay, so the picture looks the same.
function jpegNoMeta(b) {
  if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8) return b;
  const out = [b.subarray(0, 2)]; let i = 2, done = false;
  while (i + 4 <= b.length && b[i] === 0xff) {
    const m = b[i + 1], len = (b[i + 2] << 8) | b[i + 3];
    if (m === 0xda) { out.push(b.subarray(i)); done = true; break; } // start of the image data: the rest is pixels
    if (len < 2 || i + 2 + len > b.length) return b;   // not a JPEG we understand: send it untouched
    if (!(m === 0xe1 || m === 0xed || m === 0xfe)) out.push(b.subarray(i, i + 2 + len));
    i += 2 + len;
  }
  if (!done) return b;
  const n = out.reduce((a, x) => a + x.length, 0), r = new Uint8Array(n); let o = 0; for (const x of out) { r.set(x, o); o += x.length; } return r;
}
function fileDialog(file) {
  const id = current; if (!conv(id)) return;
  const big = file.size > Math.min(INLINE_MAX, MAX_FILE());
  if (file.size > lim().file) return hasPlus() ? toast(`Too large. The limit is ${fmtSize(lim().file)}`) : upsell(`Free accounts can send files up to ${fmtSize(PLAN_LIM.free.file)}. With Plus you can send up to ${fmtSize(PLAN_LIM.plus.file)}.`);
  const name = String(file.name || "file").replace(/[\\/\u0000-\u001f]/g, "_").slice(0, 80);
  modal("Send file", `<div class="filecard wide"><span class="fi">${esc((name.split(".").pop() || "FILE").slice(0, 4).toUpperCase())}</span><span><span class="fn">${esc(name)}</span><span class="fs">${fmtSize(file.size)}</span></span></div><p class="muted small mt">Encrypted end to end. Only the people in this chat can open it.</p>`,
    [["Send", async () => {
      const raw = new Uint8Array(await file.arrayBuffer()), mime = String(file.type || "").slice(0, 80);
      const bytes = /\.jpe?g$/i.test(name) || mime === "image/jpeg" ? jpegNoMeta(raw) : raw; // a JPEG sent as a file loses its location and camera data too (RZ-48DCF3)
      if (!big) return sendKind(id, "file", { data: b64(bytes), name, mime, size: bytes.length });
      toast("Encrypting and uploading…");
      try { const blob = await uploadBig(bytes); await sendKind(id, "file", { blob, name, mime, size: file.size, got: true }); }
      catch (e) { toast(e.message || "Upload failed"); }
    }, "primary"], ["Cancel", () => {}]]);
}
const hex = (u8) => Array.from(u8, (x) => x.toString(16).padStart(2, "0")).join("");
// Uploads need a one-time token from our signed-in inbox socket (audit 2026-11 M2).
let upWait = null;
function uploadToken(kind) {
  return new Promise((res, rej) => {
    if (!inbox || !ready) return rej(new Error("You're offline. Try again when connected"));
    upWait = res; inbox.send(JSON.stringify({ t: "uptoken", kind }));
    setTimeout(() => { if (upWait === res) { upWait = null; rej(new Error("Couldn't reach the server")); } }, 8000);
  });
}
async function uploadBig(bytes) {
  const k = rand(32), iv = rand(12), ck = await subtle.importKey("raw", k, { name: "AES-GCM" }, false, ["encrypt"]);
  const ct = await aesEnc(ck, iv, bytes, enc.encode("gc-media"));
  const h = hex(new Uint8Array(await subtle.digest("SHA-256", ct)));
  const r = await fetch(BASE() + "/api/blob", { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Upload-Token": await uploadToken("blob") }, body: ct });
  const j = await r.json().catch(() => ({}));
  if (r.status === 503) throw new Error("The server is busy, please try again later");
  if (r.status === 429) throw new Error(hasPlus() ? "You've reached today's limit for large files" : "You've reached today's free limit for large files (200 MB). Plus allows 1 GB a day");
  if (r.status === 413) throw new Error("This file is bigger than your plan allows");
  if (!r.ok || !j.id) throw new Error("Upload failed");
  await mediaPut(j.id, ct);
  return { id: j.id, k: b64(k), iv: b64(iv), h };
}
async function bigBytes(m) { // decrypted bytes of a large file (downloads once, verifies, keeps ciphertext)
  let ct = await mediaGet(m.blob.id);
  if (!ct) {
    const r = await fetch(BASE() + "/api/blob/" + m.blob.id);
    if (!r.ok) throw new Error("This file has expired on the server (files are kept for 7 days)");
    ct = new Uint8Array(await r.arrayBuffer());
    if (hex(new Uint8Array(await subtle.digest("SHA-256", ct))) !== m.blob.h) throw new Error("File failed its integrity check");
    await mediaPut(m.blob.id, ct);
  }
  const ck = await subtle.importKey("raw", unb64(m.blob.k), { name: "AES-GCM" }, false, ["decrypt"]);
  const pt = await aesDec(ck, unb64(m.blob.iv), ct, enc.encode("gc-media"));
  if (!m.got) { m.got = true; persist(); }
  return pt;
}
const videoUrls = new Map();
async function hydrateVideos() {
  for (const el of document.querySelectorAll("video[data-vid]")) {
    const mid = el.dataset.vid; if (el.src) continue;
    const m = msgs(current).find((x) => x.mid === mid); if (!m) continue;
    try { if (!videoUrls.has(mid)) videoUrls.set(mid, URL.createObjectURL(new Blob([await bigBytes(m)], { type: /^video\/(mp4|webm|quicktime)$/.test(m.mime) ? m.mime : "video/mp4" }))); el.src = videoUrls.get(mid); } catch {}
  }
}
const SAFE_TYPES = { pdf: "application/pdf", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", txt: "text/plain" };
async function saveFile(mid) {
  if (staffBlock("Saving files")) return;
  const m = msgs(current).find((x) => x.mid === mid), c = conv(current); if (!m || (!m.data && !m.blob)) return;
  if (orgRule(c, "noSave") && !m.me) return toast("Your organisation doesn't allow saving files from work chats");
  if (!m.me && c && c.request) return toast("Accept this chat first. Files from people you haven't added stay locked");
  if (m.verdict && m.verdict.block) return shieldDialog(m, true);
  if (m.blob) {
    const wasGot = m.got;
    try { toast(wasGot ? "Decrypting…" : "Downloading, decrypting and checking…"); const bytes = await bigBytes(m); if (!m.verdict || !wasGot) { m.verdict = m.me ? { level: "ok" } : fileVerdict(bytes, m.name); persist(); } m.data = b64(bytes); } catch (e) { return toast(e.message); }
    if (!wasGot) { delete m.data; renderMessages(true); if (m.verdict.level !== "ok") shieldDialog(m, m.verdict.block); return; }
    if (m.verdict.level === "danger") { delete m.data; return shieldDialog(m, m.verdict.block); }
    try { return saveFileData(m); } finally { delete m.data; }
  }
  if (m.verdict && m.verdict.level === "danger") return shieldDialog(m, false);
  return saveFileData(m);
}
function shieldDialog(m, blocked) {
  const v = m.verdict || {};
  if (blocked) return modal("🛡️ File blocked", `<p>${esc(v.why)}</p><p class="small muted">Raazdar won't open or save this file. If you know the sender, ask them what it is. You can block and report them from the ⋮ menu.</p>`, [["OK", () => {}, "primary"]]);
  modal("⛔ Dangerous file", `<p>${esc(v.why)}</p><p class="small muted">Only save it if you asked this person for exactly this file and you trust them.</p>`, [
    ["Don't save", () => {}, "primary"],
    ["Save anyway", async () => { try { if (m.blob) { m.data = b64(await bigBytes(m)); try { saveFileData(m); } finally { delete m.data; } } else saveFileData(m); } catch (e) { toast(e.message); } }, "danger"],
  ]);
}
function saveFileData(m) {
  const ext = String(m.name || "").split(".").pop().toLowerCase();
  if (NATIVE && NATIVE.saveFile) { try { NATIVE.saveFile(m.name || "file", SAFE_TYPES[ext] || "application/octet-stream", m.data); return; } catch {} }
  // never hand the browser something it could run as a web page (html, svg…): unknown types download as raw bytes
  const url = URL.createObjectURL(new Blob([unb64(m.data)], { type: SAFE_TYPES[ext] || "application/octet-stream" }));
  const a = document.createElement("a"); a.href = url; a.download = m.name || "file"; a.rel = "noopener"; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// ---------------- voice messages ----------------
const CAN_RECORD = !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder && window.isSecureContext);
let rec = null, recChunks = [], recStart = 0, recTimer = null, recStream = null, recSend = false;
async function startRecording() {
  if (rec) return;
  try { recStream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } }); }
  catch { return toast("Microphone access was blocked"); }
  const type = ["audio/mp4", "audio/webm;codecs=opus", "audio/ogg;codecs=opus", "audio/webm"].find((t) => MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(t)) || "";
  rec = new MediaRecorder(recStream, type ? { mimeType: type, audioBitsPerSecond: 32000 } : undefined);
  recChunks = []; recSend = false; recStart = Date.now();
  rec.ondataavailable = (e) => { if (e.data && e.data.size) recChunks.push(e.data); };
  rec.onstop = async () => {
    const dur = (Date.now() - recStart) / 1000, mime = rec.mimeType || type || "audio/mp4", id = current, send = recSend;
    recStream.getTracks().forEach((t) => t.stop()); rec = null; clearInterval(recTimer);
    $("#rec-bar").classList.add("hidden"); $("#composer").classList.remove("hidden");
    if (!send || dur < 0.6) return;
    const buf = new Uint8Array(await new Blob(recChunks, { type: mime }).arrayBuffer());
    if (buf.length * 1.34 > 1.55e6) return toast("Voice message too long");
    await sendKind(id, "voice", { data: b64(buf), mime: mime.split(";")[0], dur: Math.round(dur) });
  };
  rec.start(250);
  $("#composer").classList.add("hidden"); $("#rec-bar").classList.remove("hidden"); $("#rec-time").textContent = "0:00";
  recTimer = setInterval(() => { const s = (Date.now() - recStart) / 1000; $("#rec-time").textContent = fmtDur(s); if (s >= MAX_VOICE_S) stopRecording(true); }, 250);
}
function stopRecording(send) { if (!rec) return; recSend = send; try { rec.stop(); } catch {} }
let playing = null;
const audioUrls = new Map();
function toggleVoice(mid) {
  const p = $("#player");
  if (playing === mid) { stopVoice(); return; }
  stopVoice();
  const m = msgs(current).find((x) => x.mid === mid); if (!m || !m.data) return;
  if (!audioUrls.has(mid)) audioUrls.set(mid, URL.createObjectURL(new Blob([unb64(m.data)], { type: m.mime || "audio/mp4" })));
  p.src = audioUrls.get(mid); playing = mid; p.playbackRate = voiceRate;
  p.play().catch(() => { toast("This device can't play that recording"); stopVoice(); });
  p.ontimeupdate = () => {
    const el = document.querySelector(`[data-voice="${CSS.escape(mid)}"]`); if (!el || !p.duration) return;
    const bars = el.querySelectorAll(".wave i"), n = Math.round((p.currentTime / (isFinite(p.duration) ? p.duration : m.dur || 1)) * bars.length);
    bars.forEach((b, i) => b.classList.toggle("p", i < n)); el.querySelector(".vd").textContent = fmtDur(p.currentTime);
  };
  p.onended = () => stopVoice();
  renderMessages(true);
}
function stopVoice() { const p = $("#player"); if (!playing) return; p.pause(); p.removeAttribute("src"); playing = null; if (current) renderMessages(true); }

// ---------------- dialogs ----------------
async function addContact(raw) {
  const m = String(raw || "").toUpperCase().match(ID_FIND);
  if (!m) throw new Error("That doesn't look like a Raazdar ID");
  const id = m[0].replace(/-/g, "").match(/.{4}/g).join("-");
  if (id === S.me.id) throw new Error("That's your own ID");
  if (S.staffMode && !S.contacts[id] && !(S.hidden || {})[id]) throw new Error("Staff accounts can only message people who have messaged them first");
  if (!S.contacts[id]) { const keys = await fetchVerifiedKeys(id); if (!S.contacts[id]) { S.contacts[id] = { id, ...keys, name: "", request: false, timer: 0, unread: 0, added: Date.now() }; persist(); } } // fetch first: S may be replaced while we wait
  renderList(); openChat(id);
}
function newChatDialog() {
  modal("New chat", `<p class="muted">Enter their Raazdar ID or paste their invite link.</p><input id="add-id" placeholder="XXXX-XXXX-XXXX-XXXX" autocapitalize="characters" /><p id="add-err" class="err"></p>`,
    [["Start chat", async () => { try { await addContact($("#add-id").value); } catch (e) { return err("#add-err", e.message); } }, "primary"], ["Cancel", () => {}]]);
  setTimeout(() => $("#add-id") && $("#add-id").focus(), 50);
}
const inviteLink = () => BASE() + "/app?add=" + S.me.id;
function myIdDialog() {
  modal("Your anonymous ID", `<div class="idbox">${S.me.id}</div><p class="muted small">Share this ID or your invite link. It isn't linked to your phone, email or name.</p>${STORAGE_MODE !== "indexeddb" ? `<p class="small warn">⚠️ This browser may erase Raazdar when it closes. Save a backup now: You → 💾 Encrypted backup.</p>` : ""}<p class="small">Nickname: <b>${esc(S.me.name || "(none)")}</b></p>`,
    [["Copy ID", () => { copy(S.me.id); return true; }, "primary"], ["Copy invite link", () => { copy(inviteLink(), "Invite link copied"); return true; }], ["Close", () => {}]]);
}
function renameSelf() {
  modal("Nickname", `<p class="muted small">Only people you message see it — it travels inside encrypted messages.</p><input id="nick" maxlength="30" />`,
    [["Save", () => { S.me.name = $("#nick").value.trim(); persist(); toast("Saved"); }, "primary"], ["Cancel", () => {}]]);
  $("#nick").value = S.me.name || "";
}
function markBackup() { S.settings.backupAt = Date.now(); persist(); if (tab !== "chats") setTab(tab); }
async function backupDialog() {
  await flush();
  const key = "GHOST3:" + btoa(toB64Blob(await IDB.get(slot)));
  modal("Encrypted backup", `
    <p>Your ID, keys, contacts and messages, <b>locked with your passcode</b>. To restore it you need this backup and your passcode.</p>
    <p class="muted small">${IS_ONION ? "Tor Browser erases site data when it closes. Keep this backup somewhere safe to restore your account next time." : IS_IOS && !NATIVE && !STANDALONE ? "Safari can erase website data if you don't open Raazdar for a while. Keep this backup somewhere safe, or add Raazdar to your Home Screen." : "Keep it somewhere safe, away from this device (for example a password manager)."}</p>
    <p class="small warn">Tap “Copy backup”, then paste it into Notes. If copying doesn't work: tap the box below, Select All, Copy.</p>
    <textarea class="keybox" id="bk" rows="6" readonly></textarea>`,
    [["Copy backup", () => { copy(key, "Backup copied — paste it into Notes"); markBackup(); return true; }, "primary"],
     ...(BUILTIN_CRYPTO ? [] : [["Download as file", () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([key], { type: "text/plain" })); a.download = "backup.txt"; a.click(); markBackup(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); return true; }]]),
     ["Done", () => {}]]);
  const bk = $("#bk"); bk.value = key; bk.onfocus = bk.onclick = () => { bk.select(); bk.setSelectionRange(0, key.length); };
}
function restoreDialog() {
  modal("Restore from backup", `<p class="muted small">Paste your backup (starts with GHOST3:) or a transfer link, or open the backup file. Then enter your passcode.</p>
    <p class="small warn">Only use a transfer link you made yourself on your own phone. Never one that someone sent you.</p>
    <textarea id="rk" rows="4"></textarea><input id="rf" type="file" accept=".txt,text/plain" class="mt" /><input id="rp" class="mt" type="password" placeholder="Passcode" /><p id="re" class="err"></p>`,
    [["Restore", async () => {
      try {
        let raw = $("#rk").value.trim();
        if (!raw && $("#rf").files[0]) raw = (await $("#rf").files[0].text()).trim();
        if (raw.includes("#move=") || raw.includes("#link=")) { err("#re", "Fetching your account…"); raw = (await fetchMove(raw)) || raw; $("#rk").value = raw; }
        if (!raw.startsWith("GHOST3:")) throw new Error("Not a Raazdar backup");
        if (NATIVE && !NATIVE.server()) { const sv = $("#ob-server").value.trim().replace(/\/+$/, ""); if (!/^(https:\/\/[a-z0-9.-]+(:\d+)?|http:\/\/[a-z2-7]{56}\.onion(:\d+)?|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?)$/i.test(sv)) throw new Error("Enter the server address on the first screen"); NATIVE.setServer(sv); }
        err("#re", BUILTIN_CRYPTO ? "Unlocking… a backup made on a computer can take a few minutes on iPhone — keep this screen open" : "Unlocking…");
        const blob = fromB64Blob(atob(raw.slice(7)));
        const v = await openVault(blob, $("#rp").value).catch(() => { throw new Error("Wrong passcode or damaged backup"); });
        slot = (crypto.getRandomValues(new Uint8Array(1))[0] & 1) ? "a" : "b";
        v.state.settings = { ...(v.state.settings || {}), other: "dummy" };
        const local = await localKdf();
        if (kdfId(local) !== kdfId(v.kdf)) { // re-lock it with this device's settings (Argon2id)
          vaultKdf = local; v.kdf = local; v.salt = rand(16); v.key = await deriveVaultKey($("#rp").value, v.salt, local.iter, local.h, local.a2);
          vaultKey = v.key; vaultSalt = v.salt; S = v.state; await IDB.set(slot, await sealVault(S, v.key, v.salt, local)); S = null;
        } else { vaultKdf = v.kdf; await IDB.set(slot, blob); }
        await IDB.set(otherSlot(), await dummyLike(blob.ct.length));
        LS.set("fails", "0"); LS.set("seen", String(Date.now()));
        await enter(v);
        persist();
      } catch (e) { return err("#re", e.message); }
    }, "primary"], ["Cancel", () => {}]]);
}
function passDialog() {
  modal("Change passcode", `<input id="np1" type="password" placeholder="New passcode (min 10)" /><input id="np2" class="mt" type="password" placeholder="Confirm" /><p id="npe" class="err"></p>`,
    [["Change", async () => {
      const p = $("#np1").value; if (weakPass(p)) return err("#npe", weakPass(p));
      if (p !== $("#np2").value) return err("#npe", "Passcodes don't match");
      err("#npe", "Checking…");
      if (await openVault(await IDB.get(otherSlot()), p).then(() => true, () => false)) return err("#npe", "Choose a different passcode");
      vaultSalt = rand(16); vaultKey = await deriveVaultKey(p, vaultSalt, vaultKdf.iter, vaultKdf.h, vaultKdf.a2); await flush(); await saveResume(true); toast("Passcode changed");
      if (bioIsOn()) { bioOff(); setTimeout(() => toast("Fingerprint unlock was turned off. Turn it on again in You → Unlock & auto-lock"), 2500); }
      if (S.guest) { delete S.guest; LS.del("gpass"); LS.set("autoerase", "0"); persist(); renderYou(); toast("You now have a full, passcode-protected account"); }
    }, "primary"], ["Cancel", () => {}]]);
}
function wipeDialog() {
  modal("Erase everything?", `<p>Destroys your ID, keys, contacts and messages on this device, deletes your ID from the server${S.settings.burnRemote !== false ? ", and asks your contacts' Raazdar apps to erase your chats (they do it when next online)" : ""}.</p><p class="muted small">Tip: next time, just <b>hold the 🔒 button for 2 seconds</b> — no questions asked.</p>`,
    [["Erase now", () => panicWipe(), "danger"], ["Cancel", () => {}]]);
}
function securityDialog() {
  const cur = S.spks[S.spks.length - 1];
  modal("Security", `
    <div class="kv"><b>Key exchange</b><span>ECDH P-384 + ${K1024() ? "ML-KEM-1024 (hybrid; ML-KEM-768 with older apps)" : "ML-KEM-768 (hybrid)"}</span><b>Post-quantum</b><span>✓ NIST FIPS 203</span><b>Per-message keys</b><span>✓ Double Ratchet (self-healing)</span><b>Encryption</b><span>AES-256-GCM</span><b>Key derivation</b><span>HKDF-SHA-384</span><b>Calls</b><span id="sec-calls">Post-quantum shield (AES-256-GCM, key via ML-KEM)</span><b>Signatures</b><span>${D87() && S.me.dsa ? "ECDSA P-384 + ML-DSA-87" : "ECDSA P-384"}</span><b>Server link</b><span>${inbox && inbox.tun ? "TLS + ML-KEM-1024 channel ✓" : "TLS"}</span><b>Device vault</b><span>${vaultKdf.a2 ? `Argon2id ${Math.round(vaultKdf.a2.m / 1024)} MiB → AES-256-GCM` : "PBKDF2-SHA-384 ×600k (moves to Argon2id at next unlock)"}</span><b>Crypto engine</b><span>${BUILTIN_CRYPTO ? "Raazdar built-in (audited @noble)" : "Browser built-in"}</span><b>Prekey age</b><span>${Math.round((Date.now() - cur.created) / 3600e3)} h (rotates daily)</span><b>App code</b><span>${NATIVE ? "Bundled in the app ✓" : "Loaded from server"}</span><b>Screenshots</b><span>${NATIVE ? "Blocked ✓" : "Not blockable in a browser"}</span><b>Cover traffic</b><span>${S.settings.cover !== false ? "On ✓" : "Off"}</span><b>Connection</b><span>${location.hostname.endsWith(".onion") ? "Tor onion service ✓" : TOR_ON() ? "Through Tor (Hide my IP) ✓" : "⚠ Not via Tor"}</span></div>
    <p class="small"><b>Sealed sender:</b> the server can't see who sent a message. <b>Padding:</b> it can't tell how long a message is. <b>Cover traffic:</b> it can't tell when you're really chatting.</p>
    <p class="muted small">No app can protect you if your phone itself is hacked, if someone sees your screen, or if the person you're messaging shares your messages.</p>`,
    [["Close", () => {}]]);
  shieldMode().then((m) => { const e = $("#sec-calls"); if (e && !m) e.textContent = "Standard DTLS-SRTP (this device can't add the post-quantum layer)"; });
}

// ---------------- offline Bluetooth mesh (Android app) ----------------
function meshDialog() {
  let st = {}; try { st = JSON.parse(NATIVE.meshStatus()); } catch {}
  modal("Offline Bluetooth mesh", `
    <p class="small">When there's no internet, Raazdar passes your <b>already-encrypted</b> messages phone-to-phone over Bluetooth. Phones in between can carry messages for others but can't read them or see who sent them.</p>
    <div class="kv"><b>Bluetooth</b><span>${st.bt ? "On ✓" : "Off"}</span><b>Nearby Raazdar phones met</b><span>${st.peers || 0}</span><b>Messages being carried</b><span>${st.pool || 0}</span></div>
    <p class="muted small">Works automatically with phones you've paired in Bluetooth settings. To reach unpaired phones, tap "Make me visible" (lasts 5 minutes).</p>`,
    [["Make me visible", () => { NATIVE.meshVisible(); return true; }, "primary"], ["Close", () => {}]]);
}

// ---------------- Hide my IP: Tor built into the Android app ----------------
function torInfo() { try { return NATIVE && NATIVE.torGet ? JSON.parse(NATIVE.torGet()) : null; } catch { return null; } }
function TOR_OK() { const t = torInfo(); return !!(t && t.available); }
function TOR_ON() { const t = torInfo(); return !!(t && t.on); }
function IP_HIDDEN() { return IS_ONION || TOR_ON(); }
const CALL_OFF_MSG = () => IP_HIDDEN() ? "Calls are off while your IP is hidden: a call would reveal it. Turn off \"Hide my IP\" to call" : "Calls aren't supported in this browser";
const TOR_TXT = { OFF: "Off", STARTING: "Connecting to Tor…", ON: "On ✓ your IP is hidden", ERROR: "Couldn't start on this phone" };
// ---------------- Hide my IP on iPhone ----------------
// iPhone doesn't let a website run Tor, and the iPhone app isn't out yet. What works today: Onion Browser (free,
// the Tor Project's recommended iPhone browser) opening Raazdar's own Tor address. This links it as a second
// device in one tap: messages there go through Tor and the server never sees your IP; calls stay in Safari.
const IOS_TOR_OK = () => IS_IOS && !NATIVE && !IS_ONION;
const OB_STORE = "https://apps.apple.com/app/onion-browser/id519296448";
let onionAddr = null;
const getOnion = async () => { if (onionAddr) return onionAddr; try { const c = await (await fetch(BASE() + "/site/config.json", { cache: "no-store" })).json(); if (/^[a-z2-7]{56}\.onion$/.test(c.ONION || "")) onionAddr = c.ONION; } catch {} return onionAddr; };
function iosTorDialog() {
  modal("Hide my IP on iPhone", `
    <p class="small">iPhone doesn't allow websites to use Tor, so Raazdar uses <b>Onion Browser</b>, the free iPhone browser recommended by the Tor Project. It opens Raazdar's own Tor address, so our server (and anyone watching your Wi-Fi or mobile network) never sees your IP address or location.</p>
    <ol class="small plist"><li>Install <b>Onion Browser</b> from the App Store and open it once, so it connects to Tor.</li><li>Come back here and tap <b>Link Onion Browser</b>. It opens there by itself.</li><li>Enter your passcode in Onion Browser. Your chats are copied once, then both stay in step.</li></ol>
    <p class="muted small">Use Onion Browser for messages you want hidden. Calls can't go through Tor, so keep making calls here in Safari (they still go through our relay, so the other person never sees your IP). You can remove it any time in You → Linked devices.</p>
    <p id="iot-err" class="err"></p>`,
    [["Link Onion Browser", async () => {
      const on = await getOnion(); if (!on) return err("#iot-err", "Couldn't reach the server. Try again");
      return linkDevice({ onion: on });
    }, "primary"], ["Get Onion Browser", () => { openExternal(OB_STORE); return true; }], ["Close", () => {}]]);
}
function torDialog() {
  const t = torInfo() || {};
  const st = t.on ? (t.status === "OFF" ? "STARTING" : t.status) : (t.status === "ERROR" ? "ERROR" : "OFF");
  modal("Hide my IP (Tor)", `
    <p class="small">Sends all of Raazdar's traffic through the Tor network, built into the app. Our server (and anyone watching the Wi-Fi) then can't see your IP address or location. Your messages were already end-to-end encrypted; this hides <b>where</b> you are.</p>
    <div class="kv"><b>Status</b><span id="tor-st">${TOR_TXT[st] || st}</span></div>
    <p class="muted small">• Slower: messages take a second or two longer, and the first connection can take up to a minute.<br>• Calls can't go through Tor. When you call, one tap turns this off for that call only, and it turns back on when the call ends. Calls you receive while it's on show as missed.<br>• Safe by design: until Tor is connected, the app sends nothing at all.</p>`,
    t.on ? [["Turn off", () => { NATIVE.torSet(false); toast("Hide my IP: off"); }, "danger"], ["Close", () => {}]]
         : [["Turn on", () => { if (call || gcall) { toast("End the call first"); return true; } NATIVE.torSet(true); toast("Connecting to Tor…"); }, "primary"], ["Close", () => {}]]);
}
// Calls can't travel through Tor. Offer to switch "Hide my IP" off for just this call, and back on after.
let torResume = false, torResumeT = null, torSeen = "";
function torCallOffer(video) {
  const id = current;
  modal("Call without Tor?", `<p class="small">Calls can't go through Tor, so <b>Hide my IP</b> has to be off during the call.</p>
    <p class="small">The call still goes through Raazdar's private relay, so <b>the other person never sees your IP address</b>. Only our server sees it for the length of the call, and it isn't logged.</p>
    <p class="muted small">Hide my IP turns back on by itself when the call ends.</p>`,
    [[video ? "Turn off for this video call" : "Turn off for this call", async () => {
      torSeen = ""; try { NATIVE.torSet(false); } catch { return; }
      torResume = true; toast("Connecting the call…");
      for (let i = 0; i < 40 && torSeen !== "OFF"; i++) await sleep(250); // Tor's route is cleared…
      await sleep(400);
      for (let i = 0; i < 60 && !(ready && dropReady); i++) await sleep(250); // …and the sockets have reconnected directly
      if (!TOR_ON() && ready && dropReady) { if (current !== id) openChat(id); await startCall(video); }
      else toast("Couldn't connect. Try again");
      clearInterval(torResumeT);
      torResumeT = setInterval(() => { // call over (or never started): hide my IP again
        if (!torResume || call || gcall) return;
        torResume = false; clearInterval(torResumeT);
        try { NATIVE.torSet(true); toast("Hide my IP is back on"); } catch {}
      }, 1500);
    }, "primary"], ["Cancel", () => {}]]);
}
// The Android app calls this whenever Tor's state changes. Reconnect so every socket goes the new way.
window.onTorStatus = (st) => {
  torSeen = st;
  const el = $("#tor-st"); if (el) el.textContent = TOR_TXT[st] || st;
  if (st === "ON" || st === "OFF") { try { inbox && inbox.close(); } catch {} try { drop && drop.close(); } catch {} }
  if (st === "ON") toast("Hide my IP: connected through Tor ✓");
  if (st === "ERROR") toast("Tor couldn't start on this phone");
  if (S && $("#sec-body")) try { renderSecurity(); } catch {}
};

// ---------------- groups UI ----------------
function parseIds(text) {
  return [...new Set((String(text).toUpperCase().match(new RegExp(ID_FIND.source, "g")) || []).map((x) => x.replace(/-/g, "").match(/.{4}/g).join("-")))].filter((x) => x !== S.me.id);
}
function newGroupDialog() {
  if (staffBlock("Creating groups")) return;
  const cs = Object.values(S.contacts);
  modal("New group", `<label class="field"><span>Group name</span><input id="gn" maxlength="40" placeholder="e.g. Team" /></label>
    ${cs.length ? `<p class="small">Members from your chats:</p>` + cs.map((c) => `<label class="opt"><input type="checkbox" class="gm" value="${c.id}" /> ${esc(displayName(c))} <span class="muted small mono">${c.id}</span></label>`).join("") : ""}
    <p class="small mt">Or add IDs (one per line):</p><textarea id="gids" rows="2" placeholder="XXXX-XXXX-XXXX-XXXX"></textarea>
    <label class="opt"><input type="checkbox" id="gann" /> 📢 Announcement channel: only I can post  ✦</label><p id="ge" class="err"></p>`,
    [["Create group", async () => {
      const name = $("#gn").value.trim(); if (!name) return err("#ge", "Give the group a name");
      const ids = [...new Set([...[...document.querySelectorAll(".gm:checked")].map((x) => x.value), ...parseIds($("#gids").value)])];
      if (!ids.length) return err("#ge", "Add at least one member");
      if (ids.length + 1 > lim().group) { if (!hasPlus()) { upsell(`Free groups hold up to ${PLAN_LIM.free.group} people. Plus groups hold ${PLAN_LIM.plus.group}.`); return; } return err("#ge", `Max ${lim().group} members`); }
      const ann = $("#gann").checked; if (ann && !hasPlus()) { upsell("Announcement channels, where only you can post, are part of Raazdar Plus."); return; }
      err("#ge", "Creating…");
      try { await createGroup(name, ids, ann); } catch (e) { return err("#ge", e.message); }
    }, "primary"], ["Cancel", () => {}]]);
}
function groupMenu(g) {
  const admin = g.admin === S.me.id;
  menu(displayName(g), `<p class="muted small">${g.members.length} members${admin ? " · you're the admin" : ""}</p>`, [
    ["👥  Members", () => membersDialog(g)], ["📤  Export chat  ✦", exportChat],
    [isMuted(g) ? "🔔  Unmute" : "🔕  Mute notifications", () => muteDialog(g)], [g.archived ? "🗄️  Unarchive" : "🗄️  Archive group", () => toggleArchive(g)],
    ["🚩  Report a member", () => { const o = others(g); if (!o.length) return; menu("Report which member?", "", o.map((id) => [memberName(id), () => reportDialog(id)])); }],
    ...(admin && !g.removed ? [["➕  Add members", () => addMembersDialog(g)], ["🔗  Invite link", () => groupLinkMake(g)], ["✏️  Rename group", () => renameGroup(g)], ["⏱  Disappearing messages", timerDialog]] : []),
    [g.removed ? "🗑️  Delete group" : "🚪  Leave group", () => leaveGroup(g), "danger"],
  ]);
}
// ---- group invite links (7.14) ----
// The admin shares a link; tapping it sends a sealed "let me in" to the admin's app, which checks the link
// (not cancelled, not expired, not used up) and adds the person. The server sees only ordinary sealed messages.
// The link carries no group name: whoever carries the link (WhatsApp, SMS…) learns nothing about the group.
const GLINK_DAYS = 7, GLINK_MAX = 50;
function groupLinkMake(g) {
  g.links = g.links || {};
  const now = Date.now(); let t = Object.keys(g.links).find((k) => g.links[k].x > now && g.links[k].used < g.links[k].max);
  const show = () => {
    const l = g.links[t], url = BASE() + "/app#grp=" + packLink({ v: 1, a: S.me.id, g: g.gid, t });
    modal("Group invite link", `<p class="small">Anyone with this link can join <b>${esc(g.name)}</b>. It works for ${GLINK_DAYS} days or ${l.max} people, whichever comes first.</p>
      <input id="gl-url" readonly value="${esc(url)}" /><p class="small muted">Used ${l.used} of ${l.max} · until ${fmtDate(l.x)}. The link doesn't contain the group's name.</p>`,
      [["Copy link", () => { copy(url, "Link copied"); return true; }, "primary"], ...(navigator.share ? [["Share…", () => { navigator.share({ url, text: "Join my group on Raazdar" }).catch(() => {}); return true; }]] : []),
       ["Cancel this link", () => { delete g.links[t]; g.linksOff = [...(g.linksOff || []), t].slice(-50); persist(); syncGroupLinks(g); toast("Link cancelled. Nobody new can join with it"); }, "danger"], ["Close", () => {}]]);
  };
  if (t) return show();
  t = rid(16); g.links[t] = { t: now, x: now + GLINK_DAYS * 864e5, used: 0, max: GLINK_MAX }; persist(); syncGroupLinks(g); show();
}
// My other devices keep the same group links, and a cancelled link stays cancelled on all of them (RZ-4FE540)
function syncGroupLinks(g) { syncSelf({ k: "glinks", gid: g.gid, links: g.links || {}, off: g.linksOff || [], mid: rid() }).catch(() => {}); }
function groupLinkDialog(d) {
  if (d.a === S.me.id) return toast("That's your own group's link");
  if ((S.groups || {})[d.g] && S.groups[d.g].members.includes(S.me.id)) { openChat(d.g); return toast("You're already in this group"); }
  modal("Join a group?", `<p class="small">Someone invited you to a group. The group's admin is <span class="mono">${esc(d.a)}</span>.</p><p class="small muted">If you join, the admin and the members see your Raazdar ID and nickname. You'll see the group's name once you're in.</p>`,
    [["Join", async () => {
      try {
        const c = await ensurePeer(d.a);
        S.joining = S.joining || {}; S.joining[d.g] = { a: d.a, at: Date.now() }; persist();
        await post(c, { k: "gjoin", gid: d.g, t: String(d.t || "").slice(0, 40), mid: rid(), name_: S.me.name || "" }, null, d.g);
        toast("Asked to join. You'll be in as soon as the admin's phone is online");
      } catch (e) { toast(e.message || "Couldn't send the request"); }
    }, "primary"], ["Not now", () => {}]]);
}
async function onGroupJoin(from, c, body) { // on the admin's phone
  const g = (S.groups || {})[body.gid]; if (!g || g.admin !== S.me.id || g.removed) return;
  // security fix (Dec 2026): only the link's own entry counts; "__proto__"/"constructor" used to pass as a valid link
  const t = String(body.t || ""), l = g.links && Object.hasOwn(g.links, t) && g.links[t] && typeof g.links[t] === "object" && Number.isFinite(g.links[t].x) && !(g.linksOff || []).includes(t) ? g.links[t] : null, now = Date.now();
  if (g.members.includes(from)) return pushGroupState(g); // already in: just send the group again
  if (!l || l.x < now || l.used >= l.max) return post(c, { k: "gjoinno", gid: g.gid, mid: rid() }, null, g.gid).catch(() => {});
  if (g.members.length + 1 > lim().group) return post(c, { k: "gjoinno", gid: g.gid, full: 1, mid: rid() }, null, g.gid).catch(() => {});
  l.used++; g.members.push(from);
  sysMsg(g.gid, `${memberName(from)} joined with the invite link`); persist(); renderList(); if (current === g.gid) renderMessages();
  await pushGroupState(g);
}
function membersDialog(g) {
  const admin = g.admin === S.me.id;
  modal("Members", g.members.map((id) => `<div class="opt"><span class="flex1">${esc(memberName(id))}${id === g.admin ? ' <span class="tag">admin</span>' : ""}<br><span class="muted small mono">${id}</span></span>${admin && id !== S.me.id ? `<button class="btn ghost small rm" data-id="${id}">Remove</button>` : ""}</div>`).join(""), [["Close", () => {}]]);
  document.querySelectorAll(".rm").forEach((b) => (b.onclick = async () => {
    const id = b.dataset.id; g.members = g.members.filter((x) => x !== id);
    sysMsg(g.gid, `You removed ${memberName(id)}`); persist(); closeModal(); renderMessages(); renderList();
    await pushGroupState(g, [id]); // the removed member is told too
  }));
}
function addMembersDialog(g) {
  const cs = Object.values(S.contacts).filter((c) => !g.members.includes(c.id));
  modal("Add members", (cs.length ? cs.map((c) => `<label class="opt"><input type="checkbox" class="gm" value="${c.id}" /> ${esc(displayName(c))}</label>`).join("") : "") +
    `<p class="small mt">Or IDs:</p><textarea id="gids" rows="2"></textarea><p id="ge" class="err"></p>`,
    [["Add", async () => {
      const ids = [...new Set([...[...document.querySelectorAll(".gm:checked")].map((x) => x.value), ...parseIds($("#gids").value)])].filter((x) => !g.members.includes(x));
      if (!ids.length) return err("#ge", "Pick someone");
      if (g.members.length + ids.length > lim().group) { if (!hasPlus()) { upsell(`Free groups hold up to ${PLAN_LIM.free.group} people. Plus groups hold ${PLAN_LIM.plus.group}.`); return; } return err("#ge", `Max ${lim().group} members`); }
      try { for (const id of ids) await ensurePeer(id); } catch (e) { return err("#ge", e.message); }
      g.members.push(...ids); sysMsg(g.gid, `You added ${ids.map(memberName).join(", ")}`); persist(); renderMessages(); renderList();
      await pushGroupState(g);
    }, "primary"], ["Cancel", () => {}]]);
}
function renameGroup(g) {
  modal("Rename group", `<input id="rg" maxlength="40" />`, [["Save", async () => { const n = $("#rg").value.trim(); if (!n) return true; g.name = n; sysMsg(g.gid, `You renamed the group to "${n}"`); persist(); renderMessages(); renderList(); await pushGroupState(g); }, "primary"], ["Cancel", () => {}]]);
  $("#rg").value = g.name;
}
function leaveGroup(g) {
  modal(g.removed ? "Delete group?" : "Leave group?", `<p>${g.removed ? "Delete this group's messages from this device?" : "You'll stop receiving messages and the group's messages are deleted from this device."}</p>`,
    [[g.removed ? "Delete" : "Leave", async () => {
      if (!g.removed) await Promise.all(others(g).map(async (id) => { try { await post(await ensurePeer(id), { k: "gleave", gid: g.gid, mid: rid() }, null, g.gid); } catch {} }));
      delete S.groups[g.gid]; delete S.msgs[g.gid]; persist(); closeChat();
    }, "danger"], ["Cancel", () => {}]]);
}

// ---------------- stealth: decoy account, cover traffic ----------------
async function codeHash(code, salt) {
  const base = await subtle.importKey("raw", enc.encode(String(code).normalize("NFKC")), "PBKDF2", false, ["deriveBits"]);
  return b64(await subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-384" }, base, 256));
}
async function matches(lsKey, code) {
  try { const d = JSON.parse(LS.get(lsKey) || "null"); return !!d && (await codeHash(code, unb64(d.salt))) === d.hash; } catch { return false; }
}
async function storeCode(lsKey, code) { const salt = rand(16); LS.set(lsKey, JSON.stringify({ salt: b64(salt), hash: await codeHash(code, salt) })); }
function stealthDialog() {
  const hasDecoy = S.settings.other === "decoy";
  modal("Stealth", `
    <p class="small"><b>🎭 Decoy account</b> ${hasDecoy ? "✅ set up" : ""}<br><span class="muted">A second, fully working account opened by a different passcode. Both accounts look identical on the device — nobody can prove the other exists. Chat a little in it so it looks lived-in.</span></p>
    ${hasDecoy ? `<p class="small">A decoy account is set up on this device.</p>` : `<button class="btn ghost" id="st-decoy">Create decoy account</button>`}
    <label class="opt mt"><input type="checkbox" id="st-cover" ${S.settings.cover !== false ? "checked" : ""}/> 📡 Cover traffic (send dummy messages at random times)</label>
    <p id="st-err" class="err"></p>`,
    [["Save", async () => {
      S.settings.cover = $("#st-cover").checked; persist(); toast("Saved");
    }, "primary"],
    ["Cancel", () => {}]]);
  const d = $("#st-decoy"); if (d) d.onclick = () => { closeModal(); decoyDialog(); };
}
function decoyDialog() {
  modal("Create decoy account", `<p class="muted small">Pick a passcode you could "give up" under pressure. It opens the decoy account instead of this one.</p>
    <label class="field"><span>Decoy nickname</span><input id="dn" maxlength="30" placeholder="e.g. Rahul" /></label>
    <input id="dp1" type="password" placeholder="Decoy passcode (min 10)" /><input id="dp2" class="mt" type="password" placeholder="Confirm" /><p id="de" class="err"></p>`,
    [["Create", async () => {
      const p = $("#dp1").value;
      if (weakPass(p)) return err("#de", weakPass(p));
      if (p !== $("#dp2").value) return err("#de", "Passcodes don't match");
      err("#de", "Creating…");
      if (await openVault(await IDB.get(slot), p).then(() => true, () => false)) return err("#de", "Must be different from your real passcode");
      if (await matches("duress", p)) return err("#de", "Must be different from your duress passcode");
      const keep = K;
      const st = await newIdentity($("#dn").value.trim().slice(0, 30)); K = keep;
      st.settings.other = "decoy";
      try { await register(st); } catch (e) { return err("#de", e.message); }
      const salt = rand(16), key = await deriveVaultKey(p, salt, vaultKdf.iter, vaultKdf.h, vaultKdf.a2);
      S.settings.other = "decoy"; await flush();
      await IDB.set(otherSlot(), await sealVault(st, key, salt, vaultKdf));
      toast("Decoy account created");
    }, "primary"], ["Cancel", () => {}]]);
}
// The calculator disguise was retired in 7.9.20. Anyone who had it on gets the normal app back:
// the stored secret number is deleted and the Android app's home-screen icon returns to Raazdar.
// ---------------- signed instant updates (Android and iPhone apps) ----------------
// The phone apps carry their own copy of this code. Newer code is downloaded here (through the web view, so
// "Hide my IP" still applies) and handed to the app one file at a time. The app installs it only if the
// manifest is signed with Raazdar's update key (kept on GitHub, never on the server) and every file matches
// its signed SHA-256; it's used from the next start, and the phone falls back to its built-in copy if a new
// version fails to start twice. See Ota.kt / RaazdarUpdate.swift and tools/ota-sign.py.
// Post-quantum co-signature (ML-DSA-87): once the key is pinned here (GitHub adds it on the first signed build
// after the OTA_MLDSA_SEED secret exists), every update must ALSO carry a valid ML-DSA signature, checked by this
// already-installed code before anything is handed to the phone. Forging an update then needs both keys.
const OTA_DSA_PUB = "nqOXr739KlF460B6YobkGxkPno9Bk8ET3ewecL6mwjWfVI08cGl713TAKjsq25pTtFE+uBOMyjKFH++UcgmkESRT80w/srFqO/GEL60HeLd0iTj7Wp1RhoGTFyK296Gqz4Qcei6Hi3KH6uuvoAjXp+fRVNgnzLWMMtQAaBE2bW7hK5U4ZHQdpdPBJKmyOSTgePIUxbbj9yltX2+oXU6LtrHrV8XcWR89v2XTW7pG8ezUglbyF0K1EiCP3SGhlSTpBQj+PrW7SxvvrIb73nrjVHmmSLixr7PQg0riCu7fbv5JQS15Aol7vSNi9R797vxlGI54b4NICxX83kBp/d/XCJJWE1S1dvkzFi1M+AkuqAA9VPnw4nGrRk1m/en1XkKNV9YEsdQ/40Hj2LzN8ztyYYzknmVcL0v3UDf1eb22AoHPPVqPUHzE15TOlB69Jn+oGuB6QPNg+1CSAkPcSPm1vsxr8emNF7pBQYHNaZJahlAVUOxN2D+NRi7ImjS9ELIeQNicfU5X7QY+67fcXEOk72dNlMWQsTqfWRsEvqnrQpLc7TVpp/+naZVvJbUEPEIJPW6Cva9jziLWjNLpjMEbTYEDMC5fRt//y2bGNx0N1wKUTJ+vohOKHPHUHBYWIQAajanY9/IZdklk5KRUE7gIPrzgnWHYAOgCk9GQQmgZQRyA3ThJHB3tFfoV8+TDB4i0pDprfkGYpHiYgyBoENvvATVc9grLTvGcdLlSdH6X2hqaqF9ZIjlBv0jkRQ924f//H9hA053CuUcLZsNx1vYBsCyXQb8PpCWu3oM34YVq1s5zxpj+Grh5ZHq56GYDYlRvD5qQvPCBuJVwM5+7IFKHiHS2BptuQw0ZT1+8nPFuzkkWUkTQOOf4belFpE1YHOWc8shuOoVJQWyeiT9537VDl7XwrcJhLMxx12rRyQOLjNkcxSBsh5ZjxkVUSN+gyUuVo5WXlfBIyxi8wFPecKr+b/55Y9/nA49Ims2z/GdPHdJQSHVrhIl81HBh8ZmBTjw5Q2kOzk/602/FpY6VzGxZYEV5tYSV7HQHcD8bDmv2b4Y+xfQnn+GA4TGHAWzcg1GFuuSztNN5LuFTpGfslF3aK2B2CX2HK8H7e7sd+FozkNqXsg0JeDAQkk7NB5bB1ofsJRBjxVho191LknzNttz2sjlXXUCpntw8WjezON1sxSVlUupbIXj4J3+QzEHJw19gstzJ35Kw59ZtsnR1buSVVxo6+RUgb8CpA94EgnYoh6iObFs8hGaRY5P95TzSfS5shko50GbSHIpU6ZafHgyAKmeSrKSzy96ACcxJDME9m5NnFsyQ8MQCt7+xyh4T9Pw9S5gaWZ9/C/61RCUpMWpSHmsNVUKGoilg2aeTWgZa5uvTxx5s4oOV2/nHlNwtKFDmwq4LXlRuEt4XnjRo2Q4M6eMuYx6ZQNd8yq6Comt7UpsiWoTmHm88XbSTn1XiF4D/Iqpb7E8Njyab5HP00rQrudhWwS4qTa8ZX9wcmst4KwxkFHSnzxjHvFtz0VDt0auh+0Lf+/3XIewq0zM1l0DwdqqGPoOkaJeMlRD4P1jPG6bIX1Tiww5NFp3gu0Lf5aU5C9M0NxQ+r9TvB2q8ce6ucVpib20IEbbuE/4feZRa0ezONPfptijv9DLsclKxJx9hMrgztRl144wLutmvTtLwQfX4VOVwpytpt3RorBYcecxE3XBWQwaIyMsWncFmoTnm8kDl/u6J8Zn6G+Eof60zsE9n6/IxiE5AiFOB7inAaaBdQ5wpPLPnaJGhR90g3AHnA4kyYYW/KNa6yM5acDpYON+RB2fCZbIKtZowPKw/gDEMS8TwoeVrtE8SFb6tye5C5uz2+ck3aKeXd+5GhuFVosGpy80FbD48LdcdDXMOtpwRSxiS9FJfua7FyG6FGS4OjsxpB/2ZVI/I/M7P5tbdfhgqPjWGiePGc4NMVDgTc/ka/WdEq8J5knu/czVQZaUFAFq78MqJB/lZahO5VFBkJhq1VE/Vw1g4lT3v0WtWbKYow0UdCsSyqI+U8NGFYGsBd/WoUTV06IT+ElRwAmyB1+YkS0bTqenXlUGsPM3ebADugAzuPKO7v8JEWafl3AZb3ZFO8NAd00CAcX27wjoy4cYQHbNyIsva4GOgCA4rpT9hH+E9twFGBJMxOuTxAjjh4Y4KX/aXmKTtx21mBjFdz17qEzL+GG3XiNZJrnGCYRicWEcLn2VDDVuMvq6XlP6Co4LMpAIPoYMAf83M4NSGzQg3yTY0cnlQgp6+lFmRYqIgfqXY2jD6Yo12bHzex+fGJSkKmUPfshfS53OuAbAXgNdQc/l3FTE6SRhmIgLsSzIHLWRE01a5TUbbqqoN523vIZ0wZ2ra2OWCU8gUqVcQ083jgbzVZPp6IH6/fh0LDa0PEdfOZWNbrGxREcRs5nJjK0lySm9lVMLqZIJjE6nHOEqb21vVk7mPnXfSeq1ESqAOSUM+cKi323BKLuPlMSw3c2jMnlBJlYNN+LVo8EiFHfGZIG9UElXqdnC/f0pzJswGsI90ygCCrQFNiiSwcm+9ScYE5HB5b5smy8hCygMdU456mNJB9YKQqRR8gpBjM3EVc7XEYN2EeDg+pV3xVrRn1PUGsqJfrCv2Be3ni+0NIEuFEkYB/a1cgoUS8O3J7UBp8Zsv3iY8gX9tDyKQTxq5cZgUMzN8NgbE35/Kt9dlJNjkMM20triO0S0XZXue3lkgTisQKViDWnyXST42bTdGwj9m9pAOiwni2TSP+e/75gWLZ0Oy7XYcaTZEicj5NPj49XtB3yS1mPVond4uZU7pxLjzJO7wmTmk2kYxeJazbyyAMe0UIUjzS4Y0Ivz1LqYxYXIbJiZV75w5guEFbbmE2hxKV+eX3ylFud105V2Tq/5UJe+KeQIe3v/1wx5pqY5zM/0sl7jNRoSeJ/JDBjPRywn2NRx1pC3THqKj9M0U23OVPHVddHUtEyiJEwgWXnu7rcanFcj7dXbMtv+RH0IH1JJX37eRSVfpyH/odqordzmasuZ54CmPl47H9wmQVnnB3UGvJ+xhYiXsbXQTYMsBaYxDzn21bAfJ+7qhwy9f8GJ1YSwnE7EMAkFNYP+r9LP8pQoZBa8bjcB+XyhhcadmOpnJTpTP/ZVS4XGhEy8QBG/klU2rS1rYeWXm6okzYf/JTWrgTCqNF3BN56qim5TURLfTbxusGc+KS3P7DrwdSDJvFoDKGOIIoJhitFArq7fA3NcUWOD4ov76pqRbEG06ndFVP2RDfhArhfZ7BXAyVTwNcXY320reU/+a0qmjUpHyvJc4GPqXVUjH9Oi8kAUiKQZJV498V0zUpbnlIBWm8ONui4yTh2/Gq5pgFIbSZwdoeW4MnGlRtyeKFbVjtT9M+PtnM0cLxz63oqRXsMZyUJ4ls1EfCD8+v6WltWucGyYozgphaDAtQ9qPiidOZItW";
let otaBusy = false;
async function otaCheck() {
  if (otaBusy || !NATIVE || !NATIVE.otaInfo || wiping) return; otaBusy = true;
  try {
    const info = JSON.parse(await Promise.resolve(NATIVE.otaInfo()) || "{}");
    if (!info.enabled) return;
    const plat = IOS_APP ? "ios" : "android";
    const get = async (p, text) => { const r = await fetch(BASE() + p, { cache: "no-store", credentials: "omit" }); if (!r.ok) throw new Error(r.status); return text ? r.text() : new Uint8Array(await r.arrayBuffer()); };
    const text = await get(`/ota/${plat}.json`, true), m = JSON.parse(text);
    if (plat === "android" && !STORE_BUILD && +info.native > 0 && +m.native > +info.native) apkBanner(); // the Play Store updates its own copy
    if (m.platform !== plat || !(m.seq > info.seq) || m.seq === info.bad || (m.min_native || 1) > info.api) return;
    const sig = (await get(`/ota/${plat}.sig`, true)).trim();
    if (OTA_DSA_PUB) { // refuse any update without a valid post-quantum co-signature
      if (!D87()) return;
      const s2 = (await get(`/ota/${plat}.sig2`, true)).trim();
      if (!dsaOk(s2, enc.encode(text), OTA_DSA_PUB)) return;
    }
    if (!(await Promise.resolve(NATIVE.otaBegin(text, sig)))) return;
    for (const [name, f] of Object.entries(m.files || {})) {
      const buf = await get(f.url);
      if (hex(new Uint8Array(await subtle.digest("SHA-256", buf))) !== f.sha256) return; // server mid-update or altered: try later
      if (!(await Promise.resolve(NATIVE.otaPut(name, b64(buf))))) return;
    }
    if (await Promise.resolve(NATIVE.otaCommit())) toast(`Raazdar ${m.version || ""} is ready. It starts next time you open the app.`.replace("  ", " "));
  } catch {} finally { otaBusy = false; }
}
// A change to the Android app's own parts can't arrive as an instant update: ask people who installed the APK
// from the website to download the new one (dismissed for 3 days at a time).
function apkBanner() {
  if (Date.now() < (+LS.get("apkLater") || 0) || $("#apk-bar") || !$("#view-chats .big-title")) return;
  const b = document.createElement("div"); b.id = "apk-bar"; b.className = "notice-bar";
  b.innerHTML = `<span>📲 A new version of the Raazdar app is ready.</span><button class="btn primary small" data-dl="1">Download</button><button class="icon" aria-label="Later">✕</button>`;
  b.querySelector("[data-dl]").onclick = () => openExternal(BASE() + "/download");
  b.querySelector("button.icon").onclick = () => { LS.set("apkLater", String(Date.now() + 3 * 86400e3)); b.remove(); };
  $("#view-chats .big-title").after(b);
}
function otaStart() {
  if (!NATIVE || !NATIVE.otaInfo) return;
  try { if (NATIVE.otaOk) NATIVE.otaOk(); } catch {} // this version started properly
  setTimeout(otaCheck, 20000); setInterval(otaCheck, 6 * 3600e3);
}
function retireDisguise() {
  try { LS.del("disguise"); } catch {}
  if (NATIVE && NATIVE.setDisguise) try { NATIVE.setDisguise(false); } catch {}
}

// ---------------- PANIC ----------------
let wiping = false, onDeleted = null;
async function panicWipe(dest = "/wipe") {
  if (wiping) return; wiping = true; WIN.leaving = true;
  try { await clearResume(); } catch {} // first: no other window may resume without the passcode (RZ-5D3F64)
  winSay({ t: "lock" }); // other Raazdar windows close their view too
  $("#shield").classList.remove("hidden"); document.title = "New Tab"; closeModal();
  try {
    if (S) {
      const jobs = [];
      if (S.settings.burnRemote !== false && dropReady && !myDev()) for (const c of Object.values({ ...(S.hidden || {}), ...S.contacts })) jobs.push(post(c, { k: "burn", mid: rid() }).catch(() => {}));
      if (dropReady && !myDev()) jobs.push(syncSelf({ k: "devwipe" })); // and my linked devices erase themselves
      if (ready) jobs.push(new Promise((res) => { onDeleted = res; inbox.send(JSON.stringify({ t: "delete_account" })); }));
      await Promise.race([Promise.all(jobs), sleep(3000)]);
      for (let i = 0; i < 20 && drop && drop.bufferedAmount > 0; i++) await sleep(50);
      await sleep(150);
    }
  } catch {}
  if (!NATIVE) { try { await fetch("/wipe", { method: "POST", headers: { "X-GC-Wipe": "1" } }); } catch {} } // browser clears ALL site data
  await localErase();
  if (NATIVE) { try { NATIVE.panic(); } catch {} return; } // native: wipe all app data + ask Android to uninstall
  location.replace(dest);
}
async function localErase() {
  bioOff(); // fingerprint unlock: delete the secure-chip key and the encrypted passcode
  S = null; K = null; vaultKey = null; vaultSalt = null; clearTimeout(saveT); clearTimeout(noiseT);
  try { inbox && inbox.close(); drop && drop.close(); } catch {}
  try { localStorage.clear(); } catch {}
  try { sessionStorage.clear(); } catch {}
  MEM.clear();
  try { IDB.db && IDB.db.close(); IDB.db = null; await new Promise((r) => { const q = indexedDB.deleteDatabase("gc"); q.onsuccess = q.onerror = q.onblocked = () => r(); }); } catch {}
  try { if (indexedDB.databases) for (const d of await indexedDB.databases()) indexedDB.deleteDatabase(d.name); } catch {}
  try { for (const k of await caches.keys()) await caches.delete(k); } catch {}
  try { for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister(); } catch {}
  for (const u of urlCache.values()) URL.revokeObjectURL(u); urlCache.clear();
  $("#app").innerHTML = "";
}
function holdToWipe(el) {
  let t = null;
  const cancel = () => { if (t) { clearTimeout(t); t = null; } el.classList.remove("arming"); };
  el.addEventListener("pointerdown", () => { el.classList.add("arming"); t = setTimeout(() => { t = null; panicWipe(); }, 2000); });
  ["pointerup", "pointerleave", "pointercancel"].forEach((ev) => el.addEventListener(ev, cancel));
  el.addEventListener("contextmenu", (e) => e.preventDefault());
}
function panicSettings() {
  const ae = +LS.get("autoerase") || 0, hasDuress = !!LS.get("duress");
  modal("Panic settings", `
    <p class="small"><b>Ways to trigger a full wipe:</b></p>
    <ul class="small plist">
      <li>Hold the <b>🔒</b> button for 2 seconds</li>
      <li>On the lock screen, hold the <b>Raazdar logo</b> for 2 seconds</li>
      <li>Type your <b>duress passcode</b> on the lock screen ${hasDuress ? "✅" : "(not set)"}</li>
      <li>10 wrong passcodes in a row</li>
      <li>Security → Erase everything</li>
    </ul>
    <p class="small muted">From the lock screen (logo, duress passcode, 10 wrong passcodes) the app's keys are still locked, so it erases <b>this device</b> only: your ID stays on the server and on your linked devices until you erase it from an unlocked app there. Holding 🔒 and <b>Erase everything</b> also delete your ID from the server, erase your linked devices and tell your contacts.</p>
    <label class="opt"><input type="checkbox" id="ps-burn" ${S.settings.burnRemote !== false ? "checked" : ""}/> Also ask my contacts' Raazdar apps to erase my chats</label><p class="small muted">Their app deletes them when it's next online. No app can undo a screenshot or a photo of the screen.</p>
    <p class="small mt"><b>Auto-erase</b> if the app isn't unlocked for:</p>
    ${[[0, "Never"], [3, "3 days"], [7, "7 days"], [30, "30 days"]].map(([d, l]) => `<label class="opt"><input type="radio" name="ae" value="${d}" ${ae === d ? "checked" : ""}/> ${l}</label>`).join("")}
    <p class="small mt"><b>Duress passcode</b> — if someone forces you to unlock, type this instead. The app quietly erases itself from this device and opens like a fresh install.</p>
    <input id="ps-duress" type="password" placeholder="${hasDuress ? "New duress passcode (blank = keep)" : "Set a duress passcode (optional)"}" />
    <p id="ps-err" class="err"></p>`,
    [["Save", async () => {
      S.settings.burnRemote = $("#ps-burn").checked; persist();
      LS.set("autoerase", document.querySelector("input[name=ae]:checked").value);
      const d = $("#ps-duress").value;
      if (d) {
        if (d.length < 4) return err("#ps-err", "At least 4 characters");
        err("#ps-err", "Checking…");
        const clash = await Promise.all(["a", "b"].map(async (s) => { const bl = await IDB.get(s); return bl ? openVault(bl, d).then(() => true, () => false) : false; }));
        if (clash.some(Boolean)) return err("#ps-err", "Must be different from your account passcodes");
        await storeCode("duress", d);
      }
      toast("Panic settings saved");
    }, "primary"],
    ...(hasDuress ? [["Remove duress passcode", () => { LS.del("duress"); toast("Removed"); }]] : []),
    ["Cancel", () => {}]]);
}
function mainMenu() {
  menu("Menu", "", [...(FAM ? [["👨‍👩‍👧  " + (FAM.name || "Family"), familyDialog]] : []),
    ["🪪  My ID & invite link", myIdDialog], ["✏️  Nickname", renameSelf], ["💾  Encrypted backup", backupDialog],
    ["✦  Raazdar Plus", planDialog], ["🏢  Organisation (Work)", ACTIONS.org],
    ["🔑  Change passcode", passDialog], ["📜  Legacy letters", legacyDialog], ["🔓  Unlock & auto-lock", unlockDialog], ["🕵️  Stealth (decoy account)", stealthDialog], ["🚨  Panic settings", panicSettings],
    ["🛡️  Security details", securityDialog], ...(NATIVE ? [["📶  Offline Bluetooth mesh", meshDialog]] : []), ["🔔  Enable notifications", enableNotifs],
    ["🔒  Lock now", lockNow], ["🔥  Erase everything (panic)", wipeDialog, "danger"],
  ]);
}
function chatMenu() {
  const c = conv(current); if (!c) return;
  if (c.gid) return groupMenu(c);
  menu(displayName(c), `<p class="muted small mono">${c.id}</p>`, [
    [c.pinned ? "📌  Unpin chat" : "📌  Pin chat", () => togglePin(c)],
    ...((S.orgInvites || {})[c.id] ? [["🏢  Answer organisation invite", () => orgInviteDialog(c.id)]] : []),
    ["⏱  Disappearing messages", timerDialog], [S.contacts[current] && S.contacts[current].verified ? "✅  Safety number (verified)" : "🛡️  Verify safety number", safetyDialog],
    ["✏️  Rename contact", renameContact],
    [isMuted(c) ? "🔔  Unmute" : "🔕  Mute notifications", () => muteDialog(c)], [c.archived ? "🗄️  Unarchive" : "🗄️  Archive chat", () => toggleArchive(c)],
    [(S.blocked || {})[c.id] ? "✅  Unblock" : "⛔  Block", () => toggleBlock(c.id)],
    ["📤  Export chat  ✦", exportChat],
    ["🚩  Report", () => reportDialog(c.id)], ["🗑️  Delete chat", deleteChat, "danger"],
  ]);
}
// ---------------- encrypted voice & video calls ----------------
// Call setup (SDP, including the DTLS fingerprints) travels inside our end-to-end encrypted messages, so
// nobody can sit in the middle. Media is DTLS-SRTP encrypted and forced through our TURN relay
// (iceTransportPolicy "relay"), so the two people never learn each other's IP address.
let call = null, turnWait = null;
const CALL_OK = () => !IP_HIDDEN() && !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.RTCPeerConnection && window.isSecureContext);
function getTurn() {
  return new Promise((res) => {
    if (!inbox || !ready) return res({ error: "offline" });
    turnWait = res; inbox.send(JSON.stringify({ t: "turn" }));
    setTimeout(() => { if (turnWait === res) { turnWait = null; res({ error: "timeout" }); } }, 6000);
  });
}
// Audit 2026-11 L1: only ever call through the relay, so a misconfigured or tampered server can't make us reveal our IP.
const relayOk = (cfg) => cfg.relay === true || /^(localhost|127\.0\.0\.1)$/.test(new URL(BASE()).hostname);
// ---------------- post-quantum call shield ----------------
// WebRTC sets up call encryption (DTLS-SRTP) with classical elliptic-curve keys, which a future quantum computer
// could break in a recording. So every audio and video frame is encrypted AGAIN (AES-256-GCM) with a fresh
// 256-bit key made for this call only. That key travels inside our end-to-end encrypted messages, which are
// hybrid ML-KEM-1024 + P-384, so it is as safe as the messages themselves. Both phones must support it; if the
// other phone is older, the call still works with standard encryption and the screen says so.
let shieldProbe = null;
const SHIELD_LEGACY = () => !!(window.RTCRtpSender && "createEncodedStreams" in RTCRtpSender.prototype);
function shieldMode() { // "script" (worker, modern browsers), "legacy" (Android WebView), or "" (not possible here)
  if (shieldProbe) return shieldProbe;
  const fall = () => (SHIELD_LEGACY() ? "legacy" : "");
  shieldProbe = new Promise((res) => {
    if (!window.RTCRtpScriptTransform) return res(fall());
    let w; try { w = new Worker("/callshield.js"); } catch { return res(fall()); }
    const t = setTimeout(() => { try { w.terminate(); } catch {} res(fall()); }, 2000);
    w.onmessage = (e) => { if (e.data && e.data.pong) { clearTimeout(t); w.terminate(); res("script"); } };
    w.onerror = () => { clearTimeout(t); try { w.terminate(); } catch {} res(fall()); };
    w.postMessage({ ping: 1 });
  });
  return shieldProbe;
}
const shieldKey = () => b64(rand(32));
const okShieldKey = (k) => typeof k === "string" && /^[A-Za-z0-9+/]{43}=$/.test(k);
function makeShield(mode, keyB64) {
  const raw = unb64(keyB64), sh = { mode, on: false, st: { enc: 0, dec: 0, bad: 0 }, ck: null, w: null };
  if (mode === "script") { sh.w = new Worker("/callshield.js"); sh.w.postMessage({ key: raw }); }
  else sh.ck = subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  const head = (f) => (f.type === "key" ? 10 : f.type === "delta" ? 3 : 1); // VP8 key/delta frame, or audio
  const seal = async (f, c) => {
    if (sh.on) {
      const d = new Uint8Array(f.data), h = Math.min(head(f), d.length), iv = rand(12);
      const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: d.subarray(0, h) }, await sh.ck, d.subarray(h)));
      const out = new Uint8Array(h + ct.length + 12); out.set(d.subarray(0, h)); out.set(ct, h); out.set(iv, h + ct.length); f.data = out.buffer; sh.st.enc++;
    }
    c.enqueue(f);
  };
  const open = async (f, c) => {
    if (sh.on) {
      const d = new Uint8Array(f.data), h = head(f);
      if (d.length < h + 28) { sh.st.bad++; return; }
      try {
        const pt = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: d.subarray(d.length - 12), additionalData: d.subarray(0, h) }, await sh.ck, d.subarray(h, d.length - 12)));
        const out = new Uint8Array(h + pt.length); out.set(d.subarray(0, h)); out.set(pt, h); f.data = out.buffer; sh.st.dec++;
      } catch { sh.st.bad++; return; }
    }
    c.enqueue(f);
  };
  const legacy = (x, side) => { try { const s = x.createEncodedStreams(); s.readable.pipeThrough(new TransformStream({ transform: side === "send" ? seal : open })).pipeTo(s.writable).catch(() => {}); } catch {} };
  sh.cfg = () => (mode === "legacy" ? { encodedInsertableStreams: true } : {});
  sh.send = (s, pc) => {
    if (!s.__rz) { s.__rz = 1; if (mode === "script") s.transform = new RTCRtpScriptTransform(sh.w, { side: "send" }); else legacy(s, "send"); }
    const t = pc && pc.getTransceivers().find((x) => x.sender === s); if (t) sh.recv(t.receiver); // the matching receiver gets its shield before any media arrives
  };
  sh.recv = (r) => { if (r.__rz) return; r.__rz = 1; if (mode === "script") r.transform = new RTCRtpScriptTransform(sh.w, { side: "recv" }); else legacy(r, "recv"); };
  sh.setOn = (v, ok) => { sh.on = !!v; sh.ok = !!(v && ok); if (sh.w) sh.w.postMessage({ on: sh.on }); }; // ok: both phones confirmed it
  sh.setOn(true); // encrypt from the first frame: media can start before the answer arrives (the answer switches it off for an older phone)
  sh.stats = () => (!sh.w ? Promise.resolve({ ...sh.st }) : new Promise((res) => { const f = (e) => { if (e.data && e.data.stats) { sh.w.removeEventListener("message", f); res(e.data.stats); } }; sh.w.addEventListener("message", f); sh.w.postMessage({ stats: 1 }); setTimeout(() => res({ ...sh.st }), 1500); }));
  sh.wipe = () => { sh.on = false; sh.ck = null; if (sh.w) { try { sh.w.postMessage({ wipe: 1 }); sh.w.terminate(); } catch {} sh.w = null; } };
  return sh;
}
// Frames are encrypted whole except a few header bytes, which only VP8 handles safely, so a shielded call
// prefers VP8 for video (every phone and browser supports it).
function preferVP8(pc) {
  try {
    const caps = RTCRtpReceiver.getCapabilities && RTCRtpReceiver.getCapabilities("video"); if (!caps) return;
    const vp8 = caps.codecs.filter((c) => /vp8/i.test(c.mimeType)), rest = caps.codecs.filter((c) => !/vp8|h264|vp9|av1|h265/i.test(c.mimeType));
    if (!vp8.length) return;
    for (const t of pc.getTransceivers()) if (t.receiver && t.receiver.track && t.receiver.track.kind === "video" && t.setCodecPreferences) t.setCodecPreferences([...vp8, ...rest]);
  } catch {}
}
function shieldUI() { // the call screen says which kind of encryption this call has
  const e = document.querySelector("#call .call-e2e"); if (!e || !call || e.querySelector(".callcode")) return;
  e.innerHTML = call.sh && call.sh.ok ? "🔐 Post-quantum encrypted call · relayed, IP hidden" : e.dataset.orig || e.innerHTML;
}
async function newPC(cfg, sh) {
  const pc = new RTCPeerConnection({ iceServers: cfg.iceServers || [], iceTransportPolicy: cfg.relay === true ? "relay" : "all", ...(sh ? sh.cfg() : {}) });
  if (sh) pc.addEventListener("track", (e) => sh.recv(e.receiver));
  pc.ontrack = (e) => {
    const v = $("#call-remote"); if (!v) return;
    const st = e.streams[0];
    if (v.srcObject !== st) { v.srcObject = st; }
    // a picture can start or stop arriving during the call (camera off, or no camera on their side)
    if (e.track && e.track.kind === "video") { e.track.onunmute = routeSound; e.track.onmute = routeSound; e.track.onended = routeSound; }
    routeSound();
  };
  pc.onconnectionstatechange = () => {
    if (!call || call.pc !== pc) return;
    if (pc.connectionState === "connected") { if (call.reco) { call.reco = 0; clearTimeout(call.recoT); } onCallConnected(); }
    else if (call.t0 && (pc.connectionState === "disconnected" || pc.connectionState === "failed")) callLost(pc.connectionState === "failed"); // network changed or dropped: try to carry on
    else if (pc.connectionState === "failed") { callSignal(peer(call.peer), { t: "end", id: call.id }).catch(() => {}); endCall("Call failed. Check your connection"); }
    else if (pc.connectionState === "disconnected") setCallStatus("Reconnecting…");
  };
  return pc;
}
function iceDone(pc) {
  return new Promise((r) => {
    if (pc.iceGatheringState === "complete") return r();
    const t = setTimeout(r, 5000);
    pc.addEventListener("icegatheringstatechange", () => { if (pc.iceGatheringState === "complete") { clearTimeout(t); r(); } });
  });
}
const getMedia = (video) => { try { if (navigator.audioSession) navigator.audioSession.type = "play-and-record"; } catch {} return navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true }, video: video ? { facingMode: "user", width: { ideal: 640 }, height: { ideal: 480 } } : false }); };
const callSignal = (c, body) => post(c, { k: "call", mid: rid(), ...body });
const setCallStatus = (t) => { const e = $("#call-status"); if (e) e.textContent = t; };
// ---------------- camera & microphone: asked on the call screen, explained if they were refused ----------------
// The phone's own "Allow" box appears right on the call screen. If it was refused before (Android then never
// asks again), the app says exactly what to switch on and opens the right Settings page.
const permState = async (k) => { try { return NATIVE && NATIVE.permState ? String(await Promise.resolve(NATIVE.permState(k))) : ""; } catch { return ""; } };
function permHelp(video, kinds, retry) {
  const mic = kinds.includes("mic"), cam = kinds.includes("cam");
  const what = mic && cam ? "microphone and camera" : cam ? "camera" : "microphone";
  const names = mic && cam ? "<b>Microphone</b> and <b>Camera</b>" : cam ? "<b>Camera</b>" : "<b>Microphone</b>";
  const steps = !NATIVE && IS_IOS ? `<ol class="small plist"><li>Tap <b>aA</b> (or the ☰ page menu) next to the web address</li><li>Tap <b>Website Settings</b></li><li>Set ${names} to <b>Allow</b></li><li>Come back and try again</li></ol>`
    : !NATIVE ? `<ol class="small plist"><li>Tap the <b>🔒 lock</b> or <b>ⓘ</b> next to the web address</li><li>Set ${names} to <b>Allow</b></li><li>Come back and try again</li></ol>`
    : IOS_APP ? `<ol class="small plist"><li>Tap <b>Open Settings</b> below</li><li>Switch on ${names}</li><li>Come back to Raazdar and try again</li></ol>`
    : `<ol class="small plist"><li>Tap <b>Open Settings</b> below</li><li>Tap <b>Permissions</b></li><li>Set ${names} to <b>Allow</b></li><li>Come back to Raazdar and try again</li></ol>`;
  modal(`Allow the ${what}`, `<p>Raazdar needs your ${what} for ${video ? "video" : "voice"} calls, but it's switched off for Raazdar on this ${NATIVE ? "phone" : "browser"}.</p>${steps}<p class="muted small">Raazdar only uses them during calls and voice messages.</p>`,
    [...(NATIVE && NATIVE.openSettings ? [["Open Settings", () => { try { NATIVE.openSettings(); } catch {} }, "primary"]] : []),
     ...(retry ? [["Try again", () => { retry(); }, NATIVE && NATIVE.openSettings ? "ghost" : "primary"]] : []), ["Not now", () => {}]]);
  $("#modal").classList.add("over-call");
}
// Gets the microphone (and camera for video). The phone shows its own Allow box on the call screen when needed.
// Video with the camera refused carries on as a voice call. Returns null after explaining what to switch on.
async function callMedia(video, retry) {
  try { return { stream: await getMedia(video), video }; } catch {}
  if (video) { try { const s = await getMedia(false); toast("The camera isn't allowed, so this is a voice call. You can allow it in Settings."); return { stream: s, video: false }; } catch {} }
  const want = video ? ["mic", "cam"] : ["mic"], blocked = [];
  for (const k of want) { const st = await permState(k); if (st === "blocked" || st === "ask") blocked.push(k); }
  permHelp(video, blocked.length ? blocked : want, retry);
  return null;
}
function showCall(status, incoming) {
  const el = $("#call"), c = peer(call.peer);
  $("#call-av").innerHTML = identicon(call.peer); $("#call-name").textContent = c ? displayName(c) : "Anonymous";
  setCallStatus(status);
  el.classList.toggle("cvid", call.video); el.classList.toggle("ringing", !!incoming); el.classList.remove("hidden", "live"); $("#call-pill").classList.add("hidden");
  $("#call-btns-in").classList.toggle("hidden", !incoming); $("#call-btns-live").classList.toggle("hidden", !!incoming);
  $("#cb-flip").classList.toggle("hidden", !call.video);
  if (call.stream) $("#call-local").srcObject = call.screen || call.stream;
  $("#cbl-screen").classList.toggle("hidden", !(call.video && SCREEN_OK()));
}
let ringT = null, ringCtx = null;
// Ringing. Phones only let a web page make sound after the user has touched it once, so the audio
// engine is "unlocked" on the first tap and kept ready. The Android app plays the phone's own ringtone.
function audioCtx() { try { ringCtx = ringCtx || new (window.AudioContext || window.webkitAudioContext)(); if (ringCtx.state === "suspended") ringCtx.resume(); } catch {} return ringCtx; }
function unlockAudio() {
  const ctx = audioCtx(); if (!ctx) return;
  try { const b = ctx.createBuffer(1, 1, 22050), src = ctx.createBufferSource(); src.buffer = b; src.connect(ctx.destination); src.start(0); } catch {}
}
document.addEventListener("pointerdown", unlockAudio, true); document.addEventListener("touchend", unlockAudio, true);
function tone(notes, gain) { // notes: [[freq, start, length], …]
  const ctx = audioCtx(); if (!ctx) return;
  for (const [f, at, len] of notes) {
    const o = ctx.createOscillator(), g = ctx.createGain(), t = ctx.currentTime + at;
    o.type = "sine"; o.frequency.value = f; g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(gain, t + 0.02); g.gain.setValueAtTime(gain, t + len - 0.05); g.gain.linearRampToValueAtTime(0, t + len);
    o.connect(g).connect(ctx.destination); o.start(t); o.stop(t + len + 0.02);
  }
}
let ringBackT = null;
function ringStart() {
  ringStop();
  if (NATIVE && NATIVE.ring) { try { NATIVE.ring(true); return; } catch {} }
  const ring = () => {
    try { navigator.vibrate && navigator.vibrate([500, 300, 500]); } catch {}
    tone([[988, 0, 0.16], [784, 0.18, 0.16], [988, 0.36, 0.16], [1175, 0.54, 0.32], [988, 1.2, 0.16], [784, 1.38, 0.16], [988, 1.56, 0.16], [1175, 1.74, 0.32]], 0.32);
  };
  ring(); ringT = setInterval(ring, 3200);
}
function ringStop() {
  clearInterval(ringT); ringT = null; try { navigator.vibrate && navigator.vibrate(0); } catch {}
  if (NATIVE && NATIVE.callNote) try { NATIVE.callNote(false); } catch {}
  if (NATIVE && NATIVE.ring) try { NATIVE.ring(false); } catch {}
}
function ringBackStart() { // what the caller hears while the other phone rings
  ringBackStop(); const t = () => tone([[400, 0, 0.4], [450, 0, 0.4], [400, 0.6, 0.4], [450, 0.6, 0.4]], 0.08);
  t(); ringBackT = setInterval(t, 3000);
}
function ringBackStop() { clearInterval(ringBackT); ringBackT = null; }
async function startCall(video) {
  const c = conv(current); if (c && c.gid) return startGroupCall(video);
  if (!c || call || gcall) return;
  if (TOR_ON() && !IS_ONION) return torCallOffer(video);
  if (!CALL_OK()) return toast(IS_ONION ? "Calls are off on the Tor address because they would reveal your IP. Use the normal web address for calls" : CALL_OFF_MSG());
  if ((S.blocked || {})[c.id]) return toast("Unblock this contact to call");
  const cfg = await getTurn();
  if (cfg.error) return toast(cfg.error === "calls not set up" ? "Calls aren't switched on for this server yet" : "Couldn't reach the server");
  if (!relayOk(cfg)) return toast("Calls are off: the server didn't offer the private relay");
  const media = await callMedia(video, () => startCall(video)); if (!media) return;
  const stream = media.stream; video = media.video;
  const id = rid(12);
  call = { id, peer: c.id, video, out: true, stream, t0: 0, speaker: !!video };
  applyAudioRoute();
  const mode = await shieldMode(), pq = mode ? shieldKey() : "";
  if (!call || call.id !== id) { stream.getTracks().forEach((t) => t.stop()); return; }
  call.sh = pq ? makeShield(mode, pq) : null;
  call.pc = await newPC(cfg, call.sh); stream.getTracks().forEach((t) => { const s = call.pc.addTrack(t, stream); if (call.sh) call.sh.send(s, call.pc); });
  if (call.sh) preferVP8(call.pc);
  showCall("Calling…", false);
  await call.pc.setLocalDescription(await call.pc.createOffer()); await iceDone(call.pc);
  if (!call || call.id !== id) return;
  try { await callSignal(c, { t: "offer", id, video, sdp: call.pc.localDescription.sdp, ts: Date.now(), name: S.me.name, ...(pq ? { pq } : {}) }); } catch { return endCall("Couldn't place the call"); }
  setCallStatus("Calling…"); // becomes "Ringing…" when their phone says it's ringing (like WhatsApp)
  call.timeout = setTimeout(() => { if (call && call.id === id && !call.t0) { callSignal(c, { t: "end", id }).catch(() => {}); endCall("No answer"); } }, 45000);
}
function onCallSignal(c, b) {
  const id = String(b.id || ""); if (!/^[A-Za-z0-9_-]{4,40}$/.test(id)) return;
  if (b.t === "offer") {
    const kind = b.video ? "video call" : "voice call";
    if (c.request) { // calls from people you haven't added never ring: scams often start with a call from a stranger
      callLog(c, { out: false, video: !!b.video, cst: "missed" });
      sysMsg(c.id, `🔕 Silenced a ${kind} from someone you haven't added. Accept the chat first if you know them.`); return;
    }
    if (Date.now() - (+b.ts || 0) > 60000 || call || !CALL_OK()) {
      if (call && call.id !== id) callSignal(c, { t: "busy", id }).catch(() => {});
      callLog(c, { out: false, video: !!b.video, cst: "missed" });
      return;
    }
    call = { id, peer: c.id, video: !!b.video, out: false, offer: String(b.sdp || "").slice(0, 20000), t0: 0, pq: okShieldKey(b.pq) ? b.pq : "" };
    showCall(`Incoming ${kind}`, true); ringStart(); notify(`Incoming ${kind}`);
    if (wakeAnswer > Date.now()) { wakeAnswer = 0; setTimeout(() => { if (call && call.id === id && !call.t0) acceptCall(); }, 300); } // "Answer" was tapped on the notice
    else if (document.hidden && NATIVE && NATIVE.callNote) try { NATIVE.callNote(true); } catch {}
    callSignal(c, { t: "ringing", id }).catch(() => {}); // the caller's screen switches from "Calling…" to "Ringing…"
    call.timeout = setTimeout(() => { if (call && call.id === id && !call.t0) endCall("Missed call", true); }, 45000);
    return;
  }
  if (!call || call.id !== id || call.peer !== c.id) return;
  if (b.t === "answer" && call.out && call.pc) { setCallStatus("Connecting…"); if (call.sh) { call.sh.setOn(b.pq === 1, true); shieldUI(); } call.pc.setRemoteDescription({ type: "answer", sdp: String(b.sdp || "").slice(0, 20000) }).catch(() => endCall("Call failed")); }
  else if (b.t === "reoffer" && !call.out && call.pc && typeof b.sdp === "string") reAnswer(c, id, b.sdp.slice(0, 20000));
  else if (b.t === "reanswer" && call.out && call.pc && typeof b.sdp === "string") { if (call.pc.signalingState === "have-local-offer") call.pc.setRemoteDescription({ type: "answer", sdp: b.sdp.slice(0, 20000) }).catch(() => {}); }
  else if (b.t === "iceask" && call.out && call.t0) { if (!call.reco) callLost(true); else iceRestart(); }
  else if (b.t === "ringing" && call.out && !call.t0 && !call.rang) { call.rang = true; if (!call.pc || call.pc.connectionState !== "connected") { setCallStatus("Ringing…"); ringBackStart(); } }
  else if (b.t === "decline") endCall("Declined");
  else if (b.t === "busy") endCall("Busy on another call");
  else if (b.t === "end") endCall(call.t0 ? "Call ended" : call.out ? "Call ended" : "Missed call", !call.t0 && !call.out);
}
async function reAnswer(c, id, sdp) {
  try {
    if (!call.reco) { call.reco = Date.now(); clearTimeout(call.recoT); call.recoT = setTimeout(() => { if (call && call.id === id && call.reco) endCall("Call dropped. Check your connection"); }, 25000); }
    await call.pc.setRemoteDescription({ type: "offer", sdp });
    await call.pc.setLocalDescription(await call.pc.createAnswer()); await iceDone(call.pc);
    if (call && call.id === id) await callSignal(c, { t: "reanswer", id, sdp: call.pc.localDescription.sdp });
  } catch {}
}
async function acceptCall() {
  if (!call || call.out) return;
  ringStop(); setCallStatus("Connecting…"); $("#call").classList.remove("ringing");
  syncSelf({ k: "callans", id: call.id }); // my other devices stop ringing
  const c = peer(call.peer), id = call.id, cfg = await getTurn();
  if (cfg.error || !relayOk(cfg)) return endCall("Couldn't connect");
  const media = await callMedia(call.video, () => acceptCall());
  if (!call || call.id !== id) { if (media) media.stream.getTracks().forEach((t) => t.stop()); return; }
  if (!media) { showCall(`Incoming ${call.video ? "video" : "voice"} call`, true); setCallStatus("Allow the microphone, then tap Accept"); return; } // keep the call waiting (it still ends after 45 s)
  call.stream = media.stream; call.video = media.video;
  call.speaker = !!call.video; applyAudioRoute();
  const mode = call.pq ? await shieldMode() : "";
  if (!call || call.id !== id) { media.stream.getTracks().forEach((t) => t.stop()); return; }
  call.sh = mode ? makeShield(mode, call.pq) : null; if (call.sh) call.sh.setOn(true, true);
  call.pc = await newPC(cfg, call.sh); call.stream.getTracks().forEach((t) => { const s = call.pc.addTrack(t, call.stream); if (call.sh) call.sh.send(s, call.pc); });
  showCall("Connecting…", false); shieldUI();
  try {
    await call.pc.setRemoteDescription({ type: "offer", sdp: call.offer });
    if (call.sh) preferVP8(call.pc);
    await call.pc.setLocalDescription(await call.pc.createAnswer()); await iceDone(call.pc);
    if (!call || call.id !== id) return;
    await callSignal(c, { t: "answer", id, sdp: call.pc.localDescription.sdp, ...(call.sh ? { pq: 1 } : {}) });
  } catch { endCall("Call failed"); }
}
// Call code: both phones turn the two encryption fingerprints of THIS call into 4 pictures. If you both see the
// same pictures, nobody is relaying the call in the middle. (Fingerprints already travel end-to-end encrypted.)
const CALL_EMOJI = ["🦊","🐘","🦉","🐢","🐬","🦋","🐝","🦁","🐼","🐧","🦀","🐙","🦒","🐫","🦓","🐿️","🍉","🍋","🍇","🍒","🥥","🌽","🥕","🍄","🌵","🌻","🌙","⭐","🔥","❄️","🌈","⚡","🎈","🎸","🥁","🎲","🧩","🪁","⚽","🏀","🚲","🚀","⛵","🚂","🏠","⛺","🗿","🔔","🔑","📚","✏️","🎁","💎","🧭","⏰","☂️","👑","🎩","🧢","👟","🧸","🪴","🍩","🍕"];
{ const ce = document.querySelector("#call .call-e2e"); if (ce) ce.dataset.orig = ce.innerHTML; }
async function callCode() {
  try {
    const fp = (sdp) => ((String(sdp || "").match(/a=fingerprint:\S+ ([0-9A-Fa-f:]+)/) || [])[1] || "").toUpperCase();
    const a = fp(call.pc.localDescription && call.pc.localDescription.sdp), b = fp(call.pc.remoteDescription && call.pc.remoteDescription.sdp);
    if (!a || !b) return "";
    const h = new Uint8Array(await subtle.digest("SHA-256", enc.encode("raazdar-call|" + [a, b].sort().join("|"))));
    return [0, 1, 2, 3].map((i) => CALL_EMOJI[h[i] & 63]).join(" ");
  } catch { return ""; }
}
// ---- calls on bad networks (7.14) ----
// Switching Wi-Fi ↔ mobile data, or a short dropout, no longer ends the call: the caller's phone
// finds a new path through the relay (an "ICE restart") and both carry on with the same encryption.
// The other side asks for it if its own network changed. Gives up after 25 seconds.
function callLost(hard) {
  if (!call || !call.pc) return;
  const id = call.id;
  if (!call.reco) {
    call.reco = Date.now(); clearTimeout(call.recoT);
    call.recoT = setTimeout(() => { if (call && call.id === id && call.reco) { callSignal(peer(call.peer), { t: "end", id }).catch(() => {}); endCall("Call dropped. Check your connection"); } }, 25000);
  }
  clearTimeout(call.iceT);
  call.iceT = setTimeout(() => { if (call && call.id === id && call.reco) iceRestart(); }, hard ? 0 : 2500); // a blip often heals itself
}
async function iceRestart() {
  if (!call || !call.pc || call.pc.signalingState === "closed") return;
  const c = peer(call.peer), id = call.id;
  if (!call.out) return callSignal(c, { t: "iceask", id }).catch(() => {}); // only the caller makes new offers (no clashes)
  if (call.restarting || call.pc.signalingState !== "stable") return;
  call.restarting = true;
  try {
    const cfg = await getTurn(); if (!cfg.error && relayOk(cfg)) try { call.pc.setConfiguration({ ...call.pc.getConfiguration(), iceServers: cfg.iceServers || [] }); } catch {}
    await call.pc.setLocalDescription(await call.pc.createOffer({ iceRestart: true })); await iceDone(call.pc);
    if (call && call.id === id) await callSignal(c, { t: "reoffer", id, sdp: call.pc.localDescription.sdp });
  } catch {}
  if (call && call.id === id) call.restarting = false;
}
function onNetChange() { // the phone switched networks: don't wait for the call to notice
  if (call && call.t0 && call.pc && !call.reco) iceRestart(); // a fresh path; the call keeps going on the old one meanwhile
}
window.addEventListener("online", onNetChange);
try { navigator.connection && navigator.connection.addEventListener("change", onNetChange); } catch {}
// voice first: on a weak network the phone protects the sound before the picture
function callPriorities(pc) {
  for (const s of pc.getSenders()) {
    if (!s.track) continue;
    try {
      const p = s.getParameters(); p.encodings = p.encodings && p.encodings.length ? p.encodings : [{}];
      for (const e of p.encodings) { e.priority = s.track.kind === "audio" ? "high" : "low"; e.networkPriority = e.priority; }
      if (s.track.kind === "video") p.degradationPreference = "balanced";
      s.setParameters(p).catch(() => {});
    } catch {}
  }
}
async function callQuality() { // shown on the call screen: "Weak connection"
  if (!call || !call.pc || !call.t0) return;
  try {
    const st = await call.pc.getStats(); let lost = 0, got = 0, rtt = 0;
    st.forEach((r) => {
      if (r.type === "inbound-rtp" && r.kind === "audio") { lost += r.packetsLost || 0; got += r.packetsReceived || 0; }
      if (r.type === "candidate-pair" && r.nominated && r.state === "succeeded") rtt = r.currentRoundTripTime || rtt;
    });
    const p = call.q || { lost: 0, got: 0 }, dl = lost - p.lost, dg = got - p.got; call.q = { lost, got };
    call.weak = (dg + dl > 20 && dl / (dg + dl) > 0.08) || rtt > 0.7;
  } catch {}
}
function onCallConnected() {
  if (!call || call.t0) return;
  callSound(); setTimeout(callSound, 1500); // make sure the other person's voice is playing
  callCode().then((code) => { const e = document.querySelector("#call .call-e2e"); if (e && code && call) { e.innerHTML = `${call.sh && call.sh.ok ? "🔐 Post-quantum · " : "🔒 "}Call code <b class="callcode">${code}</b><small>Read the pictures to each other. Same on both screens = no one in the middle.</small>`; } });
  clearTimeout(call.timeout); call.t0 = Date.now(); $("#call").classList.add("live"); ringBackStop();
  applyAudioRoute(); setTimeout(applyAudioRoute, 800);
  callPriorities(call.pc);
  call.tick = setInterval(() => { if ((Date.now() - call.t0) % 3000 < 1000) callQuality(); setCallStatus(fmtDur((Date.now() - call.t0) / 1000) + (call.reco ? " · Reconnecting…" : call.weak ? " · Weak connection" : "")); if (!$("#call-pill").classList.contains("hidden")) syncPill(); }, 1000); setCallStatus("0:00");
}
function hangUp() {
  if (!call) return;
  const c = peer(call.peer);
  if (c) callSignal(c, { t: !call.out && !call.t0 ? "decline" : "end", id: call.id }).catch(() => {});
  endCall(!call.out && !call.t0 ? "Declined" : "Call ended");
}
// Call history appears as a bubble (left = they called, right = you called); tap it to call back.
const fmtCallDur = (s) => (s < 60 ? Math.max(1, Math.round(s)) + " sec" : s < 3600 ? Math.round(s / 60) + " min" : Math.floor(s / 3600) + " hr " + Math.round((s % 3600) / 60) + " min");
function callLog(c, f) {
  if (!S || !c) return;
  const m = { mid: rid(), kind: "call", me: !!f.out, ...(f.out ? {} : { from: c.id }), video: !!f.video, dur: Math.round(f.dur || 0), cst: f.cst, ts: Date.now() };
  msgs(c.id).push(m); c.last = { text: preview(m), ts: m.ts, me: !!f.out };
  if (f.cst === "missed") c.unread = (c.unread || 0) + 1;
  persist(); renderList(); if (current === c.id) renderMessages();
}
function endCall(text, missed) {
  if (!call) return;
  const k = call; call = null;
  try { k.screen && k.screen.getTracks().forEach((t) => t.stop()); } catch {}
  $("#cb-screen").classList.remove("on");
  ringStop(); ringBackStop(); clearTimeout(k.timeout); clearInterval(k.tick); clearTimeout(k.recoT); clearTimeout(k.iceT);
  try { k.stream && k.stream.getTracks().forEach((t) => t.stop()); } catch {}
  try { k.pc && k.pc.close(); } catch {}
  try { k.sh && k.sh.wipe(); } catch {}
  applyAudioRoute();
  const cst = k.t0 ? "ok" : missed ? "missed" : k.out ? (text === "No answer" ? "noanswer" : text === "Declined" ? "declined" : /busy/i.test(text || "") ? "busy" : "cancelled") : "declined";
  if (S && conv(k.peer)) callLog(conv(k.peer), { out: k.out, video: k.video, dur: k.t0 ? (Date.now() - k.t0) / 1000 : 0, cst });
  setCallStatus(text); $("#call").classList.remove("ringing", "live");
  const ce = document.querySelector("#call .call-e2e"); if (ce) ce.innerHTML = ce.dataset.orig || ce.innerHTML;
  $("#call-btns-in").classList.add("hidden"); $("#call-btns-live").classList.add("hidden");
  $("#call-pill").classList.add("hidden");
  setTimeout(() => { if (!call) { $("#call").classList.add("hidden"); $("#call-remote").srcObject = null; $("#call-local").srcObject = null; $("#call-sound").srcObject = null; $("#call-tapsound").classList.add("hidden"); } }, 1300);
  if (k.t0 && IS_IOS && !NATIVE && S && !S.settings.iosPermTip) setTimeout(iosPermTip, 1600);
}
// iPhone in Safari asks for the microphone (and camera) on every call unless the site is set to Allow.
// Shown once, after the first call that worked. The iPhone app asks only once, like any app.
function iosPermTip() {
  if (call || gcall || !S || !$("#modal").classList.contains("hidden")) return;
  S.settings.iosPermTip = 1; persist();
  modal("Stop iPhone asking every call", STANDALONE
    ? `<p class="small">When Raazdar is opened from the Home Screen, iPhone asks for the microphone and camera again each time you open it. That's Apple's rule for websites, and no website can change it.</p><p class="small">The <b>Raazdar iPhone app</b> (coming to the App Store) asks only once.</p>`
    : `<p class="small">Safari asks for the microphone and camera on every call unless you allow them for Raazdar once:</p>
      <ol class="small plist"><li>Tap <b>aA</b> (or the ☰ page menu) next to the web address</li><li>Tap <b>Website Settings</b></li><li>Set <b>Camera</b> and <b>Microphone</b> to <b>Allow</b></li></ol>
      <p class="small muted">This is only for raazdar.app, not other websites. The Raazdar iPhone app (coming to the App Store) asks only once.</p>`,
    [["OK", () => {}, "primary"]]);
}
// Earpiece vs loudspeaker. Voice calls start on the earpiece and video calls on the speaker, like a normal phone.
// Start the other person's sound; if the phone blocks it, retry and offer a button to tap.
// iPhone, video call, and a picture is really arriving: the sound stays with the picture (loudspeaker)
const iosVideoSound = () => { try { const v = $("#call-remote"); return !!(IS_IOS && call && call.video && v && v.srcObject && v.srcObject.getVideoTracks().some((t) => t.readyState === "live" && !t.muted)); } catch { return false; } };
// The other person's voice plays from its own audio player on every voice call, on every phone. (iPhone
// versions before 7.9.26 played it from the hidden video element with a blank picture added; iPhone's player
// waits for a first picture that a blank one never sends, so voice calls were silent there.) On iPhone, while a
// real picture is arriving in a video call, the sound stays with the picture, which plays on the loudspeaker.
function routeSound() {
  const v = $("#call-remote"), snd = $("#call-sound"); if (!call || !v) return;
  const st = v.srcObject;
  if (iosVideoSound()) { v.muted = false; if (snd && snd.srcObject) snd.srcObject = null; }
  else { v.muted = true; if (snd && st && snd.srcObject !== st) snd.srcObject = st; }
  callSound(); webRoute();
}
const soundEl = () => (iosVideoSound() ? $("#call-remote") : $("#call-sound"));
function callSound() {
  const el = soundEl(), v = $("#call-remote"); if (!call || !el || !el.srcObject) return;
  if (v && v !== el && v.srcObject && v.paused) v.play().catch(() => {}); // the picture (muted)
  if (!el.paused) { $("#call-tapsound").classList.add("hidden"); return; }
  el.play().then(() => $("#call-tapsound").classList.add("hidden")).catch(() => $("#call-tapsound").classList.remove("hidden"));
}
// The Android app can choose the earpiece; iPhone Safari is asked for a phone-call style audio session.
const CAN_ROUTE = !!(NATIVE && NATIVE.callAudio);
let webOuts = null;
// Browser routing (iPhone Safari 18+ and some Android browsers): choose earpiece / speaker / Bluetooth by device
async function webRoute() {
  const el = soundEl(); if (!call || !el || !el.setSinkId || CAN_ROUTE) return false;
  try {
    const outs = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === "audiooutput" && d.deviceId);
    webOuts = outs.length > 1 ? outs : null; if (!webOuts) return false;
    const bt = outs.find((d) => /airpod|bluetooth|headphone|headset|beats|buds/i.test(d.label));
    const spk = outs.find((d) => /speaker/i.test(d.label)), ear = outs.find((d) => /iphone|receiver|earpiece|handset|phone/i.test(d.label) && !/speaker/i.test(d.label));
    const want = call.speaker ? spk : bt || ear;
    if (want && el.sinkId !== want.deviceId) await el.setSinkId(want.deviceId);
    const b = $("#cb-spk"); if (b && spk && (ear || bt)) b.classList.remove("hidden");
    return true;
  } catch { return false; }
}
function applyAudioRoute() {
  const mode = call && call.stream ? (call.speaker ? "speaker" : "earpiece") : "off";
  try { if (CAN_ROUTE) NATIVE.callAudio(mode); } catch {}
  try { if (navigator.audioSession) navigator.audioSession.type = mode === "off" ? "auto" : "play-and-record"; } catch {}
  const b = $("#cb-spk"); if (b) { b.classList.toggle("hidden", !CAN_ROUTE && !webOuts); b.classList.toggle("on", !!(call && call.speaker)); }
  if (call) webRoute();
}
function toggleSpeaker() {
  if (!call) return;
  if (!CAN_ROUTE && !webOuts) return speakerHelp();
  call.speaker = !call.speaker; applyAudioRoute();
}
// Browsers don't let a web page choose earpiece or loudspeaker. Say what does work, on top of the call screen.
function speakerHelp() {
  if (IS_IOS) modal("Speaker or earpiece", `<p class="small">iPhone decides this for web pages. To switch:</p><ol class="small plist"><li>Swipe down from the <b>top-right corner</b> to open Control Centre</li><li>Press and hold the <b>music / audio card</b>, then tap the <b>AirPlay icon</b> (triangle with circles)</li><li>Choose <b>iPhone</b> (earpiece), <b>Speaker</b> or your <b>AirPods</b></li></ol><p class="muted small">Or simply turn the volume up with the side buttons.</p>`, [["OK", () => {}, "primary"]]);
  else modal("Speaker or earpiece", `<p class="small">In a web browser, your phone decides where call sound plays (usually the loudspeaker), and a website can't switch it. Use the <b>volume buttons</b> to make it louder.</p><p class="small">The <b>Raazdar app</b> has a real Speaker button that switches between earpiece and loudspeaker, and it blocks screenshots.</p>`,
    [...(NATIVE ? [] : [["Get the Raazdar app", () => { openExternal(BASE().replace(/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?/, "https://raazdar.app") + "/download#android"); }, "primary"]]), ["OK", () => {}]]);
  $("#modal").classList.add("over-call");
}
function minimiseCall() { if (!call) return; $("#call").classList.add("hidden"); $("#call-pill").classList.remove("hidden"); syncPill(); }
function syncPill() { const t = $("#cp-text"); if (!t || !call) return; const c = peer(call.peer); t.textContent = `${c ? displayName(c) : "Call"} · ${$("#call-status").textContent} · tap to return`; }
function toggleTrack(kind, btn) {
  if (!call || !call.stream) return;
  const tr = call.stream.getTracks().filter((t) => t.kind === kind); const on = !tr.every((t) => !t.enabled);
  tr.forEach((t) => (t.enabled = !on)); btn.classList.toggle("off", on);
}
// Screen sharing (desktop browsers and the desktop app): replaces the camera picture, still end-to-end encrypted
const SCREEN_OK = () => !NATIVE && !!(navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia) && !/Android|iPhone|iPad/.test(navigator.userAgent);
async function toggleScreen() {
  if (!call || !call.pc || !call.video) return;
  const sender = call.pc.getSenders().find((x) => x.track && x.track.kind === "video") || call.pc.getSenders().find((x) => x.track === null);
  if (!sender) return toast("Screen sharing isn't available in this call");
  if (call.screen) {
    const ds = call.screen; call.screen = null; ds.getTracks().forEach((t) => t.stop());
    await sender.replaceTrack(call.stream.getVideoTracks()[0] || null).catch(() => {});
    $("#call-local").srcObject = call.stream; $("#cb-screen").classList.remove("on"); return;
  }
  try {
    const ds = await navigator.mediaDevices.getDisplayMedia({ video: true, audio: false }), t = ds.getVideoTracks()[0];
    await sender.replaceTrack(t); call.screen = ds; $("#call-local").srcObject = ds; $("#cb-screen").classList.add("on");
    t.onended = () => { if (call && call.screen === ds) toggleScreen(); };
  } catch { toast("Screen sharing cancelled"); }
}
async function flipCamera() {
  if (!call || !call.video || !call.pc) return;
  call.facing = call.facing === "environment" ? "user" : "environment";
  try {
    const s2 = await navigator.mediaDevices.getUserMedia({ video: { facingMode: call.facing } });
    const nt = s2.getVideoTracks()[0], sender = call.pc.getSenders().find((x) => x.track && x.track.kind === "video");
    if (sender) await sender.replaceTrack(nt);
    call.stream.getVideoTracks().forEach((t) => { t.stop(); call.stream.removeTrack(t); }); call.stream.addTrack(nt);
    $("#call-local").srcObject = call.stream;
  } catch { toast("Couldn't switch camera"); }
}

// ---------------- block & report ----------------
function toggleBlock(id) {
  S.blocked = S.blocked || {};
  if (S.blocked[id]) { delete S.blocked[id]; persist(); renderList(); if (current) renderMessages(); return toast("Unblocked"); }
  modal("Block " + esc(memberName(id)) + "?", `<p class="small">You won't receive their messages, calls or group messages. They aren't told. You can unblock any time from the chat menu.</p>`,
    [["Block", () => { S.blocked[id] = Date.now(); persist(); renderList(); if (current) renderMessages(); toast("Blocked"); }, "danger"], ["Cancel", () => {}]]);
}
function reportDialog(id) {
  const theirs = (S.msgs[id] || []).filter((m) => !m.me && !m.sys && m.text).slice(-5);
  modal("Report " + esc(memberName(id)), `<p class="small">We can't read anyone's messages, so a report only contains what <b>you</b> choose to send us. It goes straight to our Grievance Officer, without your Raazdar ID.</p>
    <select id="rp-cat" class="mt"><option value="abuse">Abuse or harassment</option><option value="scam">Scam or fraud</option><option value="child">Child safety (urgent)</option><option value="other">Something else</option></select>
    <textarea id="rp-why" rows="3" placeholder="What happened?"></textarea>
    <p class="small warn hidden" id="rp-childw">Never forward or save the images, even to report them. Describe what happened. Please also report it at cybercrime.gov.in or call 1930.</p>
    ${theirs.length ? `<label class="opt"><input type="checkbox" id="rp-inc" /> Include their last ${theirs.length} message${theirs.length > 1 ? "s" : ""} as evidence</label>` : ""}
    <label class="opt"><input type="checkbox" id="rp-block" checked /> Also block this ID</label>`,
    [["Send report", async () => {
      const lines = [`Reason: ${$("#rp-why").value.trim() || "(not given)"}`];
      if ($("#rp-inc") && $("#rp-inc").checked) lines.push("", "Their messages (forwarded by the reporter):", ...theirs.map((m) => `[${new Date(m.ts).toISOString()}] ${m.text}`));
      if ($("#rp-block").checked) { S.blocked = S.blocked || {}; S.blocked[id] = Date.now(); persist(); renderList(); }
      try {
        const r = await fetch(BASE() + "/api/report", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ cat: $("#rp-cat").value, about: id, text: lines.join("\n").slice(0, 6000), src: "app" }) });
        const j = await r.json().catch(() => ({})); if (!r.ok || !j.ticket) throw new Error(j.error || "Couldn't send");
        modal("Report sent ✓", `<p>Ticket <b>${esc(j.ticket)}</b>. We acknowledge within 24 hours and resolve within 15 days.</p><p class="small">To check progress, open raazdar.app/report and enter the ticket with this private key:</p><textarea class="keybox" rows="2" readonly>${esc(j.token)}</textarea>`, [["Copy ticket and key", () => { copy(`Raazdar report\nTicket: ${j.ticket}\nPrivate key: ${j.token}\nCheck status: https://raazdar.app/report#t=${j.ticket}&k=${encodeURIComponent(j.token)}`, "Copied"); return true; }, "primary"], ["Done", () => {}]]);
        return true;
      } catch (e) { // offline or server busy: fall back to email
        const a = document.createElement("a"); a.href = "mailto:privacy@raazdar.app?subject=" + encodeURIComponent("Abuse report: " + id) + "&body=" + encodeURIComponent([`Reported Raazdar ID: ${id}`, ...lines].join("\n").slice(0, 1800));
        a.click(); toast("Couldn't reach the server. Opening your email app…");
      }
    }, "primary"], ["Cancel", () => {}]]);
  $("#rp-cat").onchange = () => $("#rp-childw").classList.toggle("hidden", $("#rp-cat").value !== "child");
}
function timerDialog() {
  const c = conv(current);
  if (c.gid && c.admin !== S.me.id) return toast("Only the group admin can change this");
  modal("Disappearing messages", `<p class="muted small">New messages vanish from both devices after this time.</p>` +
    TIMERS.map(([ms, l]) => `<label class="opt"><input type="radio" name="tmr" value="${ms}" ${(c.timer || 0) === ms ? "checked" : ""}/> ${l}</label>`).join(""),
    [["Save", async () => {
      const v = +document.querySelector("input[name=tmr]:checked").value; if (v === (c.timer || 0)) return;
      c.timer = v;
      msgs(c.gid || c.id).push({ mid: rid(), sys: true, text: v ? `You turned on disappearing messages (${timerLabel(v)})` : "You turned off disappearing messages", ts: Date.now() });
      persist(); renderMessages();
      if (c.gid) await pushGroupState(c); else await post(c, { k: "timer", mid: rid(), timer: v, name: S.me.name }).catch((e) => toast(e.message));
    }, "primary"], ["Cancel", () => {}]]);
}
async function safetyNumber(c) { // v2 (Dec 2026, RZ-B0FC28): covers the post-quantum identity keys too, and uses the full digit range
  const me = [S.me.signPub, S.me.dsa || "", S.me.ikem || ""].join(","), them = [c.sign, c.dsa || "", c.ikem || ""].join(",");
  const h = new Uint8Array(await subtle.digest("SHA-384", enc.encode("rzsafety2|" + [me, them].sort().join("|"))));
  const g = []; for (let i = 0; i < 48; i += 4) g.push(String((((h[i] << 24) >>> 0) + (h[i + 1] << 16) + (h[i + 2] << 8) + h[i + 3]) % 100000).padStart(5, "0"));
  return g.slice(0, 6).join(" ") + "\n" + g.slice(6).join(" ");
}
async function safetyDialog() {
  const c = S.contacts[current]; if (!c) return;
  const ver = c.verified === c.sign, sn = await safetyNumber(c);
  modal(ver ? "✅ Verified contact" : "Safety number", `<p class="muted small">Meet ${esc(displayName(c))} in person or on a video call, and compare these 60 digits. Each of you sees the same number only if you're truly talking to each other. If they match, tap <b>Mark as verified</b>.</p>
    <div class="safety" id="sn"></div>
    <p class="muted small">This covers your messages <b>and</b> calls with this person. During a call you'll also see a 4-picture call code you can read out to each other.</p>`,
    ver ? [["Close", () => {}, "primary"], ["Remove verification", () => { delete c.verified; sysMsg(c.id, `You removed the verification of ${displayName(c)}`); persist(); renderMessages(); }]]
        : [["Mark as verified", () => { c.verified = c.sign; sysMsg(c.id, `✅ You verified ${displayName(c)}'s safety number`); persist(); renderMessages(); }, "primary"], ["Close", () => {}]]);
  $("#sn").innerText = sn;
}
function renameContact() {
  const c = S.contacts[current];
  modal("Rename contact", `<input id="cname" maxlength="30" />`, [["Save", () => { c.customName = $("#cname").value.trim(); persist(); renderList(); renderMessages(); }, "primary"], ["Cancel", () => {}]]);
  $("#cname").value = c.customName || ""; $("#cname").placeholder = c.name || "Name";
}
function deleteChat() {
  const c = conv(current); if (c.gid) return leaveGroup(c);
  modal("Delete chat?", `<p>Delete all messages with ${esc(displayName(c))} from this device?</p>`,
    [["Delete", () => { delete S.contacts[c.id]; delete S.msgs[c.id]; persist(); closeChat(); }, "danger"], ["Cancel", () => {}]]);
}
// ---------------- notifications (opt-in, content-free wake-ups) ----------------
const CAN_PUSH = !NATIVE && "serviceWorker" in navigator && "PushManager" in window && window.isSecureContext;
const IS_IOS = /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const STANDALONE = (window.matchMedia && matchMedia("(display-mode: standalone)").matches) || navigator.standalone === true;
const b64u = (s) => { s = String(s).replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return unb64(s); };
const toB64u = (u8) => b64(u8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
async function syncPush() {
  if (!CAN_PUSH || !S || !S.settings.push || !("Notification" in window) || Notification.permission !== "granted") return;
  try {
    const reg = await navigator.serviceWorker.ready;
    const { key } = await (await fetch(BASE() + "/api/vapid")).json();
    let sub = await reg.pushManager.getSubscription();
    if (sub) { const cur = sub.options && sub.options.applicationServerKey ? toB64u(new Uint8Array(sub.options.applicationServerKey)) : ""; if (cur !== key) { await sub.unsubscribe(); sub = null; } }
    if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64u(key) });
    const keys = (sub.toJSON && sub.toJSON().keys) || null; // the server encrypts "call"/"msg" to these, so Apple/Google can't read it
    // and, inside that, with a 256-bit key only this browser and our server hold (quantum-safe, 7.13)
    let pk = null; try { pk = await IDB_RAW.get("pushk"); if (!(pk instanceof Uint8Array) || pk.length !== 32) { pk = rand(32); await IDB_RAW.set("pushk", pk); } } catch { pk = null; }
    if (inbox && inbox.readyState === 1 && ready) inbox.send(JSON.stringify({ t: "push", endpoint: sub.endpoint, ...(keys && keys.p256dh && keys.auth ? { keys: { p256dh: keys.p256dh, auth: keys.auth } } : {}), ...(pk ? { pk: b64(pk) } : {}) }));
  } catch {}
}
async function pushOff() {
  S.settings.push = false; persist();
  try { const sub = await (await navigator.serviceWorker.ready).pushManager.getSubscription(); if (sub) await sub.unsubscribe(); } catch {}
  try { if (inbox && ready) inbox.send(JSON.stringify({ t: "push", endpoint: null })); } catch {}
}
function enableNotifs() {
  if (WAKE_OK()) return wakeDialog();
  if (IOS_APP) return modal("Notifications", `<p class="small">In the iPhone app, calls and messages will ring when Raazdar is closed from the App Store version (it needs Apple's push service, which is set up with the App Store listing).</p><p class="small muted">Until then, keep Raazdar open for calls, or use Raazdar from the Home Screen in Safari with notifications on.</p>`, [["OK", () => {}]]);
  if (!("Notification" in window) && !CAN_PUSH) return toast("Notifications aren't supported in this browser");
  const on = !!S.settings.push && Notification.permission === "granted";
  const iosNote = IS_IOS && !STANDALONE ? `<p class="small warn">On iPhone, first add Raazdar to your Home Screen (Share → Add to Home Screen), then open it from there and turn this on.</p>` : "";
  modal("Notifications", `<p class="small">Get told when a message arrives, even when Raazdar is closed.</p>
    <div class="kv"><b>Shows</b><span>Only “Incoming Raazdar call” or “New message”. Never a name, ID or message text.</span><b>How</b><span>Our server sends a wake-up signal through Apple's, Google's or Mozilla's push service, encrypted so that they can't read even that. They learn only that something arrived, not who sent it or what it says.</span></div>${iosNote}
    <p class="small muted">Status: ${on ? "<b>On</b>" : "Off"}</p>`,
    [[on ? "Turn off" : "Turn on", async () => {
      if (on) { await pushOff(); return toast("Notifications off"); }
      const p = await Notification.requestPermission();
      if (p !== "granted") return toast("Notifications are blocked. Allow them in your phone's settings");
      if (!CAN_PUSH) return toast("On, while Raazdar is open");
      S.settings.push = true; persist(); await syncPush(); toast("On. Notifications never show names or text");
    }, "primary"], ["Close", () => {}]]);
}

// ---------------- Android app: ring when Raazdar is closed (no Google) ----------------
// The app keeps a quiet private connection to the Raazdar server (see WakeService.kt). When a call or message
// waits, the server sends one word ("call" or "msg"). Off while Hide my IP is on: that connection isn't via Tor.
const WAKE_OK = () => !!(NATIVE && NATIVE.wakeOn && NATIVE.wakeState);
const wakeInfo = () => { try { return JSON.parse(NATIVE.wakeState()) || {}; } catch { return {}; } };
function wakeSync() {
  if (!WAKE_OK() || !S || !inbox || inbox.readyState !== 1 || !ready) return;
  const st = wakeInfo(), base = BASE();
  if (S.settings.wake && !TOR_ON() && /^(https:\/\/|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$)/.test(base)) { // (the app itself accepts https only)
    if (!S.wakeTok) { S.wakeTok = toB64u(rand(32)); persist(); }
    inbox.send(JSON.stringify({ t: "wake", token: S.wakeTok }));
    try { NATIVE.wakeOn(base + "/api/wake/" + S.wakeTok); } catch {}
  } else if (st.on || S.wakeTok) {
    try { NATIVE.wakeOff(); } catch {}
    if (S.wakeTok) { inbox.send(JSON.stringify({ t: "wake", token: null })); delete S.wakeTok; persist(); }
  }
}
let wakeAsk = false;
function wakeNext() { // after notifications are allowed: let Raazdar run in the background (many phones cut it otherwise)
  if (!wakeAsk) return; wakeAsk = false;
  const st = wakeInfo(); if (!st.battery) try { NATIVE.wakeBattery(); } catch {}
}
window.onWakeState = () => { wakeNext(); if (!$("#modal").classList.contains("hidden") && $("#modal").dataset.k === "wake") wakeDialog(); };
function wakeDialog() {
  const st = wakeInfo(), on = !!S.settings.wake, tor = TOR_ON();
  const yes = (b) => (b ? "✓ Yes" : "✗ No");
  modal("Ring when Raazdar is closed", `<p class="small">Calls ring like a normal phone call and new messages show a notice, even when Raazdar is closed or locked.</p>
    <div class="kv"><b>Shows</b><span>“Incoming Raazdar call” or “New message”. Never a name, ID or message text.</span><b>How</b><span>A quiet private connection to the Raazdar server. No Google, no Apple. Uses very little battery.</span></div>
    ${tor ? `<p class="small warn">Paused while <b>Hide my IP</b> is on: this connection doesn't go through Tor, so it would show your IP to our server. Keep Raazdar open for calls, or turn Hide my IP off.</p>` : ""}
    ${on && !tor ? `<div class="kv"><b>Notifications allowed</b><span>${yes(st.notif)}</span><b>Runs in background</b><span>${yes(st.battery)}</span><b>Shows over lock screen</b><span>${yes(st.fullscreen)}</span></div>
    ${!st.notif || !st.battery || !st.fullscreen ? `<p class="small">For calls to ring every time, switch on anything marked ✗.</p>` : `<p class="small">All set ✓</p>`}` : ""}
    <p class="small muted">Android shows a small “Ready for calls” notice while this is on. You can hide it: long-press it → turn off “Ready for calls”.</p>`,
    on ? [...(!tor && !st.notif ? [["Allow notifications", () => { try { NATIVE.openSettings(); } catch {} }, "primary"]] : []),
          ...(!tor && !st.battery ? [["Allow in background", () => { try { NATIVE.wakeBattery(); } catch {} }, st.notif ? "primary" : "ghost"]] : []),
          ...(!tor && !st.fullscreen ? [["Allow over lock screen", () => { try { NATIVE.wakeFullScreen(); } catch {} }]] : []),
          ["Turn off", () => { S.settings.wake = false; persist(); wakeSync(); renderYou(); toast("Ring when closed: off"); }, "danger"], ["Close", () => {}]]
       : [["Turn on", () => wakeTurnOn(), "primary"], ["Not now", () => {}]]);
  $("#modal").dataset.k = "wake";
}
function wakeTurnOn() {
  S.settings.wake = true; persist(); renderYou();
  if (TOR_ON()) return toast("Saved. It starts when Hide my IP is off");
  wakeAsk = true; wakeSync();
  setTimeout(() => { if (wakeInfo().notif) wakeNext(); }, 900); // notifications already allowed: go straight to the battery step
  toast("On. Calls will ring when Raazdar is closed");
}
function wakeOffer() { // once, after the update: most people expect calls to ring like WhatsApp
  if (!WAKE_OK() || !S || S.settings.wake !== undefined || TOR_ON() || S.guest) return;
  if (!$("#modal").classList.contains("hidden") || call || gcall) return setTimeout(wakeOffer, 20e3);
  modal("Hear calls when Raazdar is closed?", `<p class="small">Turn this on and calls ring like a normal phone call, even when Raazdar is closed. New messages show “New message”, never a name or text.</p><p class="small muted">It uses a quiet private connection to the Raazdar server, not Google. You can change it in You → Ring when closed.</p>`,
    [["Turn on", () => wakeTurnOn(), "primary"], ["Not now", () => { S.settings.wake = false; persist(); renderYou(); }]]);
  $("#modal").dataset.k = "wake";
}
// What opened the app: a call notice ("call", or "answer" = answer it straight away) or a Raazdar link / QR code.
let wakeAnswer = 0;
function takeNative() {
  if (!NATIVE || !S) return;
  try {
    const w = NATIVE.takeWake ? String(NATIVE.takeWake() || "") : "";
    if (w === "answer") { if (call && !call.out && !call.t0) acceptCall(); else wakeAnswer = Date.now() + 15e3; } // just long enough for the call that rang to reconnect (RZ-A37189)
  } catch {}
  try {
    const l = NATIVE.takeLink ? String(NATIVE.takeLink() || "") : "";
    if (l) { const o = JSON.parse(l); if (o.add) { if (o.add === S.me.id) toast("That's your own Raazdar ID"); else addContact(o.add).catch((e) => toast(e.message)); } if (o.setup || o.team || o.grp) takeWorkLinks({ setup: o.setup, team: o.team, grp: o.grp }); }
  } catch {}
}
window.onNativeIntent = () => { if (S && started) takeNative(); };

// ---------------- move to a new device ----------------
function moveDialog() {
  modal("Move to a new device", `<p class="small">Creates a one-time link (and QR code) that carries your account to another phone or computer. It works <b>once</b>, expires in <b>10 minutes</b>, and still needs your passcode.</p>
    <p class="small">Want to keep using <b>this</b> device too? Use <b>Linked devices</b> instead. Moving is for a new phone that replaces this one.</p>
    <p class="small muted">The link holds a secret key after the “#”, which never reaches our server. We only ever see scrambled data.</p>
    <div id="mv-out"></div><p id="mv-err" class="err"></p>`,
    [["Create transfer link", async () => {
      try {
        err("#mv-err", "Preparing…"); await flush();
        const backup = "GHOST3:" + btoa(toB64Blob(await IDB.get(slot)));
        const k = rand(32), iv = rand(12), ck = await subtle.importKey("raw", k, { name: "AES-GCM" }, false, ["encrypt"]);
        const blob = b64(concat(iv, await aesEnc(ck, iv, enc.encode(backup), enc.encode("gc-move"))));
        const r = await fetch(BASE() + "/api/move", { method: "POST", headers: { "Content-Type": "application/json", "X-Upload-Token": await uploadToken("move") }, body: JSON.stringify({ blob }) });
        const j = await r.json().catch(() => ({})); if (!r.ok || !j.token) throw new Error("Couldn't reach the server");
        const link = BASE() + "/app#move=" + j.token + "." + toB64u(k);
        err("#mv-err", "");
        $("#mv-out").innerHTML = `<div class="qr">${self.QR ? QR(link, "#141210") : ""}</div><textarea class="keybox" id="mv-link" rows="3" readonly></textarea>
          <p class="small">On the new device: scan this, or open the link, then enter your passcode. <b>Afterwards, erase this device</b> so only one device uses your ID.</p>`;
        const t = $("#mv-link"); t.value = link; t.onclick = () => t.select();
        const a = $("#modal-actions"); a.innerHTML = "";
        for (const [l, fn, cls] of [["Copy link", () => copy(link, "Link copied"), "primary"], ["Done. Erase this device", () => eraseAfterMove(), "danger"], ["Close", () => closeModal(), ""]]) {
          const b = document.createElement("button"); b.className = "btn " + (cls || "ghost"); b.textContent = l; b.onclick = fn; a.appendChild(b);
        }
        return true;
      } catch (e) { return err("#mv-err", e.message || "Something went wrong"); }
    }, "primary"], ["Cancel", () => {}]]);
}
function a2hsDialog() {
  modal("Add to Home Screen", `<ol class="small"><li>Tap the <b>Share</b> button in Safari (the square with an arrow).</li><li>Scroll down and tap <b>Add to Home Screen</b>, then <b>Add</b>.</li><li>Open Raazdar from the new icon and unlock it there.</li></ol>
    <p class="muted small">Your account stays in this Safari copy until you move it. Before switching, save an <b>Encrypted backup</b> (You → Encrypted backup) and restore it in the Home Screen app.</p>`,
    [["Encrypted backup", () => backupDialog(), "primary"], ["Close", () => {}]]);
}
// ---------------- linked devices ----------------
// Open the same Raazdar ID on up to 4 more devices. Each device gets its own keys and its own encrypted
// sessions; your contacts' apps send each device its own sealed copy. The list is signed by your identity key.
async function signDevList(devs) {
  const ts = Math.max(Date.now(), ((S.dl && +S.dl.ts) || 0) + 1);
  const msg = enc.encode(`rzdevs1|${S.me.id}|${ts}|${devs.join(",")}`), sig = await subtle.sign(SIG, K.sign, msg);
  return { ts, devs, sig: b64(sig), ...(D87() && S.me.dsaPriv ? { ds: dsaSign(msg) } : {}) };
}
async function sendDevs(dl) {
  const f = await devsFrame(dl);
  return new Promise((res) => { if (!ready) return res({ ok: false }); devsWait = res; inbox.send(f); setTimeout(() => { if (devsWait === res) { devsWait = null; res({ ok: false }); } }, 8000); });
}
function devicesDialog() {
  const devs = (S.dl && S.dl.devs) || [], names = S.devNames || {};
  const row = (d) => `<div class="kv"><b>${esc(names[d] || "Linked device")}</b><span>${d === myDev() ? "This device" : `<button class="btn btn-sm ghost" data-unlink="${d}">Remove</button>`}</span></div>`;
  modal("Linked devices", `
    <p class="small">Use your Raazdar ID on a computer or tablet as well. Each device has its <b>own keys</b>, and every message is sealed separately for each device, end to end. Your safety number doesn't change.</p>
    <div class="kv"><b>${myDev() ? "Main phone" : "This phone (main)"}</b><span>✓</span></div>
    ${devs.map(row).join("") || `<p class="muted small">No linked devices yet.</p>`}
    <p class="muted small">A linked device can read and send messages as you. Only link devices you own, and remove any you lose. Chats from before linking are copied once; reactions, edits and deletions made on one device don't appear on the others yet.</p>
    ${!myDev() && devs.length < 4 ? `<input id="dv-name" maxlength="30" placeholder="Name for the new device, e.g. Office laptop" />` : ""}
    <p id="dv-err" class="err"></p><div id="dv-out"></div>`,
    myDev() ? [["Unlink this device", () => unlinkSelfDialog(), "danger"], ["Close", () => {}]]
      : devs.length >= 4 ? [["Close", () => {}]]
      : [["Link a new device", () => linkDevice(), "primary"], ["Close", () => {}]]);
  for (const b of document.querySelectorAll("[data-unlink]")) b.onclick = () => unlinkDevice(b.dataset.unlink);
}
async function linkDevice(opt = {}) {
  const errBox = opt.onion ? "#iot-err" : "#dv-err";
  try {
    if (!ready) throw new Error("Connect to the internet first");
    const name = opt.onion ? "Onion Browser (iPhone)" : (($("#dv-name") || {}).value || "").trim().slice(0, 30) || "Computer";
    err(errBox, "Preparing…"); await flush();
    const d = Array.from(rand(6), (x) => "abcdefghijklmnopqrstuvwxyz0123456789"[x % 36]).join("");
    const dl = await signDevList([...((S.dl && S.dl.devs) || []), d]);
    const r = await sendDevs(dl); if (!r.ok) throw new Error("Couldn't reach the server");
    S.dl = dl; S.devNames = { ...(S.devNames || {}), [d]: name }; persist(); selfKeysC = null;
    // the new device's copy: same ID and chats, but NO keys or sessions of this phone (it makes its own)
    const st = structuredClone(S); st.me = { ...st.me, dev: d, fresh: true }; delete st.me.mkPriv; st.spks = []; st.sessions = {}; st.outbox = []; st.sched = []; st.reminders = []; // the main-phone key stays on this phone
    const backup = "GHOST3:" + btoa(toB64Blob(await sealVault(st)));
    const k = rand(32), iv = rand(12), ck = await subtle.importKey("raw", k, { name: "AES-GCM" }, false, ["encrypt"]);
    const blob = b64(concat(iv, await aesEnc(ck, iv, enc.encode(backup), enc.encode("gc-move"))));
    const up = await fetch(BASE() + "/api/move", { method: "POST", headers: { "Content-Type": "application/json", "X-Upload-Token": await uploadToken("move") }, body: JSON.stringify({ blob }) });
    const j = await up.json().catch(() => ({})); if (!up.ok || !j.token) throw new Error("Couldn't reach the server");
    const link = BASE() + "/app#link=" + j.token + "." + toB64u(k);
    if (opt.onion) { // straight into Onion Browser, at Raazdar's Tor address (onionbrowser:// opens http:// there)
      const ob = `onionbrowser://${opt.onion}/app#link=${j.token}.${toB64u(k)}`; linkDevice.last = ob;
      err(errBox, "");
      $("#modal-body").insertAdjacentHTML("beforeend", `<p class="small mt">If Onion Browser didn't open, make sure it's installed and has connected to Tor, then tap <b>Open in Onion Browser</b>. The link works once and expires in 10 minutes.</p>`);
      const a = $("#modal-actions"); a.innerHTML = "";
      for (const [l, fn, cls] of [["Open in Onion Browser", () => { location.href = ob; }, "primary"], ["Get Onion Browser", () => openExternal(OB_STORE), ""], ["Done", () => closeModal(), ""]]) {
        const b = document.createElement("button"); b.className = "btn " + (cls || "ghost"); b.textContent = l; b.onclick = fn; a.appendChild(b);
      }
      location.href = ob;
      return true;
    }
    err("#dv-err", "");
    $("#dv-out").innerHTML = `<div class="qr">${self.QR ? QR(link, "#141210") : ""}</div><textarea class="keybox" id="dv-link" rows="3" readonly></textarea>
      <p class="small">On the other device, scan this QR code or open the link (or open <b>raazdar.app/app</b> → <b>Restore from encrypted backup</b> and paste it), then enter <b>your passcode</b>. The link works once and expires in 10 minutes.</p>`;
    const t = $("#dv-link"); t.value = link; t.onclick = () => t.select();
    const a = $("#modal-actions"); a.innerHTML = "";
    for (const [l, fn, cls] of [["Copy link", () => copy(link, "Link copied"), "primary"], ["Done", () => closeModal(), ""]]) {
      const b = document.createElement("button"); b.className = "btn " + (cls || "ghost"); b.textContent = l; b.onclick = fn; a.appendChild(b);
    }
    return true;
  } catch (e) { return err(errBox, e.message || "Something went wrong"); }
}
function announceDevices() { // tell contacts' apps to fetch my new device list now (old apps simply ignore it)
  for (const c of Object.values({ ...(S.hidden || {}), ...S.contacts })) post(c, { k: "heal", devs: 1, mid: rid() }).catch(() => {});
}
async function unlinkDevice(d) {
  modal("Remove this device?", `<p>“${esc((S.devNames || {})[d] || "Linked device")}” will stop receiving messages at once and erase its copy when it next goes online.</p>`,
    [["Remove", async () => {
      const dl = await signDevList(((S.dl && S.dl.devs) || []).filter((x) => x !== d));
      const r = await sendDevs(dl); if (!r.ok) { toast("Couldn't reach the server"); return; }
      S.dl = dl; if (S.devNames) delete S.devNames[d];
      if (S.sessions) for (const key of Object.keys(S.sessions)) if (key === S.me.id + "." + d) delete S.sessions[key];
      selfKeysC = null; persist(); toast("Device removed"); renderYou(); announceDevices();
    }, "danger"], ["Cancel", () => {}]]);
}
function unlinkSelfDialog() {
  modal("Unlink this device?", `<p>Erases Raazdar from this device only. Your ID, chats and contacts stay on your main phone.</p>`,
    [["Unlink and erase", async () => { if (ready) await new Promise((res) => { onDeleted = res; inbox.send(JSON.stringify({ t: "delete_account" })); setTimeout(res, 3000); }); unlinkedHere(); }, "danger"], ["Cancel", () => {}]]);
}
// Sign out of this device: removes this account's encrypted copy from this device only. Nothing is
// deleted on the server and contacts aren't told, so the ID keeps working: sign back in from a backup,
// a transfer link or another linked device. A second account on the same device is left untouched.
function signOutDialog() {
  if (myDev()) return unlinkSelfDialog();
  const bk = S.settings.backupAt ? "Last backup: " + fmtTime(S.settings.backupAt) + "." : "<b>You have no backup yet.</b>";
  modal("Sign out of this device?", `<p>This removes your account and chats from <b>this device only</b>. Your ID isn't deleted: contacts can still message you, and messages wait on the server for up to 7 days.</p>
    <p class="small warn">To sign back in you need an <b>Encrypted backup</b> and your passcode (or a transfer link from another device). ${bk} Messages that arrived after the backup are on this device only.</p>
    <p class="muted small">Want to stop being reachable altogether? Use Security → Erase everything instead.</p>`,
    [["Make a backup first", () => backupDialog(), "primary"], ["Sign out", () => signOutNow(), "danger"], ["Cancel", () => {}]]);
}
async function signOutNow() {
  if (wiping) return; wiping = true; await clearResume(); winSay({ t: "lock" });
  bioOff(); // signing out always forgets fingerprint unlock
  try {
    await flush();
    if (!S.settings.other || S.settings.other === "dummy") { await localErase(); location.replace(NATIVE ? "/index.html" : "/app"); return; } // only account here: clear everything, back to the welcome screen
    const cur = await IDB.get(slot); // a second account lives in the other slot: replace only this one
    clearTimeout(saveT); clearTimeout(noiseT);
    S = null; K = null; vaultKey = null; vaultSalt = null;
    try { inbox && inbox.close(); drop && drop.close(); } catch {}
    if (NATIVE) try { NATIVE.meshStop(); } catch {}
    await IDB.set(slot, await dummyLike(cur && cur.ct ? cur.ct.length : 4096)); // overwrite with random bytes of the same size
  } catch {}
  location.replace(NATIVE ? "/index.html" : "/app");
}
function eraseAfterMove() {
  modal("Erase this device?", `<p>Only do this after your new device has opened your account. Your ID, contacts and chats stay on the new device; nothing is erased anywhere else.</p>`,
    [["Erase this device", async () => { wiping = true; await localErase(); location.replace(NATIVE ? "/index.html" : "/app"); }, "danger"], ["Not yet", () => {}]]);
}
async function fetchMove(raw) {
  const m = String(raw).match(/#(?:move|link)=([A-Za-z0-9]{16,40})\.([A-Za-z0-9_-]{40,50})/); if (!m) return null;
  const r = await fetch(BASE() + "/api/move/" + m[1]);
  if (!r.ok) throw new Error("This transfer link has expired or was already used. Create a new one");
  const data = unb64((await r.json()).blob), k = await subtle.importKey("raw", b64u(m[2]), { name: "AES-GCM" }, false, ["decrypt"]);
  return dec.decode(await aesDec(k, data.subarray(0, 12), data.subarray(12), enc.encode("gc-move")));
}

// ---------------- lock / unlock ----------------
async function lockNow() { if (wiping) return; if (!WIN.passive) await flush(); await clearResume(); winSay({ t: "lock" }); WIN.leaving = true; if (NATIVE) try { NATIVE.meshStop(); } catch {} location.reload(); }

// ---------------- stay unlocked on refresh, and separate windows (browsers) ----------------
// Refreshing the page no longer asks for the passcode until the auto-lock time has passed. The vault key
// is handed to the browser's own storage as a non-extractable key (it can't be read out by scripts), tied to
// this browser tab by a random token, and deleted on Lock, auto-lock, sign-out, panic and erase.
// Several windows (chats in one, the Work dashboard in another): only ONE window is live at a time (connected,
// receiving, saving). The others are view-only, refresh themselves whenever the live one saves, and become
// live when you click in them. A live window in a call stays live.
const SS = { get: (k) => { try { return sessionStorage.getItem(k); } catch { return null; } }, set: (k, v) => { try { sessionStorage.setItem(k, v); } catch {} }, del: (k) => { try { sessionStorage.removeItem(k); } catch {} } };
const WIN = { id: rid(8), live: false, passive: false, leaving: false, wait: null, ch: null };
try { if (!NATIVE && window.BroadcastChannel) WIN.ch = new BroadcastChannel("rz-win"); } catch {}
function winSay(m) { try { WIN.ch && WIN.ch.postMessage({ ...m, from: WIN.id }); } catch {} }
const RESUME_OK = () => !NATIVE && !BUILTIN_CRYPTO && STORAGE_MODE === "indexeddb" && !!subtle;
const resumeOn = () => RESUME_OK() && !!S && S.settings.stayUnlocked !== false && !S.guest;
const resumeSpan = () => Math.min(autoLockMs(), 12 * 3600e3);
const tokHash = async (t) => b64(new Uint8Array(await subtle.digest("SHA-256", enc.encode("rz-resume|" + t))));
let resumeAt = 0;
async function saveResume(force) {
  if (!resumeOn() || !vaultKey || WIN.passive || WIN.leaving) return;
  if (!force && Date.now() - resumeAt < 30e3) return; resumeAt = Date.now();
  let t = SS.get("rz_tab"); if (!t) { t = b64(rand(18)); SS.set("rz_tab", t); }
  try {
    const h = await tokHash(t), old = await IDB_RAW.get("resume"), toks = old && old.slot === slot && Array.isArray(old.toks) ? old.toks.filter((x) => x !== h).slice(-7) : [];
    await IDB_RAW.set("resume", { k: vaultKey, slot, until: Date.now() + resumeSpan(), toks: [...toks, h] });
  } catch {}
}
async function clearResume() { SS.del("rz_tab"); try { if (RESUME_OK()) await IDB_RAW.del("resume"); } catch {} }
async function readVault(key, sl) { // the newest saved state, opened with a key we already hold
  const bl = await IDB.get(sl), pt = await aesDec(key, bl.iv, bl.ct, enc.encode("gc3-vault"));
  return { state: JSON.parse(dec.decode(unpadBytes(pt))), key, salt: bl.salt, kdf: bl.a2 ? { a2: { m: bl.a2.m, t: bl.a2.t } } : { iter: bl.iter, h: bl.h || "SHA-384" } };
}
async function tryResume() {
  if (!RESUME_OK()) return null;
  let r = null; try { r = await IDB_RAW.get("resume"); } catch {}
  if (r && !(+r.until > Date.now())) { await clearResume(); return null; } // tidy up an expired key even when this tab can't use it
  const nav = (performance.getEntriesByType && performance.getEntriesByType("navigation")[0]) || {};
  if (nav.type && nav.type !== "reload" && !SS.get("rz_go")) return null; // only a refresh (or our own reload) skips the passcode
  SS.del("rz_go");
  const t = SS.get("rz_tab"); if (!t) return null;
  if (!r || !r.k) return null;
  if (!(+r.until > Date.now())) { await clearResume(); return null; }
  if (!(r.toks || []).includes(await tokHash(t))) return null;
  try { const v = await readVault(r.k, r.slot); slot = r.slot; return v; } catch { await clearResume(); return null; }
}
function uiSave() { SS.set("rz_ui", JSON.stringify({ c: current || "", d: WD.open ? WD.tab : "" })); }
function uiRestore() {
  let u = {}; try { u = JSON.parse(SS.get("rz_ui") || "{}"); } catch {} SS.del("rz_ui");
  const dashWin = !!SS.get("rz_dashwin"), dash = dashWin ? u.d || SS.get("rz_dashtab") || "overview" : u.d;
  if (u.c && conv(u.c) && !dashWin) openChat(u.c);
  if (dash && S.org && S.org.role === "admin") workDash(dash);
  if (dashWin) document.title = (S.org ? S.org.name + " · " : "") + "Raazdar Work dashboard";
}
function winClaim() { // ask the live window (if any) to hand over: "ok", "busy" (in a call) or "none"
  if (!WIN.ch) return Promise.resolve("none");
  return new Promise((res) => { const t = setTimeout(() => { WIN.wait = null; res("none"); }, 700); WIN.wait = (a) => { clearTimeout(t); WIN.wait = null; res(a); }; winSay({ t: "want" }); });
}
async function enterWeb(v) {
  if (!RESUME_OK()) return enter(v);
  const mode = SS.get("rz_mode"); SS.del("rz_mode");
  if (mode === "passive") return enterPassive(v);
  const r = await winClaim();
  if (r === "busy") { setTimeout(() => toast("Raazdar is in a call in your other window, so this one is view-only for now"), 600); return enterPassive(v); }
  if (r === "ok") { try { v = await readVault(v.key, slot); } catch {} } // the other window just saved: start from its state
  WIN.live = true; await enter(v); await saveResume(true); uiRestore();
}
async function enterPassive(v) {
  WIN.passive = true; WIN.live = false;
  S = v.state; vaultKey = v.key; vaultSalt = v.salt; vaultKdf = v.kdf || vaultKdf; S.settings = S.settings || {};
  try { await loadKeys(); } catch {}
  show("main"); applyTheme(); renderList(); uiRestore();
  let bar = $("#viewbar"); if (!bar) { bar = document.createElement("div"); bar.id = "viewbar"; bar.className = "viewbar"; document.body.appendChild(bar); }
  bar.innerHTML = `👁 <b>View only.</b> Raazdar is live in your other window. Click anywhere here to use it in this window.`;
}
let passiveT = null;
function passiveRefresh() {
  clearTimeout(passiveT);
  passiveT = setTimeout(async () => {
    if (!WIN.passive || !vaultKey) return;
    try { const v = await readVault(vaultKey, slot); S = v.state; S.settings = S.settings || {}; } catch { return; }
    renderList(); if (current && conv(current)) renderMessages(true); if (WD.open && S.org) wdRender();
  }, 300);
}
function goLive() {
  if (WIN.leaving) return; WIN.leaving = true; uiSave(); SS.del("rz_mode");
  const bar = $("#viewbar"); if (bar) bar.innerHTML = "Switching to this window…";
  location.reload();
}
const grabPassive = (e) => { if (!WIN.passive || WIN.leaving) return; if (e.type === "keydown" && ["Control", "Alt", "Meta", "Shift", "Tab"].includes(e.key)) return; e.preventDefault(); e.stopPropagation(); goLive(); };
document.addEventListener("pointerdown", grabPassive, true); document.addEventListener("keydown", grabPassive, true);
if (WIN.ch) WIN.ch.onmessage = async (e) => {
  const m = e.data || {}; if (!m || m.from === WIN.id) return;
  if ((m.t === "ok" || m.t === "busy") && m.to === WIN.id) { if (WIN.wait) WIN.wait(m.t); return; }
  if (m.t === "want" && WIN.live && S && !WIN.leaving) {
    if (call || gcall) return winSay({ t: "busy", to: m.from });
    WIN.live = false; await flush(); WIN.leaving = true; winSay({ t: "ok", to: m.from });
    uiSave(); SS.set("rz_mode", "passive"); location.reload(); return;
  }
  if (m.t === "saved" && WIN.passive) return passiveRefresh();
  if (m.t === "bye" && WIN.passive && document.hasFocus()) return goLive();
  if (m.t === "lock" && S && !wiping) { WIN.leaving = true; S = null; location.reload(); }
};
window.addEventListener("pagehide", () => { if (WIN.live && !WIN.leaving) winSay({ t: "bye" }); });
// keep "stay unlocked" alive while this window is in use; it runs out after the auto-lock time
for (const ev of ["pointerdown", "keydown"]) document.addEventListener(ev, () => { if (WIN.live && S) saveResume(); }, { passive: true });
setInterval(() => { if (WIN.live && S && !document.hidden) saveResume(); }, 60e3);
// The Work dashboard gets its own window on computers, next to your chats
function openDash(tab) {
  if (SS.get("rz_dashwin") || !resumeOn() || !wdWide() || !WIN.ch) return workDash(tab);
  SS.set("rz_go", "1"); // the window we open ourselves gets a copy of this tab's session, so it opens unlocked; a link pasted into a new tab doesn't
  const w = window.open("/app#dash=" + (tab || "overview"), "rzdash", "popup,width=1320,height=880"); SS.del("rz_go");
  if (!w) { toast("Your browser blocked the new window, so the dashboard opens here"); return workDash(tab); }
  closeModal(); try { w.focus(); } catch {}
}
let hiddenAt = 0;
document.addEventListener("visibilitychange", () => {
  if (!wiping) $("#shield").classList.toggle("hidden", !document.hidden || !S);
  if (document.hidden) hiddenAt = Date.now();
  else {
    if (WIN.passive) { IDB_RAW.get("resume").then((r) => { if (!r || !(+r.until > Date.now())) { WIN.leaving = true; location.reload(); } }).catch(() => {}); return; }
    if (S && hiddenAt && Date.now() - hiddenAt > autoLockMs()) return lockNow();
    if (S && current && conv(current)) { conv(current).unread = 0; persist(); renderList(); }
  }
});
window.addEventListener("pagehide", () => { if (S && !WIN.passive && !WIN.leaving) flush(); });

$("#unlock-form").onsubmit = async (e) => {
  e.preventDefault();
  const btn = $("#unlock-btn"), pass = $("#unlock-pass").value, viaBio = bioTry; bioTry = false;
  if (!viaBio && pass.length < 4) return err("#unlock-err", "Type your passcode first."); // an empty or tiny entry never counts as a wrong try (RZ-3D133D)
  btn.disabled = true; err("#unlock-err", ""); btn.textContent = BUILTIN_CRYPTO ? "Unlocking… (up to ~10 s on iPhone)" : "Unlocking…";
  // try both slots at once: same time and same work whichever one (if any) opens
  const [a, b, duress] = await Promise.all([
    IDB.get("a").then((bl) => (bl ? openVault(bl, pass) : null)).catch(() => null),
    IDB.get("b").then((bl) => (bl ? openVault(bl, pass) : null)).catch(() => null),
    matches("duress", pass),
  ]);
  if (duress) return panicWipe("/wipe?home=1");
  const v = a || b;
  if (v) {
    slot = a ? "a" : "b";
    LS.set("fails", "0"); LS.set("seen", String(Date.now())); $("#unlock-pass").value = "";
    // Move an older (PBKDF2) vault to Argon2id. Only when the other slot is the random filler or already Argon2id,
    // so the two slots always look alike (a decoy account moves the next time both have been opened).
    await enterWeb(v);
    if (A2_OK() && S && !WIN.passive && !vaultKdf.a2 && !S.guest) {
      const ob = await IDB.get(otherSlot()).catch(() => null);
      if (S.settings.other === "dummy" || (ob && ob.a2)) {
        try { const salt = rand(16), kdf = { a2: { ...A2 } }, key = await deriveVaultKey(pass, salt, 0, "", kdf.a2); vaultKey = key; vaultSalt = salt; vaultKdf = kdf; await flush(); await saveResume(true); } catch {}
      }
    }
  } else {
    if (viaBio) { bioOff(); $("#unlock-pass").value = ""; $("#unlock-bio").classList.add("hidden"); err("#unlock-err", BioName() + " unlock is out of date and was turned off. Unlock with your passcode."); btn.disabled = false; btn.textContent = "Unlock"; return; }
    const fails = (+LS.get("fails") || 0) + 1; LS.set("fails", String(fails));
    if (fails >= MAX_FAILS) return panicWipe("/wipe?home=1");
    err("#unlock-err", `Wrong passcode. ${MAX_FAILS - fails} attempt${MAX_FAILS - fails === 1 ? "" : "s"} left before everything is erased.`);
  }
  btn.disabled = false; btn.textContent = "Unlock";
};

// ---------------- fingerprint / face unlock (Android app; see Bio.kt) ----------------
// The passcode is stored encrypted by a key in the phone's secure chip that only opens after a strong
// fingerprint or face check, and is destroyed if a fingerprint is added. It's deleted on erase, panic,
// sign-out and passcode change. A duress passcode can never be stored this way (only one that opens the vault).
const bioCan = () => { try { return !!(NATIVE && NATIVE.bioAvail && NATIVE.bioAvail()); } catch { return false; } };
const bioIsOn = () => { try { return !!(NATIVE && NATIVE.bioOn && NATIVE.bioOn()); } catch { return false; } };
function bioOff() { try { if (NATIVE && NATIVE.bioOff) NATIVE.bioOff(); } catch {} }
// iPhone: Face ID or Touch ID (see ios RaazdarBio.swift); Android: fingerprint (or face, where the phone offers strong face unlock)
const bioName = () => { try { return IOS_APP ? (NATIVE.bioKind && NATIVE.bioKind() === "touch" ? "Touch ID" : "Face ID") : "fingerprint"; } catch { return "Face ID"; } };
const BioName = () => { const n = bioName(); return n[0].toUpperCase() + n.slice(1); };
window.addEventListener("rz-bio", () => { // the iPhone reports Face ID / Touch ID a moment after start-up
  const b = $("#unlock-bio"); if (b && IOS_APP) b.textContent = (bioName() === "Touch ID" ? "👆  Use Touch ID" : "🙂  Use Face ID");
  if (!$("#lock").classList.contains("hidden")) bioOffer(true);
});
let bioWait = null, bioAsked = false, bioTry = false;
window.onBio = (r) => { const f = bioWait; bioWait = null; if (f) f(r || {}); };
const bioCall = (fn) => new Promise((res) => { bioWait = res; try { fn(); } catch { res({ kind: "error" }); } });
async function bioOffer(auto) {
  const b = $("#unlock-bio"), on = bioIsOn() && !LS.get("gpass") && !$("#lock").classList.contains("hidden");
  b.classList.toggle("hidden", !on); if (!on || (auto && bioAsked) || bioWait) return; bioAsked = true;
  const r = await bioCall(() => NATIVE.bioUnlock());
  if (r.kind === "pass") { bioTry = true; $("#unlock-pass").value = r.pass; $("#unlock-form").requestSubmit(); }
  else if (r.kind === "changed" || r.kind === "off") { b.classList.add("hidden"); if (r.kind === "changed") err("#unlock-err", IOS_APP ? `${bioName()} on this iPhone changed, so ${bioName()} unlock was turned off for safety. Unlock with your passcode, then turn it on again in You → Unlock & auto-lock.` : "The fingerprints on this phone changed, so fingerprint unlock was turned off for safety. Unlock with your passcode, then turn it on again in You → Unlock & auto-lock."); }
  else if (r.kind === "error") err("#unlock-err", `${BioName()} didn't work. Use your passcode, or try again.`);
}
$("#unlock-bio").onclick = () => bioOffer(false);
function unlockDialog() {
  const cur = S.settings.autolock === undefined ? 3 : S.settings.autolock, can = bioCan(), on = bioIsOn();
  const opts = [[1, "1 minute"], [3, "3 minutes (default)"], [5, "5 minutes"], [15, "15 minutes"], [60, "1 hour"], [0, "Only when I close Raazdar"]];
  const bio = !NATIVE ? `<p class="muted small mt">Fingerprint and face unlock are in the Android app. In a browser, Raazdar never lets the browser save your passcode, so it can't leak from there.</p>`
    : IOS_APP ? (!can ? `<p class="muted small mt">To use ${bioName()} unlock, first set up ${bioName()} in your iPhone's Settings.</p>`
      : on ? `<h4 class="mt">${bioName()} unlock is on</h4><p class="small">Raazdar opens with ${bioName()}. Your passcode stays in this iPhone's secure keychain.</p><p class="muted small">Under pressure? Tap <b>Use passcode</b> and type your duress passcode instead.</p>`
      : `<h4 class="mt">${bioName()} unlock</h4><p class="small">Open Raazdar with ${bioName()} instead of typing your passcode. The passcode is kept in this iPhone's secure keychain and only comes out after ${bioName()}. It never leaves the phone, is never copied to backups, and is deleted if anyone adds a new face or fingerprint.</p><input id="bio-pass" type="password" class="mt" placeholder="Type your passcode to turn it on" /><p id="bio-err" class="err"></p>`)
    : !can ? `<p class="muted small mt">To use fingerprint unlock, first set up a fingerprint or face unlock in your phone's Settings → Security.</p>`
    : on ? `<h4 class="mt">Fingerprint unlock is on</h4><p class="small">Raazdar opens with your fingerprint or face. Your passcode stays locked in this phone's secure chip.</p><p class="muted small">Under pressure? Tap <b>Use passcode</b> and type your duress passcode instead.</p>`
    : `<h4 class="mt">Fingerprint or face unlock</h4><p class="small">Open Raazdar with your fingerprint instead of typing your passcode. The passcode is locked in this phone's secure chip and only comes out after your fingerprint. It never leaves the phone and is deleted if anyone adds a new fingerprint.</p><input id="bio-pass" type="password" class="mt" placeholder="Type your passcode to turn it on" /><p id="bio-err" class="err"></p>`;
  modal("Unlock & auto-lock", `<p class="small">Lock Raazdar after it's been in the background for:</p><select id="al-sel">${opts.map(([v, l]) => `<option value="${v}"${v === cur ? " selected" : ""}>${l}</option>`).join("")}</select>
    <p class="muted small">Shorter is safer. Raazdar always locks when you close it or restart the phone.</p>
    ${RESUME_OK() ? `<label class="check mt"><input type="checkbox" id="al-stay" ${S.settings.stayUnlocked !== false ? "checked" : ""}/> Stay unlocked when I refresh this page, until the auto-lock time</label><p class="muted small">Closing the tab or browser, Lock and auto-lock always ask for the passcode again.</p>` : ""}${bio}`,
    [...(NATIVE && can ? [[on ? `Turn off ${bioName()} unlock` : `Turn on ${bioName()} unlock`, async () => {
      if (on) { bioOff(); toast(`${BioName()} unlock is off`); return; }
      const p = $("#bio-pass").value; if (!p) return err("#bio-err", "Type your passcode first");
      err("#bio-err", "Checking…");
      if (!(await openVault(await IDB.get(slot), p).then(() => true, () => false))) return err("#bio-err", "That's not the passcode for this account");
      $("#bio-pass").value = ""; err("#bio-err", bioName() === "Face ID" ? "Look at your iPhone…" : "Touch the sensor…");
      const r = await bioCall(() => NATIVE.bioEnroll(p));
      if (r.kind === "enrolled") { toast(`${BioName()} unlock is on ✓`); return; }
      return err("#bio-err", r.kind === "cancel" ? "Cancelled. Nothing was saved." : "Couldn't turn it on on this phone. Nothing was saved.");
    }, on ? "danger" : "primary"]] : []), ["Done", () => {}]]);
  if ($("#al-stay")) $("#al-stay").onchange = async () => { S.settings.stayUnlocked = $("#al-stay").checked; persist(); if (S.settings.stayUnlocked) { await saveResume(true); toast("Raazdar stays unlocked when you refresh, until auto-lock"); } else { await clearResume(); toast("Refreshing the page will ask for the passcode"); } };
  $("#al-sel").onchange = () => { S.settings.autolock = +$("#al-sel").value; persist(); saveResume(true); toast("Auto-lock: " + opts.find(([v]) => v === S.settings.autolock)[1].replace(" (default)", "")); };
}

// ---------------- DPDP consent ----------------
const NOTICE_V = "2026-11"; // version of the privacy notice at /privacy
let memConsent = null; // when the browser blocks storage, /signin hands consent over in the link (?c=version.time)
(function () {
  const q = new URLSearchParams(location.search), c = q.get("c"), m = c && c.match(/^([\w-]{1,20})\.(\d{10,14})$/);
  if (!m) return;
  // only a hand-over made moments ago by our own sign-in page counts (RZ-E6CBB6): the current notice, and a fresh time
  if (m[1] !== NOTICE_V || !(+m[2] > Date.now() - 15 * 60e3 && +m[2] < Date.now() + 2 * 60e3) || (document.referrer && new URL(document.referrer).origin !== location.origin)) { q.delete("c"); history.replaceState(null, "", location.pathname + (q.toString() ? "?" + q : "") + location.hash); return; }
  memConsent = { v: m[1], ts: +m[2], via: "web" };
  if (!LS.get("consent")) LS.set("consent", JSON.stringify(memConsent));
  q.delete("c"); history.replaceState(null, "", location.pathname + (q.toString() ? "?" + q : "") + location.hash);
})();
function consentRec() {
  try { const c = JSON.parse(LS.get("consent") || "null"); if (c && c.v === NOTICE_V) return c; } catch {}
  return memConsent && memConsent.v === NOTICE_V ? memConsent : null;
}
function privacyDialog() {
  const c = S.me.consent || consentRec();
  modal("Privacy & your data", `
    <p class="small">Raazdar never asks for your name, phone number or email. What exists about you:</p>
    <div class="kv"><b>On our server</b><span>Your anonymous ID and public keys; encrypted messages waiting to be delivered (max 7 days)</span>
    <b>On this device</b><span>Your chats and keys, locked with your passcode</span><b>Never stored</b><span>Message contents (we can't read them), contacts, location, IP logs</span></div>
    <p class="small">Consent: ${c ? `given ${new Date(c.ts).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" })} (notice ${esc(c.v)})` : "recorded on this device"}.</p>
    <p class="small muted">Your rights under the DPDP Act, 2023: access, correction, erasure, nomination and grievance redressal. Withdrawing consent erases this account everywhere.</p>`,
    [["Read the full privacy notice", () => { openExternal(BASE() + "/privacy"); return true; }],
     ["Grievance officer & contact", () => { openExternal(BASE() + "/contact"); return true; }],
     ["Withdraw consent & erase account", () => wipeDialog(), "danger"], ["Close", () => {}]]);
}

// ---------------- onboarding ----------------
// Make the keys and the signup proof-of-work in the background while the person types:
// on iPhone (plain-JavaScript crypto) this hides ~20–40 s of work.
let PRE = null;
function prepIdentity() {
  if (PRE) return;
  PRE = (async () => { const st = await newIdentity(""); const keys = K; st.me.pow = await solvePow(st.me.signPub, 18); return { st, keys }; })();
  PRE.catch(() => {});
}
$("#ob-create").onclick = async () => {
  const p1 = $("#ob-pass").value, p2 = $("#ob-pass2").value, b = $("#ob-create");
  if (!consentRec()) {
    if (!$("#ob-consent").checked || !$("#ob-adult").checked) return err("#ob-err", "Please accept the privacy notice and confirm you are 18 or older");
    LS.set("consent", JSON.stringify({ v: NOTICE_V, ts: Date.now(), via: "app" }));
  }
  if (weakPass(p1)) return err("#ob-err", weakPass(p1));
  if (p1 !== p2) return err("#ob-err", "Passcodes don't match");
  const iv = ($("#ob-invite").value || "").trim(), im = iv.match(/RZI(?:-[0-9A-F]{4}){5}/i);
  if (!$("#ob-invite-wrap").classList.contains("hidden") && !im) return err("#ob-err", "Enter your invite code (it starts with RZI-)");
  obInvite = im ? im[0].toUpperCase() : "";
  if (NATIVE && !$("#ob-server").value.trim()) { const sm = iv.match(/(https:\/\/[a-z0-9.-]+(:\d+)?|http:\/\/[a-z2-7]{56}\.onion(:\d+)?)\/app/i); if (sm) $("#ob-server").value = sm[1]; } // a pasted invite link carries the server address
  if (NATIVE) {
    const sv = $("#ob-server").value.trim().replace(/\/+$/, "");
    if (!/^(https:\/\/[a-z0-9.-]+(:\d+)?|http:\/\/[a-z2-7]{56}\.onion(:\d+)?|http:\/\/(localhost|127\.0\.0\.1)(:\d+)?)$/i.test(sv)) return err("#ob-err", "Enter the server address, e.g. http://abc…xyz.onion");
    NATIVE.setServer(sv);
  }
  err("#ob-err", ""); b.disabled = true; b.textContent = "Generating keys…";
  try {
    if (BUILTIN_CRYPTO) b.textContent = "Generating keys… (up to a minute on iPhone)";
    const pre = PRE && (await PRE.catch(() => null));
    powStop = false;
    if (pre) { S = pre.st; K = pre.keys; S.me.name = $("#ob-name").value.trim().slice(0, 30); }
    else S = await newIdentity($("#ob-name").value.trim().slice(0, 30));
    const cr = consentRec(); if (cr) S.me.consent = { v: cr.v, ts: cr.ts };
    S.settings.other = "dummy";
    slot = (crypto.getRandomValues(new Uint8Array(1))[0] & 1) ? "a" : "b";
    vaultKdf = await localKdf();
    vaultSalt = rand(16); vaultKey = await deriveVaultKey(p1, vaultSalt, vaultKdf.iter, vaultKdf.h, vaultKdf.a2);
    if (BUILTIN_CRYPTO) b.textContent = "Almost done…";
    await register(); obInvite = ""; try { sessionStorage.removeItem("rz-join"); } catch {} await flush(); LS.set("fails", "0"); LS.set("seen", String(Date.now()));
    $("#ob-pass").value = $("#ob-pass2").value = "";
    await start(); setTimeout(myIdDialog, 250);
  } catch (e) { S = null; err("#ob-err", e.message || "Something went wrong"); b.disabled = false; b.textContent = "Create anonymous ID"; }
};
$("#ob-restore").onclick = () => { powStop = true; restoreDialog(); }; // free the CPU for the restore

// ---- private servers (invite-only) ----
let obInvite = "";
function showInviteBox(on, name) {
  $("#ob-invite-wrap").classList.toggle("hidden", !on);
  const n = $("#ob-priv"); n.classList.toggle("hidden", !on);
  if (on) n.textContent = (name ? "🔐 " + name + " · private Raazdar server. " : "🔐 Private Raazdar server. ") + "Only people with an invite can join.";
}
(function privateJoin() {
  // the code survives the privacy-consent page in this tab only (sessionStorage), never in the address bar
  const m = location.hash.match(/^#join=(RZI(?:-[0-9A-F]{4}){5})$/i);
  if (m) { try { sessionStorage.setItem("rz-join", m[1].toUpperCase()); } catch {} history.replaceState(null, "", location.pathname + location.search); }
  let j0 = ""; try { j0 = sessionStorage.getItem("rz-join") || ""; } catch {}
  if (j0) { $("#ob-invite").value = j0; showInviteBox(true); }
  if (!NATIVE) fetch("/api/server").then((r) => r.json()).then((j) => { if (j.private) showInviteBox(true, j.name); }).catch(() => {});
})();

async function enter(v) {
  S = v.state; vaultKey = v.key; vaultSalt = v.salt; vaultKdf = v.kdf || vaultKdf;
  S.settings = S.settings || {};
  await loadKeys(); await start();
  register().catch(() => {});
  if (NATIVE && NATIVE.takeShare) { shareWaiting = true; setTimeout(takeShareIn, 800); } // something shared to Raazdar while it was locked
}
let started = false;
async function start() {
  setTimeout(staffBanner, 0); setTimeout(legacyCheckin, 4000); setTimeout(famLoad, 1500);
  if (!K) await loadKeys();
  show("main"); applyTheme(); renderList(); await maintainKeys(); connect(); connectDrop(); sweep(); fetchNotice(); renewalBanner();
  if (!started) setInterval(runDue, 20e3); setTimeout(runDue, 3000);
  if (NATIVE) try { NATIVE.meshStart(S.me.id); } catch {}
  if (!started) { started = true; setInterval(sweep, 5000); setInterval(() => maintainKeys().catch(() => {}), 3600e3); scheduleNoise(); }
  const add = new URLSearchParams(location.search).get("add");
  if (add) { history.replaceState(null, "", "/app"); addContact(add).catch((e) => toast(e.message)); }
  takeNative(); takeWorkLinks(); setTimeout(wakeOffer, 4000);
  if (!WIN.passive) { WIN.live = true; saveResume(true); } // browsers: a refresh won't ask for the passcode until auto-lock
}

// ---------------- Raazdar Plus & Raazdar Work ----------------
// Secret boxes (backup keys, move and link-device links, report keys) start blurred behind an eye button,
// so a screenshot or someone looking over your shoulder doesn't catch them. Copy buttons still work.
function eyeMask(box) {
  if (box.dataset.eye) return; box.dataset.eye = "1";
  const qr = box.previousElementSibling && box.previousElementSibling.classList.contains("qr") ? box.previousElementSibling : null, parts = [box, qr].filter(Boolean);
  const b = document.createElement("button"); b.type = "button"; b.className = "btn ghost eyebtn";
  const set = () => { const h = box.classList.contains("masked"); b.textContent = h ? "👁  Show" + (qr ? " code and link" : " key") : "🙈  Hide"; };
  const flip = (h) => { parts.forEach((p) => p.classList.toggle("masked", h)); set(); };
  b.onclick = () => flip(!box.classList.contains("masked"));
  parts.forEach((p) => p.addEventListener("click", () => { if (p.classList.contains("masked")) flip(false); }));
  flip(true); box.insertAdjacentElement("afterend", b);
}
var NATIVE_APP = !!window.GhostNative;
// Passcodes and keys must never end up in the browser's password manager (and from there in a
// synced Google/Apple account). Browsers offer to save any type="password" field, so on computers
// and in our own apps they become plain text boxes that are drawn as dots instead. On phone
// browsers we keep type="password", because there it also stops the keyboard learning what you type.
var SECRET_SEL = "input[type=password]:not([data-sec]), input[data-secret-in]:not([data-sec])";
function hardenSecret(i) {
  var wasPwd = i.type === "password"; i.setAttribute("data-sec", "1");
  ["autocomplete", "off", "autocorrect", "off", "autocapitalize", "off", "spellcheck", "false", "data-lpignore", "true", "data-1p-ignore", "true", "data-bwignore", "true", "data-form-type", "other"].forEach(function (v, k, a) { if (k % 2 === 0) i.setAttribute(v, a[k + 1]); });
  i.name = "x" + Math.random().toString(36).slice(2, 8);
  var dots = window.CSS && CSS.supports && CSS.supports("-webkit-text-security", "disc");
  var keepPwd = !dots || (typeof NATIVE_APP === "undefined" || !NATIVE_APP) && matchMedia("(pointer: coarse)").matches && wasPwd;
  if (keepPwd) i.type = "password"; else { i.type = "text"; i.classList.add("secret-in"); }
}
function hardenAll(root) { Array.prototype.forEach.call((root || document).querySelectorAll(SECRET_SEL), hardenSecret); }
function secretShown(i) { return i.type === "text" && !i.classList.contains("secret-in") || i.classList.contains("shown"); }
function toggleSecret(i) { if (i.classList.contains("secret-in") || i.classList.contains("shown")) i.classList.toggle("shown"); else i.type = i.type === "password" ? "text" : "password"; }
hardenAll();
new MutationObserver(() => { document.querySelectorAll("textarea.keybox[readonly]:not([data-eye])").forEach(eyeMask); hardenAll(); }).observe(document.documentElement, { childList: true, subtree: true });

// Safety is never paywalled: encryption, safety numbers, Safe Media, panic, decoy and disappearing
// messages stay free for everyone. Plus adds capacity and convenience. Work adds an organisation layer.
// Paying stays anonymous: a VOUCHER CODE (bought on the website) becomes a PASS signed by the server.
// The pass lives only inside this encrypted vault; the app shows it to the server when it connects.
const PLAN_LIM = { free: { file: 25 * 1048576, group: 32, pins: 3 }, plus: { file: 64 * 1048576, group: 256, pins: Infinity } };
const BUY_URL = "https://raazdar.app/plus";
const STORE_BUILD = (() => { try { return !!(NATIVE && NATIVE.store && NATIVE.store()); } catch { return false; } })(); // Play/App Store: no outside "Buy" links
let PLAN = { tier: "free" }; // what the server confirmed for this connection
function planLocal() {
  const now = Date.now(), own = S && S.plan && S.plan.pass;
  if (own && +own.exp > now) return { tier: own.tier, exp: +own.exp, role: own.tier === "work" ? "admin" : "" };
  const o = S && S.org;
  if (o && o.cert && o.admin !== S.me.id && +o.cert.exp > now) return { tier: "plus", exp: +o.cert.exp, role: "member" };
  return { tier: "free" };
}
const hasPlus = () => planLocal().tier !== "free" && !PLAN.rejected;
const lim = () => (hasPlus() ? PLAN_LIM.plus : PLAN_LIM.free);
const fmtDate = (ts) => new Date(ts).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
function planLabel() {
  const p = planLocal();
  if (p.tier === "free") return "Free";
  if (p.role === "admin") return `Work · ${S.org ? S.org.name : "organisation"} · until ${fmtDate(p.exp)}`;
  if (p.role === "member") return `Work · ${S.org.name} (${S.org.role === "admin" ? "admin" : "via your organisation"})`;
  return `Plus · until ${fmtDate(p.exp)}`;
}
const wsWait = {};
function wsAsk(t, payload, reply, ms = 9000) {
  return new Promise((res, rej) => {
    if (!inbox || !ready) return rej(new Error("You're offline. Try again when connected"));
    wsWait[reply] = res; inbox.send(JSON.stringify({ t, ...payload }));
    setTimeout(() => { if (wsWait[reply] === res) { delete wsWait[reply]; rej(new Error("Couldn't reach the server")); } }, ms);
  });
}
function onPlanFrame(m) { // frames from the server about plans
  if (m.t === "plan") {
    const up = m.upgraded; delete m.upgraded; // the same pass, now with the server's quantum-safe keyed hash
    if (up && typeof up === "object") {
      const same = (x) => x && x.id === up.id && x.tier === up.tier && +x.exp === +up.exp && (x.org || "") === (up.org || "");
      if (S.plan && same(S.plan.pass)) { S.plan.pass = up; persist(); } else if (S.org && same(S.org.pass)) { S.org.pass = up; persist(); }
    }
    PLAN = { ...m, rejected: m.tier === "free" && !!m.error };
    if (m.error === "removed" && S.org && S.org.role === "member") { orgLeftLocally("Your organisation removed your seat"); }
    if (tab === "you") renderYou();
  } else if (wsWait[m.t]) { const w = wsWait[m.t]; delete wsWait[m.t]; w(m); }
}
function sendPass() {
  if (!inbox || !ready || !S) return;
  const now = Date.now(), own = S.plan && S.plan.pass, o = S.org;
  if (own && +own.exp > now) inbox.send(JSON.stringify({ t: "pass", pass: own }));
  else if (o && o.cert && o.admin !== S.me.id) inbox.send(JSON.stringify({ t: "pass", pass: o.pass, cert: o.cert, csig: o.csig }));
  else PLAN = { tier: "free" };
}
function upsell(what) {
  modal("✦ Raazdar Plus", `<p>${esc(what)}</p>
    <p class="muted small mt">Plus gives you bigger files (64 MB), groups up to 256, unlimited pinned chats, chat export, announcement channels and app colours. Security features stay free for everyone, always.</p>`,
    [["See Raazdar Plus", () => { planDialog(); return true; }, "primary"], ["Not now", () => {}]]);
}
function planDialog() {
  const p = planLocal(), L = PLAN_LIM;
  const row = (f, a, b) => `<tr><td>${f}</td><td>${a}</td><td><b>${b}</b></td></tr>`;
  modal("Raazdar Plus", `
    <div class="plan-now ${p.tier !== "free" ? "on" : ""}"><span>Your plan</span><b>${esc(planLabel())}</b></div>
    <table class="plan-t"><tr><th></th><th>Free</th><th>✦ Plus</th></tr>
      ${row("Large files", fmtSize(L.free.file), fmtSize(L.plus.file))}
      ${row("Large files per day", "200 MB", "1 GB")}
      ${row("Group size", L.free.group, L.plus.group)}
      ${row("Pinned chats", L.free.pins, "Unlimited")}
      ${row("Export a chat", "—", "✓")}
      ${row("Announcement channels", "—", "✓")}
      ${row("App colours", "Gold", "5 colours")}
      ${row("Encryption, panic, Safe Media, calls", "✓", "✓")}
    </table>
    ${IOS_APP ? "" : `
    <p class="muted small">${STORE_BUILD ? "Have a Raazdar code? Redeem it here." : "Pay on the website and your browser makes a private code that our server signs blind, so your payment can't be linked to your Raazdar ID."}</p>
    <label class="field"><span>Have a code?</span><input id="vcode" placeholder="RZP-… or RZD-…" maxlength="70" autocapitalize="characters" /></label>
    <p id="ve" class="err"></p>
    ${STORE_BUILD ? "" : `<button class="btn ghost full" id="buy-plus">Buy Plus or Work</button>`}`}`,
    IOS_APP ? [["Close", () => {}]] : [["Redeem code", async () => { err("#ve", "Checking…"); const r = await redeem($("#vcode").value); if (r !== true) err("#ve", r); return true; }, "primary"], ["Close", () => {}]]);
  const bp = $("#buy-plus"); if (bp) bp.onclick = () => openExternal(BUY_URL);
}
async function redeem(code, preset) {
  code = String(code || "").trim(); if (code.replace(/[^0-9A-Za-z]/g, "").length < 20) return "Type the whole code";
  // A Work code needs an organisation key; we always offer one (a Plus code simply ignores it).
  let kp = null, orgPub = S.org && S.org.role === "admin" ? S.org.pub : null;
  if (!orgPub) { kp = await subtle.generateKey(ECDSA, true, ["sign", "verify"]); orgPub = b64(new Uint8Array(await subtle.exportKey("raw", kp.publicKey))); }
  const coadmin = !!(S.org && S.org.role === "admin" && S.org.admin !== S.me.id); // the server refuses Work codes before spending them
  let r; try { r = await wsAsk("redeem", { code, org: orgPub, cur: S.plan && S.plan.pass, ...(coadmin ? { coadmin: true } : {}), ...(preset && preset.force ? { force: true } : {}) }, "redeemed"); } catch (e) { return e.message; }
  if (r.plusOnWork && !(preset && preset.force)) { // a Plus code on a Work plan: only if they really mean it
    return new Promise((res) => modal("Use this Plus code anyway?", `<p>${esc(r.error)}</p><p class="small muted">If you use it, your Work plan is replaced by Plus and your organisation's seats stop.</p>`,
      [["Keep it unused", () => res("Code not used")], ["Replace Work with Plus", async () => res(await redeem(code, { ...(preset || {}), force: true })), "danger"]]));
  }
  if (r.error || !r.pass) return r.error || "Couldn't redeem";
  const was = S.plan && S.plan.pass;
  S.plan = { pass: r.pass, at: Date.now() };
  if (r.pass.tier === "work" && S.org && S.org.role === "admin" && S.org.admin !== S.me.id) { S.plan = { pass: was, at: Date.now() }; if (!was) delete S.plan; return `You're an admin of ${S.org.name}. Only its owner can renew it. A new Work code starts a separate organisation: leave this one first.`; }
  if (r.pass.tier === "work" && !(S.org && S.org.role === "admin")) {
    if (S.org && S.org.role === "member") { try { await post(await ensurePeer(S.org.admin), { k: "org", op: "leave", mid: rid() }); } catch {} S.org = null; }
    S.org = { id: await orgIdOf(r.pass.org), name: (preset && preset.name) || "My organisation", role: "admin", admin: S.me.id, pub: r.pass.org, key: await subtle.exportKey("jwk", kp.privateKey),
      policy: (preset && preset.policy) || { timer: 0, noForward: false, noSave: false, external: true }, dir: { [S.me.id]: S.me.name || "Admin" }, members: {}, created: Date.now() };
    if (preset) { orgLog("named", null, S.org.name + " · from a Raazdar setup link"); orgLog("rules", null, orgRulesPlain(S.org.policy).join("; ") || "No rules"); }
  }
  persist(); sendPass(); closeModal(); renderYou();
  if (r.pass.tier === "work") {
    if (was && was.tier === "work") { await orgRenewAll(); toast(`Work renewed until ${fmtDate(r.pass.exp)}`); orgDialog(); }
    else if (preset && S.org && S.org.admin === S.me.id) setupDone();
    else orgNameDialog(true);
  } else toast(`✦ Plus active until ${fmtDate(r.pass.exp)}`);
  return true;
}
const orgIdOf = async (pub) => hex(new Uint8Array(await subtle.digest("SHA-256", unb64(pub)))).slice(0, 20);
const seatText = (c) => `rzseat1|${c.org}|${c.id}|${c.seat}|${c.cid}|${c.exp}`;
async function orgKeyObj() { return subtle.importKey("jwk", S.org.key, ECDSA, false, ["sign"]); }
async function signSeat(cert) { return b64(new Uint8Array(await subtle.sign(SIG, await orgKeyObj(), enc.encode(seatText(cert))))); }

// ---- app colours (Plus) ----
const THEMES = [["gold", "Gold", null], ["emerald", "Emerald", ["#5fc39a", "#9ae6c3", "#3b8f6c", "#0f2a1e", "#0b2017"]], ["sapphire", "Sapphire", ["#6ea8ff", "#a9cbff", "#3e6fc4", "#14233f", "#0f1b31"]],
  ["rose", "Rose", ["#ee8aa6", "#f7bccc", "#b85a75", "#3a1a24", "#2c141c"]], ["silver", "Silver", ["#c7ccd4", "#eef0f3", "#8e949d", "#2a2d33", "#202227"]]];
function applyTheme() {
  const t = THEMES.find((x) => x[0] === (S && S.settings.theme)) || THEMES[0], st = document.documentElement.style;
  if (!t[2] || !hasPlus()) { for (const v of ["--gold", "--gold2", "--gold3", "--me1", "--me2"]) st.removeProperty(v); return; }
  ["--gold", "--gold2", "--gold3", "--me1", "--me2"].forEach((v, i) => st.setProperty(v, t[2][i]));
}
function themeDialog() {
  menu("App colour", `<p class="muted small">${hasPlus() ? "Pick a colour for buttons and your messages." : "Gold is free. Other colours come with ✦ Plus."}</p>`,
    THEMES.map(([k, l, v]) => [`${(S.settings.theme || "gold") === k ? "● " : "○ "} ${l}${v && !hasPlus() ? "  ✦" : ""}`, () => { if (v && !hasPlus()) return upsell("App colours are part of Raazdar Plus."); S.settings.theme = k; persist(); applyTheme(); }]));
}

// ---- pinned chats, export (Plus) ----
function togglePin(c) {
  if (!c.pinned) { const n = [...Object.values(S.contacts), ...Object.values(S.groups || {})].filter((x) => x.pinned).length; if (n >= lim().pins) return upsell(`Free accounts can pin ${PLAN_LIM.free.pins} chats. Plus pins as many as you like.`); }
  c.pinned = c.pinned ? 0 : Date.now(); persist(); renderList(); toast(c.pinned ? "Pinned" : "Unpinned");
}
function exportChat() {
  const c = conv(current); if (!c) return;
  if (!hasPlus()) return upsell("Exporting a chat as a text file is part of Raazdar Plus.");
  if (orgRule(c, "noSave")) return toast("Your organisation doesn't allow saving work chats");
  modal("Export chat", `<p class="muted small">Saves the text of this chat as a .txt file on this device. Photos and files aren't included. The file is NOT encrypted: anyone who opens it can read it.</p>`,
    [["Export", () => {
      const lines = [`Raazdar chat export: ${displayName(c)}`, `Exported ${new Date().toLocaleString()}`, ""];
      for (const m of msgs(current)) {
        if (m.deleted) continue;
        const who = m.sys ? "—" : m.me ? "You" : memberName(m.from || c.id);
        lines.push(`[${new Date(m.ts).toLocaleString()}] ${who}: ${m.sys ? m.text : preview(m)}`);
      }
      const name = displayName(c).replace(/[^\w\- ]+/g, "").slice(0, 40) || "chat";
      saveFileData({ name: `Raazdar - ${name}.txt`, data: b64(enc.encode(lines.join("\n"))) });
    }, "primary"], ["Cancel", () => {}]]);
}

// ---- Raazdar Work: organisations ----
// Everything about an organisation travels inside normal end-to-end encrypted messages ({k:"org"}).
// Members accept commands only from their organisation's admin ID, which the encryption authenticates.
const ORG_TIMERS = [[0, "No rule"], [86400e3, "24 hours"], [604800e3, "7 days"]];
const isColleague = (id) => !!(S && S.org && S.org.dir && S.org.dir[id]);
function inOrgChat(c) {
  if (!S.org || !c) return false;
  if (c.gid) return c.org === S.org.id || (c.members.length > 1 && c.members.every(isColleague));
  return isColleague(c.id);
}
const orgRule = (c, r) => !!(S.org && S.org.policy && S.org.policy[r] && inOrgChat(c));
function timerFor(c) { // an organisation can require disappearing messages in work chats
  const t = c.timer || 0, need = S.org && S.org.policy && inOrgChat(c) ? +S.org.policy.timer || 0 : 0;
  return need && (!t || t > need) ? need : t;
}
const isOwner = () => !!(S.org && S.org.role === "admin" && S.org.admin === S.me.id);
const orgPass = () => (isOwner() ? S.plan && S.plan.pass : S.org && S.org.pass);
const isOrgAdmin = (id) => !!(S.org && (id === S.org.admin || (S.org.admins || []).includes(id)));
const seatsTotal = () => Math.max(0, ((orgPass() || {}).seats || 1) - 1);
const seatsUsed = () => Object.keys(S.org.members || {}).length;
function orgNameDialog(first) {
  modal(first ? "Set up your organisation" : "Organisation name", `${first ? `<p class="muted small">Raazdar Work is active with ${seatsTotal()} seats for colleagues, until ${fmtDate(S.plan.pass.exp)}.</p>` : ""}
    <label class="field"><span>Organisation name</span><input id="on" maxlength="40" value="${esc(first ? "" : S.org.name)}" placeholder="e.g. Sharma & Associates" /></label><p id="oe" class="err"></p>`,
    [["Save", async () => { const n = $("#on").value.trim(); if (!n) return err("#oe", "Type a name"); if (n !== S.org.name) orgLog(first ? "named" : "renamed", null, n); S.org.name = n; persist(); await orgBroadcast(); orgDialog(); renderYou(); return true; }, "primary"]]);
}
function orgDialog() {
  const o = S.org, p = planLocal();
  if (!o) {
    return modal("Raazdar Work", `<p>Private messaging for your office, firm or team.</p>
      <ul class="small plan-list"><li>Add and remove colleagues; their seat stops working the moment you remove them</li><li>Erase Raazdar on a lost phone (only if the colleague agreed when joining)</li><li>Office rules: required disappearing messages, no forwarding, no saving files</li><li>“External” label on anyone outside the organisation, against fake-boss scams</li><li>An announcement channel to reach everyone at once</li><li>Every colleague gets all Plus features</li></ul>
      <p class="muted small">The admin buys a Work code with the number of seats needed and redeems it here. Colleagues use the normal app.</p>`,
      [...(IOS_APP ? [] : [["I have a code", () => { planDialog(); return true; }, "primary"]]), ...(STORE_BUILD ? [] : [["See prices", () => { openExternal(BUY_URL); }]]), ["Check a firm's record", () => verifyRecordPick()], ["Close", () => {}]]);
  }
  if (o.role === "member") {
    const rules = orgRulesText(o.policy);
    const cols = Object.entries(o.dir || {}).filter(([id]) => id !== S.me.id);
    modal(`🏢 ${o.name}`, `<p class="muted small">Admin: ${esc(memberName(o.admin))}${o.wipeOk ? " · may erase Raazdar on this device remotely" : ""}</p>
      ${rules ? `<div class="card-h">Office rules</div><ul class="small plan-list">${rules}</ul>` : ""}
      <div class="card-h">Colleagues (${cols.length})</div>
      ${cols.map(([id, n]) => `<button class="opt colleague" data-id="${id}"><span class="flex1">${esc(n || "Colleague")}<br><span class="muted small mono">${id}</span></span>💬</button>`).join("") || `<p class="muted small">No one else yet.</p>`}`,
      [["Leave organisation", async () => { if (!(await confirmBox("Leave " + o.name + "?", "You lose your work seat and its Plus features."))) return true; for (const a of new Set([o.admin, o.inviter, ...(o.admins || [])].filter((x) => x && x !== S.me.id))) { try { await post(await ensurePeer(a), { k: "org", op: "leave", mid: rid() }); } catch {} } orgLeftLocally("You left the organisation"); }, "danger"], ["Close", () => {}]]);
    document.querySelectorAll(".colleague").forEach((b) => (b.onclick = () => { closeModal(); openColleague(b.dataset.id); }));
    return;
  }
  // admin console: full-screen dashboard on computers (and whenever it's already open)
  if (WD.open) { workDash(); return; }
  if (wdWide() && !orgDialog.small) { openDash(); return; }
  const ms = Object.entries(o.members || {});
  modal(`🏢 ${o.name}`, `
    <div class="org-stats"><div><b>${seatsUsed()}/${seatsTotal()}</b><span>seats used</span></div><div><b>${fmtDate(p.exp || 0)}</b><span>valid until</span></div><div><b>${ms.filter(([, m]) => m.state === "active").length}</b><span>joined</span></div></div>
    <div class="org-actions">
      <button class="btn primary" id="o-add">➕ Add colleague</button><button class="btn ghost" id="o-ann">📢 Announcement</button>
      <button class="btn ghost" id="o-rules">📋 Office rules</button><button class="btn ghost" id="o-more">⋯ More</button>
      <button class="btn ghost" id="o-dash">🖥 Open dashboard</button><button class="btn ghost" id="o-link">🔗 Team join link${Object.keys(o.joinReqs || {}).length ? ` · ${Object.keys(o.joinReqs).length} waiting` : ""}</button><button class="btn ghost" id="o-rec">📄 Confidentiality record</button>
    </div>
    <div class="card-h">Colleagues</div>
    ${ms.length ? ms.map(([id, m]) => `<div class="opt"><span class="flex1">${esc(m.name || "Colleague")} <span class="tag">${m.state === "active" ? "joined" : "invited"}</span>${id === o.admin ? ' <span class="tag">owner</span>' : (o.admins || []).includes(id) ? ' <span class="tag">admin</span>' : ""}${m.wipe ? ' <span class="tag">erase allowed</span>' : ""}<br><span class="muted small mono">${id} · seat ${m.seat}</span></span>
      <button class="btn ghost small o-rm" data-id="${id}">Remove</button></div>`).join("") : `<p class="muted small">Add colleagues by their Raazdar ID. Each one gets an invite to accept.</p>`}`,
    [["Close", () => {}]]);
  $("#o-add").onclick = () => orgAddDialog();
  $("#o-ann").onclick = () => { closeModal(); orgAnnouncements(); };
  $("#o-rules").onclick = () => orgRulesDialog();
  $("#o-link").onclick = () => teamLinksDialog();
  $("#o-dash").onclick = () => openDash();
  $("#o-rec").onclick = () => orgRecordDialog();
  $("#o-more").onclick = () => orgMoreMenu();
  document.querySelectorAll(".o-rm").forEach((b) => (b.onclick = () => orgMemberMenu(b.dataset.id)));
}

// ---- Work: several admins, bulk invite, usage report ----
async function adminSync() { // keep every admin's console identical
  const o = S.org; if (!o || o.role !== "admin") return;
  const to = [o.admin, ...(o.admins || [])].filter((x) => x && x !== S.me.id);
  orgSeedLog();
  const body = { k: "org", op: "adminsync", members: o.members, admins: o.admins || [], policy: o.policy, dir: o.dir, ann: o.ann || null, oname: o.name, log: o.log, logFrom: o.logFrom, ...(isOwner() ? { pass: S.plan.pass } : {}) };
  await Promise.all(to.map(async (id) => { try { await post(await ensurePeer(id), { ...body, mid: rid() }); } catch {} }));
}
async function makeAdmin(id, on) {
  const o = S.org; if (!isOwner()) return toast("Only the owner can change admins");
  const m = o.members[id]; if (!m || m.state !== "active") return toast("They need to join first");
  o.admins = (o.admins || []).filter((x) => x !== id); if (on) o.admins.push(id);
  persist();
  orgLog(on ? "admin+" : "admin-", id, m.name);
  try { await post(await ensurePeer(id), on ? { k: "org", op: "admin", mid: rid(), key: o.key, pub: o.pub, pass: S.plan.pass, members: o.members, admins: o.admins, policy: o.policy, dir: o.dir, ann: o.ann || null, oname: o.name, log: o.log, logFrom: o.logFrom } : { k: "org", op: "unadmin", mid: rid() }); } catch {}
  if (!on) await orgRekey();
  await orgBroadcast(); await orgSyncAnn(); adminSync(); toast(on ? `${m.name || id} is now an admin` : "Admin removed"); orgDialog();
}
function bulkInviteDialog() {
  const left = seatsTotal() - seatsUsed();
  modal("Invite several colleagues", `<p class="muted small">One per line: <b>ID, Name</b>. ${left} seat${left === 1 ? "" : "s"} left.</p>
    <textarea id="bi-t" rows="7" placeholder="ABCD-EFGH-JKLM-NPQR, Priya (Accounts)&#10;WXYZ-2345-6789-ABCD, Rahul"></textarea><p id="bi-e" class="err"></p>`,
    [["Send invites", async () => {
      const rows = $("#bi-t").value.split(/\n+/).map((l) => { const m = l.toUpperCase().match(ID_FIND); return m ? { id: m[0].replace(/-/g, "").match(/.{4}/g).join("-"), name: l.slice(l.indexOf(",") + 1).trim().slice(0, 30) || "" } : null; }).filter(Boolean)
        .filter((r, i, a) => r.id !== S.me.id && !S.org.members[r.id] && a.findIndex((x) => x.id === r.id) === i);
      if (!rows.length) return err("#bi-e", "No new valid IDs found");
      if (rows.length > left) return err("#bi-e", `Only ${left} seats left. Remove someone or add seats.`);
      let ok = 0, bad = [];
      for (const r of rows) { err("#bi-e", `Inviting ${ok + bad.length + 1} of ${rows.length}…`); try { await orgInvite(r.id, r.name.includes(r.id) ? "" : r.name); ok++; } catch { bad.push(r.id); } }
      toast(`${ok} invite${ok === 1 ? "" : "s"} sent`); if (bad.length) { err("#bi-e", "Couldn't reach: " + bad.join(", ")); return true; } orgDialog(); return true;
    }, "primary"], ["Cancel", () => {}]]);
}
function orgReport() {
  const o = S.org, ms = Object.entries(o.members || {}), p = orgPass() || {};
  const joined = ms.filter(([, m]) => m.state === "active"), invited = ms.filter(([, m]) => m.state !== "active"), wipe = joined.filter(([, m]) => m.wipe).length;
  const days = p.exp ? Math.ceil((p.exp - Date.now()) / 864e5) : 0;
  modal("Usage report", `<div class="org-stats"><div><b>${seatsUsed()}/${seatsTotal()}</b><span>seats used</span></div><div><b>${joined.length}</b><span>joined</span></div><div><b>${invited.length}</b><span>invites pending</span></div></div>
    <div class="org-stats"><div><b>${1 + (o.admins || []).length}</b><span>admins</span></div><div><b>${wipe}</b><span>allow remote erase</span></div><div><b>${days}</b><span>days left</span></div></div>
    <div class="card-h">Office rules</div><ul class="small plan-list">${orgRulesText(o.policy) || "<li>No rules set</li>"}</ul>
    <p class="muted small">Raazdar never tracks who is online, who read what, or how much people chat, not even for admins.</p>`,
    [["Download directory (CSV)", () => {
      const rows = [["Name", "Raazdar ID", "Role", "Status", "Seat", "Joined", "Remote erase allowed"], [S.me.name || "You", S.me.id, isOwner() ? "owner" : "admin", "joined", "1", "", ""],
        ...ms.map(([id, m]) => [m.name || "", id, (o.admins || []).includes(id) ? "admin" : id === o.admin ? "owner" : "member", m.state === "active" ? "joined" : "invited", m.seat, m.joined ? new Date(m.joined).toISOString().slice(0, 10) : "", m.wipe ? "yes" : "no"])];
      const csv = rows.map((r) => r.map((x) => `"${String(x).replace(/"/g, '""')}"`).join(",")).join("\n");
      saveFileData({ name: `${o.name.replace(/[^\w\- ]+/g, "")} - Raazdar directory.csv`, data: b64(enc.encode(csv)) });
    }], ["Close", () => {}]]);
}
// ---- Work: confidentiality record (DPDP) ----
// A signed, printable record a firm can show a client, an auditor or the Data Protection Board: the safeguards in
// place, the office rules, who had access and when access ended. It never contains messages, chat names or who
// talked to whom (Raazdar doesn't have that). Signed with the organisation's key; anyone can check it in the app.
const ORG_LOG_MAX = 3000;
const ORG_EVENTS = { created: "Organisation set up", named: "Organisation named", renamed: "Organisation renamed", rules: "Office rules changed", invited: "Invited", joined: "Joined", declined: "Declined the invite", left: "Left", removed: "Removed: access ended at once", erased: "Raazdar erased on a lost phone", "admin+": "Made an admin", "admin-": "Admin rights removed", renewed: "Raazdar Work renewed", rekeyed: "Firm key changed", link: "Team join link made", linkoff: "Team join link cancelled" };
function orgSeedLog() { // first use: rebuild what the console already knows
  const o = S && S.org; if (!o || o.log) return;
  o.log = []; o.logFrom = Date.now();
  if (o.created) o.log.push({ t: o.created, e: "created" });
  for (const [id, m] of Object.entries(o.members || {})) { if (m.at) o.log.push({ t: m.at, e: "invited", id, d: m.name || "" }); if (m.joined) o.log.push({ t: m.joined, e: "joined", id, d: m.name || "" }); }
  o.log.sort((a, b) => a.t - b.t);
}
function orgLog(e, id, d) {
  const o = S && S.org; if (!o || o.role !== "admin") return;
  orgSeedLog();
  o.log.push({ t: Date.now(), e, ...(id ? { id } : {}), ...(d ? { d: String(d).slice(0, 200) } : {}), by: S.me.id });
  if (o.log.length > ORG_LOG_MAX) o.log = o.log.slice(-ORG_LOG_MAX);
}
function mergeLog(a, b) {
  const m = new Map();
  for (const x of [...(Array.isArray(a) ? a : []), ...(Array.isArray(b) ? b.slice(-ORG_LOG_MAX) : [])]) {
    if (!x || !Number.isFinite(+x.t) || !ORG_EVENTS[x.e]) continue;
    const y = { t: +x.t, e: x.e, ...(ID_RE.test(x.id || "") ? { id: x.id } : {}), ...(x.d ? { d: String(x.d).slice(0, 200) } : {}), ...(ID_RE.test(x.by || "") ? { by: x.by } : {}) };
    m.set(y.t + "|" + y.e + "|" + (y.id || ""), y);
  }
  return [...m.values()].sort((x, y) => x.t - y.t).slice(-ORG_LOG_MAX);
}
const RECORD_SAFEGUARDS = [
  "Messages, files, voice notes and calls are end-to-end encrypted (hybrid post-quantum ML-KEM-1024 with P-384). Raazdar's server cannot read them.",
  "Sealed sender: the server is not told who sent a message.",
  "The server keeps no message history. Messages are deleted when delivered, or after 7 days if never collected. It keeps no call logs and no logs of IP addresses.",
  "No phone numbers, email addresses or contact lists are collected. Each person is known only by a random Raazdar ID.",
  "On each phone, chats are stored encrypted under the person's passcode, with optional fingerprint or Face ID unlock.",
  "Removing a colleague ends their access at once: their seat certificate is revoked on the server.",
  "Raazdar can be erased remotely on a lost or stolen phone, only for colleagues who agreed to this when they joined.",
  "The office rules below are enforced by every colleague's app in work chats.",
  "Admins manage seats and rules but can never read anyone's chats.",
];
function orgRecordDialog() {
  modal("Confidentiality record", `<p class="small">A signed record you can give a client, an auditor or the Data Protection Board. It shows how your organisation protects confidential conversations: the safeguards in place, your office rules, who had access, and when access ended.</p>
    <p class="small muted">It contains no messages, no chat names and nothing about who talked to whom. Raazdar doesn't have any of that.</p>
    <label class="field"><span>Period</span><select id="rec-p"><option value="365">Last 12 months</option><option value="90">Last 3 months</option><option value="0">Since the start</option></select></label>
    <p class="small muted">Opens in any browser. To make a PDF, open it and choose Print → Save as PDF.</p>`,
    [["Create record", async () => { try { await orgRecordMake(+$("#rec-p").value); toast("Record saved"); } catch (e) { toast("Couldn't create it: " + e.message); } }, "primary"], ["Check a record", () => verifyRecordPick()], ["Close", () => {}]]);
}
async function orgRecordMake(days) {
  const o = S.org, pass = orgPass(); if (!o || o.role !== "admin" || !pass) throw new Error("Only an admin with an active Work plan can do this");
  orgSeedLog();
  const now = Date.now(), first = Math.min(o.created || now, ...(o.log || []).map((x) => x.t));
  const from = days ? Math.max(first, now - days * 864e5) : first;
  const nameOf = (id, d) => (d && String(d).split(" · ")[0]) || (o.dir || {})[id] || (o.members[id] || {}).name || "";
  const people = [{ name: o.dir[o.admin] || (o.admin === S.me.id ? S.me.name : "") || "Owner", id: o.admin, role: "Owner", joined: o.created || 0, erase: false },
    ...Object.entries(o.members || {}).filter(([id, m]) => m.state === "active" && id !== o.admin).map(([id, m]) => ({ name: m.name || o.dir[id] || "", id, role: (o.admins || []).includes(id) ? "Admin" : "Colleague", joined: m.joined || 0, erase: !!m.wipe }))];
  const data = {
    v: 1, kind: "raazdar-work-record", org: { id: o.id, name: o.name }, issued: now, from, to: now, logFrom: o.logFrom || now,
    by: { id: S.me.id, name: S.me.name || "" }, server: BASE(), seats: pass.seats || 1, validUntil: +pass.exp,
    safeguards: RECORD_SAFEGUARDS, rules: orgRulesPlain(o.policy), people,
    invitedNotJoined: Object.values(o.members || {}).filter((m) => m.state !== "active").length,
    events: (o.log || []).filter((x) => x.t >= from).map((x) => ({ t: x.t, e: x.e, ...(x.id ? { id: x.id, name: nameOf(x.id, x.d) } : {}), ...(x.d && !x.id ? { d: x.d } : x.d && x.d.includes(" · ") ? { d: x.d.split(" · ").slice(1).join(" · ") } : {}) })),
  };
  const payload = JSON.stringify(data);
  const sig = b64(new Uint8Array(await subtle.sign(SIG, await orgKeyObj(), enc.encode("rzrecord1|" + payload))));
  const rid16 = hex(new Uint8Array(await subtle.digest("SHA-256", enc.encode(payload)))).slice(0, 16).toUpperCase().match(/.{4}/g).join("-");
  // The visible page is signed too, so editing what a reader sees (not just the data) makes the check fail.
  const sigv = b64(new Uint8Array(await subtle.sign(SIG, await orgKeyObj(), enc.encode("rzrecordv|" + recordVisible(recordHtml(data, rid16, ""))))));
  const html = recordHtml(data, rid16, JSON.stringify({ payload, pass, sig, sigv }));
  saveFileData({ name: `${o.name.replace(/[^\w\- ]+/g, "").replace(/\s+/g, " ").trim() || "Organisation"} - Raazdar confidentiality record - ${new Date(now).toISOString().slice(0, 10)}.html`, data: b64(enc.encode(html)) });
}
function recordHtml(d, recId, json) {
  const day = (t) => (t ? new Date(t).toLocaleDateString("en-IN", { day: "numeric", month: "short", year: "numeric" }) : "—");
  const tm = (t) => new Date(t).toLocaleString("en-IN", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const ev = d.events.length ? d.events.map((x) => `<tr><td>${tm(x.t)}</td><td>${esc(ORG_EVENTS[x.e] || x.e)}</td><td>${x.id ? `${esc(x.name || "")} <span class="mono">${x.id}</span>` : ""}${x.d ? `<div class="muted">${esc(x.d)}</div>` : ""}</td></tr>`).join("") : `<tr><td colspan="3" class="muted">No changes in this period.</td></tr>`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(d.org.name)}: confidentiality record</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font:15px/1.5 -apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#1d1d1f;max-width:820px;margin:32px auto;padding:0 20px}h1{font-size:26px;margin:0}h2{font-size:17px;margin:28px 0 8px;border-bottom:2px solid #c9a24b;padding-bottom:4px}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{border-bottom:1px solid #e3e3e3;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f6f3ea}.muted{color:#666;font-size:13px}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:#555}
.head{display:flex;justify-content:space-between;gap:16px;align-items:flex-end;border-bottom:3px solid #0f1a2e;padding-bottom:12px}.kv{display:grid;grid-template-columns:170px 1fr;gap:4px 12px;font-size:14px;margin-top:12px}.kv b{color:#444}table.ev td:first-child,table.ev td:nth-child(2){white-space:nowrap}.box{background:#f6f3ea;border-radius:8px;padding:10px 14px;font-size:13px}
@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}</style></head><body>
<div class="head"><div><div class="muted">Raazdar Work · Confidentiality record</div><h1>${esc(d.org.name)}</h1></div><div class="mono">Record ${recId}</div></div>
<div class="kv"><b>Period</b><span>${day(d.from)} to ${day(d.to)}</span><b>Issued</b><span>${tm(d.issued)} by ${esc(d.by.name || "an admin")} <span class="mono">${d.by.id}</span></span><b>Raazdar Work</b><span>${Math.max(0, d.seats - 1)} colleague seats plus the owner, valid until ${day(d.validUntil)}</span><b>Organisation ID</b><span class="mono">${d.org.id}</span></div>
<h2>1. Safeguards in place</h2><ul>${d.safeguards.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
<h2>2. Office rules in force</h2>${d.rules.length ? `<ul>${d.rules.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<p class="muted">No extra rules were set.</p>`}
<h2>3. People with access on ${day(d.to)}</h2><table><tr><th>Name</th><th>Raazdar ID</th><th>Role</th><th>Since</th><th>Remote erase agreed</th></tr>${d.people.map((p) => `<tr><td>${esc(p.name)}</td><td class="mono">${p.id}</td><td>${p.role}</td><td>${day(p.joined)}</td><td>${p.role === "Owner" ? "—" : p.erase ? "Yes" : "No"}</td></tr>`).join("")}</table>
${d.invitedNotJoined ? `<p class="muted">${d.invitedNotJoined} invitation${d.invitedNotJoined === 1 ? "" : "s"} not yet accepted (no access until accepted).</p>` : ""}
<h2>4. Access changes in this period</h2><table class="ev"><tr><th>When</th><th>What</th><th>Who</th></tr>${ev}</table>
${d.logFrom > d.from + 864e5 ? `<p class="muted">Detailed changes are recorded from ${day(d.logFrom)}; earlier entries were rebuilt from invitation and joining dates.</p>` : ""}
<h2>5. What this record does not contain</h2><p>No messages, files, call details, chat or group names, or anything about who talked to whom. Raazdar does not hold this information, and admins cannot see it.</p>
<h2>6. How to check this record</h2><div class="box">This record is signed with the Raazdar Work key of ${esc(d.org.name)}, whose Work plan is signed by the Raazdar server. To check that it is genuine and unchanged, open Raazdar → <b>You → Raazdar Work → Check a firm's record</b> (admins: Raazdar Work → Records → Check a record) and choose this file. Any change to its content makes the check fail.</div>
<p class="muted" style="margin-top:24px">Prepared to help show reasonable security safeguards for personal data, as required of Data Fiduciaries by Section 8(5) of the Digital Personal Data Protection Act, 2023. It describes the organisation's use of Raazdar only; it is not a certificate of compliance and not legal advice.</p>
<script type="application/json" id="rz-record">${json.replace(/</g, "\\u003c")}</script></body></html>`;
}
// The page as a reader sees it: everything except the signed-data block, with line endings and a BOM evened out.
const recordVisible = (html) => String(html).replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n").replace(/<script type="application\/json" id="rz-record">[\s\S]*?<\/script>/, "");
function verifyRecordPick() {
  const i = document.createElement("input"); i.type = "file"; i.accept = ".html,.htm,text/html";
  i.onchange = async () => { const f = i.files && i.files[0]; if (!f) return; if (f.size > 4 * 1048576) return toast("That file is too big to be a Raazdar record"); verifyRecord(await f.text()); };
  i.click();
}
async function verifyRecord(html) {
  const bad = (why) => modal("✗ Not a genuine record", `<p class="small">${esc(why)}</p>`, [["OK", () => {}]]);
  let rec, data;
  try { rec = JSON.parse(String(html).match(/<script type="application\/json" id="rz-record">([\s\S]*?)<\/script>/)[1]); data = JSON.parse(rec.payload); } catch { return bad("This file isn't a Raazdar confidentiality record."); }
  try {
    const pass = rec.pass || {};
    const r = await fetch(BASE() + "/api/pass-key", { cache: "no-store" }); const sk = await subtle.importKey("jwk", (await r.json()).key, ECDSA, false, ["verify"]);
    const passText = `rzpass1|${pass.id}|${pass.tier}|${+pass.exp}|${pass.seats || 0}|${pass.org || ""}`;
    if (pass.tier !== "work" || typeof pass.sig !== "string" || !(await subtle.verify(SIG, sk, unb64(pass.sig), enc.encode(passText)))) return bad("Its Raazdar Work plan wasn't issued by this Raazdar server. It may be made up, or come from a different Raazdar server.");
    const ok = await subtle.verify(SIG, await subtle.importKey("raw", unb64(pass.org), ECDSA, false, ["verify"]), unb64(rec.sig), enc.encode("rzrecord1|" + rec.payload));
    if (!ok) return bad("The record was changed after it was signed.");
    const orgKey = await subtle.importKey("raw", unb64(pass.org), ECDSA, false, ["verify"]);
    if (rec.sigv && !(await subtle.verify(SIG, orgKey, unb64(rec.sigv), enc.encode("rzrecordv|" + recordVisible(html))))) return bad("The text shown in this record was changed after it was signed. Don't rely on this copy; ask the firm for the original file.");
    const older = !rec.sigv;
    if (!data.org || data.org.id !== (await orgIdOf(pass.org))) return bad("The record and its organisation don't match.");
    const day = (t) => fmtDate(t);
    modal("✓ Genuine record", `<p class="small">Signed with the Raazdar Work key of <b>${esc(data.org.name)}</b> on ${day(data.issued)}, and unchanged since.</p>
      <div class="kv"><b>Period</b><span>${day(data.from)} – ${day(data.to)}</span><b>People with access</b><span>${data.people.length}</span><b>Access changes</b><span>${data.events.length}</span><b>Office rules</b><span>${data.rules.length ? data.rules.map(esc).join("<br>") : "None"}</span></div>
      ${older ? `<div class="card-h">People with access</div><p class="small">${data.people.map((p) => esc(p.name || p.id)).join(", ")}</p><p class="small warn">This record was made with an older version of Raazdar, which signed its data but not its page layout. Check that the names and rules in the file match the ones shown here.</p>` : `<p class="small muted">Both the data and the page you see were checked. If a printed or PDF copy you were given shows anything different, that copy was changed.</p>`}`, [["OK", () => {}, "primary"]]);
  } catch (e) { bad("It couldn't be checked right now (" + e.message + "). Check your connection and try again."); }
}
// ---------------- Raazdar Work dashboard (full screen, for computers) ----------------
// The same Work console, laid out for an office manager: People, Join links, Office rules, History, Records.
// Everything is read from this device's encrypted vault (S.org); actions reuse the console's own functions,
// so the firm's key never leaves this device and the server learns nothing new.
const WD = { open: false, tab: "overview", q: "", f: "all", sig: "", t: null };
const WD_TABS = [["overview", "Overview", "home"], ["people", "People", "users"], ["links", "Join links", "link"], ["rules", "Office rules", "list"], ["history", "History", "clock"], ["records", "Records", "file"]];
const WD_IC = { home: '<path d="M3 11 12 4l9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/>', users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a5.5 5.5 0 0 1 3.5 6"/>', link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>', list: '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>', clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', file: '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>' };
const wdIcon = (k) => `<svg viewBox="0 0 24 24">${WD_IC[k] || ""}</svg>`;
const wdWide = () => window.innerWidth >= 900;
function workDash(tab) {
  if (!S || !S.org || S.org.role !== "admin") return;
  closeModal();
  let d = $("#workdash");
  if (!d) {
    d = document.createElement("div"); d.id = "workdash"; d.className = "wd"; document.body.appendChild(d);
    d.addEventListener("click", wdClick); d.addEventListener("input", (e) => { if (e.target.id === "wd-q") { WD.q = e.target.value; wdBody(true); } });
  }
  WD.open = true; if (tab) WD.tab = tab; d.classList.remove("hidden");
  wdRender();
  clearInterval(WD.t); WD.t = setInterval(() => { if (!WD.open || !S || !S.org) return; const s = wdSig(); if (s !== WD.sig) wdRender(); }, 1500);
}
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && WD.open && $("#modal").classList.contains("hidden")) workDashClose(); });
function orgMoreMenu() {
  menu("Organisation", "", [["👥  Invite several at once", bulkInviteDialog], ["📊  Usage report", orgReport], ["📄  Confidentiality record (DPDP)", orgRecordDialog], ["✏️  Rename organisation", () => orgNameDialog(false)], ...(isOwner() ? [["🔁  Renew or add seats", () => planDialog()]] : []), ["🗂  Who can see what", orgPrivacyNote]]);
}
function workDashClose() { if (SS.get("rz_dashwin")) { window.close(); return; } WD.open = false; clearInterval(WD.t); const d = $("#workdash"); if (d) d.classList.add("hidden"); }
const wdSig = () => { const o = S.org || {}; return JSON.stringify([o.name, o.policy, Object.keys(o.members || {}).length, Object.values(o.members || {}).map((m) => m.state + (m.wipe ? 1 : 0)).join(""), (o.admins || []).length, (o.log || []).length, Object.keys(o.joinReqs || {}).length, Object.values(o.links || {}).map((l) => l.used + (l.off ? "x" : "")).join(","), (orgPass() || {}).exp]); };
function wdRender() {
  const o = S.org, d = $("#workdash"); if (!d || !o) return workDashClose();
  if (o.role !== "admin") return workDashClose();
  WD.sig = wdSig();
  const waiting = Object.keys(o.joinReqs || {}).length;
  d.innerHTML = `<aside class="wd-side"><div class="wd-brand"><span class="wd-logo">🏢</span><div><b>${esc(o.name)}</b><span class="muted small">Raazdar Work</span></div></div>
    <nav>${WD_TABS.map(([k, l, i]) => `<button class="wd-tab${WD.tab === k ? " on" : ""}" data-wd-tab="${k}">${wdIcon(i)}<span>${l}</span>${k === "links" && waiting ? `<i class="wd-badge">${waiting}</i>` : ""}</button>`).join("")}</nav>
    <button class="wd-tab" data-wd="more"><svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg><span>Settings</span></button>
    <button class="wd-tab wd-close" data-wd="close"><svg viewBox="0 0 24 24"><path d="M15 18l-6-6 6-6"/></svg><span>Back to chats</span></button></aside>
    <main class="wd-main"><header class="wd-head"><h1>${esc(WD_TABS.find((t) => t[0] === WD.tab)[1])}</h1><div class="wd-head-r">${wdHeadActions()}</div></header><div id="wd-body"></div></main>`;
  wdBody();
}
function wdHeadActions() {
  if (WD.tab === "people") return `<button class="btn ghost sm" data-wd="bulk">Invite several</button><button class="btn primary sm" data-wd="add">➕ Add colleague</button>`;
  if (WD.tab === "links") return `<button class="btn primary sm" data-wd="newlink">🔗 New join link</button>`;
  if (WD.tab === "rules") return `<button class="btn primary sm" data-wd="rules">Edit rules</button>`;
  if (WD.tab === "history") return `<button class="btn ghost sm" data-wd="logcsv">Download CSV</button>`;
  if (WD.tab === "records") return `<button class="btn primary sm" data-wd="record">📄 Create record</button>`;
  return `<button class="btn ghost sm" data-wd="ann">📢 Announcement</button><button class="btn primary sm" data-wd="newlink">🔗 Invite team by link</button>`;
}
function wdPeople() {
  const o = S.org, rows = [[o.admin, { name: o.dir[o.admin] || (o.admin === S.me.id ? S.me.name : "") || "Owner", state: "active", joined: o.created, owner: true }], ...Object.entries(o.members || {}).filter(([id]) => id !== o.admin)];
  return rows.map(([id, m]) => ({ id, name: m.name || o.dir[id] || "", state: m.state === "active" ? "joined" : "invited", role: m.owner ? "Owner" : (o.admins || []).includes(id) ? "Admin" : "Colleague", since: m.joined || m.at || 0, wipe: !!m.wipe, seat: m.seat || 1, me: id === S.me.id }));
}
function wdBody(keepFocus) {
  const b = $("#wd-body"); if (!b) return; const o = S.org, p = orgPass() || {}, now = Date.now();
  const tile = (n, l, cls = "") => `<div class="wd-tile ${cls}"><b>${n}</b><span>${l}</span></div>`;
  const evRow = (x) => `<tr><td class="nowrap">${new Date(x.t).toLocaleString([], { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" })}</td><td>${esc(ORG_EVENTS[x.e] || x.e)}</td><td>${x.id ? `${esc((o.dir || {})[x.id] || (x.d || "").split(" · ")[0] || "")} <span class="mono muted small">${x.id}</span>` : ""}${x.d && (!x.id || x.d.includes(" · ")) ? `<div class="muted small">${esc(x.id ? x.d.split(" · ").slice(1).join(" · ") : x.d)}</div>` : ""}</td><td class="muted small">${x.by ? esc(x.by === S.me.id ? "You" : (o.dir || {})[x.by] || x.by) : ""}</td></tr>`;
  orgSeedLog();
  if (WD.tab === "overview") {
    const people = wdPeople(), joined = people.filter((x) => x.state === "joined").length, days = p.exp ? Math.max(0, Math.ceil((p.exp - now) / 864e5)) : 0;
    const waiting = Object.keys(o.joinReqs || {}).length, links = Object.values(o.links || {}).filter((l) => !l.off && l.x > now).length;
    b.innerHTML = `<div class="wd-tiles">${tile(`${seatsUsed()}/${seatsTotal()}`, "colleague seats used (you don't use one)")}${tile(joined, "people with access")}${tile(people.length - joined, "invites pending")}${tile(1 + (o.admins || []).length, "admins")}${tile(people.filter((x) => x.wipe).length, "allow lost-phone erase")}${tile(days, `days left · until ${fmtDate(p.exp || 0)}`, days < 15 ? "warn" : "")}</div>
      ${waiting ? `<div class="wd-alert" data-wd-tab="links">⏳ ${waiting} ${waiting === 1 ? "person is" : "people are"} waiting for your approval <u>Review</u></div>` : ""}
      <div class="wd-grid2"><section class="wd-card"><h3>Office rules</h3><ul class="small plan-list">${orgRulesText(o.policy) || "<li>No rules set</li>"}</ul><button class="btn ghost sm" data-wd="rules">Edit rules</button></section>
      <section class="wd-card"><h3>Join links</h3><p class="small">${links ? `${links} active link${links === 1 ? "" : "s"}` : "No active links"}. Post one in your office group and colleagues join by tapping it.</p><button class="btn ghost sm" data-wd-tab="links">Manage links</button></section></div>
      <section class="wd-card"><h3>Recent activity</h3><table class="wd-tbl">${(o.log || []).slice(-8).reverse().map(evRow).join("") || `<tr><td class="muted">Nothing yet</td></tr>`}</table><button class="btn ghost sm" data-wd-tab="history">Full history</button></section>
      <p class="muted small">You manage people and rules. You can't read anyone's chats, and neither can Raazdar.</p>`;
  } else if (WD.tab === "people") {
    const q = WD.q.trim().toLowerCase(), all = wdPeople();
    const rows = all.filter((x) => (WD.f === "all" || (WD.f === "joined" && x.state === "joined") || (WD.f === "invited" && x.state === "invited") || (WD.f === "admins" && x.role !== "Colleague")) && (!q || x.name.toLowerCase().includes(q) || x.id.toLowerCase().includes(q.replace(/\s/g, ""))));
    const chip = (k, l, n) => `<button class="wd-chip${WD.f === k ? " on" : ""}" data-wd-f="${k}">${l} <span>${n}</span></button>`;
    const html = `<div class="wd-tools"><input id="wd-q" placeholder="Search by name or ID" value="${esc(WD.q)}" autocomplete="off" />
      <div class="wd-chips">${chip("all", "All", all.length)}${chip("joined", "Joined", all.filter((x) => x.state === "joined").length)}${chip("invited", "Invited", all.filter((x) => x.state === "invited").length)}${chip("admins", "Admins", all.filter((x) => x.role !== "Colleague").length)}</div></div>
      <div id="wd-rows"></div>`;
    const tbl = `<table class="wd-tbl wd-people"><thead><tr><th>Name</th><th>Raazdar ID</th><th>Role</th><th>Status</th><th>Since</th><th>Lost-phone erase</th><th></th></tr></thead><tbody>${rows.map((x) => `<tr><td><b>${esc(x.name || "—")}</b>${x.me ? ' <span class="tag">you</span>' : ""}</td><td class="mono small">${x.id}</td><td>${x.role}</td><td><span class="wd-st ${x.state}">${x.state}</span></td><td class="nowrap">${x.since ? fmtDate(x.since) : "—"}</td><td>${x.role === "Owner" ? "—" : x.wipe ? "Agreed" : "No"}</td>
      <td class="wd-acts">${x.me ? "" : `<button class="btn ghost sm" data-wd-chat="${x.id}">Chat</button>`}${x.role === "Owner" || x.me ? "" : `<button class="btn ghost sm" data-wd-person="${x.id}">Manage</button>`}</td></tr>`).join("") || `<tr><td colspan="7" class="muted">No one matches.</td></tr>`}</tbody></table>`;
    if (keepFocus && $("#wd-rows")) { $("#wd-rows").innerHTML = tbl; return; }
    b.innerHTML = html; $("#wd-rows").innerHTML = tbl;
  } else if (WD.tab === "links") {
    const reqs = Object.entries(o.joinReqs || {}), ls = Object.entries(o.links || {}).sort((a, c) => c[1].t - a[1].t);
    const status = (l) => (l.off ? "Cancelled" : l.x < now ? "Expired" : l.used >= l.max ? "Full" : "Active");
    b.innerHTML = `${reqs.length ? `<section class="wd-card"><h3>Waiting for your approval</h3><table class="wd-tbl">${reqs.map(([id, r]) => `<tr><td><b>${esc(r.name || "New colleague")}</b></td><td class="mono small">${id}</td><td class="nowrap">${fmtDate(r.at)}</td><td>${r.wipe ? "Agreed to lost-phone erase" : "No lost-phone erase"}</td><td class="wd-acts"><button class="btn primary sm" data-wd-ok="${id}">Approve</button><button class="btn ghost sm" data-wd-no="${id}">Decline</button></td></tr>`).join("")}</table></section>` : ""}
      <section class="wd-card"><h3>Your links</h3>${ls.length ? `<table class="wd-tbl"><thead><tr><th>Made</th><th>Works until</th><th>Joined</th><th>Approval</th><th>Status</th><th></th></tr></thead><tbody>${ls.map(([t, l]) => `<tr><td class="nowrap">${fmtDate(l.t)}</td><td class="nowrap">${fmtDate(l.x)}</td><td>${l.used} of ${l.max}</td><td>${l.approve ? "You approve each" : "Automatic"}</td><td><span class="wd-st ${status(l) === "Active" ? "joined" : "invited"}">${status(l)}</span></td><td class="wd-acts">${status(l) === "Active" && l.by === S.me.id ? `<button class="btn ghost sm" data-wd-share="${t}">Share</button><button class="btn ghost sm" data-wd-off="${t}">Cancel</button>` : ""}</td></tr>`).join("")}</tbody></table>` : `<p class="muted small">No links yet. A join link lets colleagues join by tapping it: no IDs to collect. It expires, has a limit on how many people can use it, and you can cancel it at any time.</p>`}</section>`;
  } else if (WD.tab === "rules") {
    const pol = o.policy || {};
    const row = (l, v) => `<tr><td>${l}</td><td><b>${v}</b></td></tr>`;
    b.innerHTML = `<section class="wd-card"><table class="wd-tbl">${row("Disappearing messages in work chats", pol.timer ? timerLabel(pol.timer) : "No rule")}${row("Forwarding out of work chats", pol.noForward ? "Not allowed" : "Allowed")}${row("Saving or exporting files", pol.noSave ? "Not allowed" : "Allowed")}${row("“External” label on outsiders", pol.external ? "On" : "Off")}</table>
      <p class="muted small">Rules apply to chats between colleagues and to groups made only of colleagues. Every colleague's app enforces them. Changes are sent to everyone at once and recorded in the history.</p></section>`;
  } else if (WD.tab === "history") {
    const log = (o.log || []).slice().reverse();
    b.innerHTML = `<section class="wd-card"><table class="wd-tbl"><thead><tr><th>When</th><th>What</th><th>Who</th><th>By</th></tr></thead><tbody>${log.map(evRow).join("") || `<tr><td colspan="4" class="muted">Nothing yet</td></tr>`}</tbody></table>
      ${o.logFrom && o.created && o.logFrom - o.created > 864e5 ? `<p class="muted small">Detailed history starts ${fmtDate(o.logFrom)}; earlier entries were rebuilt from invite and join dates.</p>` : ""}<p class="muted small">History records access and rules only: never messages or who talked to whom.</p></section>`;
  } else if (WD.tab === "records") {
    b.innerHTML = `<div class="wd-grid2"><section class="wd-card"><h3>Create a confidentiality record</h3><p class="small">A signed document for a client, an auditor or the Data Protection Board: safeguards, office rules, who had access and when access ended. No messages, nothing about who talked to whom.</p><button class="btn primary sm" data-wd="record">Create record</button></section>
      <section class="wd-card"><h3>Check a record</h3><p class="small">Check that a record from your firm, or another firm, is genuine and hasn't been changed.</p><button class="btn ghost sm" data-wd="check">Check a record</button></section></div>
      <p class="muted small">Tip: open the record in a browser and choose Print → Save as PDF. Make a fresh one every year.</p>`;
  }
}
async function wdClick(e) {
  const t = e.target.closest("[data-wd],[data-wd-tab],[data-wd-f],[data-wd-person],[data-wd-chat],[data-wd-ok],[data-wd-no],[data-wd-share],[data-wd-off]"); if (!t) return;
  const o = S.org, ds = t.dataset;
  if (ds.wdTab) { WD.tab = ds.wdTab; return wdRender(); }
  if (ds.wdF) { WD.f = ds.wdF; return wdBody(); }
  if (ds.wdPerson) return orgMemberMenu(ds.wdPerson);
  if (ds.wdChat) { workDashClose(); return openColleague(ds.wdChat); }
  if (ds.wdOk) { const r = (o.joinReqs || {})[ds.wdOk]; if (!r) return; delete o.joinReqs[ds.wdOk]; await teamApprove(ds.wdOk, r); return wdRender(); }
  if (ds.wdNo) { const id = ds.wdNo; delete (o.joinReqs || {})[id]; persist(); try { await post(await ensurePeer(id), { k: "org", op: "joinno", mid: rid(), why: "The admin declined the request" }); } catch {} return wdRender(); }
  if (ds.wdShare) return teamLinkShare(ds.wdShare);
  if (ds.wdOff) { const l = (o.links || {})[ds.wdOff]; if (l && (await confirmBox("Cancel this link?", "Nobody else can join with it. People who already joined stay."))) { l.off = true; orgLog("linkoff", null, `link made ${fmtDate(l.t)}`); persist(); adminSync(); toast("Link cancelled"); } return wdRender(); }
  const a = ds.wd;
  if (a === "close") return workDashClose();
  if (a === "more") return orgMoreMenu();
  if (a === "add") return orgAddDialog();
  if (a === "bulk") return bulkInviteDialog();
  if (a === "newlink") return teamLinkNew();
  if (a === "rules") return orgRulesDialog();
  if (a === "record") return orgRecordDialog();
  if (a === "check") return verifyRecordPick();
  if (a === "ann") { workDashClose(); return orgAnnouncements(); }
  if (a === "logcsv") {
    const rows = [["When", "What", "Name", "Raazdar ID", "Details", "By"], ...(o.log || []).map((x) => [new Date(x.t).toISOString(), ORG_EVENTS[x.e] || x.e, x.id ? (o.dir || {})[x.id] || (x.d || "").split(" · ")[0] : "", x.id || "", x.id ? (x.d || "").split(" · ").slice(1).join(" · ") : x.d || "", x.by || ""])];
    const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(",")).join("\n");
    return saveFileData({ name: `${o.name.replace(/[^\w\- ]+/g, "").replace(/\s+/g, " ").trim()} - Raazdar access history.csv`, data: b64(enc.encode(csv)) });
  }
}
function orgPrivacyNote() {
  modal("Who can see what", `<ul class="small plan-list">
    <li><b>You (admin)</b> see colleagues' names, IDs and whether they joined. You can't read their chats, ever.</li>
    <li><b>Raazdar's server</b> checks seat certificates when a phone connects. It keeps no list of your colleagues on disk; removed seats are stored only as random numbers.</li>
    <li><b>Remote erase</b> works only for colleagues who ticked “allow” when they joined.</li></ul>`, [["OK", () => {}]]);
}
function orgRulesText(pol = {}) { return orgRulesPlain(pol).map((x) => `<li>${esc(x)}</li>`).join(""); }
function orgRulesPlain(pol = {}) {
  const r = [];
  if (pol.timer) r.push(`Work chats disappear after ${timerLabel(pol.timer)}`);
  if (pol.noForward) r.push("No forwarding out of work chats");
  if (pol.noSave) r.push("No saving or exporting files from work chats");
  if (pol.external) r.push("People outside the organisation are labelled “External”");
  return r;
}
function orgRulesDialog() {
  const pol = S.org.policy;
  modal("Office rules", `<p class="muted small">Apply to chats between colleagues and to groups made only of colleagues.</p>
    <p class="small mt">Disappearing messages in work chats</p>${ORG_TIMERS.map(([ms, l]) => `<label class="opt"><input type="radio" name="ot" value="${ms}" ${(+pol.timer || 0) === ms ? "checked" : ""}/> ${l}</label>`).join("")}
    <label class="opt"><input type="checkbox" id="r-fw" ${pol.noForward ? "checked" : ""}/> Don't allow forwarding out of work chats</label>
    <label class="opt"><input type="checkbox" id="r-sv" ${pol.noSave ? "checked" : ""}/> Don't allow saving or exporting files</label>
    <label class="opt"><input type="checkbox" id="r-ex" ${pol.external ? "checked" : ""}/> Label outsiders “External” (stops fake-boss scams)</label>`,
    [["Save rules", async () => {
      S.org.policy = { timer: +document.querySelector("input[name=ot]:checked").value, noForward: $("#r-fw").checked, noSave: $("#r-sv").checked, external: $("#r-ex").checked };
      orgLog("rules", null, orgRulesPlain(S.org.policy).join("; ") || "No rules"); persist(); await orgBroadcast(); toast("Rules sent to everyone");
    }, "primary"], ["Cancel", () => {}]]);
}
function orgAddDialog() {
  if (seatsUsed() >= seatsTotal()) return modal("All seats used", `<p>You've used all ${seatsTotal()} seats. Remove someone, or buy more seats and redeem the code.</p>`, [["Add seats", () => { planDialog(); return true; }, "primary"], ["Close", () => {}]]);
  const cs = Object.values(S.contacts).filter((c) => !(S.org.members || {})[c.id] && c.id !== S.me.id);
  modal("Add colleague", `<label class="field"><span>Their Raazdar ID</span><input id="oa-id" placeholder="XXXX-XXXX-XXXX-XXXX" maxlength="19" /></label>
    ${cs.length ? `<p class="small">Or pick from your chats:</p>` + cs.slice(0, 20).map((c) => `<label class="opt"><input type="radio" name="oa" value="${c.id}" /> ${esc(displayName(c))}</label>`).join("") : ""}
    <label class="field"><span>Name in the directory</span><input id="oa-n" maxlength="30" placeholder="e.g. Priya (Accounts)" /></label><p id="oa-e" class="err"></p>`,
    [["Send invite", async () => {
      const picked = document.querySelector("input[name=oa]:checked"), raw = ($("#oa-id").value || (picked && picked.value) || "").toUpperCase().replace(/[^A-Z2-9]/g, "");
      const id = raw.length === 16 ? raw.match(/.{4}/g).join("-") : ""; if (!ID_RE.test(id)) return err("#oa-e", "Type a valid ID");
      if (id === S.me.id) return err("#oa-e", "That's you"); if ((S.org.members || {})[id]) return err("#oa-e", "Already invited");
      err("#oa-e", "Sending…");
      try { await orgInvite(id, $("#oa-n").value.trim() || (S.contacts[id] && displayName(S.contacts[id])) || ""); } catch (e) { return err("#oa-e", e.message); }
      toast("Invite sent"); orgDialog(); return true;
    }, "primary"], ["Cancel", () => {}]]);
}
async function orgInvite(id, name, opts = {}) {
  const used = new Set(Object.values(S.org.members).map((m) => m.seat)); let seat = 2; while (used.has(seat)) seat++;
  const cert = { org: S.org.id, id, seat, cid: rid(12), exp: +orgPass().exp };
  const csig = await signSeat(cert);
  if (!S.contacts[id]) S.contacts[id] = { id, ...(await fetchVerifiedKeys(id)), name: "", customName: name || undefined, timer: 0, unread: 0, added: Date.now() };
  S.org.members[id] = { name, seat, cid: cert.cid, state: "invited", at: Date.now() };
  orgLog("invited", id, (name || "") + (opts.via === "link" ? " · joined with a team link" : ""));
  sysMsg(id, `🏢 You invited this person to ${S.org.name}`); persist(); renderList();
  await post(S.contacts[id], { k: "org", op: "invite", mid: rid(), org: { id: S.org.id, name: S.org.name, owner: S.org.admin }, admins: S.org.admins || [], policy: S.org.policy, dir: S.org.dir, pass: orgPass(), cert, csig, name: S.me.name, ...(opts.auto ? { auto: opts.auto } : {}) }, null, id);
  adminSync();
}
function orgMemberMenu(id) {
  const m = S.org.members[id]; if (!m) return; const adm = (S.org.admins || []).includes(id);
  menu(m.name || id, `<p class="muted small mono">${id} · seat ${m.seat}</p>`, [
    ["💬  Open chat", () => openColleague(id)],
    ...(isOwner() && m.state === "active" ? [[adm ? "👤  Remove as admin" : "🛡️  Make admin", async () => { if (adm || (await confirmBox("Make " + (m.name || id) + " an admin?", "Admins can add and remove colleagues, change office rules and post announcements. Only choose people you trust."))) makeAdmin(id, !adm); }]] : []),
    ["🚫  Remove from organisation", async () => { if (await confirmBox("Remove " + (m.name || id) + "?", "Their seat stops working now and they leave the announcement channel.")) await orgRemove(id); }, "danger"],
    ...(m.wipe ? [["🔥  Erase Raazdar on their phone", async () => { if (await confirmBox("Erase their Raazdar?", "Use this only for a lost or stolen phone. Everything in Raazdar on that phone is erased and can't be recovered.")) { orgLog("erased", id, m.name); try { await post(await ensurePeer(id), { k: "org", op: "wipe", mid: rid() }); } catch {} await orgRemove(id); toast("Erase command sent"); } }, "danger"]] : []),
  ]);
}
async function revokeSeat(cid) {
  const osig = b64(new Uint8Array(await subtle.sign(SIG, await orgKeyObj(), enc.encode(`rzrevoke1|${S.org.id}|${cid}`))));
  const r = await wsAsk("revoke", { pass: orgPass(), cid, osig }, "revoked"); if (r.error) throw new Error(r.error);
}
async function orgRemove(id) {
  const m = S.org.members[id]; if (!m) return;
  try { await revokeSeat(m.cid); } catch (e) { return toast("Couldn't remove: " + e.message); }
  orgLog("removed", id, m.name);
  const wasAdmin = (S.org.admins || []).includes(id);
  if (wasAdmin) S.org.admins = S.org.admins.filter((x) => x !== id);
  delete S.org.members[id]; delete S.org.dir[id];
  if (wasAdmin && isOwner()) await orgRekey();
  try { await post(await ensurePeer(id), { k: "org", op: "remove", mid: rid() }); } catch {}
  sysMsg(id, `🏢 Removed from ${S.org.name}`); persist(); await orgBroadcast(); await orgSyncAnn(); adminSync(); if (current) renderMessages(); renderList();
  if (!$("#modal").classList.contains("hidden")) orgDialog();
}
async function orgBroadcast() { // send directory + rules to everyone who joined (and keep other admins in step)
  if (!S.org || S.org.role !== "admin") return;
  adminSync();
  const body = { k: "org", op: "dir", org: { id: S.org.id, name: S.org.name, owner: S.org.admin }, admins: S.org.admins || [], policy: S.org.policy, dir: S.org.dir, ann: S.org.ann || null };
  await Promise.all(Object.entries(S.org.members).filter(([, m]) => m.state === "active").map(async ([id]) => { try { await post(await ensurePeer(id), { ...body, mid: rid() }); } catch {} }));
}
// A removed admin still holds the firm's key. The owner's app therefore gives the firm a NEW key right away: the server
// re-issues the Work pass for it and stops accepting the old one, every colleague gets a fresh seat certificate, and
// the remaining admins get the new key (RZ-821609).
async function orgRekey() {
  const o = S.org; if (!o || !isOwner() || !S.plan || !S.plan.pass || S.plan.pass.tier !== "work") return false;
  const kp = await subtle.generateKey(ECDSA, true, ["sign", "verify"]), npub = b64(new Uint8Array(await subtle.exportKey("raw", kp.publicKey)));
  const osig = b64(new Uint8Array(await subtle.sign(SIG, await orgKeyObj(), enc.encode(`rzrekey1|${o.id}|${npub}`))));
  const r = await wsAsk("orgrekey", { pass: S.plan.pass, npub, osig }, "orgrekeyed").catch(() => ({ error: "offline" }));
  if (r.error || !r.pass) { toast("Couldn't change the firm's key. Try removing the admin again when online."); return false; }
  S.plan = { pass: r.pass, at: Date.now() }; o.pub = npub; o.key = await subtle.exportKey("jwk", kp.privateKey); o.id = await orgIdOf(npub);
  orgLog("rekeyed", null, "new firm key after an admin left"); persist(); sendPass();
  await orgRenewAll();
  for (const id of o.admins || []) { const m = o.members[id]; if (m && m.state === "active") try { await post(await ensurePeer(id), { k: "org", op: "admin", mid: rid(), key: o.key, pub: o.pub, pass: S.plan.pass, members: o.members, admins: o.admins, policy: o.policy, dir: o.dir, ann: o.ann || null, oname: o.name, log: o.log, logFrom: o.logFrom }); } catch {} }
  return true;
}
async function orgRenewAll() { // a renewed Work pass: send everyone a fresh seat certificate
  orgLog("renewed", null, `until ${fmtDate(+S.plan.pass.exp)} · ${S.plan.pass.seats || 1} seats`);
  for (const [id, m] of Object.entries(S.org.members)) {
    const cert = { org: S.org.id, id, seat: m.seat, cid: m.cid, exp: +S.plan.pass.exp };
    try { await post(await ensurePeer(id), { k: "org", op: "renew", mid: rid(), pass: S.plan.pass, cert, csig: await signSeat(cert) }); } catch {}
    m.exp = cert.exp;
  }
}
async function orgSyncAnn() { // the announcement channel always holds every colleague who joined
  const o = S.org, g = o && o.ann && (S.groups || {})[o.ann]; if (!g) return;
  const want = [S.me.id, ...Object.entries(o.members).filter(([, m]) => m.state === "active").map(([id]) => id)];
  const gone = g.members.filter((x) => !want.includes(x));
  const admins = [o.admin, ...(o.admins || [])].filter((x) => want.includes(x));
  if (gone.length || want.some((x) => !g.members.includes(x)) || String(g.admins) !== String(admins)) { g.members = want; g.admins = admins; g.name = "📢 " + o.name; persist(); if (g.admin === S.me.id || isOwner()) await pushGroupState(g, gone); }
}
async function orgAnnouncements() {
  const o = S.org;
  if (!o.ann || !(S.groups || {})[o.ann]) {
    const ids = Object.entries(o.members).filter(([, m]) => m.state === "active").map(([id]) => id);
    if (!ids.length) return toast("No colleague has joined yet");
    for (const id of ids) await ensurePeer(id);
    const gid = "G" + rid(12); S.groups = S.groups || {};
    S.groups[gid] = { gid, name: "📢 " + o.name, members: [S.me.id, ...ids], admin: S.me.id, admins: [o.admin, ...(o.admins || [])], timer: 0, v: 0, unread: 0, added: Date.now(), ann: true, org: o.id };
    sysMsg(gid, "Announcement channel: only you can post here. Every colleague who joins is added automatically.");
    o.ann = gid; persist(); await pushGroupState(S.groups[gid]); await orgBroadcast(); adminSync();
  }
  setTab("chats"); openChat(o.ann);
}
async function openColleague(id) {
  try { if (!S.contacts[id]) S.contacts[id] = { id, ...(await fetchVerifiedKeys(id)), name: "", customName: (S.org.dir || {})[id] || undefined, timer: 0, unread: 0, added: Date.now() }; persist(); setTab("chats"); openChat(id); }
  catch (e) { toast(e.message); }
}
function orgLeftLocally(text) {
  const o = S.org; if (!o) return;
  if (o.admin) sysMsg(o.admin, "🏢 " + text + ": " + o.name);
  S.org = null; delete (S.orgInvites || {})[o.admin]; PLAN = { tier: "free" }; persist(); sendPass(); applyTheme(); renderList(); if (tab === "you") renderYou(); toast(text);
}
function confirmBox(title, text) { return new Promise((res) => modal(title, `<p>${esc(text)}</p>`, [["Yes", () => res(true), "danger"], ["Cancel", () => res(false)]])); }
const okOrgPolicy = (p) => ({ timer: ORG_TIMERS.some((t) => t[0] === +(p && p.timer)) ? +p.timer : 0, noForward: !!(p && p.noForward), noSave: !!(p && p.noSave), external: !!(p && p.external) });
function okDir(d) { const out = {}; if (d && typeof d === "object") for (const [id, n] of Object.entries(d).slice(0, 5000)) if (ID_RE.test(id)) out[id] = String(n || "").slice(0, 30); return out; }

async function onOrgMsg(from, c, body) { // incoming {k:"org"} messages
  const op = body.op, o = S.org;
  if (op === "joinreq" && typeof body.t === "string") { if (o && o.role === "admin" && o.key) await onJoinRequest(from, c, body); return; }
  if (op === "joinno") { const pend = S.orgPending; if (pend && pend.a === from) { delete S.orgPending; persist(); modal("Couldn't join", `<p class="small">${esc(String(body.why || "The admin couldn't add you").slice(0, 160))}</p>`, [["OK", () => {}]]); } return; }
  // ---- to a member, from their admin ----
  if (op === "invite" && body.org && body.pass && body.cert && body.cert.id === S.me.id && typeof body.csig === "string") {
    if (o && o.role === "admin") return; // admins can't join another organisation
    S.orgInvites = S.orgInvites || {};
    S.orgInvites[from] = { org: { id: String(body.org.id).slice(0, 20), name: cleanName(body.org.name, 40) || "Organisation", owner: ID_RE.test(body.org.owner) ? body.org.owner : from }, admins: Array.isArray(body.admins) ? body.admins.filter((x) => ID_RE.test(x)).slice(0, 20) : [], policy: okOrgPolicy(body.policy), dir: okDir(body.dir), pass: body.pass, cert: body.cert, csig: body.csig, at: Date.now() };
    const pend = S.orgPending;
    if (pend && pend.a === from && typeof body.auto === "string" && body.auto === pend.t) { c.request = false; persist(); await orgJoin(from, !!pend.wipe); return; } // we asked with a team link: join now
    sysMsg(from, `🏢 ${displayName(c)} invited you to join “${S.orgInvites[from].org.name}” on Raazdar Work. Open the ⋮ menu to answer.`);
    if (!c.request) c.request = false;
    persist(); renderList(); if (current === from) renderMessages(); orgInviteDialog(from); return;
  }
  if (op === "adminsync" && o && o.role === "admin" && isOrgAdmin(from) && from !== S.me.id) { // another admin changed something
    Object.assign(o, { members: body.members || o.members, admins: isOwner() ? o.admins : body.admins || o.admins, policy: okOrgPolicy(body.policy), dir: okDir(body.dir), ann: body.ann || o.ann, name: String(body.oname || o.name).slice(0, 40), ...(body.pass && !isOwner() ? { pass: body.pass } : {}) });
    o.log = mergeLog(o.log, body.log); if (+body.logFrom) o.logFrom = Math.min(+o.logFrom || Infinity, +body.logFrom);
    persist(); renderList(); orgSyncAnn().catch(() => {}); return; // a colleague removed by another admin leaves the channel too (RZ-7F38AA)
  }
  if (o && o.admin !== S.me.id && isOrgAdmin(from)) {
    if (op === "dir" && o.role === "member") { o.name = cleanName((body.org && body.org.name) || o.name, 40); o.policy = okOrgPolicy(body.policy); o.dir = okDir(body.dir); o.admins = Array.isArray(body.admins) ? body.admins.filter((x) => ID_RE.test(x)).slice(0, 20) : o.admins; o.ann = typeof body.ann === "string" && GID_RE.test(body.ann) ? body.ann : null; persist(); renderList(); if (current) renderMessages(); return; }
    if (op === "admin" && from === o.admin && body.key && body.pass) { // the owner made me an admin
      Object.assign(o, { role: "admin", key: body.key, pub: body.pub, pass: body.pass, members: body.members || {}, admins: body.admins || [], policy: okOrgPolicy(body.policy), dir: okDir(body.dir), ann: body.ann || null, name: String(body.oname || o.name).slice(0, 40), log: mergeLog([], body.log), logFrom: +body.logFrom || Date.now() });
      sysMsg(from, `🏢 You're now an admin of ${o.name}`); persist(); renderList(); toast("You're now an admin of " + o.name); return;
    }
    if (op === "unadmin" && from === o.admin) { o.role = "member"; delete o.key; delete o.members; sysMsg(from, `🏢 You're no longer an admin of ${o.name}`); persist(); renderList(); return; }
    if (op === "adminsync" && o.role === "admin") { Object.assign(o, { members: body.members || o.members, admins: body.admins || o.admins, policy: okOrgPolicy(body.policy), dir: okDir(body.dir), ann: body.ann || o.ann, name: String(body.oname || o.name).slice(0, 40), ...(body.pass ? { pass: body.pass } : {}) }); o.log = mergeLog(o.log, body.log); if (+body.logFrom) o.logFrom = Math.min(+o.logFrom || Infinity, +body.logFrom); persist(); return; }
    if (op === "renew" && body.cert && body.cert.id === S.me.id) {
      if (from === o.admin && body.pass && typeof body.pass.org === "string" && body.pass.org !== o.pub) { o.pub = body.pass.org; o.id = await orgIdOf(body.pass.org); } // the firm got a new key
      o.pass = body.pass; o.cert = body.cert; o.csig = body.csig; persist(); sendPass(); return;
    }
    if (o.role === "admin" && o.members && o.members[from]) {} // a co-admin also handles replies from colleagues (below)
    else if (!["remove", "wipe"].includes(op)) return;
    if (op === "remove") return orgLeftLocally("Your organisation removed you");
    if (op === "wipe" && o.wipeOk) { S.settings.burnRemote = false; return panicWipe(); }
    return;
  }
  // ---- to the admin, from a colleague ----
  if (o && o.role === "admin" && o.members && o.members[from]) {
    const m = o.members[from];
    if (op === "accept") { m.state = "active"; m.wipe = !!body.wipe; m.joined = Date.now(); orgLog("joined", from, (m.name || "") + (m.wipe ? " · agreed to remote erase of a lost phone" : "")); o.dir[from] = m.name || displayName(c); sysMsg(from, `🏢 Joined ${o.name}`); persist(); await orgBroadcast(); await orgSyncAnn(); adminSync(); renderList(); return; }
    if (op === "decline" || op === "leave") {
      try { await revokeSeat(m.cid); } catch {}
      orgLog(op === "leave" ? "left" : "declined", from, m.name);
      delete o.members[from]; delete o.dir[from]; o.admins = (o.admins || []).filter((x) => x !== from); sysMsg(from, op === "leave" ? `🏢 Left ${o.name}` : `🏢 Declined the invite to ${o.name}`);
      persist(); await orgBroadcast(); await orgSyncAnn(); adminSync(); renderList(); return;
    }
  }
}
function orgInviteDialog(from) {
  const inv = (S.orgInvites || {})[from]; if (!inv) return toast("No invite");
  const rules = orgRulesText(inv.policy);
  modal(`Join ${inv.org.name}?`, `<p>${esc(memberName(from))} invited you to their organisation on Raazdar Work.</p>
    <ul class="small plan-list"><li>You get all Plus features while you're a member</li><li>Colleagues see your name and ID in the organisation directory</li><li>The admin <b>can't read your chats</b></li>${rules}</ul>
    <label class="opt"><input type="checkbox" id="oi-w" /> Allow the admin to erase Raazdar on this phone if it's lost</label>
    ${S.org && S.org.role === "member" ? `<p class="warn small">You'll leave ${esc(S.org.name)}.</p>` : ""}`,
    [["Join", () => orgJoin(from, $("#oi-w").checked), "primary"],
    ["Decline", async () => { delete S.orgInvites[from]; persist(); try { await post(await ensurePeer(from), { k: "org", op: "decline", mid: rid() }); } catch {} }], ["Later", () => {}]]);
}
async function orgJoin(from, wipe) {
  const inv = (S.orgInvites || {})[from]; if (!inv) return;
  if (S.org && S.org.role === "member" && S.org.admin !== from) { try { await post(await ensurePeer(S.org.admin), { k: "org", op: "leave", mid: rid() }); } catch {} }
  S.org = { id: inv.org.id, name: inv.org.name, role: "member", admin: inv.org.owner || from, inviter: from, admins: inv.admins || [], policy: inv.policy, dir: inv.dir, pass: inv.pass, cert: inv.cert, csig: inv.csig, wipeOk: wipe, joined: Date.now() };
  delete S.orgInvites[from]; delete S.orgPending; const c = S.contacts[from]; if (c) c.request = false;
  persist(); sendPass();
  try { await post(await ensurePeer(from), { k: "org", op: "accept", mid: rid(), wipe, name: S.me.name }); } catch {}
  if ($("#modal-title").textContent === "Request sent") closeModal();
  sysMsg(from, `🏢 You joined ${inv.org.name}`); applyTheme(); renderList(); if (current) renderMessages(); if (tab === "you") renderYou(); toast("Welcome to " + inv.org.name);
}

// ---------------- Raazdar Work: setup links and team join links ----------------
// A SETUP LINK (made in the owner panel) carries a Work code with the firm's name and rules: the owner opens it and
// the firm is set up on their phone, where its key is made. A TEAM LINK (made in the Work console) lets colleagues
// join by tapping it: their app sends a join request to the admin's app, which checks the link (expiry, how many
// people, approve-each) and sends the seat. The server only ever relays sealed messages.
const packLink = (o) => toB64u(enc.encode(JSON.stringify(o)));
function unpackLink(s) { try { const o = JSON.parse(new TextDecoder().decode(unb64(String(s).replace(/-/g, "+").replace(/_/g, "/")))); return o && o.v === 1 ? o : null; } catch { return null; } }
(function grabWorkLinks() { // keep a link safe through sign-up and unlock
  try {
    const h = location.hash, su = h.match(/[#&]setup=([A-Za-z0-9_-]{20,3000})/), tm = h.match(/[#&]team=([A-Za-z0-9_-]{20,1000})/), gp = h.match(/[#&]grp=([A-Za-z0-9_-]{20,1000})/);
    if (su) sessionStorage.setItem("rz_setup", su[1]); if (tm) sessionStorage.setItem("rz_team", tm[1]); if (gp) sessionStorage.setItem("rz_grp", gp[1]);
    if (su || tm || gp) history.replaceState(null, "", location.pathname + location.search);
  } catch {}
})();
function takeWorkLinks(extra) {
  let su = (extra && extra.setup) || "", tm = (extra && extra.team) || "", gp = (extra && extra.grp) || "";
  try { su = su || sessionStorage.getItem("rz_setup") || ""; tm = tm || sessionStorage.getItem("rz_team") || ""; gp = gp || sessionStorage.getItem("rz_grp") || ""; sessionStorage.removeItem("rz_setup"); sessionStorage.removeItem("rz_team"); sessionStorage.removeItem("rz_grp"); } catch {}
  if (gp) { const d = unpackLink(gp); setTimeout(() => (d && ID_RE.test(d.a || "") && GID_RE.test(d.g || "") ? groupLinkDialog(d) : toast("That group link is damaged. Ask for a new one")), 700); }
  if (su) { const d = unpackLink(su); setTimeout(() => (d && typeof d.c === "string" ? setupLinkDialog(d) : toast("That setup link is damaged. Ask for a new one")), 700); }
  else if (tm) { const d = unpackLink(tm); setTimeout(() => (d && ID_RE.test(d.a || "") ? teamLinkDialog(d) : toast("That join link is damaged. Ask for a new one")), 700); }
}
function setupLinkDialog(d) {
  const name = String(d.n || "Your firm").slice(0, 40), pol = okOrgPolicy(d.r);
  if (+d.x && Date.now() > +d.x) return modal("This setup link has expired", `<p class="small">Ask Raazdar for a new link for ${esc(name)}.</p>`, [["OK", () => {}]]);
  if (IOS_APP) return modal("Set up in Safari", `<p class="small">Open this link in Safari (raazdar.app) to set up ${esc(name)}. The iPhone app can't redeem plans.</p>`, [["OK", () => {}]]);
  if (S.org && S.org.role === "admin") return modal("You already run an organisation", `<p class="small">You're an admin of ${esc(S.org.name)}. To set up ${esc(name)}, use a separate Raazdar ID (another device or browser).</p>`, [["OK", () => {}]]);
  modal(`Set up ${name}`, `<p class="small">Raazdar Work for <b>${esc(name)}</b> is ready. You'll be its owner.</p>
    <div class="card-h">Office rules</div><ul class="small plan-list">${orgRulesText(pol) || "<li>No extra rules</li>"}</ul>
    <p class="small muted">Your firm's master key is made on this phone. Raazdar never has it and can't see who joins.${S.org ? ` You'll leave ${esc(S.org.name)}.` : ""}</p>`,
    [["Set up now", async () => {
      toast("Setting up…");
      const r = await redeem(d.c, { name, policy: pol });
      if (r !== true) modal("Couldn't set it up", `<p class="small">${esc(r)}</p>`, [["OK", () => {}]]);
      return true; // the next screen is already showing
    }, "primary"], ["Not now", () => {}]]);
}
function setupDone() {
  modal(`🏢 ${S.org.name} is ready`, `<p class="small">Your firm is set up with its office rules. Two things now:</p>
    <ol class="small plist"><li><b>Save your backup</b> (You → Encrypted backup). If this phone is lost, it's the only way back in.</li><li><b>Bring in your team</b> with a join link: post it in your office group, and everyone who taps it joins.</li></ol>`,
    [["Make team join link", () => { teamLinkNew(); return true; }, "primary"], ["Save backup", () => { closeModal(); try { backupDialog(); } catch { setTab("you"); } return true; }], ["Later", () => { orgDialog(); return true; }]]);
}
const TEAM_DAYS = [[1, "1 day"], [3, "3 days"], [7, "7 days"], [30, "30 days"]];
function teamLinkUrl(tok, x) { return `${NATIVE ? BASE() : location.origin}/app#team=${packLink({ v: 1, a: S.me.id, t: tok, n: S.org.name, x })}`; }
function teamLinksDialog() {
  const o = S.org, now = Date.now(), ls = Object.entries(o.links || {}).filter(([, l]) => l.by === S.me.id && !l.off && l.x > now);
  const reqs = Object.entries(o.joinReqs || {});
  modal("Team join links", `<p class="small">Post a link in your office WhatsApp group. Everyone who taps it joins ${esc(o.name)}: no IDs to collect.</p>
    ${reqs.length ? `<div class="card-h">Waiting for your approval (${reqs.length})</div>${reqs.map(([id, r]) => `<div class="opt"><span class="flex1">${esc(r.name || "New colleague")}<br><span class="muted small mono">${id}</span></span><button class="btn primary small jr-ok" data-id="${id}">Approve</button><button class="btn ghost small jr-no" data-id="${id}">Decline</button></div>`).join("")}` : ""}
    <div class="card-h">Active links</div>
    ${ls.length ? ls.map(([t, l]) => `<div class="opt"><span class="flex1">Until ${fmtDate(l.x)} · ${l.used}/${l.max} joined${l.approve ? " · you approve each" : ""}</span><button class="btn ghost small tl-share" data-t="${t}">Share</button><button class="btn ghost small tl-off" data-t="${t}">Cancel</button></div>`).join("") : `<p class="muted small">No active links.</p>`}`,
    [["New link", () => { teamLinkNew(); return true; }, "primary"], ["Close", () => {}]]);
  document.querySelectorAll(".tl-share").forEach((b) => (b.onclick = () => teamLinkShare(b.dataset.t)));
  document.querySelectorAll(".tl-off").forEach((b) => (b.onclick = () => { const l = o.links[b.dataset.t]; if (l) { l.off = true; orgLog("linkoff", null, `link made ${fmtDate(l.t)}`); persist(); adminSync(); toast("Link cancelled"); } teamLinksDialog(); }));
  document.querySelectorAll(".jr-ok").forEach((b) => (b.onclick = async () => { const r = o.joinReqs[b.dataset.id]; if (!r) return; delete o.joinReqs[b.dataset.id]; await teamApprove(b.dataset.id, r); teamLinksDialog(); }));
  document.querySelectorAll(".jr-no").forEach((b) => (b.onclick = async () => { const id = b.dataset.id; delete o.joinReqs[id]; persist(); try { await post(await ensurePeer(id), { k: "org", op: "joinno", mid: rid(), why: "The admin declined the request" }); } catch {} teamLinksDialog(); }));
}
function teamLinkNew() {
  const left = seatsTotal() - seatsUsed();
  if (left <= 0) return modal("All seats used", `<p>You've used all ${seatsTotal()} seats. Remove someone, or add seats.</p>`, [["Add seats", () => { planDialog(); return true; }, "primary"], ["Close", () => {}]]);
  modal("New team join link", `<label class="field"><span>Works for</span><select id="tl-d">${TEAM_DAYS.map(([d, l]) => `<option value="${d}" ${d === 7 ? "selected" : ""}>${l}</option>`).join("")}</select></label>
    <label class="field"><span>How many people can join (${left} seats left)</span><input id="tl-n" type="number" min="1" max="${left}" value="${Math.min(left, 20)}" /></label>
    <label class="opt"><input type="checkbox" id="tl-a" /> I'll approve each person before they join</label>
    <p class="small muted">Anyone with the link can ask to join, so share it only with your team. You can cancel it at any time.</p>`,
    [["Create link", () => {
      const days = +$("#tl-d").value, max = Math.max(1, Math.min(left, Math.floor(+$("#tl-n").value) || 1)), approve = $("#tl-a").checked;
      const tok = toB64u(rand(18)), x = Date.now() + days * 864e5;
      S.org.links = S.org.links || {}; S.org.links[tok] = { t: Date.now(), x, max, used: 0, approve, by: S.me.id };
      orgLog("link", null, `works until ${fmtDate(x)}, up to ${max} people${approve ? ", each approved by an admin" : ""}`); persist(); adminSync();
      teamLinkShare(tok); return true;
    }, "primary"], ["Cancel", () => {}]]);
}
function teamLinkShare(tok) {
  const l = S.org.links[tok]; if (!l) return; const url = teamLinkUrl(tok, l.x);
  const text = `Join ${S.org.name} on Raazdar, our private office messenger. Tap the link, create your Raazdar ID (no phone number needed) and you'll join automatically:\n${url}`;
  modal("Share your team link", `<div class="idbox mono small" style="word-break:break-all">${esc(url)}</div><p class="small muted">Works until ${fmtDate(l.x)}, for up to ${l.max} people.</p>`,
    [["Share on WhatsApp", () => { openExternal("https://wa.me/?text=" + encodeURIComponent(text)); }, "primary"], ["Copy link", () => { copy(url, "Link copied"); }], ["Copy message", () => { copy(text, "Message with the link copied. Paste it in your office group"); }], ["Close", () => {}]]);
}
function teamLinkDialog(d) {
  const name = String(d.n || "an organisation").slice(0, 40);
  if (+d.x && Date.now() > +d.x) return modal("This join link has expired", `<p class="small">Ask ${esc(name)}'s admin for a new link.</p>`, [["OK", () => {}]]);
  if (d.a === S.me.id) return teamLinksDialog();
  if (S.org && S.org.role === "admin") return modal("You run an organisation", `<p class="small">Admins can't join another organisation. Use a separate Raazdar ID to join ${esc(name)}.</p>`, [["OK", () => {}]]);
  if (S.org && S.org.admin === d.a) return toast(`You're already in ${S.org.name}`);
  modal(`Join ${name}?`, `<p class="small">You're joining <b>${esc(name)}</b> on Raazdar Work.</p>
    <ul class="small plan-list"><li>You get all Plus features while you're a member</li><li>Colleagues see your name and ID in the directory</li><li>The admin <b>can't read your chats</b></li></ul>
    <label class="field"><span>Your name as colleagues will see it</span><input id="tj-n" maxlength="30" value="${esc(S.me.name || "")}" placeholder="e.g. Priya (Accounts)" /></label>
    <label class="opt"><input type="checkbox" id="tj-w" /> Allow the admin to erase Raazdar on this phone if it's lost</label>
    ${S.org ? `<p class="warn small">You'll leave ${esc(S.org.name)}.</p>` : ""}<p id="tj-e" class="err"></p>`,
    [["Join", async () => {
      const nm = $("#tj-n").value.trim().slice(0, 30), wipe = $("#tj-w").checked; if (!nm) return err("#tj-e", "Type your name");
      try { const c = await ensurePeer(d.a); c.request = false; S.orgPending = { a: d.a, t: d.t, n: name, wipe, at: Date.now() }; persist(); await post(c, { k: "org", op: "joinreq", mid: rid(), t: d.t, wipe, name: nm }); }
      catch (e) { return err("#tj-e", e.message || "Couldn't reach the admin"); }
      modal("Request sent", `<p class="small">You'll join ${esc(name)} as soon as the admin's phone is online, usually within seconds. Keep Raazdar open for a moment.</p>`, [["OK", () => {}]]);
      return true;
    }, "primary"], ["Cancel", () => {}]]);
}
async function teamApprove(id, r) {
  const o = S.org, l = o.links && Object.hasOwn(o.links, String(r.t || "")) ? o.links[r.t] : null;
  if (S.contacts[id]) S.contacts[id].request = false; // approved: no longer a stranger
  if (seatsUsed() >= seatsTotal()) { try { await post(await ensurePeer(id), { k: "org", op: "joinno", mid: rid(), why: "The organisation has no free seats. Ask the admin" }); } catch {} return; }
  if (l) { l.used++; }
  const c = S.contacts[id]; if (c) { c.request = false; if (!c.customName && r.name) c.customName = r.name; }
  try { await orgInvite(id, r.name || "", { auto: r.t, via: "link" }); } catch (e) { toast("Couldn't add " + (r.name || id) + ": " + e.message); }
  persist(); renderList();
}
async function onJoinRequest(from, c, body) { // admin's app: someone tapped our team link
  const o = S.org, lt = String(body.t || ""), l = o.links && Object.hasOwn(o.links, lt) ? o.links[lt] : null, now = Date.now();
  const no = async (why) => { try { await post(c, { k: "org", op: "joinno", mid: rid(), why }); } catch {} };
  if (!l || l.by !== S.me.id) return no("This join link isn't valid any more. Ask for a new one");
  if (l.off) return no("This join link was cancelled. Ask for a new one");
  if (now > l.x) return no("This join link has expired. Ask for a new one");
  if (o.members[from]) return; // already invited or in
  if (l.used + Object.values(o.joinReqs || {}).filter((x) => x.t === body.t).length >= l.max) return no("This join link has been used by as many people as it allows. Ask for a new one");
  if (seatsUsed() >= seatsTotal()) return no("The organisation has no free seats. Ask the admin");
  const r = { t: body.t, name: cleanName(body.name, 30), wipe: !!body.wipe, at: now };
  if (l.approve) { o.joinReqs = o.joinReqs || {}; o.joinReqs[from] = r; sysMsg(from, `🏢 ${r.name || "Someone"} asked to join ${o.name} with your link`); persist(); renderList(); notify(`${r.name || "Someone"} asked to join ${o.name}`); return; }
  await teamApprove(from, r);
}

// owner's notice banner (maintenance, new version) from /api/notice
async function fetchNotice() {
  try {
    const r = await fetch(BASE() + "/api/notice"); const j = await r.json(); const t = String(j.notice || "").slice(0, 280);
    let b = $("#notice-bar");
    if (!t || LS.get("noticeSeen") === t) { if (b) b.remove(); return; }
    if (!b) { b = document.createElement("div"); b.id = "notice-bar"; b.className = "notice-bar"; $("#view-chats .big-title").after(b); }
    b.innerHTML = `<span>📣 ${esc(t)}</span><button class="icon" aria-label="Dismiss">✕</button>`;
    b.querySelector("button").onclick = () => { LS.set("noticeSeen", t); b.remove(); };
  } catch {}
}



// ---------------- Scam checker ("Is this safe?") ----------------
// Runs entirely on this phone: nothing is sent anywhere. Rules are tuned to the scams common in India.
const OFFICIAL = { sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi"], hdfc: ["hdfcbank.com"], icici: ["icicibank.com"], axis: ["axisbank.com"], kotak: ["kotak.com"], paytm: ["paytm.com"], phonepe: ["phonepe.com"],
  amazon: ["amazon.in", "amazon.com", "amzn.in"], flipkart: ["flipkart.com"], irctc: ["irctc.co.in"], uidai: ["uidai.gov.in"], aadhaar: ["uidai.gov.in"], incometax: ["incometax.gov.in"], epfo: ["epfindia.gov.in"],
  indiapost: ["indiapost.gov.in"], bluedart: ["bluedart.com"], delhivery: ["delhivery.com"], dtdc: ["dtdc.in", "dtdc.com"], fedex: ["fedex.com"], npci: ["npci.org.in"], parivahan: ["parivahan.gov.in"], echallan: ["parivahan.gov.in"], whatsapp: ["whatsapp.com"], google: ["google.com"], raazdar: ["raazdar.app"] };
const SCAM_RULES = [
  [/\b(kyc|pan|aadhaa?r)\b.{0,40}\b(update|expire|block|suspend|link|verify|band)/i, 3, "Asks you to update KYC / PAN / Aadhaar. Banks never do this by message."],
  [/(account|a\/c|khata|sim|card).{0,30}(block|suspend|band|deactivat|freeze)/i, 3, "Threatens to block your account, SIM or card to scare you into acting fast."],
  [/(electricity|bijli|light).{0,40}(disconnect|cut|kat|band).{0,40}(tonight|today|aaj|9\.?30)/i, 4, "The \"electricity will be cut tonight\" scam."],
  [/(parcel|courier|fedex|package|shipment).{0,60}(drugs|narcotic|customs|seized|held|illegal|mdma|passport)/i, 4, "The \"your parcel had drugs\" scam (leads to a fake police call)."],
  [/digital\s*arrest|cbi|ncb|narcotics|cyber\s*(cell|police)|ed officer|enforcement directorate|money\s*launder/i, 4, "Mentions police / CBI / \"digital arrest\". Real police never arrest or question you on a video call."],
  [/(lottery|kbc|kaun banega|lucky draw|you (have )?won|jackpot|prize money|inaam)/i, 4, "Says you won a lottery or prize. You can't win something you never entered."],
  [/(part[- ]?time|work from home|ghar baithe|daily (earn|income)|earn ₹?\s?\d{3,}.{0,20}(daily|per day|roz))/i, 3, "\"Easy money\" job offer: the classic task / part-time scam."],
  [/(like|subscribe|rate|review).{0,30}(youtube|videos?|hotel|google map).{0,40}(earn|paid|₹|rs\.?|commission)/i, 4, "\"Get paid to like videos / rate hotels\": a task scam that ends with you paying them."],
  [/(double|guaranteed|assured).{0,30}(return|profit|money)|(crypto|forex|trading|ipo).{0,40}(profit|return|group|tips)/i, 3, "Promises guaranteed or doubled returns. Real investments never guarantee that."],
  [/\b(otp|one[- ]time password|pin|cvv)\b.{0,40}(share|send|bhej|bata|tell|forward)|(share|send|bhej|bata).{0,30}\b(otp|pin|cvv)\b/i, 5, "Asks for an OTP, PIN or CVV. Never share these with anyone, not even \"bank staff\"."],
  [/(to receive|receive (the )?money|paisa lene).{0,40}(enter|daal).{0,20}(pin|upi)/i, 5, "You never enter your UPI PIN to RECEIVE money. Entering it SENDS money."],
  [/^(?=[\s\S]*(galti se|by mistake|wrongly|mistakenly|accidentally))(?=[\s\S]*(return|wapas|refund|lauta))(?=[\s\S]*(sent|transfer|bhej|paise|money|₹|rs\.?\s?\d))/i, 4, "\"I sent money to you by mistake, please return it\": check your bank app, not their screenshot."],
  [/(anydesk|teamviewer|quick ?support|rustdesk|airdroid|screen ?share)/i, 4, "Asks you to install a screen-sharing app. Scammers use these to empty bank accounts."],
  [/\.apk\b|install (this|the) (app|apk)|(invitation|invite|card|challan|pm[- ]?kisan|bill).{0,30}(apk|app download)/i, 5, "Asks you to install an app from a message (fake wedding card, challan, PM-Kisan…). These steal OTPs and money."],
  [/(gift ?card|amazon (pay )?voucher|google play (card|code)|itunes card)/i, 3, "Asks for gift cards: a common way scammers take money."],
  [/(urgent|turant|abhi ke abhi|immediately|within \d+ (hours?|minutes?)|last (chance|warning))/i, 1, "Creates urgency so you don't stop to think."],
  [/(customer care|helpline|toll free).{0,30}\b[6-9]\d{9}\b/i, 2, "Gives a \"customer care\" mobile number. Real helplines are on the company's official website."],
  [/(army|military|crpf|bsf|jawan).{0,60}(sell|selling|transfer|posting|olx|bike|car|furniture)/i, 4, "The \"army officer selling things cheaply\" scam."],
  [/(refund|cashback).{0,40}(click|link|scan|qr)/i, 3, "Promises a refund or cashback through a link or QR code."],
  [/(scan|qr).{0,30}(receive|get|milega|payment aayega)/i, 4, "Asks you to scan a QR code to receive money. Scanning a QR code is always for paying."],
  [/(nude|video call recording|leak your|viral kar|sextortion|blackmail)/i, 4, "Threatens to leak a video or photos: blackmail. Don't pay; report it at cybercrime.gov.in."],
];
function scamCheck(text) {
  const t = String(text || ""), reasons = []; let score = 0;
  for (const [re, w, why] of SCAM_RULES) if (re.test(t)) { score += w; reasons.push(why); }
  const urls = t.match(/\b((https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(\/[^\s]*)?)/gi) || [];
  for (const u of urls.slice(0, 5)) {
    let host = ""; try { host = new URL(/^https?:/i.test(u) ? u : "http://" + u).hostname.toLowerCase(); } catch { continue; }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) { score += 3; reasons.push(`The link goes to a bare number address (${host}) instead of a website name.`); }
    if (/xn--/.test(host)) { score += 4; reasons.push(`The link uses look-alike letters (${host}) to imitate a real website.`); }
    if (/(bit\.ly|tinyurl|cutt\.ly|rb\.gy|is\.gd|t\.co|shorturl|tiny\.cc|ow\.ly)$/.test(host)) { score += 2; reasons.push(`Shortened link (${host}) hides where it really goes.`); }
    if (/\.(xyz|top|click|link|info|ru|cn|tk|ml|ga|cf|gq|zip|mov|icu|buzz|rest|online|site|live|shop)$/.test(host)) { score += 2; reasons.push(`Unusual website ending (${host}).`); }
    for (const [brand, ok] of Object.entries(OFFICIAL)) {
      if (host.replace(/[-.]/g, "").includes(brand) && !ok.some((d) => host === d || host.endsWith("." + d) || host === brand)) { score += 4; reasons.push(`The link pretends to be ${brand.toUpperCase()} but goes to ${host}, which is not their official website.`); break; }
    }
    if (/\.apk(\?|$)/i.test(u)) { score += 5; reasons.push("The link downloads an Android app (.apk)."); }
    if (/(login|verify|kyc|update|secure|account|reward|claim|bonus)/i.test(u) && !Object.values(OFFICIAL).flat().some((d) => host.endsWith(d))) { score += 1; reasons.push("The link asks you to log in, verify or claim something."); }
  }
  return { score, level: score >= 4 ? "danger" : score >= 2 ? "warn" : "ok", reasons: [...new Set(reasons)].slice(0, 6) };
}
function scamDialog(m) {
  let r;
  if (m.kind === "file") { const v = m.verdict || fileVerdict(null, m.name); r = { level: v.level === "ok" ? "ok" : v.level, reasons: v.why ? [v.why] : [] }; }
  else if (m.kind === "img") r = { level: "ok", reasons: ["Raazdar rebuilt this photo from its pixels, so nothing can be hidden inside it."] };
  else r = scamCheck(m.text || m.typed || "");
  const c = peer(m.from || current) || conv(current);
  if (c && c.request) { r.reasons.push("It's from someone you haven't added."); if (r.level === "ok" && r.reasons.length > 1) r.level = "warn"; }
  if (S.org && S.org.policy && S.org.policy.external && m.from && !isColleague(m.from) && /(boss|sir|madam|ma'am|ceo|director|md|urgent payment|transfer)/i.test(m.text || "")) { r.reasons.push(`The sender is not in ${S.org.name}, but the message sounds like it's from someone senior. Call them on a known number to check.`); r.level = "danger"; }
  const head = { danger: ["🛑", "Very likely a scam", "s-danger"], warn: ["⚠️", "Be careful", "s-warn"], ok: ["✅", "No common scam signs found", ""] }[r.level];
  modal("Is this safe?", `<div class="scam-verdict ${head[2]}"><span>${head[0]}</span><b>${head[1]}</b></div>
    ${r.reasons.length ? `<ul class="small plan-list">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : `<p class="muted small">That doesn't prove it's safe. Scammers change their words all the time.</p>`}
    ${r.level !== "ok" ? `<p class="small"><b>What to do:</b> don't click links, don't install anything, never share an OTP or PIN, and don't pay. If you lost money, call <b>1930</b> (National Cyber Crime Helpline) at once, or report at <b>cybercrime.gov.in</b>.</p>` : ""}
    <p class="muted small mt">Checked on your phone. Nothing was sent anywhere.</p>`,
    [...(r.level !== "ok" && m.from && !(S.blocked || {})[m.from] ? [["⛔ Block sender", () => toggleBlock(m.from), "danger"]] : []), ["OK", () => {}]]);
}
function checkTextDialog() {
  modal("Check a message or link", `<p class="muted small">Paste a suspicious SMS, WhatsApp message, email or link. It's checked on your phone only.</p><textarea id="ck-t" rows="5" placeholder="Paste here"></textarea>`,
    [["Check", () => { const t = $("#ck-t").value.trim(); if (!t) return true; scamDialog({ typed: t }); return true; }, "primary"], ["Close", () => {}]]);
}

// ---------------- renewal reminders ----------------
function renewalBanner() {
  const p = planLocal(); let b = $("#renew-bar");
  const left = p.exp ? Math.ceil((p.exp - Date.now()) / 864e5) : 99;
  const show = p.tier !== "free" && p.role !== "member" && left <= 7 && LS.get("renewSeen") !== new Date().toDateString();
  if (!show) { if (b) b.remove(); return; }
  if (!b) { b = document.createElement("div"); b.id = "renew-bar"; b.className = "notice-bar"; $("#view-chats .big-title").after(b); }
  b.innerHTML = `<span>✦ Your ${p.tier === "work" ? "Work" : "Plus"} plan ends ${left <= 0 ? "today" : `in ${left} day${left > 1 ? "s" : ""}`}. <u>Renew</u></span><button class="icon" aria-label="Dismiss">✕</button>`;
  b.querySelector("span").onclick = () => planDialog();
  b.querySelector("button").onclick = () => { LS.set("renewSeen", new Date().toDateString()); b.remove(); };
}

// ---------------- scheduled messages & reminders (Plus) ----------------
// They live inside your encrypted vault. A web app can't wake itself up, so they go out
// the next time Raazdar is open at or after the chosen time.
const toLocalInput = (ts) => { const d = new Date(ts - new Date().getTimezoneOffset() * 60e3); return d.toISOString().slice(0, 16); };
function scheduleDialog() {
  const id = current; if (!conv(id)) return;
  if (!hasPlus()) return upsell("Scheduled messages are part of Raazdar Plus.");
  const list = (S.sched || []).filter((x) => x.conv === id);
  modal("Schedule a message", `<textarea id="sc-t" rows="3" maxlength="4000" placeholder="Message">${esc($("#msg-input").value)}</textarea>
    <label class="field"><span>Send at</span><input id="sc-at" type="datetime-local" value="${toLocalInput(Date.now() + 3600e3)}" /></label>
    <p class="muted small">Sent the next time Raazdar is open at or after this time.</p><p id="sc-e" class="err"></p>
    ${list.length ? `<div class="card-h">Scheduled in this chat</div>` + list.map((x) => `<div class="opt"><span class="flex1">${esc(x.text.slice(0, 60))}<br><span class="muted small">${new Date(x.at).toLocaleString()}</span></span><button class="btn ghost small sc-rm" data-id="${x.id}">Cancel</button></div>`).join("") : ""}`,
    [["Schedule", () => {
      const t = $("#sc-t").value.trim(), at = new Date($("#sc-at").value).getTime();
      if (!t) return err("#sc-e", "Type a message"); if (!(at > Date.now() + 30e3)) return err("#sc-e", "Pick a time in the future");
      S.sched = S.sched || []; S.sched.push({ id: rid(8), conv: id, text: t, at }); persist(); $("#msg-input").value = ""; syncComposer();
      sysMsg(id, `🕒 Message scheduled for ${new Date(at).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}`); renderMessages(); toast("Scheduled");
    }, "primary"], ["Close", () => {}]]);
  document.querySelectorAll(".sc-rm").forEach((b) => (b.onclick = () => { S.sched = S.sched.filter((x) => x.id !== b.dataset.id); persist(); closeModal(); toast("Cancelled"); }));
}
function remindDialog(m) {
  if (!hasPlus()) return upsell("Message reminders are part of Raazdar Plus.");
  const d = new Date(), tonight = new Date(d); tonight.setHours(21, 0, 0, 0); const tmr = new Date(d); tmr.setDate(d.getDate() + 1); tmr.setHours(9, 0, 0, 0);
  const add = (at) => { S.reminders = S.reminders || []; S.reminders.push({ id: rid(8), cid: current, mid: m.mid, text: preview(m).slice(0, 120), at }); persist(); toast("Reminder set for " + new Date(at).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })); };
  menu("Remind me", `<p class="muted small">Shown the next time Raazdar is open at or after this time.</p>`, [
    ["In 1 hour", () => add(Date.now() + 3600e3)], ...(tonight > d ? [["Tonight, 9 PM", () => add(+tonight)]] : []), ["Tomorrow, 9 AM", () => add(+tmr)],
    ["Pick a time…", () => modal("Remind me at", `<input id="rm-at" type="datetime-local" value="${toLocalInput(Date.now() + 86400e3)}" />`, [["Set", () => { const at = new Date($("#rm-at").value).getTime(); if (at > Date.now()) add(at); }, "primary"], ["Cancel", () => {}]])]]);
}
async function runDue() {
  if (!S || wiping) return; const now = Date.now();
  const due = (S.sched || []).filter((x) => x.at <= now);
  if (due.length && dropReady) { S.sched = S.sched.filter((x) => x.at > now); persist(); for (const x of due) { try { await sendTextTo(x.conv, x.text); } catch {} } renderList(); }
  const rem = (S.reminders || []).filter((x) => x.at <= now);
  if (rem.length) {
    S.reminders = S.reminders.filter((x) => x.at > now); persist();
    const r = rem[0]; notify("⏰ Reminder");
    if (!document.querySelector("#modal:not(.hidden)")) modal("⏰ Reminder", `<p>${esc(conv(r.cid) ? displayName(conv(r.cid)) : "Chat")}</p><div class="preview-msg">${esc(r.text)}</div>`, [["Open message", () => { setTab("chats"); if (conv(r.cid)) { openChat(r.cid); jumpTo(r.mid); } }, "primary"], ["OK", () => {}]]);
  }
}

// ---------------- chat folders (Plus) ----------------
const inFolder = (fid, key) => { const f = (S.folders || []).find((x) => x.id === fid); return !!(f && f.ids.includes(key)); };
function renderFolderChips() {
  const box = $("#chips"); if (!box) return;
  box.querySelectorAll(".chip.fold").forEach((x) => x.remove());
  for (const f of S.folders || []) { const b = document.createElement("button"); b.className = "chip fold" + (listFilter === "f:" + f.id ? " on" : ""); b.dataset.f = "f:" + f.id; b.textContent = f.name; box.appendChild(b); }
  const add = document.createElement("button"); add.className = "chip fold add"; add.dataset.f = "+"; add.textContent = "＋"; add.setAttribute("aria-label", "New folder"); box.appendChild(add);
}
function folderDialog(edit) {
  if (!hasPlus()) return upsell("Chat folders (Work, Family, Clients…) are part of Raazdar Plus.");
  const f = edit || { id: rid(6), name: "", ids: [] };
  const all = [...Object.values(S.contacts).filter((c) => !c.request), ...Object.values(S.groups || {}).filter((g) => !g.removed)];
  modal(edit ? "Edit folder" : "New folder", `<label class="field"><span>Name</span><input id="fd-n" maxlength="20" value="${esc(f.name)}" placeholder="e.g. Clients" /></label>
    ${all.map((c) => `<label class="opt"><input type="checkbox" class="fd" value="${esc(chatKey(c))}" ${f.ids.includes(chatKey(c)) ? "checked" : ""}/> ${esc(displayName(c))}</label>`).join("")}<p id="fd-e" class="err"></p>`,
    [["Save", () => {
      const n = $("#fd-n").value.trim(); if (!n) return err("#fd-e", "Give it a name");
      f.name = n; f.ids = [...document.querySelectorAll(".fd:checked")].map((x) => x.value);
      S.folders = S.folders || []; if (!edit) S.folders.push(f); listFilter = "f:" + f.id; persist(); renderList();
    }, "primary"], ...(edit ? [["Delete folder", () => { S.folders = S.folders.filter((x) => x.id !== f.id); listFilter = "all"; persist(); renderList(); }, "danger"]] : []), ["Cancel", () => {}]]);
}
function pickFolder(key) {
  if (!hasPlus()) return upsell("Chat folders are part of Raazdar Plus.");
  const fs = S.folders || [];
  menu("Add to folder", "", [...fs.map((f) => [`${f.ids.includes(key) ? "✓ " : ""}${f.name}`, () => { if (f.ids.includes(key)) f.ids = f.ids.filter((x) => x !== key); else f.ids.push(key); persist(); renderList(); }]), ["＋  New folder", () => folderDialog()]]);
}


// ---------------- guest links (for clients) ----------------
// A one-tap account for someone who just needs to talk to you (a client, a patient). The guest's
// passcode is generated and kept on their device, so there's no lock screen; it erases itself after
// 30 days without use, and they can turn it into a full account any time by setting a passcode.
function guestLinkDialog() {
  if (!hasPlus()) return upsell("Guest links for clients are part of Raazdar Plus and Work.");
  const url = `${BASE().replace(/^http:\/\/(localhost|127\.0\.0\.1)/, "https://raazdar.app")}/app?add=${S.me.id}&guest=1`;
  modal("Guest link for clients", `<p class="muted small">Send this to a client. They tap it, type their name and can message you at once: no passcode, no phone number. They'll appear in your chats with a <span class="tag">GUEST</span> label.</p>
    <div class="idbox small">${esc(url)}</div>
    <ul class="small plan-list"><li>Chats are end-to-end encrypted like any other</li><li>The guest account erases itself after 30 days without use</li><li>Guests aren't protected by a passcode on their phone, so tell clients not to share their device</li></ul>`,
    [["Share link", async () => { if (navigator.share) { try { await navigator.share({ title: "Chat with me on Raazdar", url }); return true; } catch {} } copy(url, "Link copied"); return true; }, "primary"], ["Copy", () => { copy(url, "Link copied"); return true; }], ["Close", () => {}]]);
}
function guestOnboard() {
  const host = new URLSearchParams(location.search).get("add") || "";
  const box = document.createElement("div"); box.className = "guest-box";
  box.innerHTML = `<h2>Start a private chat</h2><p class="muted">Someone invited you to message them on Raazdar. Just type your name. No phone number, no email, no passcode.</p>
    <label class="field"><span>Your name</span><input id="g-name" maxlength="30" placeholder="e.g. Rakesh Kumar" /></label><p id="g-err" class="err"></p>
    <button class="btn primary full" id="g-go">Start chat</button>
    <p class="muted small mt">This is a guest account on this device only. It erases itself after 30 days without use. <a href="#" id="g-full">Create a full account instead</a></p>`;
  $(".ob-wrap").prepend(box); $(".ob-wrap").classList.add("guesting");
  $("#g-full").onclick = (e) => { e.preventDefault(); $(".ob-wrap").classList.remove("guesting"); box.remove(); };
  $("#g-go").onclick = async () => {
    const name = $("#g-name").value.trim(); if (!name) return err("#g-err", "Type your name");
    const b = $("#g-go"); b.disabled = true; b.textContent = "Setting up…";
    try {
      const gpass = b64(rand(24));
      const pre = PRE && (await PRE.catch(() => null));
      if (pre) { S = pre.st; K = pre.keys; S.me.name = name.slice(0, 30); } else S = await newIdentity(name.slice(0, 30));
      const cr = consentRec(); if (cr) S.me.consent = { v: cr.v, ts: cr.ts };
      S.settings.other = "dummy"; S.guest = { host: ID_RE.test(host) ? host : "", at: Date.now() };
      slot = (crypto.getRandomValues(new Uint8Array(1))[0] & 1) ? "a" : "b"; vaultKdf = await localKdf();
      vaultSalt = rand(16); vaultKey = await deriveVaultKey(gpass, vaultSalt, vaultKdf.iter, vaultKdf.h, vaultKdf.a2);
      await register(); await flush(); LS.set("gpass", gpass); LS.set("autoerase", "30"); LS.set("fails", "0"); LS.set("seen", String(Date.now()));
      await start();
      if (S.guest.host) setTimeout(async () => { try { if (!S.contacts[S.guest.host]) await addContact(S.guest.host); openChat(S.guest.host); await sendText(`👋 Hi, this is ${S.me.name}`); } catch (e) { toast(e.message); } }, 600);
    } catch (e) { S = null; err("#g-err", e.message || "Something went wrong"); b.disabled = false; b.textContent = "Start chat"; }
  };
}

// ---------------- group calls ----------------
// Small-group calls as a "mesh": every pair of people has its own end-to-end encrypted connection, all
// forced through our relay so nobody learns anyone's IP address. Setup messages travel inside normal
// end-to-end encrypted messages ({k:"gcall"}). Mesh works well for small groups, so we cap the size.
const GCALL_MAX = { voice: 8, video: 4 };
let gcall = null; // {gid, id, video, stream, peers: Map(uid -> {pc}), joined:Set, t0, out}
const gSig = async (uid, body) => { try { await post(await ensurePeer(uid), { k: "gcall", mid: rid(), ...body }); } catch {} };
async function startGroupCall(video) {
  const g = conv(current); if (!g || !g.gid || call || gcall) return;
  if (TOR_ON() && !IS_ONION) return torCallOffer(video);
  if (!CALL_OK()) return toast(CALL_OFF_MSG());
  if (!hasPlus()) return upsell("Group calls are part of Raazdar Plus and Work.");
  const max = video ? GCALL_MAX.video : GCALL_MAX.voice;
  if (g.members.length > max) return toast(`Group ${video ? "video" : "voice"} calls work with up to ${max} people. This group has ${g.members.length}.`);
  const cfg = await getTurn(); if (cfg.error || !relayOk(cfg)) return toast("Calls aren't available right now");
  let stream; try { stream = await getMedia(video); } catch { return toast("Microphone or camera access was blocked"); }
  const mode = await shieldMode();
  gcall = { gid: g.gid, id: rid(12), video, stream, cfg, peers: new Map(), joined: new Set([S.me.id]), out: true, t0: 0, mode, pq: mode ? shieldKey() : "" };
  showGroupCall("Ringing…");
  for (const uid of others(g)) gSig(uid, { t: "ring", gid: g.gid, id: gcall.id, video, name: S.me.name, ts: Date.now(), ...(gcall.pq ? { pq: gcall.pq } : {}) });
  gcall.timeout = setTimeout(() => { if (gcall && gcall.joined.size < 2) leaveGroupCall("No one answered"); }, 45000);
}
async function acceptGroupCall() {
  if (!gcall || gcall.stream) return; ringStop();
  const cfg = await getTurn(); if (cfg.error || !relayOk(cfg)) return leaveGroupCall("Couldn't connect");
  try { gcall.stream = await getMedia(gcall.video); } catch { return leaveGroupCall("Microphone or camera access was blocked"); }
  gcall.mode = gcall.pq ? await shieldMode() : ""; if (!gcall) return;
  gcall.cfg = cfg; gcall.joined.add(S.me.id); showGroupCall("Connecting…");
  const g = conv(gcall.gid); for (const uid of others(g)) gSig(uid, { t: "join", gid: gcall.gid, id: gcall.id });
}
async function gPeer(uid) { // one encrypted connection per other person
  let p = gcall.peers.get(uid); if (p) return p;
  const sh = gcall.mode && gcall.pq ? makeShield(gcall.mode, gcall.pq) : null; // same post-quantum shield as 1:1 calls, per person
  const pc = new RTCPeerConnection({ iceServers: gcall.cfg.iceServers || [], iceTransportPolicy: gcall.cfg.relay === true ? "relay" : "all", ...(sh ? sh.cfg() : {}) });
  p = { pc, stream: null, sh }; gcall.peers.set(uid, p);
  if (sh) pc.addEventListener("track", (e) => sh.recv(e.receiver));
  gcall.stream.getTracks().forEach((t) => { const s = pc.addTrack(t, gcall.stream); if (sh) sh.send(s, pc); });
  if (sh) preferVP8(pc);
  pc.ontrack = (e) => { p.stream = e.streams[0]; renderGroupTiles(); };
  pc.onconnectionstatechange = () => {
    if (!gcall) return;
    if (pc.connectionState === "connected") { if (!gcall.t0) { gcall.t0 = Date.now(); clearTimeout(gcall.timeout); gcall.tick = setInterval(() => { const st = $("#gc-status"); if (st && gcall) st.textContent = `${gcall.joined.size} in call · ${fmtDur((Date.now() - gcall.t0) / 1000)}`; }, 1000); ringBackStop(); } renderGroupTiles(); }
    if (pc.connectionState === "connected") { p.lostAt = 0; clearTimeout(p.dropT); }
    if (pc.connectionState === "closed") { gcall.peers.delete(uid); gcall.joined.delete(uid); renderGroupTiles(); }
    if ((pc.connectionState === "failed" || pc.connectionState === "disconnected") && !p.lostAt) { // 7.14: try a new path before giving up on this person
      p.lostAt = Date.now(); const id = gcall.id;
      p.dropT = setTimeout(() => { if (gcall && gcall.id === id && p.lostAt && gcall.peers.get(uid) === p) { try { pc.close(); } catch {} gcall.peers.delete(uid); gcall.joined.delete(uid); renderGroupTiles(); } }, 25000);
      setTimeout(() => { if (gcall && gcall.id === id && p.lostAt) { if (S.me.id < uid) gRestart(uid); else gSig(uid, { t: "iceask", gid: gcall.gid, id }); } }, pc.connectionState === "failed" ? 0 : 2500);
    }
  };
  return p;
}
async function gRestart(uid) {
  const p = gcall && gcall.peers.get(uid); if (!p || p.pc.signalingState !== "stable") return;
  try { await p.pc.setLocalDescription(await p.pc.createOffer({ iceRestart: true })); await iceDone(p.pc); if (gcall) gSig(uid, { t: "offer", gid: gcall.gid, id: gcall.id, sdp: p.pc.localDescription.sdp, ...(p.sh ? { pq: 1 } : {}) }); } catch {}
}
async function gOffer(uid) {
  const p = await gPeer(uid); await p.pc.setLocalDescription(await p.pc.createOffer()); await iceDone(p.pc);
  if (gcall) gSig(uid, { t: "offer", gid: gcall.gid, id: gcall.id, sdp: p.pc.localDescription.sdp, ...(p.sh ? { pq: 1 } : {}) });
}
async function onGroupCallSignal(from, b) {
  const g = (S.groups || {})[b.gid]; if (!g || !g.members.includes(from) || !g.members.includes(S.me.id) || typeof b.id !== "string") return;
  if (b.t === "ring") {
    if (Date.now() - (+b.ts || 0) > 60000) return;
    // the same rules as one-to-one calls: a group from someone you haven't accepted, a muted group, or a non-admin in an
    // announcement channel never rings (RZ-9E0FDF, RZ-063DF8)
    if (g.request || isMuted(g) || (g.ann && from !== g.admin && !(g.admins || []).includes(from))) { sysMsg(g.gid, `🔕 Silenced a group ${b.video ? "video" : "voice"} call from ${memberName(from)}`); persist(); if (current === g.gid) renderMessages(); return; }
    if (gcall || call || !CALL_OK()) { sysMsg(g.gid, `📞 Missed group ${b.video ? "video" : "voice"} call from ${memberName(from)}`); persist(); renderList(); if (current === g.gid) renderMessages(); return; }
    gcall = { gid: g.gid, id: b.id, video: !!b.video, stream: null, peers: new Map(), joined: new Set([from]), out: false, t0: 0, from, pq: okShieldKey(b.pq) ? b.pq : "" };
    showGroupCall(`${memberName(from)} is calling the group`, true); ringStart(); notify("Incoming group call");
    gcall.timeout = setTimeout(() => { if (gcall && !gcall.stream) { sysMsg(g.gid, `📞 Missed group call from ${memberName(from)}`); leaveGroupCall(); } }, 45000);
    return;
  }
  if (!gcall || gcall.id !== b.id) return;
  if (b.t === "join" || b.t === "here") {
    gcall.joined.add(from); renderGroupTiles();
    if (!gcall.stream) return; // still ringing here
    if (b.t === "join") gSig(from, { t: "here", gid: gcall.gid, id: gcall.id });
    if (S.me.id < from && !gcall.peers.has(from)) await gOffer(from); // the smaller ID makes the offer, so each pair connects once
    return;
  }
  if (b.t === "iceask" && gcall.stream && S.me.id < from) return gRestart(from);
  if (b.t === "offer" && gcall.stream && typeof b.sdp === "string") {
    gcall.joined.add(from); const p = await gPeer(from);
    if (p.sh) p.sh.setOn(b.pq === 1, true); // both sides must have it, or neither uses it
    await p.pc.setRemoteDescription({ type: "offer", sdp: b.sdp.slice(0, 20000) });
    await p.pc.setLocalDescription(await p.pc.createAnswer()); await iceDone(p.pc);
    gSig(from, { t: "answer", gid: gcall.gid, id: gcall.id, sdp: p.pc.localDescription.sdp, ...(p.sh && p.sh.ok ? { pq: 1 } : {}) }); renderGroupTiles(); return;
  }
  if (b.t === "answer" && typeof b.sdp === "string") { const p = gcall.peers.get(from); if (p && p.pc.signalingState === "have-local-offer") { if (p.sh) p.sh.setOn(b.pq === 1, true); await p.pc.setRemoteDescription({ type: "answer", sdp: b.sdp.slice(0, 20000) }); renderGroupTiles(); } return; }
  if (b.t === "leave") { const p = gcall.peers.get(from); if (p) try { p.pc.close(); } catch {} gcall.peers.delete(from); gcall.joined.delete(from); renderGroupTiles(); if (!gcall.stream && from === gcall.from) leaveGroupCall(); else if (gcall.stream && gcall.joined.size < 2 && gcall.t0) leaveGroupCall("Everyone left"); }
}
function leaveGroupCall(text) {
  const k = gcall; if (!k) return; gcall = null; ringStop(); ringBackStop(); clearTimeout(k.timeout); clearInterval(k.tick);
  const g = conv(k.gid);
  if (k.stream && g) for (const uid of others(g)) gSig(uid, { t: "leave", gid: k.gid, id: k.id });
  for (const p of k.peers.values()) { try { p.pc.close(); } catch {} try { p.sh && p.sh.wipe(); } catch {} }
  try { k.stream && k.stream.getTracks().forEach((t) => t.stop()); } catch {}
  if (g && (k.t0 || k.out)) { sysMsg(k.gid, `${k.video ? "🎥" : "📞"} Group ${k.video ? "video" : "voice"} call${k.t0 ? " · " + fmtDur((Date.now() - k.t0) / 1000) : " · " + (text || "ended")}`); persist(); renderList(); if (current === k.gid) renderMessages(); }
  const el = $("#gcall"); if (el) el.remove(); if (text) toast(text);
}
function showGroupCall(status, incoming) {
  let el = $("#gcall");
  if (!el) { el = document.createElement("div"); el.id = "gcall"; el.className = "call gcall"; document.body.appendChild(el); }
  const g = conv(gcall.gid);
  el.innerHTML = `<div class="call-head"><span></span><div class="call-title"><div class="call-name">${esc(displayName(g))}</div><div class="call-status" id="gc-status">${esc(status)}</div></div><span></span></div>
    <div class="gc-grid" id="gc-grid"></div>
    <div class="call-e2e">🔒 Group call · end-to-end encrypted · relayed, IPs hidden</div>
    ${incoming ? `<div class="call-btns"><label class="cbl"><button class="cb decline" id="gc-no">${IC_CALLP}</button><span>Decline</span></label><label class="cbl"><button class="cb accept" id="gc-yes">${gcall.video ? IC_CALLV : IC_CALLP}</button><span>Join</span></label></div>`
      : `<div class="call-panel gc-panel"><label class="cbl"><button class="cb" id="gc-mute"><svg viewBox="0 0 24 24"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5.5 11a6.5 6.5 0 0 0 13 0M12 17.5V21"/></svg></button><span>Mute</span></label>
        ${gcall.video ? `<label class="cbl"><button class="cb" id="gc-cam">${IC_CALLV}</button><span>Camera</span></label>` : ""}
        <label class="cbl"><button class="cb decline" id="gc-end">${IC_CALLP}</button><span>Leave</span></label></div>`}`;
  el.classList.toggle("cvid", gcall.video);
  if (incoming) { $("#gc-no").onclick = () => leaveGroupCall(); $("#gc-yes").onclick = () => acceptGroupCall(); }
  else {
    $("#gc-mute").onclick = (e) => { const t = gcall.stream.getAudioTracks(); const on = t.some((x) => x.enabled); t.forEach((x) => (x.enabled = !on)); e.currentTarget.classList.toggle("off", on); };
    const cam = $("#gc-cam"); if (cam) cam.onclick = (e) => { const t = gcall.stream.getVideoTracks(); const on = t.some((x) => x.enabled); t.forEach((x) => (x.enabled = !on)); e.currentTarget.classList.toggle("off", on); };
    $("#gc-end").onclick = () => leaveGroupCall();
    if (gcall.out) ringBackStart();
  }
  renderGroupTiles();
}
function renderGroupTiles() {
  const grid = $("#gc-grid"); if (!grid || !gcall) return;
  const people = gcall.stream ? [S.me.id, ...[...gcall.joined].filter((x) => x !== S.me.id)] : [gcall.from]; // ringing: just the caller
  grid.className = "gc-grid n" + Math.min(people.length, 8);
  const sig = people.join(",") + "|" + people.map((u) => ((gcall.peers.get(u) || {}).stream ? 1 : 0)).join("");
  const ps = [...gcall.peers.values()], e2e = document.querySelector("#gcall .call-e2e");
  if (e2e) e2e.textContent = ps.length && ps.every((p) => p.sh && p.sh.ok) ? "🔐 Group call · post-quantum encrypted · relayed, IPs hidden" : "🔒 Group call · end-to-end encrypted · relayed, IPs hidden";
  if (grid.dataset.sig === sig) return; grid.dataset.sig = sig; // only rebuild when someone joins, leaves or connects
  grid.innerHTML = people.map((uid) => `<div class="gc-tile" data-u="${uid}">${gcall.video ? `<video autoplay playsinline ${uid === S.me.id ? "muted" : ""}></video>` : `<audio autoplay></audio>`}<div class="gc-av">${identicon(uid)}</div><span class="gc-name">${esc(uid === S.me.id ? "You" : memberName(uid))}${uid !== S.me.id && !(gcall.peers.get(uid) || {}).stream ? " · connecting" : ""}</span></div>`).join("");
  for (const t of grid.querySelectorAll(".gc-tile")) {
    const uid = t.dataset.u, st = uid === S.me.id ? gcall.stream : (gcall.peers.get(uid) || {}).stream, m = t.querySelector("video,audio");
    if (st && m) { m.srcObject = st; m.play && m.play().catch(() => {}); if (gcall.video && st.getVideoTracks().length) t.classList.add("has-video"); }
  }
}
// ---------------- Calls tab ----------------
function allCalls() {
  const out = [];
  for (const [cid, list] of Object.entries(S.msgs || {})) { if (isGroup(cid) || !S.contacts[cid]) continue; for (const m of list) if (m.kind === "call") out.push({ cid, m }); }
  return out.sort((a, b) => b.m.ts - a.m.ts);
}
function renderCalls() {
  const list = allCalls().slice(0, 300);
  $("#calls-body").innerHTML = list.length ? `<div class="calls-list">${list.map(({ cid, m }) => { const c = S.contacts[cid]; return `
    <div class="call-item ${m.cst === "missed" ? "miss" : ""}" data-cid="${esc(cid)}" data-v="${m.video ? 1 : 0}">
      ${avatarHtml(cid, false)}
      <div class="meta"><span class="name">${esc(displayName(c))}</span><span class="sub"><i>${m.me ? "↗" : "↙"}</i>${m.me ? "Outgoing" : m.cst === "missed" ? "Missed" : "Incoming"}${m.cst === "ok" ? " · " + fmtCallDur(m.dur || 0) : m.cst === "noanswer" ? " · no answer" : m.cst === "declined" ? " · declined" : ""}</span></div>
      <span class="when">${fmtTime(m.ts)}</span>
      <button class="icon cb-again" aria-label="Call back">${m.video ? IC_CALLV : IC_CALLP}</button>
    </div>`; }).join("")}</div>`
    : `<div class="empty"><p class="empty-h">No calls yet</p><p class="muted">Voice and video calls are end-to-end encrypted and relayed, so the other person never sees your IP address.</p><button class="btn primary small" id="calls-new">Start a call</button></div>`;
  const nb = $("#calls-new"); if (nb) nb.onclick = () => newChatSheet(true);
  document.querySelectorAll(".call-item").forEach((el) => {
    el.onclick = (e) => { const cid = el.dataset.cid; setTab("chats"); openChat(cid); if (e.target.closest(".cb-again")) callNow(el.dataset.v === "1"); };
  });
}
function callNow(video) { if (TOR_ON() && !IS_ONION) return torCallOffer(video); if (!CALL_OK()) return toast(CALL_OFF_MSG()); startCall(video); }
function clearCallLog() {
  modal("Clear call log?", `<p class="muted">Removes every call from your history and chats on this device.</p>`, [["Clear", () => { for (const id of Object.keys(S.msgs)) S.msgs[id] = S.msgs[id].filter((m) => m.kind !== "call"); persist(); renderCalls(); renderList(); }, "danger"], ["Cancel", () => {}]]);
}

// ---------------- New chat sheet (like WhatsApp's) ----------------
function newChatSheet(forCall) {
  const cs = Object.values(S.contacts).filter((c) => c.id !== S.me.id && !c.request);
  const freq = cs.map((c) => [c, msgs(c.id).filter((m) => !m.sys && m.ts > Date.now() - 30 * 864e5).length]).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([c]) => c);
  const az = cs.slice().sort((a, b) => displayName(a).localeCompare(displayName(b)));
  const row = (c) => `<button class="nc-row" data-id="${c.id}">${avatarHtml(c.id, false)}<span class="flex1"><b>${esc(displayName(c))}</b><span class="muted small mono">${c.id}</span></span>${forCall ? `<span class="nc-call" data-v="0">${IC_CALLP}</span><span class="nc-call" data-v="1">${IC_CALLV}</span>` : ""}</button>`;
  let letter = "";
  modal(forCall ? "New call" : "New chat", `
    <input id="nc-q" class="nc-search" placeholder="Search a name, or paste a Raazdar ID" autocomplete="off" />
    ${forCall ? "" : `<div class="card nc-actions">
      ${rowItem("group", "New group", "", 'data-nc="group"')}
      ${rowItem("user", "New contact", "Add someone by their ID or QR link", 'data-nc="contact"')}
      ${rowItem("bell", "New broadcast", "Send one message to many people, privately", 'data-nc="broadcast"')}
      ${rowItem("qr", "My QR code", "", 'data-nc="qr"')}
    </div>`}
    ${freq.length ? `<div class="card-h">Frequently contacted</div><div class="card nc-list">${freq.map(row).join("")}</div>` : ""}
    ${az.length ? `<div class="card-h">Contacts on Raazdar</div><div class="card nc-list" id="nc-all">${az.map((c) => { const l = (displayName(c)[0] || "#").toUpperCase(); const h = l !== letter ? `<div class="nc-letter">${esc((letter = l))}</div>` : ""; return h + row(c); }).join("")}</div>` : `<p class="muted small mt">No contacts yet. Share your ID or QR code.</p>`}`,
    [["Close", () => {}]]);
  $("#modal").classList.add("tall");
  const q = $("#nc-q");
  q.oninput = () => {
    const v = q.value.trim().toLowerCase(); let any = false;
    document.querySelectorAll("#nc-all .nc-row").forEach((b) => { const hit = !v || b.textContent.toLowerCase().includes(v); b.classList.toggle("hidden", !hit); any = any || hit; });
    document.querySelectorAll(".nc-letter").forEach((x) => x.classList.toggle("hidden", !!v));
    const m = q.value.toUpperCase().match(ID_FIND); let go = $("#nc-go");
    if (m && !forCall) { if (!go) { go = document.createElement("button"); go.id = "nc-go"; go.className = "btn primary full"; q.after(go); } go.textContent = "Start chat with " + m[0]; go.onclick = () => { closeModal(); addContact(m[0]).catch((e) => toast(e.message)); }; }
    else if (go) go.remove();
  };
  document.querySelectorAll("[data-nc]").forEach((b) => (b.onclick = () => { const a = b.dataset.nc; closeModal(); if (a === "group") newGroupDialog(); else if (a === "contact") newChatDialog(); else if (a === "broadcast") broadcastDialog(); else myQrDialog(); }));
  document.querySelectorAll(".nc-row").forEach((b) => (b.onclick = (e) => {
    const id = b.dataset.id, cv = e.target.closest(".nc-call"); closeModal(); setTab("chats"); openChat(id);
    if (forCall) callNow(cv ? cv.dataset.v === "1" : false);
  }));
}
// Broadcast: the same message sent separately to each person (they reply to you privately, never see each other)
function broadcastDialog() {
  const cs = Object.values(S.contacts).filter((c) => c.id !== S.me.id && !c.request && !(S.blocked || {})[c.id]).sort((a, b) => displayName(a).localeCompare(displayName(b)));
  if (cs.length < 2) return toast("You need at least 2 contacts for a broadcast");
  const max = hasPlus() ? 256 : 50;
  modal("New broadcast", `<p class="muted small">Each person gets it as a normal private message from you. They don't see who else got it. Up to ${max} people${hasPlus() ? "" : " (256 with ✦ Plus)"}.</p>
    <textarea id="bc-t" rows="3" maxlength="4000" placeholder="Message"></textarea>
    <p class="small mt"><button class="btn ghost small" id="bc-all">Select all</button></p>
    ${cs.map((c) => `<label class="opt"><input type="checkbox" class="bc" value="${c.id}" /> ${esc(displayName(c))}</label>`).join("")}<p id="bc-e" class="err"></p>`,
    [["Send", async () => {
      const t = $("#bc-t").value.trim(), ids = [...document.querySelectorAll(".bc:checked")].map((x) => x.value);
      if (!t) return err("#bc-e", "Type a message"); if (ids.length < 1) return err("#bc-e", "Pick people");
      if (ids.length > max) { if (!hasPlus()) { upsell(`Free broadcasts reach up to 50 people. Plus reaches 256.`); return true; } return err("#bc-e", `Max ${max}`); }
      const keep = current;
      for (const id of ids) { current = id; await sendText(t).catch(() => {}); }
      current = keep; renderList(); toast(`Sent privately to ${ids.length} people`);
    }, "primary"], ["Cancel", () => {}]]);
  $("#bc-all").onclick = () => document.querySelectorAll(".bc").forEach((x, i) => (x.checked = i < max));
}

// ---------------- Storage and data / Help ----------------
async function storageDialog() {
  let files = 0, bytes = 0, chats = 0;
  for (const list of Object.values(S.msgs)) { chats++; for (const m of list) if (m.blob && m.got) { files++; bytes += m.size || 0; } }
  let quota = ""; try { const e = await navigator.storage.estimate(); quota = `${fmtSize(e.usage || 0)} used by Raazdar on this device`; } catch {}
  modal("Storage and data", `<div class="org-stats"><div><b>${chats}</b><span>chats</span></div><div><b>${files}</b><span>downloaded files</span></div><div><b>${fmtSize(bytes)}</b><span>file space</span></div></div>
    <p class="muted small">${esc(quota)}. Everything is encrypted with your passcode. Clearing downloaded files frees space; you can download them again for up to 7 days after they were sent.</p>`,
    [["Clear downloaded files", async () => {
      for (const list of Object.values(S.msgs)) for (const m of list) if (m.blob && m.got && !m.me) { try { await IDB_RAW.del("m:" + m.blob.id); } catch {} MEDIA_MEM.delete(m.blob.id); m.got = false; }
      for (const u of videoUrls.values()) URL.revokeObjectURL(u); videoUrls.clear(); persist(); if (current) renderMessages(true); toast("Downloaded files cleared");
    }, "danger"], ["Close", () => {}]]);
}
function helpDialog() {
  modal("Help and feedback", `<div class="card">
    ${rowItem("info", "Questions & answers", "raazdar.app/faq", 'data-h="/faq"')}
    ${rowItem("shield", "Security & how it works", "raazdar.app/security", 'data-h="/security"')}
    ${rowItem("bug", "Report a problem", "Something isn't working? Tell us", 'id="h-problem"')}
    ${rowItem("user", "Contact us / grievances", "Privacy requests, abuse reports, help", 'data-h="/contact"')}
    ${rowItem("star", "What's new", "Release notes", 'data-h="/changelog"')}</div>`, [["Close", () => {}]]);
  document.querySelectorAll("[data-h]").forEach((b) => (b.onclick = () => openExternal("https://raazdar.app" + b.dataset.h)));
  const pb = $("#h-problem"); if (pb) pb.onclick = problemDialog;
}
// ---------------- wiring ----------------
document.querySelectorAll(".tab").forEach((b) => b.onclick = () => setTab(b.dataset.tab));
$("#chips").onclick = (e) => { const c = e.target.closest(".chip"); if (!c) return; if (c.dataset.f === "+") return folderDialog(); listFilter = c.dataset.f; document.querySelectorAll(".chip").forEach((x) => x.classList.toggle("on", x === c)); renderList(); };
$("#btn-chat-menu").onclick = chatMenu; $("#chat-head").onclick = chatMenu; $("#btn-lock").onclick = lockNow;
holdToWipe($("#btn-lock")); holdToWipe($("#lock-logo"));
$("#fab").onclick = () => newChatSheet();
$("#btn-qr").onclick = myQrDialog;
$("#btn-new-group").onclick = () => menu("", "", [
  ["✓  Read all", () => { for (const c of [...Object.values(S.contacts), ...Object.values(S.groups || {})]) c.unread = 0; persist(); renderList(); toast("All chats marked as read"); }],
  ["👥  New group", newGroupDialog], ["📣  New broadcast", broadcastDialog], ["⭐  Starred messages", starredDialog], ["🔒  Lock now", lockNow]]);
$("#btn-calls-menu").onclick = () => menu("", "", [["📞  New call", () => newChatSheet(true)], ["🗑️  Clear call log", clearCallLog, "danger"]]);
$("#btn-share-empty").onclick = inviteWhatsApp; $("#btn-qr-empty").onclick = myQrDialog; $("#btn-back").onclick = closeChat;
$("#btn-plus").onclick = attachSheet;
$("#btn-cam").onclick = () => { const f = $("#file"); f.setAttribute("capture", "environment"); f.click(); };
$("#messages").addEventListener("scroll", () => syncJump(), { passive: true });
$("#jump-down").onclick = () => { const b = $("#messages"); b.scrollTo({ top: b.scrollHeight, behavior: "smooth" }); newBelow = 0; };
$("#btn-attach").onclick = () => $("#file").click();
$("#file").onchange = (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) photoDialog(f); };
$("#file-doc").onchange = (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) (f.type.startsWith("image/") && /\.(jpe?g|png|heic|webp)$/i.test(f.name) ? photoDialog(f) : fileDialog(f)); };
$("#search").oninput = renderList;
$("#chat-list").onclick = (e) => {
  if (longFired) return;
  const ar = e.target.closest("[data-arch]"); if (ar) { showArchived = ar.dataset.arch === "1"; renderList(); return; }
  const it = e.target.closest(".chat-item"); if (it) openChat(it.dataset.id);
};
onLongPress($("#chat-list"), ".chat-item", (el) => chatItemMenu(el.dataset.id));
onLongPress($("#chips"), ".chip.fold:not(.add)", (el) => { const f = (S.folders || []).find((x) => "f:" + x.id === el.dataset.f); if (f) folderDialog(f); });
onLongPress($("#messages"), ".msg", (el) => msgMenu(el.dataset.m));
$("#messages").addEventListener("dblclick", (e) => { const el = e.target.closest(".msg"); if (el) { const m = msgs(current).find((x) => x.mid === el.dataset.m); if (m && !m.deleted) react(current, m, "❤️"); } });
$("#btn-find").onclick = openFind;
$("#btn-call").onclick = () => startCall(false); $("#btn-vcall").onclick = () => startCall(true);
$("#cb-accept").onclick = acceptCall; $("#cb-decline").onclick = hangUp; $("#cb-end").onclick = hangUp;
$("#cb-min").onclick = () => minimiseCall();
$("#cb-chat").onclick = () => { if (!call) return; const id = call.peer; minimiseCall(); setTab("chats"); if (conv(id)) openChat(id); };
$("#call-pill").onclick = () => { $("#call").classList.remove("hidden"); $("#call-pill").classList.add("hidden"); };
$("#cb-code").onclick = () => { const e = document.querySelector("#call .call-e2e"); if (e) { e.classList.toggle("has-code"); toast(call && call.t0 ? "Compare the pictures out loud with the other person" : "The code appears when the call connects"); } };
$("#call-tapsound").onclick = (e) => { e.stopPropagation(); callSound(); };
$("#call").addEventListener("click", () => { if (call) callSound(); }, true); // any tap on the call screen also unlocks sound
$("#cb-screen").onclick = toggleScreen; $("#cb-mute").onclick = (e) => toggleTrack("audio", e.currentTarget); $("#cb-cam").onclick = (e) => toggleTrack("video", e.currentTarget); $("#cb-flip").onclick = flipCamera; $("#cb-spk").onclick = toggleSpeaker; $("#find-close").onclick = closeFind;
$("#find-input").oninput = (e) => { findQ = e.target.value.trim(); renderMessages(); };
$("#rb-close").onclick = cancelReply;
if (!CAN_RECORD) $("#composer").classList.add("no-mic");
$("#btn-mic").onclick = () => { if (conv(current)?.removed) return toast("You're no longer in this group"); startRecording(); };
$("#rec-cancel").onclick = () => stopRecording(false); $("#rec-send").onclick = () => stopRecording(true);
const input = $("#msg-input");
input.addEventListener("input", mentionBar); input.addEventListener("blur", () => setTimeout(() => { const b = $("#mention-bar"); if (b && !b.matches(":hover")) b.remove(); }, 200));
const syncComposer = () => $("#composer").classList.toggle("has-text", !!input.value.trim());
input.addEventListener("input", () => { input.style.height = "auto"; input.style.height = Math.min(input.scrollHeight, 140) + "px"; syncComposer(); });
input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && matchMedia("(min-width: 800px)").matches) { e.preventDefault(); $("#composer").requestSubmit(); } });
$("#composer").onsubmit = (e) => { e.preventDefault(); const t = input.value.trim(); if (!t) return; if (conv(current)?.removed) return toast("You're no longer in this group"); input.value = ""; input.style.height = "auto"; syncComposer(); if (editing) sendEdit(t); else sendText(t); input.focus(); };

(async function boot() {
  if (!subtle || !self.PQ) {
    const miss = [!self.PQ && "crypto bundle (pq.js) didn't load", !subtle && (IS_ONION ? "crypto engine" : "secure connection (use the .onion address in Tor/Onion Browser)")].filter(Boolean);
    document.body.textContent = APP_VER + " can't start here. Missing: " + miss.join("; ") + ".";
    return;
  }
  try { for (const k of Object.keys(localStorage)) if (/^gc2?_/.test(k)) localStorage.removeItem(k); } catch {} // old versions
  if (!NATIVE && "serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
  retireDisguise(); noSpell(); otaStart();
  if (NATIVE) { $("#ob-server").value = NATIVE.server() || ""; if (!NATIVE.server()) $("#ob-server-wrap").classList.remove("hidden"); }
  let has = false;
  try {
    // don't even create an (empty) database until there's something to store
    const exists = !window.indexedDB ? true : indexedDB.databases ? (await indexedDB.databases()).some((d) => d.name === "gc") : true;
    has = exists && !!((await IDB.get("a")) || (await IDB.get("b")));
  } catch {}
  const ae = +LS.get("autoerase") || 0, seen = +LS.get("seen") || 0;
  if (has && ae && seen && Date.now() - seen > ae * 86400e3) { wiping = true; await localErase(); location.replace(NATIVE ? "/index.html" : "/wipe?home=1"); return; } // dead-man's switch
  if (!has) {
    if (!NATIVE && !consentRec()) { location.replace("/signin" + location.search + location.hash); return; } // DPDP notice & consent first
    if (consentRec()) $("#ob-consent-wrap").classList.add("hidden");
    $("#ob-privacy").href = BASE() + "/privacy"; $("#ob-terms").href = BASE() + "/terms";
    prepIdentity(); show("onboard");
    if (new URLSearchParams(location.search).get("guest")) guestOnboard();
    if (location.hash.startsWith("#move=") || location.hash.startsWith("#link=")) { const link = location.href; history.replaceState(null, "", location.pathname + location.search); powStop = true; restoreDialog(); $("#rk").value = link; }
    return;
  }
  if (location.hash.startsWith("#move=") || location.hash.startsWith("#link=")) { history.replaceState(null, "", location.pathname + location.search); setTimeout(() => toast("This device already has an account. Erase it first to move another one here"), 800); }
  { const dm = location.hash.match(/^#dash(?:=(\w+))?$/); if (dm && !NATIVE) { SS.set("rz_dashwin", "1"); SS.set("rz_dashtab", dm[1] || "overview"); history.replaceState(null, "", location.pathname + location.search); } }
  { const v = await tryResume(); if (v) { LS.set("seen", String(Date.now())); await enterWeb(v); return; } }
  show("lock");
  if (LS.get("gpass")) { $("#unlock-pass").value = LS.get("gpass"); $("#unlock-form").requestSubmit(); } // guest: no passcode screen
})();
