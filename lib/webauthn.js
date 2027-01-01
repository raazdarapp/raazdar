"use strict";
// Passkeys (WebAuthn) for the owner panel, with no outside libraries: a small CBOR reader, COSE keys (ES256 and
// RS256) turned into Node keys, and the two checks a server must make: registration (a new passkey) and
// assertion (signing in with one). Attestation is not checked ("none"): the owner adds their own devices.
const crypto = require("crypto");

const b64u = (b) => Buffer.from(b).toString("base64url");
const unb64u = (s) => Buffer.from(String(s || ""), "base64url");

// Minimal CBOR decoder: enough for attestation objects and COSE keys (maps, arrays, ints, byte/text strings).
function cbor(buf) {
  let i = 0;
  const len = (ai) => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[i++];
    if (ai === 25) { const v = buf.readUInt16BE(i); i += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(i); i += 4; return v; }
    if (ai === 27) { const v = Number(buf.readBigUInt64BE(i)); i += 8; return v; }
    throw new Error("cbor: length");
  };
  const item = (depth) => {
    if (depth > 16 || i >= buf.length) throw new Error("cbor: depth");
    const b = buf[i++], mt = b >> 5, ai = b & 31;
    if (mt === 0) return len(ai);
    if (mt === 1) return -1 - len(ai);
    if (mt === 2) { const n = len(ai); if (i + n > buf.length) throw new Error("cbor: short"); const v = buf.subarray(i, i + n); i += n; return v; }
    if (mt === 3) { const n = len(ai); if (i + n > buf.length) throw new Error("cbor: short"); const v = buf.subarray(i, i + n).toString("utf8"); i += n; return v; }
    if (mt === 4) { const n = len(ai); if (n > 64) throw new Error("cbor: big"); const a = []; for (let k = 0; k < n; k++) a.push(item(depth + 1)); return a; }
    if (mt === 5) { const n = len(ai); if (n > 64) throw new Error("cbor: big"); const m = new Map(); for (let k = 0; k < n; k++) { const key = item(depth + 1); m.set(key, item(depth + 1)); } return m; }
    if (mt === 7) { if (ai === 20) return false; if (ai === 21) return true; if (ai === 22) return null; }
    throw new Error("cbor: type");
  };
  const v = item(0);
  return { value: v, used: i };
}

// COSE public key -> { alg, jwk }
function coseToJwk(m) {
  const kty = m.get(1), alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1) { // EC2, ES256, P-256
    const x = m.get(-2), y = m.get(-3);
    if (!Buffer.isBuffer(x) || !Buffer.isBuffer(y) || x.length !== 32 || y.length !== 32) throw new Error("bad key");
    return { alg: -7, jwk: { kty: "EC", crv: "P-256", x: b64u(x), y: b64u(y) } };
  }
  if (kty === 3 && alg === -257) { // RSA, RS256
    const n = m.get(-1), e = m.get(-2);
    if (!Buffer.isBuffer(n) || !Buffer.isBuffer(e) || n.length < 256) throw new Error("bad key");
    return { alg: -257, jwk: { kty: "RSA", n: b64u(n), e: b64u(e) } };
  }
  throw new Error("This kind of passkey isn't supported");
}

function parseAuthData(ad) {
  if (ad.length < 37) throw new Error("short authenticator data");
  const out = { rpIdHash: ad.subarray(0, 32), flags: ad[32], signCount: ad.readUInt32BE(33) };
  out.up = !!(out.flags & 1); out.uv = !!(out.flags & 4); out.at = !!(out.flags & 64);
  if (out.at) {
    if (ad.length < 55) throw new Error("short credential data");
    const idLen = ad.readUInt16BE(53); if (idLen < 16 || idLen > 1023 || 55 + idLen > ad.length) throw new Error("bad credential id");
    out.credId = ad.subarray(55, 55 + idLen);
    const k = cbor(ad.subarray(55 + idLen)); if (!(k.value instanceof Map)) throw new Error("bad key");
    out.key = coseToJwk(k.value);
  }
  return out;
}

function checkClient(cdjB, type, challenge, origin) {
  let c; try { c = JSON.parse(cdjB.toString("utf8")); } catch { throw new Error("bad client data"); }
  if (c.type !== type) throw new Error("wrong type");
  const a = unb64u(c.challenge), b = unb64u(challenge);
  if (!a.length || a.length !== b.length || !crypto.timingSafeEqual(a, b)) throw new Error("wrong or expired challenge");
  if (c.origin !== origin) throw new Error("wrong address");
  return c;
}
const sha = (b) => crypto.createHash("sha256").update(b).digest();
function rpOk(hash, rpId) { const w = sha(Buffer.from(rpId)); return hash.length === 32 && crypto.timingSafeEqual(hash, w); }

// A new passkey. Returns { id, alg, jwk, signCount }.
function verifyRegistration({ clientDataJSON, attestationObject }, { challenge, origin, rpId }) {
  const cdj = unb64u(clientDataJSON); checkClient(cdj, "webauthn.create", challenge, origin);
  const att = cbor(unb64u(attestationObject)).value; if (!(att instanceof Map) || !Buffer.isBuffer(att.get("authData"))) throw new Error("bad attestation");
  const ad = parseAuthData(att.get("authData"));
  if (!rpOk(ad.rpIdHash, rpId)) throw new Error("passkey made for another site");
  if (!ad.up || !ad.uv) throw new Error("Face ID, fingerprint or device PIN is needed");
  if (!ad.at || !ad.credId) throw new Error("no passkey in the answer");
  return { id: b64u(ad.credId), alg: ad.key.alg, jwk: ad.key.jwk, signCount: ad.signCount };
}

// Signing in with a stored passkey. Returns the new signCount.
function verifyAssertion({ clientDataJSON, authenticatorData, signature }, cred, { challenge, origin, rpId }) {
  const cdj = unb64u(clientDataJSON); checkClient(cdj, "webauthn.get", challenge, origin);
  const adB = unb64u(authenticatorData), ad = parseAuthData(adB);
  if (!rpOk(ad.rpIdHash, rpId)) throw new Error("passkey for another site");
  if (!ad.up || !ad.uv) throw new Error("Face ID, fingerprint or device PIN is needed");
  const key = crypto.createPublicKey({ key: cred.jwk, format: "jwk" });
  const data = Buffer.concat([adB, sha(cdj)]), sig = unb64u(signature);
  const ok = cred.alg === -7 ? crypto.verify("sha256", data, { key, dsaEncoding: "der" }, sig) : crypto.verify("sha256", data, { key, padding: crypto.constants.RSA_PKCS1_PADDING }, sig);
  if (!ok) throw new Error("wrong signature");
  if (cred.signCount && ad.signCount && ad.signCount <= cred.signCount) throw new Error("this passkey may have been copied"); // counters that go back mean a clone
  return ad.signCount;
}

module.exports = { b64u, unb64u, cbor, verifyRegistration, verifyAssertion };
