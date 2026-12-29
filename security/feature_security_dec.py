# Security regression (Dec 2026 self-audit): legacy vault limits, upload-token cap, owner-panel lock vs signed-in owner.

#   LEGACY_RATE_PROXY=5 LEGACY_TOTAL_BYTES=200000 node server.js
import json, os, sys, time, threading, http.client
import websocket
PORT = int(os.environ.get("PORT", "3999")); HOST = "127.0.0.1"
MB = 1024 * 1024
R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev, flush=True)
import base64, hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
b64 = lambda b: base64.b64encode(b).decode(); B32 = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
def base32(bs):
    bits = v = 0; out = ""
    for b in bs:
        v = ((v << 8) | b) & 0xFFFFFFFF; bits += 8
        while bits >= 5: out += B32[(v >> (bits - 5)) % 31]; bits -= 5
    return out
raw = lambda k: k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
def sign(k, d): r, s = decode_dss_signature(k.sign(d, ec.ECDSA(hashes.SHA384()))); return r.to_bytes(48, "big") + s.to_bytes(48, "big")
def solve(sb):
    n = 0; pre = ("gc-pow:" + sb + ":").encode()
    while True:
        d = hashlib.sha256(pre + str(n).encode()).digest()
        if int.from_bytes(d[:4], "big") >> 14 == 0: return str(n)
        n += 1
def new_user():
    sk = ec.generate_private_key(ec.SECP384R1()); dk = ec.generate_private_key(ec.SECP384R1()); sr = raw(sk)
    s = base32(hashlib.sha384(sr).digest()[:10])[:16]; uid = "-".join(s[i:i+4] for i in (0, 4, 8, 12))
    pub = raw(ec.generate_private_key(ec.SECP384R1())); kem = os.urandom(1184); sid = "spk" + os.urandom(4).hex()
    body = {"sign": b64(sr), "ecdh": b64(raw(dk)), "sig": b64(sign(sk, raw(dk))), "spk": {"id": sid, "pub": b64(pub), "kem": b64(kem), "sig": b64(sign(sk, sid.encode() + pub + kem))}}
    body["pow"] = solve(body["sign"])
    c = http.client.HTTPConnection(HOST, PORT, timeout=30); c.request("POST", "/api/register", json.dumps(body), {"Content-Type": "application/json"}); r = c.getresponse(); r.read(); c.close()
    return uid, sk, r.status
uid, sk, st = new_user()
def authed():
    w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=5); n = json.loads(w.recv())["nonce"]
    w.send(json.dumps({"t": "auth", "id": uid, "sig": b64(sign(sk, ("gc2-auth:" + n).encode()))})); w.recv(); return w
uid, sk, st = new_user(); rep(st == 200, "register", st)
def post(path, body, hdr=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=30); h = {"Content-Type": "application/json"}; h.update(hdr or {})
    c.request("POST", path, json.dumps(body), h); r = c.getresponse(); d = r.read(); c.close()
    try: return r.status, json.loads(d)
    except Exception: return r.status, {}
# 1. upload tokens can't pile up
w = authed(); got = err = 0
for burst in (30, 15):
    for _ in range(burst): w.send(json.dumps({"t": "uptoken", "kind": "blob"}))
    end = time.time() + 3
    while time.time() < end:
        try: w.settimeout(1); m = json.loads(w.recv())
        except Exception: break
        if m.get("t") == "uptoken": got += bool(m.get("token")); err += bool(m.get("error"))
    time.sleep(5.2)
rep(got <= 24 and err >= 1, "upload tokens capped per ID", f"tokens={got} refused={err}")
# 2. odd vault ids don't crash the handler
tok = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
for vid in ("__proto__", "constructor", "toString"):
    s, _ = post("/api/legacy", {"token": tok, "vid": vid, "action": "checkin"}); rep(s == 404, f"legacy vid {vid} -> 404", s)
# 3. total size and rate limits
uid, sk, _ = new_user() # a fresh ID: the one above has used up its upload tokens
blob = lambda n: base64.b64encode(os.urandom(n)).decode()[:n]
# since 29 Dec 2026 (RZ-BB0E7E) storing a letter needs a one-time token from a signed-in ID, and each ID keeps one vault
def ltok(u, k):
    w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=5); n = json.loads(w.recv())["nonce"]
    w.send(json.dumps({"t": "auth", "id": u, "sig": b64(sign(k, ("gc2-auth:" + n).encode()))})); w.recv()
    w.send(json.dumps({"t": "uptoken", "kind": "legacy"}))
    while True:
        m = json.loads(w.recv())
        if m.get("t") == "uptoken": w.close(); return {"X-Upload-Token": m.get("token", "")}
s, _ = post("/api/legacy", {"token": tok, "action": "put", "every": 30, "items": [{"to": uid, "blob": blob(100)}]}); rep(s == 401, "storing a letter without a signed-in token is refused", s)
s, b = post("/api/legacy", {"token": tok, "action": "put", "every": 30, "items": [{"to": uid, "blob": blob(90000)}, {"to": uid, "blob": blob(90000)}]}, ltok(uid, sk)); rep(s == 200, "vault 1 stored", s); vid = b.get("vid")
s, _ = post("/api/legacy", {"token": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="), "action": "put", "every": 30, "items": [{"to": uid, "blob": blob(100)}]}, ltok(uid, sk)); rep(s == 409, "one vault per ID", s)
others = [new_user() for _ in range(4)]
tok2 = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
s, _ = post("/api/legacy", {"token": tok2, "action": "put", "every": 30, "items": [{"to": uid, "blob": blob(90000)}]}, ltok(others[0][0], others[0][1])); rep(s == 503, "store full -> refused", s)
s, _ = post("/api/legacy", {"token": tok, "vid": vid, "action": "put", "every": 30, "items": [{"to": uid, "blob": blob(1000)}]}, ltok(uid, sk)); rep(s == 200, "owner can shrink own vault", s)
codes = [post("/api/legacy", {"token": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="), "action": "put", "every": 30, "items": [{"to": uid, "blob": blob(100)}]}, ltok(o[0], o[1]))[0] for o in others[1:4]]
rep(codes[:2] == [200, 200] and codes[2] == 429, "vault creation rate-limited", codes)
s, _ = post("/api/legacy", {"token": tok, "vid": vid, "action": "checkin"}); rep(s == 200, "check-in still works when rate-limited", s)
# 4. lockout doesn't throw out a signed-in owner
open(os.path.join(os.environ.get("LIC_DIR", "/tmp/rzstate"), "admin.key"), "w").write("k" * 40)
s, b = post("/api/admin/login", {}, {"x-admin-key": "k" * 40}); sess = b.get("session"); rep(s == 200 and sess, "owner signs in", s)
for _ in range(8): post("/api/admin/history", {}, {"x-admin-key": "x" * 40})
s, _ = post("/api/admin/history", {}, {"x-admin-key": "k" * 40}); rep(s == 429, "panel locked for key guessers", s)
s, _ = post("/api/admin/history", {}, {"x-admin-session": sess}); rep(s == 200, "signed-in owner keeps working", s)
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
