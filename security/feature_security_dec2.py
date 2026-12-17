# Security regression (Dec 2026 self-audit, pass 2): one code can be redeemed once, even when sent twice at the same moment;
# odd plan names; /buy flood cap. Run the server normally (LIC_DIR=/tmp/rzstate by default).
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
LIC = os.environ.get("LIC_DIR", "/tmp/rzstate")
def post(path, body, hdr=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=30); h = {"Content-Type": "application/json"}; h.update(hdr or {})
    c.request("POST", path, json.dumps(body), h); r = c.getresponse(); d = r.read(); c.close()
    try: return r.status, json.loads(d)
    except Exception: return r.status, {}
def get(path):
    c = http.client.HTTPConnection(HOST, PORT, timeout=30); c.request("GET", path); r = c.getresponse(); r.read(); c.close(); return r.status
uid, sk, st = new_user(); rep(st == 200, "register", st)
open(os.path.join(LIC, "admin.key"), "w").write("k" * 40); A = {"x-admin-key": "k" * 40}
s, b = post("/api/admin/vouchers", {"tier": "plus", "months": 1, "count": 2}, A); codes = b.get("codes") or []; rep(s == 200 and len(codes) == 2, "owner makes 2 codes", s)
def recv(w, t):
    while True:
        m = json.loads(w.recv())
        if m.get("t") == t: return m
w = authed(); w.send(json.dumps({"t": "redeem", "code": codes[0]})); first = recv(w, "redeemed"); rep(first.get("pass"), "first code redeemed")
cur = first["pass"]
# race: the same second code sent twice at once, each with a valid current pass (the slow path)
w2 = authed()
for x in (w, w2): x.send(json.dumps({"t": "redeem", "code": codes[1], "cur": cur}))
res = [recv(w, "redeemed"), recv(w2, "redeemed")]
ok = sum(1 for r in res if r.get("pass"))
rep(ok == 1, "same code at the same moment redeems only once", [r.get("error") or "pass" for r in res])
for p in ("constructor", "toString", "__proto__", "hasOwnProperty"):
    s = get("/buy?plan=" + p); rep(s == 400, f"/buy plan={p} -> 400", s)
codes2 = [get("/buy?plan=plus-1") for _ in range(45)]
rep(429 in codes2 and codes2[:5].count(429) == 0, "/buy flood capped per minute", sorted(set(codes2)))
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
