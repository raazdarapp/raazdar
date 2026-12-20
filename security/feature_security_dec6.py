# Security regression (Dec 2026 self-audit, pass 6): on a private server one invite code lets exactly ONE ID join,
# even when several sign up with it at the same moment; wrong codes from others don't block real invites.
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
import threading
LIC = os.environ.get("LIC_DIR", "/tmp/rzstate")
def body_for():
    sk = ec.generate_private_key(ec.SECP384R1()); dk = ec.generate_private_key(ec.SECP384R1()); sr = raw(sk)
    pub = raw(ec.generate_private_key(ec.SECP384R1())); kem = os.urandom(1184); sid = "spk" + os.urandom(5).hex()[:9]
    b = {"sign": b64(sr), "ecdh": b64(raw(dk)), "sig": b64(sign(sk, raw(dk))), "spk": {"id": sid, "pub": b64(pub), "kem": b64(kem), "sig": b64(sign(sk, sid.encode() + pub + kem))}}
    ik = os.urandom(1568); b["ikem"] = b64(ik); b["isig"] = b64(sign(sk, b"rzikem1|" + ik)) # a slow check in sign-up: the race window
    b["pow"] = solve(b["sign"]); return b
def post(path, body, hdr=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=60); h = {"Content-Type": "application/json"}; h.update(hdr or {})
    c.request("POST", path, json.dumps(body), h); r = c.getresponse(); d = r.read(); c.close()
    try: return r.status, json.loads(d)
    except Exception: return r.status, {}
open(os.path.join(LIC, "admin.key"), "w").write("k" * 40); A = {"x-admin-key": "k" * 40}
s, _ = post("/api/admin/private", {"on": True, "name": "Test Office"}, A); rep(s == 200, "private server on", s)
s, b = post("/api/admin/invite_make", {"count": 2, "days": 1, "role": "staff"}, A); codes = b.get("codes", []); rep(len(codes) == 2, "owner makes invites")
bodies = [body_for() for _ in range(8)]
for x in bodies: x["invite"] = codes[0]
res = []
ts = [threading.Thread(target=lambda x=x: res.append(post("/api/register", x)[0])) for x in bodies]
[t.start() for t in ts]; [t.join() for t in ts]
rep(res.count(200) == 1, "one invite, 8 sign-ups at the same moment: exactly one joins", sorted(res))
# 40 wrong guesses (from anyone, all behind the same proxy) must not lock out a real invitee
wrong = [post("/api/register", dict(body_for(), invite="RZI-0000-0000-0000-%04d" % i))[0] for i in range(40)]
rep(wrong.count(403) == 40, "40 wrong invite codes are refused", sorted(set(wrong)))
y = body_for(); y["invite"] = codes[1]; s, _ = post("/api/register", y)
rep(s == 200, "a real invite still works after 40 wrong guesses by others", s)
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
