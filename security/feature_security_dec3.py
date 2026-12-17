# Security regression (Dec 2026 self-audit, pass 3): public key material replayed to /api/register must not roll
# back a known ID's prekey or swap its keys; wake and Legacy checks are exercised by the other suites.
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
def get(path):
    c = http.client.HTTPConnection(HOST, PORT, timeout=30); c.request("GET", path); r = c.getresponse(); d = r.read(); c.close(); return r.status, json.loads(d or b"{}")
def regbody(sk, dkraw, spk):
    b = {"sign": b64(raw(sk)), "ecdh": b64(dkraw), "sig": b64(sign(sk, dkraw)), "spk": spk}; b["pow"] = solve(b["sign"]); return b
def mkspk(sk):
    pub = raw(ec.generate_private_key(ec.SECP384R1())); kem = os.urandom(1184); sid = ("spk" + os.urandom(5).hex())[:12]
    return {"id": sid, "pub": b64(pub), "kem": b64(kem), "sig": b64(sign(sk, sid.encode() + pub + kem))}
sk = ec.generate_private_key(ec.SECP384R1()); dk = raw(ec.generate_private_key(ec.SECP384R1())); A = mkspk(sk)
c = http.client.HTTPConnection(HOST, PORT); c.request("POST", "/api/register", json.dumps(regbody(sk, dk, A)), {"Content-Type": "application/json"}); r = c.getresponse(); uid = json.loads(r.read())["id"]
w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws"); n = json.loads(w.recv())["nonce"]; w.send(json.dumps({"t": "auth", "id": uid, "sig": b64(sign(sk, ("gc2-auth:" + n).encode()))})); w.recv()
B = mkspk(sk); w.send(json.dumps({"t": "spk", "spk": B})); time.sleep(0.5)
rep(get("/api/keys/" + uid)[1]["spk"]["id"] == B["id"], "rotated prekey is live")
# attacker replays the old, public registration (no private key needed)
old = get("/api/keys/" + uid)[1]
replay = {"sign": old["sign"], "ecdh": old["ecdh"], "sig": old["sig"], "spk": A}; replay["pow"] = solve(replay["sign"])
c = http.client.HTTPConnection(HOST, PORT); c.request("POST", "/api/register", json.dumps(replay), {"Content-Type": "application/json"}); r = c.getresponse(); r.read()
now = get("/api/keys/" + uid)[1]["spk"]["id"]
rep(now == B["id"], "old prekey can't be replayed by someone else", f"server now serves {'OLD' if now == A['id'] else 'current'} prekey")
# a different ecdh signed long ago can't be swapped in either
dk2 = raw(ec.generate_private_key(ec.SECP384R1())); rb = regbody(sk, dk2, B)
c = http.client.HTTPConnection(HOST, PORT); c.request("POST", "/api/register", json.dumps(rb), {"Content-Type": "application/json"}); r = c.getresponse(); r.read()
rep(get("/api/keys/" + uid)[1]["ecdh"] == b64(dk), "identity encryption key is never swapped by re-registering")
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
