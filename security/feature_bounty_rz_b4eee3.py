# Bug bounty RZ-B4EEE3 (Zimam Lutfi) regression: (1) an expired firm setup code must stay dead after its record is
# cleaned up 400 days later; (2) a signed family-console request can never be replayed (no 5-minute reset).
# Starts its own server with security/clock-shift.js.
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
import signal, subprocess, tempfile
LIC = tempfile.mkdtemp(); CLOCK = LIC + "/clock"; open(CLOCK, "w").write("0")
env = dict(os.environ, LIC_DIR=LIC, PORT=str(PORT), RZ_CLOCK_FILE=CLOCK)
srv = subprocess.Popen(["node", "-r", "./security/clock-shift.js", "server.js"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(3)
def authed(uid, sk):
    w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=10); n = json.loads(w.recv())["nonce"]
    w.send(json.dumps({"t": "auth", "id": uid, "sig": b64(sign(sk, ("gc2-auth:" + n).encode()))})); w.recv(); return w
def post(path, body, hdr=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=30); h = {"Content-Type": "application/json"}; h.update(hdr or {})
    c.request("POST", path, json.dumps(body), h); r = c.getresponse(); d = r.read(); c.close()
    try: return r.status, json.loads(d)
    except Exception: return r.status, {}
def redeem(code):
    uid, sk, st = new_user(); w = authed(uid, sk)
    w.send(json.dumps({"t": "redeem", "code": code, "org": b64(raw(ec.generate_private_key(ec.SECP384R1())))}))
    while True:
        m = json.loads(w.recv())
        if m.get("t") == "redeemed": w.close(); return m
try:
    open(os.path.join(LIC, "admin.key"), "w").write("k" * 40); A = {"x-admin-key": "k" * 40}
    s, a = post("/api/admin/setup_make", {"name": "Old Firm", "months": 1, "seats": 3, "hours": 1}, A); old = a.get("code")
    rep(s == 200 and old, "owner makes a firm setup code (valid 1 hour)", s)
    open(CLOCK, "w").write(str(int(2 * 3600e3))); time.sleep(0.3)
    m = redeem(old); rep(m.get("error") and "expired" in m["error"], "2 hours later it has expired", m.get("error"))
    open(CLOCK, "w").write(str(int(401 * 864e5))); time.sleep(0.3)
    s, b = post("/api/admin/setup_make", {"name": "New Firm", "months": 1, "seats": 3, "hours": 72}, A)   # cleans up records older than 400 days
    m = redeem(old); rep(not m.get("pass"), "401 days later, after its record is cleaned up, the expired code still doesn't work", m.get("error") or "REDEEMED")
    m = redeem(b.get("code")); rep(m.get("pass"), "a current setup code still works (control)", m.get("error"))
    # family console: a signed request is refused when sent again, also after the old 5-minute reset moment
    s, _ = post("/api/admin/private", {"on": True, "name": "Test Family"}, A)
    s, inv = post("/api/admin/invite_make", {"count": 1, "days": 1, "role": "admin"}, A); code = inv["codes"][0]
    sk = ec.generate_private_key(ec.SECP384R1()); dk = ec.generate_private_key(ec.SECP384R1()); sr = raw(sk)
    pub = raw(ec.generate_private_key(ec.SECP384R1())); kem = os.urandom(1184); sid = "spk" + os.urandom(4).hex()
    body = {"sign": b64(sr), "ecdh": b64(raw(dk)), "sig": b64(sign(sk, raw(dk))), "spk": {"id": sid, "pub": b64(pub), "kem": b64(kem), "sig": b64(sign(sk, sid.encode() + pub + kem))}, "invite": code}
    body["pow"] = solve(body["sign"]); s, r = post("/api/register", body); uid = r.get("id"); rep(s == 200 and uid, "family admin joins with an invite", s)
    ts = int(time.time() * 1000) + int(401 * 864e5); req = {"id": uid, "ts": ts, "op": "whoami", "body": {}}
    req["sig"] = b64(sign(sk, f"rzfam1|{uid}|{ts}|whoami|{{}}".encode()))
    s1, _ = post("/api/family", req); s2, _ = post("/api/family", req)
    rep(s1 == 200 and s2 == 401, "a signed request works once; the same request again is refused", (s1, s2))
    time.sleep(70)   # the replay record is tidied every 30 s; the request (70 s old) is still inside the 120 s window
    s3, _ = post("/api/family", req); rep(s3 == 401, "sent again 70 s later (after the tidy-up ran): still refused", s3)
finally:
    srv.send_signal(signal.SIGTERM)
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
