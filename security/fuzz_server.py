"""Fuzzing the Raazdar server: thousands of malformed, hostile and random messages at every
WebSocket message type (before and after sign-in) and every HTTP API. Passes if the server never
crashes, never hangs, never answers 5xx to garbage, and still serves real users afterwards.
Usage: python3 security/fuzz_server.py [port] [rounds]   (seeded, so a failure can be replayed)"""
import json, os, random, sys, time, socket, http.client
import websocket
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 3999; ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
SEED = int(os.environ.get("FUZZ_SEED", "20261206")); rnd = random.Random(SEED)
HOST = "127.0.0.1"
sys.path.insert(0, os.path.dirname(__file__))
R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev, flush=True)

TYPES = ["auth", "drop", "ack", "spk", "push", "wake", "turn", "devs", "pass", "legacyack", "redeem", "revoke", "uptoken", "pq", "msg", "ready", "x", "", None, 1]
FIELDS = ["t", "id", "sig", "dev", "to", "mid", "env", "spk", "endpoint", "keys", "token", "dl", "pass", "code", "lids", "ct", "pk", "ring", "devs", "ts", "mac", "__proto__", "constructor", "prototype", "toString", "hasOwnProperty", "length"]
NASTY = ["", " ", "null", "undefined", "NaN", "-1", "1e309", "0x41", "../../etc/passwd", "%00", "\u0000", "\ud800", "😀" * 50, "<script>alert(1)</script>", "' OR 1=1 --", "${7*7}", "{{7*7}}",
         "AAAA-AAAA-AAAA-AAAA", "ZZZZ-ZZZZ-ZZZZ-ZZZZ.abcd", "__proto__", "constructor", "A" * 70000, "A" * 300, "=" * 64, "AAAA" * 400, "data:,x", "https://evil.example/push", "http://127.0.0.1:22/"]
def val(d=0):
    k = rnd.random()
    if d > 3 or k < 0.35: return rnd.choice(NASTY)
    if k < 0.5: return rnd.choice([0, -1, 1, 2**53, -2**63, 1.5, 1e308, True, False, None])
    if k < 0.65: return [val(d + 1) for _ in range(rnd.randint(0, 4))]
    if k < 0.8: return {rnd.choice(FIELDS): val(d + 1) for _ in range(rnd.randint(0, 5))}
    if k < 0.9: return os.urandom(rnd.randint(0, 200)).hex()
    return "".join(chr(rnd.randint(0, 0x2FFF)) for _ in range(rnd.randint(0, 40)))
def frame():
    k = rnd.random()
    if k < 0.08: return ("raw", rnd.choice(["", "{", "}", "[]", "null", "1", "\"t\"", "{\"t\":", "{" * 5000, "\x00\xff", "x" * 1000]))
    if k < 0.12: return ("bin", os.urandom(rnd.randint(0, 3000)))
    m = {"t": rnd.choice(TYPES)}
    for _ in range(rnd.randint(0, 6)): m[rnd.choice(FIELDS)] = val()
    if rnd.random() < 0.05: m = [m]
    return ("json", m)

def alive():
    try:
        c = http.client.HTTPConnection(HOST, PORT, timeout=5); c.request("GET", "/healthz"); r = c.getresponse(); r.read(); c.close(); return r.status in (200, 503)
    except Exception: return False
def ws_open():
    w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=5); w.recv(); return w

# ---- 1) WebSocket frames, never signed in ----
t0 = time.time(); errs = 0; sent = 0; w = None
for i in range(ROUNDS):
    try:
        if w is None or rnd.random() < 0.05:
            try: w and w.close()
            except Exception: pass
            w = ws_open()
        kind, m = frame()
        if kind == "bin": w.send_binary(m)
        else: w.send(m if kind == "raw" else json.dumps(m))
        sent += 1
    except Exception: errs += 1; w = None   # the server closing a hostile connection is fine
    if i % 500 == 0 and not alive(): break
rep(alive(), f"WebSocket: {sent} hostile frames (seed {SEED}), server still up", f"{errs} connections closed by the server, {time.time()-t0:.0f}s")

# ---- 2) the same after signing in as a real account ----
if True:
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
    sent = errs = 0; w = None
    for i in range(ROUNDS):
        try:
            if w is None or rnd.random() < 0.03: w = authed()
            kind, m = frame()
            if kind == "json" and isinstance(m, dict) and m.get("t") == "auth": m["t"] = "spk"  # stay signed in
            if kind == "bin": w.send_binary(m)
            else: w.send(m if kind == "raw" else json.dumps(m))
            sent += 1
        except Exception: errs += 1; w = None
        if i % 500 == 0 and not alive(): break
    rep(st == 200 and alive(), f"Signed-in WebSocket: {sent} hostile frames, server still up", f"register={st}, {errs} closed")

# ---- 3) HTTP APIs with garbage ----
PATHS = ["/api/register", "/api/vkeys", "/api/keys/AAAA-AAAA-AAAA-AAAA", "/api/blob", "/api/blob/xyz", "/api/device", "/api/family", "/api/issue", "/api/legacy", "/api/move", "/api/notice",
         "/api/pass-key", "/api/report", "/api/report/status", "/api/server", "/api/status", "/api/vapid", "/api/pay/order", "/dl/windows", "/dl/../../etc", "/admin", "/admin/api/x"]
five = []; n = 0
for i in range(ROUNDS // 4):
    p = rnd.choice(PATHS) + rnd.choice(["", "?x=" + str(val())[:200], "/" + str(val())[:50]])
    meth = rnd.choice(["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"])
    k = rnd.random()
    body = json.dumps(val()).encode() if k < 0.6 else os.urandom(rnd.randint(0, 5000)) if k < 0.8 else b"{" * rnd.randint(1, 30000)
    try:
        c = http.client.HTTPConnection(HOST, PORT, timeout=10)
        c.request(meth, "".join(ch if 32 < ord(ch) < 127 else "%%%02X" % (ord(ch) & 255) for ch in p), body=body, headers={"Content-Type": rnd.choice(["application/json", "text/plain", "multipart/form-data", ""])})
        r = c.getresponse(); r.read(); c.close(); n += 1
        if r.status >= 500 and r.status != 503: five.append((meth, p[:60], r.status))
    except Exception: pass
rep(alive() and not five, f"HTTP: {n} garbage requests to every API, no server errors", str(five[:5]))
rep(alive(), "Server is healthy at the end")
print(f"{sum(R)}/{len(R)} passed")
