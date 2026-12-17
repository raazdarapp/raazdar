# Bug bounty regression (Dec 2026): large-file uploads must respect the daily allowance and the shared store,
# even with chunked bodies (no Content-Length) and many uploads in parallel. Run the server with small limits:
#   FREE_BLOB=1048576 FREE_DAILY=5242880 BLOB_TOTAL=31457280 node server.js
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
uid, sk, st = new_user()
w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=10); n = json.loads(w.recv())["nonce"]
w.send(json.dumps({"t": "auth", "id": uid, "sig": b64(sign(sk, ("gc2-auth:" + n).encode()))})); w.recv()
def token():
    w.send(json.dumps({"t": "uptoken", "kind": "blob"}))
    while True:
        m = json.loads(w.recv())
        if m.get("t") == "uptoken": return m["token"]
def chunked(tok, size, hold=None):
    c = http.client.HTTPConnection(HOST, PORT, timeout=60)
    def body():
        if hold: hold.wait()
        left = size
        while left > 0:
            n = min(64 * 1024, left); left -= n; yield os.urandom(n)
    c.request("POST", "/api/blob", body=body(), headers={"X-Upload-Token": tok, "Content-Type": "application/octet-stream"}, encode_chunked=True)
    r = c.getresponse(); r.read(); c.close(); return r.status
def stats():
    c = http.client.HTTPConnection(HOST, PORT, timeout=10); c.request("GET", "/api/status"); c.getresponse().read(); c.close()
rep(st == 200, "Test account registered")
# 1) sequential chunked uploads: 1 MB each, allowance 5 MB -> exactly 5 succeed
codes = [chunked(token(), MB - 64) for _ in range(7)]
rep(codes.count(200) == 5 and codes[5] == 429, "Sequential chunked uploads stop at the daily allowance", str(codes))
# 2) parallel burst from a NEW account: 12 x 1 MB at once against a 5 MB allowance
uid, sk, st = new_user()
w.close(); w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=10); n = json.loads(w.recv())["nonce"]
w.send(json.dumps({"t": "auth", "id": uid, "sig": b64(sign(sk, ("gc2-auth:" + n).encode()))})); w.recv()
toks = [token() for _ in range(12)]; gate = threading.Event(); out = []
ths = [threading.Thread(target=lambda t=t: out.append(chunked(t, MB - 64, gate))) for t in toks]
[t.start() for t in ths]; time.sleep(1.0); gate.set(); [t.join() for t in ths]
ok200 = out.count(200)
rep(ok200 <= 5, "Parallel burst cannot exceed the daily allowance", f"{ok200} stored of 12 ({sorted(out)})")
rep(all(c in (200, 429, 503) for c in out), "Rejected uploads get a clear 'daily limit' or 'busy'", str(sorted(set(out))))
# 3) an aborted upload releases its reservation
uid, sk, st = new_user()
w.close(); w = websocket.create_connection(f"ws://{HOST}:{PORT}/ws", timeout=10); n = json.loads(w.recv())["nonce"]
w.send(json.dumps({"t": "auth", "id": uid, "sig": b64(sign(sk, ("gc2-auth:" + n).encode()))})); w.recv()
import socket
for _ in range(6):
    s = socket.create_connection((HOST, PORT)); t = token()
    s.sendall(f"POST /api/blob HTTP/1.1\r\nHost: x\r\nX-Upload-Token: {t}\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n".encode() + os.urandom(65536) + b"\r\n"); time.sleep(0.2); s.close()
time.sleep(0.5)
rep(chunked(token(), MB - 64) == 200, "Dropped uploads don't use up the allowance")
print(f"{sum(R)}/{len(R)} passed")
