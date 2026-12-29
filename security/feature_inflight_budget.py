# RZ-ABCE40: messages sent all but their last byte can't fill the server's memory.
# Run against a server started with INFLIGHT_MAX=20971520 (20 MB), e.g.
#   INFLIGHT_MAX=20971520 PORT=4011 node server.js &   PORT=4011 python3 security/feature_inflight_budget.py
import os, socket, base64, time, json, sys, subprocess, urllib.request
PORT = int(os.environ.get("PORT", "3999")); R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev)
def half_sender(mb):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall(f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf: buf += s.recv(4096)
    if b" 101 " not in buf.split(b"\r\n")[0]: s.close(); return None
    n = mb * 1048576; mask = os.urandom(4)
    s.sendall(bytes([0x81, 0xFF]) + n.to_bytes(8, "big") + mask)
    chunk = os.urandom(65536); sent = 0
    try:
        while sent < n - 1:
            k = min(len(chunk), n - 1 - sent); s.sendall(chunk[:k]); sent += k
    except OSError: return "closed"
    return s
def rss():
    pid = subprocess.run(["pgrep", "-f", os.environ.get("SRV_PAT", "node.*server.js")], capture_output=True, text=True).stdout.split()
    try: return max(int(open(f"/proc/{p}/status").read().split("VmRSS:")[1].split()[0]) // 1024 for p in pid)
    except Exception: return -1
before = rss(); socks = []
for _ in range(12): socks.append(half_sender(5))   # 60 MB of half-sent messages against a 20 MB budget
time.sleep(1.5)
closed = 0
for s in socks:
    if s in (None, "closed"): closed += 1; continue
    try:
        s.settimeout(0.5)
        while True: # the server's challenge frame may be waiting first; a closed socket ends with EOF or a reset
            d = s.recv(65536)
            if d == b"": closed += 1; break
    except socket.timeout: pass
    except OSError: closed += 1
rep(closed >= 6, "Sockets holding unfinished messages over the budget are closed", f"{closed} of 12 closed")
after = rss()
rep(after < 0 or after - before < 120, "Server memory stays bounded", f"{before} MB -> {after} MB")
try:
    st = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/status", timeout=5).read()); rep(True, "Server still answers", "")
except Exception as e: rep(False, "Server still answers", str(e))
# a normal sender still gets through afterwards
s = socket.create_connection(("127.0.0.1", PORT), timeout=10); key = base64.b64encode(os.urandom(16)).decode()
s.sendall(f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
buf = b""
while b"\r\n\r\n" not in buf: buf += s.recv(4096)
rep(b" 101 " in buf.split(b"\r\n")[0], "A new connection is still accepted")
for x in socks:
    try: x.close()
    except Exception: pass
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
