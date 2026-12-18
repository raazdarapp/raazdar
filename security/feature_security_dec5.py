# Security regression (Dec 2026 self-audit, pass 5, checklist):
#  - a payment's signed return link makes ONE code, ever (it used to make a new one after the 7-day order was deleted)
#  - with two-step sign-in on, wrong 6-digit codes count toward the owner-panel lock (a stolen key can't guess codes)
# Needs: the Razorpay test mock, RAZORPAY_KEY_SECRET=testsecret, LIC_DIR, and it restarts the server itself.
import os, re, sys, json, time, hmac, hashlib, struct, base64, signal, subprocess, urllib.request, urllib.error, http.client
PORT = int(os.environ.get("PORT", "3999")); L = f"http://127.0.0.1:{PORT}"; LIC = os.environ.get("LIC_DIR", "/tmp/rzstate"); SECRET = b"testsecret"
MOCK = os.environ.get("RZP_MOCK", "/home/claude/testmock/rzp-mock.js")
R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev)
srv = None
def start():
    global srv
    env = dict(os.environ, RAZORPAY_KEY_ID="rzp_test", RAZORPAY_KEY_SECRET="testsecret", LIC_DIR=LIC, PORT=str(PORT))
    srv = subprocess.Popen(["node", "-r", MOCK, "server.js"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(3)
def stop():
    srv.send_signal(signal.SIGTERM); srv.wait(10); time.sleep(0.5)
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
def get(url):
    try: r = urllib.request.urlopen(url); return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
start()
op = urllib.request.build_opener(NoRedir)
try: op.open(L + "/buy?plan=work-1&seats=3")
except urllib.error.HTTPError as e: loc = e.headers["Location"]
lid = re.search(r"/i/(plink_\w+)", loc).group(1); ref = re.search(r"ref=(\w+)", loc).group(1); pid = "pay_" + ref[-10:]
sig = hmac.new(SECRET, f"{lid}|{ref}|paid|{pid}".encode(), hashlib.sha256).hexdigest()
back = f"{L}/paid?razorpay_payment_id={pid}&razorpay_payment_link_id={lid}&razorpay_payment_link_reference_id={ref}&razorpay_payment_link_status=paid&razorpay_signature={sig}"
s, h = get(back); c1 = re.search(r'class="paycode">([^<]+)', h); rep(s == 200 and c1, "paid: Work code shown", s)
s, h = get(back); c2 = re.search(r'class="paycode">([^<]+)', h); rep(c2 and c2.group(1) == c1.group(1), "same link within 7 days shows the SAME code")
# 7 days later: the order is gone (simulate by removing it from the saved state), server restarted
stop(); f = os.path.join(LIC, "plans.json"); st = json.load(open(f)); st["orders"] = {}; json.dump(st, open(f, "w")); start()
s, h = get(back); c3 = re.search(r'class="paycode">([^<]+)', h)
rep(not c3 and s == 410, "after the order is deleted, the old link makes NO new code", f"status={s} newcode={bool(c3)}")
# two-step sign-in: wrong codes lock the panel even with the right key
open(os.path.join(LIC, "admin.key"), "w").write("k" * 40)
def admin(op, hdr, body=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT); h = {"Content-Type": "application/json"}; h.update(hdr)
    c.request("POST", "/api/admin/" + op, json.dumps(body or {}), h); r = c.getresponse(); d = r.read(); c.close()
    try: return r.status, json.loads(d)
    except Exception: return r.status, {}
def totp(sec, t=None):
    k = base64.b32decode(sec); m = struct.pack(">Q", int((t or time.time()) // 30)); h = hmac.new(k, m, hashlib.sha1).digest(); o = h[19] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000)
s, b = admin("login", {"x-admin-key": "k" * 40}); sess = b.get("session")
s, b = admin("totp_setup", {"x-admin-session": sess}); sec = b["secret"]
s, b = admin("totp_enable", {"x-admin-session": sess}, {"secret": sec, "code": totp(sec)}); rep(s == 200, "two-step sign-in turned on", s)
good = totp(sec, time.time() + 30)
codes = [admin("login", {"x-admin-key": "k" * 40, "x-admin-otp": "%06d" % ((int(good) + 1 + i) % 1000000)})[0] for i in range(9)]
rep(429 in codes, "wrong 6-digit codes lock the panel", codes)
s, _ = admin("login", {"x-admin-key": "k" * 40, "x-admin-otp": good}); rep(s == 429, "…even the right code waits out the lock", s)
s, _ = admin("history", {"x-admin-session": sess}); rep(s == 200, "the signed-in owner keeps working", s)
stop(); print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
