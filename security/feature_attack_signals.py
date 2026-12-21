# Raazdar records ATTACKS for Sentry (security/threats.log) and nothing about ordinary visitors; a signed-out
# owner-panel tab is not counted as a wrong key (it used to cause false "8 wrong admin keys" lock alerts).
import os, sys, json, time, http.client
PORT = int(os.environ.get("PORT", "3999")); LIC = os.environ.get("LIC_DIR", "/tmp/rzstate"); R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev)
def req(method, path, hdr=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20); h = {"X-Forwarded-For": "45.155.205.99"}; h.update(hdr or {})
    c.request(method, path, body, h); r = c.getresponse(); r.read(); c.close(); return r.status
TL = os.path.join(LIC, "security", "threats.log")
def tl():
    try: return open(TL).read()
    except FileNotFoundError: return ""
for p in ("/app", "/", "/site/site.css", "/api/server", "/plus", "/no-such-page"): req("GET", p)
rep(tl() == "", "ordinary visits (incl. a normal 404) record nothing", tl()[:120])
req("GET", "/.env"); req("GET", "/wp-login.php"); req("GET", "/app?id=1%20union%20select%20password"); req("GET", "/x/..%2f..%2fetc/passwd")
t = tl(); rep(t.count("45.155.205.99") >= 3 and "scanner probe /.env" in t and "injection probe" in t, "scanner and injection probes recorded with the sender", t.replace("\n", " | ")[:220])
open(os.path.join(LIC, "admin.key"), "w").write("k" * 40)
before = tl().count("owner panel")
for _ in range(12): s = req("POST", "/api/admin/stats", {"x-admin-session": "expired-session-token", "Content-Type": "application/json"}, "{}")
rep(s == 401 and tl().count("owner panel") == before, "a signed-out owner-panel tab (12 refreshes) is NOT a wrong key", s)
s = req("POST", "/api/admin/login", {"x-admin-key": "k" * 40, "Content-Type": "application/json"}, "{}")
rep(s == 200, "the owner can still sign in after those refreshes (no lock)", s)
for _ in range(3): req("POST", "/api/admin/stats", {"x-admin-key": "wrong" * 8, "Content-Type": "application/json"}, "{}")
rep(tl().count("owner panel wrong key") == 3, "real wrong keys ARE recorded for Sentry")
tr = open(os.path.join(LIC, "security", "trusted.log")).read() if os.path.exists(os.path.join(LIC, "security", "trusted.log")) else ""
rep("45.155.205.99 owner sign-in" in tr, "the owner's sign-in address is remembered so Sentry never blocks it")
time.sleep(int(os.environ.get("METRICS_WAIT", "62")))
m = json.load(open(os.path.join(LIC, "security", "metrics.json")))
rep(m.get("req", 0) >= 10 and "ip" not in json.dumps(m), "per-minute counters written, with no addresses", {k: m[k] for k in ("req", "e4", "threats", "adminFail")})
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
