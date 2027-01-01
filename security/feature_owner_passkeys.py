# Owner panel hardening (7.18): passkey sign-in (Face ID), the key alone stops working once a passkey exists, a fresh
# Face ID check before risky actions, wrong tries lock out only the guessing address, the one-tap "That wasn't me"
# link signs everyone out and replaces the key, and private mode hides the panel from the public address.
# Uses Chrome's virtual authenticator (a stand-in for Face ID) and a stand-in ntfy server to read the alerts.
import asyncio, http.client, http.server, json, os, subprocess, sys, tempfile, threading, time, urllib.parse
from playwright.async_api import async_playwright
R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev, flush=True)
PORT = int(os.environ.get("PORT", "4013")); APORT = PORT + 2; L = f"http://localhost:{PORT}"
T = tempfile.mkdtemp(); LIC = f"{T}/state"; os.makedirs(LIC)
ALERTS = []
class Ntfy(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        ALERTS.append({"title": self.headers.get("Title"), "body": body, "actions": self.headers.get("Actions") or ""}); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
threading.Thread(target=http.server.HTTPServer(("127.0.0.1", 4878), Ntfy).serve_forever, daemon=True).start()
KEY = "k" * 40
open(f"{LIC}/admin.key", "w").write(KEY); open(f"{LIC}/alerts.json", "w").write(json.dumps({"topic": "rz-test-topic-0123456789abc"}))
env = dict(os.environ, LIC_DIR=LIC, PORT=str(PORT), ADMIN_PORT=str(APORT), ONION_PORT="0", NTFY_BASE="http://127.0.0.1:4878", STEPUP_MS="4000", PUBLIC_HOST=f"localhost:{PORT}")
srv = subprocess.Popen(["node", "server.js"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(3)
def call(op, headers=None, body=None, port=PORT, host=None, path=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    h = {"Content-Type": "application/json", "Host": host or f"localhost:{port}", **(headers or {})}
    c.request("POST" if op else "GET", path or "/api/admin/" + op, json.dumps(body or {}) if op else None, h)
    r = c.getresponse(); raw = r.read(); c.close()
    try: return r.status, json.loads(raw or b"{}")
    except Exception: return r.status, {}
def alert(title): return [a for a in ALERTS if title in (a["title"] or "")]

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox", "--no-proxy-server"])
        ctx = await b.new_context(viewport={"width": 1300, "height": 900}); pg = await ctx.new_page(); errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
        cdp = await ctx.new_cdp_session(pg); await cdp.send("WebAuthn.enable")
        await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True}})
        await pg.goto(L + "/admin"); await pg.wait_for_timeout(800)
        rep(await pg.is_hidden("#pk-login") and await pg.is_visible("#key"), "No passkey yet: the key form is shown")
        await pg.fill("#key", KEY); await pg.click("#go"); await pg.wait_for_selector("#shell:not(.hidden)", timeout=10000)
        await pg.click("[data-v=settings]"); await pg.wait_for_timeout(600)
        await pg.fill("#pkname", "Test iPhone"); await pg.click("#pkadd"); await pg.wait_for_timeout(1500)
        lst = await pg.inner_text("#pklist")
        rep("Test iPhone" in lst, "A passkey is added with Face ID", lst[:60])
        rep(len(alert("Passkey added")) == 1, "The phone is told a passkey was added")
        s, j = call("stats", {"X-Admin-Key": KEY})
        rep(s == 401 and j.get("error") == "passkey", "Once a passkey exists the key alone opens nothing (not even for scripts)", (s, j.get("error")))
        s, j = call("login", {"X-Admin-Key": KEY})
        rep(s == 401 and "raazdar-admin reset-passkeys" in j.get("msg", ""), "Key sign-in explains how to recover if every device is lost")
        # sign out, sign back in with the passkey
        await pg.click("#out"); await pg.wait_for_selector("#pkgo", state="visible", timeout=8000)
        rep(await pg.is_hidden("#login-form"), "The sign-in page now offers the passkey first")
        n0 = len(alert("Owner panel sign-in")); await pg.click("#pkgo"); await pg.wait_for_selector("#shell:not(.hidden)", timeout=10000)
        rep(True, "Signed in with the passkey (Face ID)")
        si = alert("Owner panel sign-in")
        rep(len(si) == n0 + 1 and "That wasn't me" in si[-1]["actions"] and "/api/owner-panic?t=" in si[-1]["actions"], "The sign-in alert has a one-tap \"That wasn't me\" button", si[-1]["actions"][:70] if si else "")
        # a risky action after the Face ID window asks for Face ID again, then goes through
        await pg.wait_for_timeout(4500)
        task = asyncio.ensure_future(pg.evaluate("api('backup').then(() => 'done', (e) => 'err:' + e.message)"))
        await pg.wait_for_selector("#stepup:not(.hidden)", timeout=8000); rep(True, "A risky action (server backup) asks for Face ID first")
        await pg.click("#su-go"); res = await asyncio.wait_for(task, 15)
        rep(res == "done", "After Face ID the action goes through", res)
        s, _ = call("backup", {"X-Admin-Session": await pg.evaluate("SESSION")})
        rep(s == 200, "The Face ID check covers the next few minutes")
        # guessing: one address locked out, the owner is not
        for i in range(8): call("login", {"X-Admin-Key": "wrong" + str(i), "X-Forwarded-For": "203.0.113.9"})
        s, _ = call("login", {"X-Admin-Key": KEY, "X-Forwarded-For": "203.0.113.9"})
        rep(s == 429, "8 wrong keys lock out that address (even with the right key after)")
        rep(len(alert("Someone is guessing")) == 1, "The owner is told someone is guessing")
        s, _ = call("pk_login_begin", {"X-Forwarded-For": "198.51.100.20"})
        rep(s == 200, "Another address (the owner) can still sign in")
        tl = open(f"{LIC}/security/threats.log").read() if os.path.exists(f"{LIC}/security/threats.log") else ""
        rep("203.0.113.9" in tl, "The guessing address is handed to Sentry to block")
        # "That wasn't me"
        tok = urllib.parse.parse_qs(urllib.parse.urlparse(si[-1]["actions"].split(", ")[2]).query)["t"][0]
        sess = await pg.evaluate("SESSION")
        s, _ = call("x", path="/api/owner-panic?t=" + tok)
        s2, _ = call("stats", {"X-Admin-Session": sess})
        rep(s == 200 and s2 == 401, "\"That wasn't me\" signs everyone out")
        rep(open(f"{LIC}/admin.key").read().strip() != KEY, "...and replaces the admin key")
        rep(len(alert("Owner panel secured")) == 1, "...and confirms on the phone")
        s, _ = call("x", path="/api/owner-panic?t=" + tok); rep(s == 404, "The link works only once")
        await pg.reload(); await pg.wait_for_selector("#pkgo", state="visible", timeout=8000); await pg.click("#pkgo"); await pg.wait_for_selector("#shell:not(.hidden)", timeout=10000)
        rep(True, "The real owner signs straight back in with the passkey")
        rep(not errs, "No page errors", errs[:2])
        await b.close()
    # private mode
    open(f"{LIC}/admin.private", "w").write("1")
    s1, _ = call(None, path="/admin"); s2, _ = call("stats")
    rep(s1 == 404 and s2 == 404, "Private mode: the public address says Not found for the panel", (s1, s2))
    s3, _ = call(None, path="/admin", port=APORT)
    rep(s3 == 200, "Private mode: the private door (Tailscale) shows the panel")
    s4, _ = call(None, path="/", port=APORT); s5, _ = call(None, path="/api/status", port=APORT)
    rep(s5 == 404, "The private door serves the panel and nothing else", (s4, s5))
    newkey = open(f"{LIC}/admin.key").read().strip()
    s6, j6 = call("login", {"X-Admin-Key": newkey}, port=APORT, host=f"panel.tailnet-test.ts.net:{APORT}")
    rep(s6 == 200 and j6.get("session"), "On a new private address (no passkey there yet) the key works once, to add a passkey", s6)
    s7, _ = call("login", {"X-Admin-Key": newkey}, port=APORT, host=f"localhost:{APORT}")
    rep(s7 == 401, "...but not on an address that already has a passkey")
    os.remove(f"{LIC}/admin.private")
    s8, _ = call(None, path="/admin"); rep(s8 == 200, "Private mode off: the panel is back at the public address")

try: asyncio.run(main())
finally: srv.terminate()
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
