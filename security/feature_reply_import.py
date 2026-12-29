# Owner panel "Send replies from a file": every email is shown first, nothing goes out before Send all, each reply goes
# to its own ticket's sender in their thread, covered tickets are marked resolved, unfinished/unknown ones are skipped,
# and a reply longer than 4 KB gets through (the admin API used to cut request bodies at 4 KB).
import asyncio, email, email.policy, email.utils, http.client, json, os, subprocess, sys, tempfile, time
from playwright.async_api import async_playwright
R = []
def rep(ok, t, ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"), t, ev, flush=True)
PORT = int(os.environ.get("PORT", "4012")); L = f"http://127.0.0.1:{PORT}"
T = tempfile.mkdtemp(); LIC = f"{T}/state"; BOX = f"{T}/box"
for d in (LIC, f"{BOX}/inbox"): os.makedirs(d)
def eml(name, frm, subj, body):
    open(f"{BOX}/inbox/{name}.eml", "w").write(f"From: {frm}\nTo: privacy@raazdar.app\nSubject: {subj}\nDate: {email.utils.formatdate(localtime=True)}\nMessage-ID: <{name}@example.com>\nContent-Type: text/plain; charset=utf-8\n\n{body}\n")
eml("a1", "alice@example.com", "Security bug one", "details one")
eml("a2", "alice@example.com", "Security bug two", "details two")
eml("b1", "bob@example.com", "Security bug three", "details three")
env = dict(os.environ, LIC_DIR=LIC, PORT=str(PORT), ONION_PORT="0")
srv = subprocess.Popen(["node", "server.js"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(3)
menv = dict(os.environ, RZ_STATE=LIC, RZ_MAILDESK_DIR=f"{T}/md", RZ_MAIL_CONF=f"{T}/mail.conf", RZ_AI_KEY_FILE=f"{T}/none", RZ_MAIL_TEST=BOX)
def desk(): return subprocess.run([sys.executable, "deploy/maildesk.py", "run"], env=menv, capture_output=True, text=True, timeout=120)
def admin(op, body=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20); c.request("POST", "/api/admin/" + op, json.dumps(body or {}), {"x-admin-key": "k" * 40, "Content-Type": "application/json"})
    r = c.getresponse(); d = json.loads(r.read() or b"{}"); c.close(); return d
def sent():
    d = f"{BOX}/outbox"
    return [email.message_from_bytes(open(f"{d}/{f}", "rb").read(), policy=email.policy.default) for f in sorted(os.listdir(d))] if os.path.isdir(d) else []
async def main():
    open(f"{LIC}/admin.key", "w").write("k" * 40)
    r = desk(); reps = admin("reports")["reports"]
    t = {x["mail"]["subject"].split("[")[0].strip(): x["ticket"] for x in reps if x.get("mail")}
    rep(len(t) == 3, "3 emails became tickets", r.stderr[-200:])
    acks = len(sent())
    long = "Hello Alice,\n\nThank you for your reports.\n\n" + "- a long line about the fix.\n" * 300 + "\nRaazdar team"
    f = f"{T}/replies.json"
    json.dump({"v": 1, "kind": "raazdar-replies", "replies": [
        {"ticket": t["Security bug one"], "text": long, "also": [t["Security bug two"]]},
        {"ticket": t["Security bug three"], "text": "Hello Bob,\n\nNot finished [OWNER: amount]\n\nRaazdar team"},
        {"ticket": "RZ-000000", "text": "Hello,\n\nnobody\n\nRaazdar team"}]}, open(f, "w"))
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox", "--no-proxy-server"])
        pg = await (await b.new_context(viewport={"width": 1300, "height": 900})).new_page(); errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
        await pg.goto(L + "/admin"); await pg.fill("#key", "k" * 40); await pg.click("#go"); await pg.wait_for_selector("#shell:not(.hidden)", timeout=10000)
        await pg.click("[data-v=reports]"); await pg.wait_for_timeout(800)
        await pg.set_input_files("#rimportf", f); await pg.wait_for_selector("#imp-go", timeout=10000)
        box = await pg.inner_text("#rimportbox")
        rep("1 email ready to send" in box and "alice@example.com" in box, "Preview lists the email and who it goes to", box[:80])
        rep("not finished" in box and "no such ticket" in box, "Unfinished and unknown replies are skipped, with the reason")
        rep(len(sent()) == acks, "Nothing is sent before Send all")
        await pg.click("#imp-go"); await pg.click("#cf-yes"); 
        for _ in range(80):
            if (await pg.inner_text("#imp-st")).startswith("Sent"): break
            await pg.wait_for_timeout(250)
        rep("Sent 1 of 1" in await pg.inner_text("#imp-st"), "Owner panel reports it sent", await pg.inner_text("#imp-st"))
        rep(not errs, "No page errors", errs[:2])
        await b.close()
    desk(); s = sent()[acks:]
    rep(len(s) == 1 and s[0]["To"] == "alice@example.com" and f"[{t['Security bug one']}]" in s[0]["Subject"], "The email went to Alice in her ticket's thread", [m["To"] for m in s])
    rep(len(s) == 1 and s[0].get_content().count("a long line about the fix.") == 300, "A reply over 4 KB arrives whole")
    st = {x["ticket"]: x["status"] for x in admin("reports")["reports"]}
    rep(st[t["Security bug one"]] == "resolved" and st[t["Security bug two"]] == "resolved" and st[t["Security bug three"]] != "resolved", "Sent and covered tickets resolved; the skipped one stays open", st)
try: asyncio.run(main())
finally: srv.terminate()
print(f"{sum(R)}/{len(R)} passed"); sys.exit(0 if all(R) else 1)
