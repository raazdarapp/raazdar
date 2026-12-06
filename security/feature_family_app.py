# In-app Family console on a private server (run the server with PRIVATE_NAME="Kapoor Family"; the test restarts it)
import asyncio, json, urllib.request, subprocess, os, time
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"; STATE="/tmp/rzstate"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+location.hash)}"
ENV=dict(os.environ, PRIVATE_NAME="Kapoor Family", LIC_DIR=STATE, MAX_CONNS="300", TURN_SECRET="testsecret", TURN_HOST="127.0.0.1", PORT="3999")
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
def admin(op, body={}):
    r=urllib.request.Request(L+"/api/admin/"+op, data=json.dumps(body).encode(), headers={"Content-Type":"application/json","X-Admin-Key":open(STATE+"/admin.key").read().strip()}, method="POST")
    return json.loads(urllib.request.urlopen(r).read())
def restart():
    subprocess.run("pkill -f 'node -r /home/claude/testmock'", shell=True); time.sleep(1)
    subprocess.Popen("cd /home/claude/ghostchat && setsid nohup node -r /home/claude/testmock/rzp-mock.js server.js >/tmp/srv.log 2>&1 &", shell=True, env=ENV); time.sleep(2)
async def person(b, name, link):
    c=await b.new_context(viewport={"width":420,"height":860}); await c.add_init_script(CONSENT); pg=await c.new_page(); pg.errs=[]; pg.on("pageerror",lambda e: pg.errs.append(str(e)))
    await pg.goto(link); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.wait_for_timeout(500)
    await pg.fill("#ob-name",name); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P); await pg.click("#ob-create")
    await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()"); pg.id=await pg.evaluate("S.me.id"); return pg
async def main():
  restart()
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    inv=admin("invite_make",{"label":"m","count":2})["codes"]; st=admin("invite_make",{"label":"s","count":2,"role":"staff"})["codes"]
    A=await person(b,"Asha",L+"/app#join="+inv[0]); B=await person(b,"Bharat",L+"/app#join="+inv[1]); C=await person(b,"Raju",L+"/app#join="+st[0]); D=await person(b,"Gopal",L+"/app#join="+st[1])
    admin("private",{"admins":[A.id]})
    await A.evaluate("famLoad()"); await B.evaluate("famLoad()")
    rep(await until(A,"FAM&&FAM.admin===true"),"Family admin recognised in the app")
    rep(await until(B,"FAM&&FAM.admin===false&&FAM.name==='Kapoor Family'"),"Members see the family, without admin tools")
    # tap through the real screens, the way a person would
    await A.click("#btn-menu"); await A.wait_for_timeout(500)
    rep("Kapoor Family" in await A.inner_text("#you-body"),"You tab shows the family card")
    await A.click("#you-body [data-act=family]"); await A.wait_for_timeout(700); rep("Manage the family" in await A.inner_text("#modal-body"),"Tapping it opens the Family console"); await A.screenshot(path="/tmp/fam_grid.png"); await A.evaluate("closeModal()")
    await A.click("#you-body [data-act=legacy]"); await A.wait_for_timeout(400); rep("Legacy letters" in await A.inner_text("#modal-title"),"You → Legacy letters opens"); await A.evaluate("closeModal()")
    await A.click("#you-body [data-act=unlock]"); await A.wait_for_timeout(400); rep("Unlock & auto-lock" in await A.inner_text("#modal-title"),"You → Unlock & auto-lock opens"); await A.evaluate("closeModal()")
    await A.screenshot(path="/tmp/you_tab.png", full_page=True)
    await B.evaluate("familyDialog()"); rep(await B.locator("[data-fa]").count()==0,"No management buttons for members"); await B.evaluate("closeModal()")
    try: await B.evaluate("famCall('status')"); denied=False
    except Exception as e: denied="Only family admins" in str(e)
    rep(denied,"Server refuses admin actions from a member")
    # replay: the same signed request twice
    rp=await A.evaluate("""(async()=>{const ts=Date.now(),op='status',body={};const sig=b64(new Uint8Array(await subtle.sign(SIG,K.sign,enc.encode(`rzfam1|${S.me.id}|${ts}|${op}|${JSON.stringify(body)}`))));
      const req=()=>fetch('/api/family',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:S.me.id,ts,op,body,sig})}).then(r=>r.status);return [await req(),await req()]})()""")
    rep(rp==[200,401],"A captured request can't be replayed",rp)
    forged=await B.evaluate("""(async()=>{const ts=Date.now(),op='status',body={};const sig=b64(new Uint8Array(await subtle.sign(SIG,K.sign,enc.encode(`rzfam1|${S.me.id}|${ts}|${op}|${JSON.stringify(body)}`))));
      return fetch('/api/family',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:'%s',ts,op,body,sig})}).then(r=>r.status)})()""" % A.id)
    rep(forged==401,"Can't pretend to be the admin with your own key")
    # invite in person
    await A.evaluate("familyDialog()"); await A.click("[data-fa=invite]"); await A.fill("#fi-label","Cousin Neha"); await A.locator("#modal-actions button",has_text="Make invite").click(); await A.wait_for_timeout(800)
    rep(await A.locator("#modal-body .qr svg").count()==1 and "RZI-" in await A.inner_text("#modal-body"),"Invite in person: QR code on screen"); await A.screenshot(path="/tmp/fam_invite.png"); await A.evaluate("closeModal()")
    # directory
    for x in (B,C,D): await A.evaluate(f"addContact('{x.id}')")
    await A.evaluate("familyDialog()"); await A.click("[data-fa=dir]"); await A.wait_for_timeout(300)
    n=await A.locator(".famedit").count(); rep(n==4,"Directory editor lists me and my contacts",n)
    await A.evaluate("document.querySelectorAll('.famedit input[type=checkbox]').forEach(c=>c.checked=true)")
    names={A.id:"Asha Kapoor",B.id:"Bharat Kapoor",C.id:"Raju (driver)",D.id:"Gopal (cook)"}
    for i in range(n):
        pid=await A.evaluate(f"(()=>{{const p=[...new Map([[S.me.id,1],...((FAM.dirOk?FAM.dir.entries:[]).map(e=>[e.id,1])),...Object.values(S.contacts).filter(c=>!c.request).map(c=>[c.id,1])]).keys()];return p[{i}]}})()")
        await A.fill(f'[data-fdn="{i}"]',names[pid])
    rep(await A.evaluate(f"document.querySelector('[data-fdr]') && [...document.querySelectorAll('[data-fdr]')].filter(s=>s.value==='staff').length")==2,"Staff picked up automatically in the editor")
    await A.locator("#modal-actions button",has_text="Sign and publish").click(); await A.wait_for_timeout(1500)
    await B.evaluate("famLoad()"); rep(await until(B,"FAM&&FAM.dirOk===true"),"Members verify the admin's signature on the directory")
    rep(await B.evaluate(f"memberName('{C.id}')")=="Raju (driver)","Directory names shown for people you haven't named")
    await B.evaluate("familyDialog()"); await B.wait_for_timeout(700); t=await B.inner_text("#modal-body"); rep("Raju (driver)" in t and "Staff" in t and "Signed by" in t,"Directory grouped by role, with who signed it"); await B.screenshot(path="/tmp/fam_dir.png"); await B.evaluate("closeModal()")
    tam=await B.evaluate("""(async()=>{const d=FAM.dir;const e=JSON.parse(JSON.stringify(d.entries));e[0].name='Fake Cousin';const k=await fetchVerifiedKeys(d.by);
      return await subtle.verify(SIG,await importPub(unb64(k.sign),ECDSA,['verify']),unb64(d.sig),enc.encode(`rzdir1|${d.by}|${+d.ts}|${JSON.stringify(e)}`))})()""")
    rep(tam is False,"A tampered directory fails the signature check")
    # notice & payment rule
    await A.evaluate("famCall('notice',{text:'Drivers have new numbers from Monday'})"); await A.evaluate("famCall('rule',{over:100000,need:2})")
    await B.evaluate("famLoad()"); await until(B,"FAM&&FAM.rule&&FAM.rule.need===2")
    await B.evaluate(f"addContact('{A.id}')"); await B.evaluate(f"openChat('{A.id}')"); await B.evaluate("payDialog()")
    rep("Family rule" in await B.inner_text("#modal-body"),"Payment dialog shows the family rule")
    await B.fill("#py-amt","250000"); await B.fill("#py-payee","Somebody"); await B.locator("#modal-actions button",has_text="Send for approval").click()
    rep("family rule needs 2" in await B.inner_text("#py-err"),"A request below the family rule is refused"); await B.evaluate("closeModal()")
    rep(await B.evaluate("FAM.notice")=="Drivers have new numbers from Monday","Family notice reaches members")
    # health
    await A.evaluate("famHealth()"); rep("Members" in await A.inner_text("#modal-body"),"Server health from the phone"); await A.evaluate("closeModal()")
    # lost phone
    await A.evaluate(f"famCall('remove',{{target:'{C.id}'}})")
    s=admin("lookup",{"id":C.id}); rep(s["removed"] and not s["registered"],"Lost phone: ID removed from the app")
    try: await A.evaluate(f"famCall('remove',{{target:'{A.id}'}})"); selfrm=False
    except Exception: selfrm=True
    rep(selfrm,"An admin can't remove themselves from the app")
    # reboot: users are kept only in memory; members and staff must get back in by themselves
    restart()
    for pg in (B,D):  # since 7.11 a refresh stays unlocked until auto-lock; lock first so the passcode path is tested
        await pg.evaluate("(()=>{lockNow(); return 0})()"); await pg.wait_for_timeout(1500)
        await pg.wait_for_selector("#lock:not(.hidden)"); await pg.fill("#unlock-pass",P); await pg.click("#unlock-btn"); await until(pg,"!document.getElementById('main').classList.contains('hidden')")
    rep(await until(B,"(async()=>{try{await famCall('whoami');return true}catch{return false}})()",30000),"After a reboot, members get back in by themselves (no new invite)")
    await until(D,"S.staffMode===true",20000)
    ks=json.loads(urllib.request.urlopen(L+"/api/keys/"+D.id).read()); rep(ks.get("staff") is True,"Staff label survives the reboot")
    try:
        r=urllib.request.urlopen(urllib.request.Request(L+"/api/keys/"+C.id)); gone=False
    except urllib.error.HTTPError: gone=True
    rep(gone,"The removed ID stays out after the reboot")
    for pg in (A,B,D): rep(not [e for e in pg.errs if "Failed to fetch" not in e],"No page errors",pg.errs[:2])
    await b.close()
  print(sum(1 for x in R if x),"/",len(R))
asyncio.run(main())
