# Raazdar Work dashboard: the full-screen Work console on computers (People, Join links, Rules, History, Records).
# Run from the repo root with the test server on :3999 (LIC_DIR=/tmp/rzstate).
import asyncio, json, urllib.request, base64
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"; KEY=open("/tmp/rzstate/admin.key").read().strip()
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+location.hash)}"
CAPTURE="window.__saved=null; saveFileData=(m)=>{window.__saved={name:m.name,text:new TextDecoder().decode(unb64(m.data))}}; 0;"
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
def admin(op, body):
    rq=urllib.request.Request(L+"/api/admin/"+op,data=json.dumps(body).encode(),headers={"Content-Type":"application/json","X-Admin-Key":KEY,"Origin":L},method="POST")
    return json.loads(urllib.request.urlopen(rq).read())
b64u=lambda s: base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def onboard(pg,url,name):
    await pg.goto(url); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name",name); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
    await pg.evaluate("(()=>{const w=document.querySelector('#ob-consent-wrap'); if(w&&!w.classList.contains('hidden')){for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked) x.click();}} return 0})()")
    await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()"); return await pg.evaluate("S.me.id")
async def newpage(b,w=1280,h=860):
    cx=await b.new_context(viewport={"width":w,"height":h}); await cx.add_init_script(CONSENT); pg=await cx.new_page(); pg.errs=[]; pg.on("pageerror",lambda e:pg.errs.append(str(e))); return pg
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    r=admin("setup_make",{"name":"Mehta Legal","seats":5,"months":12,"hours":72})
    link=f"{L}/app#setup="+b64u(json.dumps({"v":1,"c":r["code"],"n":"Mehta Legal","r":{"timer":0,"noForward":True,"noSave":False,"external":True},"x":r["exp"]}))
    O=await newpage(b); await onboard(O,link,"Ms Mehta")
    await until(O,"document.getElementById('modal-title').textContent.includes('Mehta')",15000); await O.click("#modal button:has-text('Set up now')")
    await until(O,"S.org&&S.org.role==='admin'",15000); await O.evaluate("closeModal()")
    # two colleagues via an auto link, one via approve-each
    await O.evaluate("teamLinkNew()"); await O.wait_for_selector("#tl-n"); await O.click("#modal button:has-text('Create link')"); await O.wait_for_selector("#modal .idbox")
    tl=(await O.inner_text("#modal .idbox")).strip(); await O.evaluate("closeModal()")
    staff=[]
    for nm in ["Anil (Accounts)","Bhavna"]:
        pg=await newpage(b,412,900); await onboard(pg,tl,nm.split()[0]); await until(pg,"document.getElementById('modal-title').textContent.includes('Join')",15000)
        await pg.fill("#tj-n",nm)
        if nm.startswith("Anil"): await pg.check("#tj-w")
        await pg.click("#modal button:has-text('Join')"); staff.append(pg)
    await until(O,"Object.values(S.org.members).filter(m=>m.state==='active').length===2",30000)
    # ---- open the dashboard the normal way (You → Raazdar Work) on a computer
    await O.evaluate("S.settings.stayUnlocked=false; orgDialog()"); ok=await until(O,"!!document.querySelector('#workdash:not(.hidden)')",5000)
    rep(ok,"On a computer, Raazdar Work opens the full-screen dashboard")  # in this window when 'stay unlocked' is off; feature_stay_unlocked_windows covers the separate window
    t=await O.inner_text("#workdash"); rep("2/5" in t and "colleague seats used" in t and "No forwarding" in t,"Overview: seats, people with access, office rules")
    rep("Joined" in t and "Recent activity" in t,"Overview: recent activity from the access history")
    await O.screenshot(path="/tmp/wd-overview.png")
    await O.click("[data-wd=more]"); await O.wait_for_selector("#modal:not(.hidden)"); t=await O.inner_text("#modal")
    rep("Rename organisation" in t and "Renew or add seats" in t and "Usage report" in t,"Settings in the dashboard: rename, renew or add seats, usage report")
    await O.click("#modal button:has-text('Rename organisation')"); await O.wait_for_selector("#on"); await O.fill("#on","Demo Law Associates"); await O.click("#modal button:has-text('Save')")
    ok=await until(O,"S.org.name==='Demo Law Associates' && document.querySelector('.wd-brand').innerText.includes('Demo Law Associates')",8000); rep(ok,"Rename from the dashboard updates it at once")
    # people: search, filter, manage
    await O.click("[data-wd-tab=people]"); await O.fill("#wd-q","anil"); await O.wait_for_timeout(200)
    rows=await O.locator(".wd-people tbody tr").count(); t=await O.inner_text(".wd-people")
    rep(rows==1 and "Anil (Accounts)" in t and "Agreed" in t,"People: search finds 'Anil (Accounts)' and shows lost-phone consent")
    rep(await O.evaluate("document.activeElement&&document.activeElement.id==='wd-q'"),"Search box keeps focus while typing")
    await O.fill("#wd-q",""); await O.click("[data-wd-f=admins]"); rep(await O.locator(".wd-people tbody tr").count()==1,"Filter 'Admins' shows only the owner")
    await O.click("[data-wd-f=all]"); await O.screenshot(path="/tmp/wd-people.png")
    bid=await staff[1].evaluate("S.me.id")
    await O.click(f"[data-wd-person='{bid}']"); await O.wait_for_selector("#modal:not(.hidden)")
    rep(await O.evaluate("getComputedStyle(document.getElementById('modal')).zIndex>getComputedStyle(document.getElementById('workdash')).zIndex"),"Dialogs open on top of the dashboard")
    await O.click("#modal button:has-text('Remove from organisation')"); await O.click("#modal button:has-text('Yes')")
    ok=await until(O,f"!S.org.members['{bid}'] && !!document.querySelector('#workdash:not(.hidden)') && !document.querySelector('.wd-people').innerText.includes('Bhavna')",15000)
    rep(ok,"Manage → Remove: the person disappears and the dashboard stays open")
    # links: approve-each via dashboard
    await O.click("[data-wd-tab=links]"); await O.click(".wd-head [data-wd=newlink]"); await O.wait_for_selector("#tl-a"); await O.check("#tl-a"); await O.click("#modal button:has-text('Create link')")
    await O.wait_for_selector("#modal .idbox"); tl2=(await O.inner_text("#modal .idbox")).strip(); await O.evaluate("closeModal()")
    C=await newpage(b,412,900); await onboard(C,tl2,"Chirag"); await until(C,"document.getElementById('modal-title').textContent.includes('Join')",15000); await C.click("#modal button:has-text('Join')")
    ok=await until(O,"!!document.querySelector('[data-wd-ok]')",20000); rep(ok,"Join links: a request appears for approval, with a badge in the sidebar")
    rep(await O.locator(".wd-badge").count()==1,"…badge shown")
    await O.screenshot(path="/tmp/wd-links.png")
    await O.click("[data-wd-ok]"); ok=await until(C,"S.org&&S.org.role==='member'",20000); rep(ok,"Approve in the dashboard: they join")
    t=await O.inner_text("#wd-body"); rep("1 of" in t and "You approve each" in t,"Links table shows uses and approval mode")
    # rules: edit from dashboard
    await O.click("[data-wd-tab=rules]"); await O.click(".wd-head [data-wd=rules]"); await O.wait_for_selector("#r-sv"); await O.check("#r-sv"); await O.click("#modal button:has-text('Save rules')")
    ok=await until(O,"document.getElementById('wd-body').innerText.includes('Not allowed') && document.getElementById('wd-body').innerText.split('Not allowed').length>2",8000)
    rep(ok,"Rules: edited from the dashboard, shown at once")
    # history + CSV
    await O.click("[data-wd-tab=history]"); t=await O.inner_text("#wd-body")
    rep("Removed: access ended at once" in t and "Office rules changed" in t and "Team join link made" in t,"History: removals, rule changes and links in one timeline")
    await O.evaluate(CAPTURE); await O.click(".wd-head [data-wd=logcsv]"); sv=await O.evaluate("window.__saved")
    rep(sv and sv["name"].endswith("access history.csv") and "Removed" in sv["text"],"History downloads as CSV")
    # records
    await O.click("[data-wd-tab=records]"); await O.click(".wd-head [data-wd=record]"); await O.click("#modal button:has-text('Create record')")
    ok=await until(O,"window.__saved&&window.__saved.name.includes('confidentiality record')",8000); rep(ok,"Records: create a confidentiality record from the dashboard")
    # chat + close
    await O.click("[data-wd-tab=people]"); aid=await staff[0].evaluate("S.me.id"); await O.click(f"[data-wd-chat='{aid}']")
    ok=await until(O,f"!document.querySelector('#workdash:not(.hidden)') && current==='{aid}'",8000); rep(ok,"'Chat' opens the conversation")
    await O.evaluate("orgDialog()"); await until(O,"!!document.querySelector('#workdash:not(.hidden)')",4000)
    await O.keyboard.press("Escape"); rep(await O.evaluate("!document.querySelector('#workdash:not(.hidden)')"),"Escape closes the dashboard")
    # phone-size: modal console with an Open dashboard button
    await O.set_viewport_size({"width":412,"height":900}); await O.evaluate("orgDialog()"); await O.wait_for_timeout(300)
    rep(await O.locator("#o-dash").count()==1 and await O.evaluate("!document.querySelector('#workdash:not(.hidden)')"),"On a phone, the console stays a sheet with 'Open dashboard'")
    await O.click("#o-dash"); ok=await until(O,"!!document.querySelector('#workdash:not(.hidden)')",4000); rep(ok,"…which opens the dashboard with tabs across the top")
    await O.screenshot(path="/tmp/wd-phone.png")
    # members never see it
    rep(await staff[0].evaluate("(orgDialog(), !document.querySelector('#workdash'))"),"Colleagues (not admins) don't get the dashboard")
    errs=O.errs+C.errs+sum([x.errs for x in staff],[]); rep(not errs,"No errors",errs[:2])
    await b.close()
  print(f"\n{sum(R)}/{len(R)} passed"); raise SystemExit(0 if all(R) else 1)
asyncio.run(main())
