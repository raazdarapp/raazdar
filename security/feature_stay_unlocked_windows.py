# Browsers: a refresh doesn't ask for the passcode until auto-lock; the Work dashboard opens in its own window;
# only one window is live at a time, the other is view-only, refreshes itself, and becomes live when clicked.
import asyncio, json, re, hmac, hashlib, urllib.request
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"; SECRET=b"testsecret"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+location.hash)}"
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
def pay(plan, seats=1):
    op=urllib.request.build_opener(NoRedir)
    try: op.open(L+f"/buy?plan={plan}&seats={seats}")
    except urllib.error.HTTPError as e: loc=e.headers["Location"]
    lid=re.search(r"/i/(plink_\w+)",loc).group(1); ref=re.search(r"ref=(\w+)",loc).group(1)
    pid="pay_"+ref[-10:]; sig=hmac.new(SECRET,f"{lid}|{ref}|paid|{pid}".encode(),hashlib.sha256).hexdigest()
    html=urllib.request.urlopen(f"{L}/paid?razorpay_payment_id={pid}&razorpay_payment_link_id={lid}&razorpay_payment_link_reference_id={ref}&razorpay_payment_link_status=paid&razorpay_signature={sig}").read().decode()
    return re.search(r'class="paycode">([^<]+)',html).group(1)
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def onboard(pg,name):
    await pg.goto(L+"/app"); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name",name); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
    await pg.evaluate("(()=>{for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked&&x.offsetParent) x.click();} return 0})()")
    await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()"); return await pg.evaluate("S.me.id")
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    cx=await b.new_context(viewport={"width":1400,"height":900}); await cx.add_init_script(CONSENT)
    A=await cx.new_page(); errs=[]; A.on("pageerror",lambda e: errs.append(str(e)))
    aid=await onboard(A,"Owner")
    # friend to message
    cx2=await b.new_context(); await cx2.add_init_script(CONSENT); F=await cx2.new_page(); fid=await onboard(F,"Friend")
    for _ in range(5):
        try: await A.evaluate(f"addContact('{fid}')"); break
        except Exception: await A.wait_for_timeout(1500)
    await A.evaluate(f"sendTextTo('{fid}','hello')"); await until(F,f"!!S.contacts['{aid}']",30000)
    await F.evaluate(f"S.contacts['{aid}'].request=false; persist(); 0")
    # 1) refresh keeps it unlocked
    await A.wait_for_timeout(600); await A.reload()
    ok=await until(A,"!!S&&!document.getElementById('main').classList.contains('hidden')",15000)
    rep(ok and await A.evaluate("document.getElementById('lock').classList.contains('hidden')"),"Refresh: still unlocked, no passcode asked")
    rep(await A.evaluate(f"msgs('{fid}').some(m=>m.text==='hello')"),"…with the chats there")
    # 2) a brand-new tab (not opened from Raazdar) still asks for the passcode
    T=await cx.new_page(); await T.goto(L+"/app"); await T.wait_for_timeout(2500)
    rep(await T.evaluate("!S && !document.getElementById('lock').classList.contains('hidden')"),"A new tab typed by hand still asks for the passcode"); await T.close()
    # 3) expiry: when the auto-lock time has passed, refresh asks again
    await A.evaluate("(async()=>{const r=await IDB_RAW.get('resume'); r.until=Date.now()-1; await IDB_RAW.set('resume',r); return 0})()")
    await A.reload(); await A.wait_for_timeout(2500)
    rep(await A.evaluate("!S && !document.getElementById('lock').classList.contains('hidden')"),"After the auto-lock time, a refresh asks for the passcode")
    await A.fill("#unlock-pass",P); await A.click("#unlock-btn"); await until(A,"!!S",30000)
    # 4) Lock button: refresh asks again
    await A.evaluate("lockNow()"); await A.wait_for_timeout(2500); await A.reload(); await A.wait_for_timeout(2000)
    rep(await A.evaluate("!S"),"After Lock, a refresh asks for the passcode")
    await A.fill("#unlock-pass",P); await A.click("#unlock-btn"); await until(A,"!!S",30000)
    # 5) setting off
    await A.evaluate("S.settings.stayUnlocked=false; clearResume(); persist(); 0"); await A.wait_for_timeout(800); await A.reload(); await A.wait_for_timeout(2000)
    rep(await A.evaluate("!S"),"With 'stay unlocked' switched off, a refresh asks for the passcode")
    await A.fill("#unlock-pass",P); await A.click("#unlock-btn"); await until(A,"!!S",30000)
    await A.evaluate("S.settings.stayUnlocked=true; persist(); saveResume(true); 0")
    # 6) Work: dashboard opens in its own window
    await A.set_viewport_size({"width":800,"height":900}) # set up Work in a narrow window (no automatic second window)
    code=pay("work-12",3); await A.evaluate(f"redeem({json.dumps(code)})"); await A.wait_for_selector("#on"); await A.fill("#on","Mehta Legal"); await A.click("#modal button:has-text('Save')")
    await until(A,"S.org&&S.org.role==='admin'",20000); await A.evaluate("closeModal(); if(S.org&&!S.org.name){S.org.name='Mehta Legal'; persist();} 0")
    await A.evaluate("workDashClose(); closeModal(); 0"); await A.set_viewport_size({"width":1400,"height":900}); await A.wait_for_timeout(800)
    await A.evaluate("(()=>{const b=document.createElement('button'); b.id='t-dash'; b.textContent='dash'; b.style='position:fixed;left:5px;bottom:5px;z-index:99'; b.onclick=()=>openDash(); document.body.appendChild(b); return 0})()")
    await A.click("#t-dash"); D=None
    for _ in range(40):
        for pg in cx.pages:
            if pg not in (A,) and "rzdash" == await pg.evaluate("window.name"): D=pg
        if D: break
        await A.wait_for_timeout(250)
    D.on("pageerror",lambda e: errs.append("D:"+str(e)))
    ok=await until(D,"!!S&&WD.open&&WIN.live",15000)
    rep(ok,"Work dashboard opens in its own window, unlocked, without the passcode")
    rep(await D.evaluate("document.title.includes('dashboard')"),"…titled as the dashboard",await D.title())
    ok=await until(A,"WIN.passive&&!!document.getElementById('viewbar')",15000)
    rep(ok,"The chat window becomes view-only (only one window is live)")
    # 7) a message arriving while the dashboard window is live shows up in the view-only chat window too
    await F.evaluate(f"sendTextTo('{aid}','while you were in the dashboard')")
    ok=await until(A,f"msgs('{fid}').some(m=>m.text==='while you were in the dashboard')",30000)
    rep(ok,"A new message received by the live window appears in the view-only chat window")
    # 8) dashboard action in its window shows in the chat window state
    await D.evaluate("S.org.name='Mehta Legal LLP'; persist(); 0")
    ok=await until(A,"S.org&&S.org.name==='Mehta Legal LLP'",10000); rep(ok,"Changes made in the dashboard window reach the chat window")
    # 9) clicking the chat window makes it live; the dashboard window becomes view-only and keeps showing the dashboard
    await A.mouse.click(700,450)
    ok=await until(A,"WIN.live&&!!S&&!document.getElementById('viewbar')",15000); rep(ok,"Clicking the chat window makes it live")
    ok=await until(D,"WIN.passive&&WD.open",15000); rep(ok,"…and the dashboard window turns view-only, still showing the dashboard")
    await A.evaluate(f"openChat('{fid}'); sendTextTo('{fid}','from the chat window')")
    ok=await until(F,f"msgs('{aid}').some(m=>m.text==='from the chat window')",30000); rep(ok,"Sending works from the live chat window")
    # nothing lost: the live window's state has everything
    rep(await A.evaluate(f"msgs('{fid}').filter(m=>/hello|dashboard|chat window/.test(m.text||'')).length")>=3 and await A.evaluate("S.org.name==='Mehta Legal LLP'"),"Nothing is lost when switching windows")
    # 10) lock in one window locks all
    await A.evaluate("lockNow()"); ok=await until(D,"!S&&!document.getElementById('lock').classList.contains('hidden')",15000)
    rep(ok,"Locking one window locks the other too")
    rep(not errs,"No page errors","; ".join(errs)[:300])
    await b.close()
  print(f"\n{sum(R)}/{len(R)} passed")
asyncio.run(main())
