# Hide my IP on iPhone (Safari): You → Security offers Onion Browser; one tap links it as a second device at
# Raazdar's Tor address. Here the "Onion Browser" is a second browser opening the same link on the test server.
import asyncio, re
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+location.hash)}"
IPH="Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    c=await b.new_context(user_agent=IPH,viewport={"width":390,"height":844}); await c.add_init_script(CONSENT)
    A=await c.new_page(); errs=[]; A.on("pageerror",lambda e: errs.append(str(e)))
    await A.goto(L+"/app"); await A.wait_for_selector("#onboard:not(.hidden)"); await A.fill("#ob-name","Asha"); await A.fill("#ob-pass",P); await A.fill("#ob-pass2",P)
    await A.evaluate("(()=>{for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked&&x.offsetParent) x.click();} return 0})()")
    await A.click("#ob-create"); await A.wait_for_selector(".idbox",timeout=120000); await A.evaluate("closeModal()"); aid=await A.evaluate("S.me.id")
    await until(A,"ready&&dropReady",20000)
    await A.evaluate("renderSecurity(); 0"); html=await A.inner_html("body")
    rep('data-act="iostor"' in html,"iPhone (Safari): You → Security shows 'Hide my IP (Tor)'")
    await A.evaluate("ACTIONS.iostor()"); t=await A.inner_text("#modal")
    rep("Onion Browser" in t and "Link Onion Browser" in t,"It explains Onion Browser and offers one-tap linking")
    await A.click("#modal-actions button:has-text('Link Onion Browser')")
    ok=await until(A,"!!linkDevice.last",20000); ob=await A.evaluate("linkDevice.last||''")
    rep(ok and re.match(r"^onionbrowser://[a-z2-7]{56}\.onion/app#link=[A-Za-z0-9]+\.[A-Za-z0-9_-]+$",ob),"The link opens Raazdar's Tor address in Onion Browser",ob[:70])
    rep(await A.evaluate("Object.values(S.devNames||{}).includes('Onion Browser (iPhone)') && S.dl.devs.length===1"),"Onion Browser is added as a linked device")
    # the 'Onion Browser' opens the link (here on the test server's normal address)
    c2=await b.new_context(); await c2.add_init_script(CONSENT); O=await c2.new_page(); O.on("pageerror",lambda e: errs.append(str(e)))
    await O.goto(L+"/app"+ob[ob.index("#"):])
    await O.wait_for_selector("#rp",timeout=30000); await O.fill("#rp",P); await O.click("#modal-actions button:has-text('Restore')")
    ok=await until(O,f"!!S&&S.me.id==='{aid}'&&!!S.me.dev",90000); rep(ok,"Entering the passcode there opens the same ID as a linked device")
    rep(await until(O,"ready&&dropReady",30000),"…and it connects")
    rep(not errs,"No page errors","; ".join(errs)[:300])
    await b.close()
  print(f"\n{sum(R)}/{len(R)} passed")
asyncio.run(main())
