# 7.14.1: errors are shown and can be reported (opt-in details); Work founding price at checkout; verify-web.
import asyncio, json, os, subprocess, urllib.request
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+(location.search?'&'+location.search.slice(1):'')+location.hash)}"
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    c=await b.new_context(viewport={"width":420,"height":850}); await c.add_init_script(CONSENT); pg=await c.new_page()
    await pg.goto(L+"/app"); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name","Asha"); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
    await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()")
    await pg.evaluate("window.dispatchEvent(new ErrorEvent('error',{message:'TypeError: x is undefined key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',filename:location.origin+'/app.js',lineno:4242}))")
    await pg.wait_for_timeout(300)
    rep(await pg.evaluate("!document.querySelector('#toast').classList.contains('hidden') && /didn't work/.test(document.querySelector('#toast').textContent)"),"A bug shows 'That didn't work'")
    rep(await pg.evaluate("ERRS.length===1 && !/AAAAAAAAAAAA/.test(ERRS[0].m) && ERRS[0].w==='app.js:4242'"),"Error kept in memory, long secrets masked")
    await pg.evaluate("window.dispatchEvent(new ErrorEvent('error',{message:'ext',filename:'chrome-extension://x/y.js',lineno:1}))")
    rep(await pg.evaluate("ERRS.length===1"),"Errors from browser extensions ignored")
    rep(await pg.evaluate("!localStorage.getItem('errs') && !Object.keys(localStorage).some(k=>/err/i.test(k))"),"Errors never saved to storage")
    await pg.evaluate("helpDialog()"); await pg.click("#h-problem")
    pre=await pg.evaluate("document.querySelector('#pb-pre').textContent")
    rep((await pg.evaluate("APP_VER")).split(" ")[-1] in pre and "app.js:4242" in pre and await pg.evaluate("S.me.id") not in pre,"Details preview: version + error, no ID",pre.replace("\n"," | ")[:120])
    await pg.fill("#pb-what","The send button did nothing when I tapped it twice")
    await pg.click("#modal-actions button:has-text('Send')")
    ok=False
    for _ in range(40):
        if await pg.evaluate("/Thank you/.test(document.querySelector('#modal').textContent)"): ok=True; break
        await pg.wait_for_timeout(250)
    rep(ok,"Problem report sent, ticket shown")
    # founding price at checkout (server mock records the amount)
    cr=subprocess.run(["curl","-s","--noproxy","*","-o","/dev/null","-w","%{http_code}",L+"/buy?plan=work-1&seats=3"],capture_output=True,text=True).stdout
    rep(cr in ("200","302"),"Work checkout starts",cr)
    html=urllib.request.urlopen(L+"/plus").read().decode()
    rep("₹199" in html and "fnd" in html and "Founding price" in html,"Pricing page shows founding price")
    fb=urllib.request.urlopen(L+"/for-business").read().decode()
    rep("free 30-day trial" in fb.lower() and "₹9,999 one-time setup for up to 15" not in fb,"For-business: trial, no old setup fee")
    bp=await b.new_page(); seen=[]; bp.on("request",lambda r: seen.append(r.url))
    await bp.goto(L+"/plus"); await bp.fill("form.buy-form [name=seats]","3"); await bp.click("form.buy-form button", no_wait_after=True); await bp.wait_for_timeout(2000)
    rep(any("/buy?plan=work-12&seats=3" in u for u in seen),"Work 'Buy' button on /plus goes to payment",str([u for u in seen if "buy" in u][:1]))
    v=subprocess.run(["bash","tools/verify-web.sh",L],capture_output=True,text=True,env={**os.environ,"NO_PROXY":"localhost,127.0.0.1","no_proxy":"localhost,127.0.0.1"})
    rep(v.returncode==0 and "All" in v.stdout,"verify-web.sh: served files match the code",v.stdout.strip().splitlines()[-1] if v.stdout else v.stderr[:100])
    print(f"{sum(R)}/{len(R)} passed"); await b.close()
asyncio.run(main())
