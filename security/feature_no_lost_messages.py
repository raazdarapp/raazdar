# 7.14: a message stays on the sender's phone until the other phone confirms it; a server crash
# (queue lost from RAM) doesn't lose it, and the receiver never shows it twice.
import asyncio, json, subprocess, time, urllib.request
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+(location.search?'&'+location.search.slice(1):'')+location.hash)}"
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def onboard(pg,n):
    await pg.goto(L+"/app"); await pg.wait_for_selector("#onboard:not(.hidden)")
    await pg.fill("#ob-name",n); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P); await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000)
    i=(await pg.inner_text(".idbox")).strip(); await pg.click("#modal-actions button:has-text('Close')"); return i
async def addc(pg,i):
    await pg.click("#fab"); await pg.click("[data-nc=contact]"); await pg.fill("#add-id",i); await pg.click("#modal-actions button:has-text('Start chat')"); await pg.wait_for_timeout(1200)
async def send(pg,cid,text):
    await pg.evaluate("id=>openChat(id)",cid); await pg.fill("#msg-input",text); await pg.click("#composer .send")
async def until(pg,expr,arg=None,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr,arg): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
def crash_restart():
    subprocess.run("pkill -9 -f 'node -r /home/claude/testmock'",shell=True); time.sleep(1)
    subprocess.Popen("cd /home/claude/gh-repo && RAZORPAY_KEY_ID=rzp_test RAZORPAY_KEY_SECRET=testsecret LIC_DIR=/tmp/rzstate TURN_SECRET=testsecret TURN_HOST=127.0.0.1 PORT=3999 setsid nohup node -r /home/claude/testmock/rzp-mock.js server.js >>/tmp/srv.log 2>&1 &",shell=True); time.sleep(3)
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    errs=[]
    async def mk():
        c=await b.new_context(viewport={"width":1200,"height":850}); await c.add_init_script(CONSENT); pg=await c.new_page(); pg.on("pageerror",lambda e: errs.append(str(e))); return c,pg
    ca,A=await mk(); cb,B=await mk()
    a=await onboard(A,"Asha"); bb=await onboard(B,"Bilal")
    await addc(A,bb); await send(A,bb,"hello"); await until(B,"id=>(S.msgs[id]||[]).length>0",a)
    await addc(B,a); await send(B,a,"hi back"); await until(A,"id=>(S.msgs[id]||[]).some(m=>m.text==='hi back')",bb)
    rep(await until(A,"id=>S.msgs[id].find(m=>m.text==='hello').status==='delivered' && !S.outbox.some(o=>o.k)",bb),"Normal case: receipt clears the kept copy")
    st=json.loads(urllib.request.urlopen(L+"/api/status").read()); rep(st.get("messaging") is True and "calls" in st and set(st)<= {"messaging","calls","push","upH"},"Status API: only coarse health",str(st))
    html=urllib.request.urlopen(L+"/status").read().decode(); rep("st-msg" in html and "aren't lost" in html,"Status page served")
    ep1=await A.evaluate("S.srvEp"); rep(isinstance(ep1,str) and len(ep1)>8,"App learned the server epoch",str(ep1))
    # Bilal goes offline; Asha sends; the server crashes and loses its RAM queue
    await B.goto("about:blank")
    await send(A,bb,"sent while you were away")
    rep(await until(A,"id=>{const m=S.msgs[id].find(m=>m.text==='sent while you were away');return m&&m.status==='sent'&&S.outbox.some(o=>o.k===m.mid&&o.h)}",bb),"Server took it; the phone still keeps a copy")
    crash_restart()
    rep(await until(A,"()=>ready&&dropReady",None,40000),"Sender reconnects after crash")
    rep(await until(A,"e=>S.srvEp&&S.srvEp!==e",ep1,20000),"New epoch noticed")
    rep(await until(A,"()=>S.outbox.some(o=>o.k&&o.nd)",None,15000),"Recipient not back yet: kept and waiting, not 'failed'")
    rep(await A.evaluate("id=>S.msgs[id].find(m=>m.text==='sent while you were away').status!=='failed'",bb),"Not shown as failed")
    # Bilal comes back (re-registers with the fresh server)
    await B.goto(L+"/app"); 
    try:
        await B.wait_for_selector("#unlock-pass, #lk-pass, input[type=password]",timeout=8000)
        if not await until(B,"()=>typeof S!=='undefined'&&S&&S.me",None,1500):
            pw=await B.query_selector("input[type=password]"); await pw.fill(P); await pw.press("Enter")
    except Exception: pass
    rep(await until(B,"()=>typeof S!=='undefined'&&S&&ready&&dropReady",None,60000),"Recipient back online")
    await A.evaluate("waitRetry(true)")
    rep(await until(B,"id=>(S.msgs[id]||[]).some(m=>m.text==='sent while you were away')",a,30000),"Message lost by the crashed server still arrives")
    rep(await until(A,"id=>S.msgs[id].find(m=>m.text==='sent while you were away').status==='delivered' && !S.outbox.some(o=>o.k)",bb,30000),"Delivered tick and kept copy cleared")
    # a forced repeat is shown once and confirmed again
    n0=await B.evaluate("id=>S.msgs[id].filter(m=>m.text==='hello').length",a)
    await send(A,bb,"once only")
    await until(B,"id=>(S.msgs[id]||[]).some(m=>m.text==='once only')",a)
    await A.evaluate("()=>{for(const o of S.outbox)if(o.k){o.q=Date.now();o.h=0}; flushOutbox()}")
    await B.wait_for_timeout(3000)
    rep(await B.evaluate("id=>S.msgs[id].filter(m=>m.text==='once only').length===1",a),"Repeat copy not shown twice")
    rep(await until(A,"()=>!S.outbox.some(o=>o.k)",None,20000),"Kept copies cleared")
    # limits
    rep(await A.evaluate("()=>{S.outbox.push({to:'X',mid:'zz',env:'e',k:'m',q:Date.now()-8*864e5,h:1});trimKept();return !S.outbox.some(o=>o.mid==='zz')}"),"Kept no longer than 7 days")
    rep(not errs,"No page errors",str(errs[:3]))
    print(f"{sum(R)}/{len(R)} passed"); await b.close()
asyncio.run(main())
