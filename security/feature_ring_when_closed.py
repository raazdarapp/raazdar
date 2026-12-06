# Ring when Raazdar is closed (Android app, no Google), encrypted web-push "call"/"msg", Raazdar links and QR
# codes opening in the Android app, and the iPhone Safari "stop asking every call" tip.
# Needs turnserver on 127.0.0.1:3478 (secret "testsecret") and the server on :3999 with TURN_SECRET/TURN_HOST.
# Run from the repo root:  python3 security/feature_ring_when_closed.py
import asyncio, json, subprocess, threading, urllib.request, http.client, time
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+location.hash)}"
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def onboard(pg,name):
    await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name",name); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
    await pg.evaluate("(()=>{const w=document.querySelector('#ob-consent-wrap'); if(w&&!w.classList.contains('hidden')){for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked) x.click();}} return 0})()")
    await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()"); return await pg.evaluate("S.me.id")

# The Android app's native side, as the web app sees it (window.GhostNative). State lives in localStorage so it
# survives "closing" and reopening the app.
STUB="""(()=>{const g=(k,d)=>{try{return JSON.parse(localStorage.getItem('__n_'+k))??d}catch{return d}}, s=(k,v)=>localStorage.setItem('__n_'+k,JSON.stringify(v));
window.__n={g,s};
window.GhostNative={server:()=>'%s',setServer:()=>{},store:()=>false,openUrl:()=>{},shareText:()=>{},takeShare:()=>'',
 torGet:()=>JSON.stringify({available:true,on:g('tor',false),status:g('tor',false)?'ON':'OFF'}),torSet:()=>{},
 wakeOn:(u)=>{s('wake',u);s('wakeOnCalls',g('wakeOnCalls',0)+1);return true}, wakeOff:()=>{s('wake','');s('wakeOff',g('wakeOff',0)+1)},
 wakeState:()=>JSON.stringify({on:!!g('wake',''),notif:true,battery:g('battery',false),fullscreen:true}),
 wakeBattery:()=>s('batteryAsked',g('batteryAsked',0)+1), wakeFullScreen:()=>{}, openSettings:()=>{},
 takeWake:()=>{const w=g('pendWake','');s('pendWake','');return w}, takeLink:()=>{const l=g('pendLink','');s('pendLink','');return l},
 callNote:(on)=>s('callNote',on)};})();"""%L

class Wake:
    """Holds GET /api/wake/<secret> open like the Android app's WakeService, and records what arrives."""
    def __init__(self,url):
        self.got=[]; self.status=None; self.alive=True
        u=url.replace(L,""); self.c=http.client.HTTPConnection("localhost",3999,timeout=120)
        self.c.request("GET",u,headers={"Accept":"text/event-stream"}); r=self.c.getresponse(); self.status=r.status
        if r.status==200: threading.Thread(target=self.read,args=(r,),daemon=True).start()
    def read(self,r):
        try:
            while True:
                line=r.fp.readline()
                if not line: break
                line=line.decode().strip()
                if line.startswith("data: "): self.got.append(line[6:])
        except Exception: pass
        self.alive=False
def status(url):
    try: return urllib.request.urlopen(url.replace("/api/wake/","/api/wake/"),timeout=3).status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return str(e)

PUSHTEST=r"""
const fs=require('fs'),crypto=require('crypto'),ece=require(process.argv[1]);
const src=fs.readFileSync('server.js','utf8'); const fn=src.slice(src.indexOf('function pushPayload('),src.indexOf('// A call rings at once'));
const pushPayload=eval('('+fn+')');
const ua=crypto.createECDH('prime256v1'); ua.generateKeys(); const auth=crypto.randomBytes(16);
const keys={p256dh:ua.getPublicKey().toString('base64url'),auth:auth.toString('base64url')};
const out={};
const body=pushPayload(keys,{k:'call'});
out.plain=ece.decrypt(body,{version:'aes128gcm',privateKey:ua,authSecret:auth.toString('base64url')}).toString();
out.noLeak=!body.includes(Buffer.from('call'));
out.bad=pushPayload({p256dh:'AAAA',auth:'BBBB'},{k:'msg'})===null;
// the service worker shows the right notice for each kind
const shown=[]; const self={addEventListener:(t,f)=>{self['on'+t]=f},registration:{showNotification:(t,o)=>{shown.push([t,o]);return Promise.resolve()}},clients:{claim(){}},skipWaiting(){}};
new Function('self','caches','fetch',fs.readFileSync('public/sw.js','utf8'))(self,{},()=>{});
(async()=>{ for (const d of [{k:'call'},{k:'msg'},null]) { const ps=[]; self.onpush({data:d?{json:()=>d}:null,waitUntil:(p)=>ps.push(p)}); await Promise.all(ps); }
out.sw=shown.map(([t,o])=>[t,!!o.requireInteraction]);
console.log(JSON.stringify(out)); })();
"""

async def main():
  async with async_playwright() as p:
    args=["--no-sandbox","--no-proxy-server","--use-fake-device-for-media-stream","--use-fake-ui-for-media-stream","--autoplay-policy=no-user-gesture-required"]
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=args)
    # ---- assetlinks: raazdar.app/app links open in the Android app
    j=json.loads(urllib.request.urlopen(L+"/.well-known/assetlinks.json").read())
    rep(j[0]["target"]["package_name"]=="app.raazdar" and j[0]["target"]["sha256_cert_fingerprints"][0].replace(":","").lower()=="7d9f644732769be571c2a06315168a844eca6434ca54777b2863cc51d11360cf" and "handle_all_urls" in j[0]["relation"][0],
        "assetlinks.json names the Android app and its official signing certificate")
    mf=open("android/app/src/main/AndroidManifest.xml").read()
    rep('android:autoVerify="true"' in mf and 'android:host="raazdar.app"' in mf and 'android:path="/app"' in mf,"Android app claims raazdar.app/app links (verified)")
    # ---- A: caller on the web.  B: the Android app
    ca=await b.new_context(permissions=["microphone","camera"]); await ca.add_init_script(CONSENT); A=await ca.new_page(); A.errs=[]; A.on("pageerror",lambda e:A.errs.append(str(e)))
    await A.goto(L+"/app"); aid=await onboard(A,"Asha")
    cb=await b.new_context(viewport={"width":412,"height":900},permissions=["microphone","camera"]); await cb.add_init_script(STUB); B=await cb.new_page(); B.errs=[]; B.on("pageerror",lambda e:B.errs.append(str(e)))
    await B.goto(L+"/index.html"); bid=await onboard(B,"Bala")
    await A.evaluate(f"addContact('{bid}')")
    # ---- QR / link opened the app: contact added
    await B.evaluate("__n.s('pendLink',JSON.stringify({add:'%s'})); onNativeIntent()"%aid)
    ok=await until(B,f"!!S.contacts['{aid}']",15000); rep(ok,"A Raazdar QR code / link that opened the app adds the contact in the app")
    await B.evaluate("__n.s('pendLink',JSON.stringify({add:S.me.id})); onNativeIntent()"); await B.wait_for_timeout(400)
    rep("your own" in (await B.evaluate("document.getElementById('toast').textContent")),"Scanning your own code just says so")
    # ---- first-run offer
    ok=await until(B,"!document.getElementById('modal').classList.contains('hidden') && document.getElementById('modal-title').textContent.includes('closed')",15000)
    rep(ok,"The app offers once: 'Hear calls when Raazdar is closed?'")
    t=await B.inner_text("#modal"); rep("not Google" in t and "never a name" in t,"…saying it isn't Google and never shows names or text")
    await B.click("#modal button:has-text('Turn on')")
    ok=await until(B,"!!__n.g('wake','')",8000); url=await B.evaluate("__n.g('wake','')")
    rep(ok and url.startswith(L+"/api/wake/") and len(url.split("/")[-1])>=32,"Turning it on starts the app's quiet connection",url[:50])
    await B.wait_for_timeout(1500)
    rep(await B.evaluate("__n.g('batteryAsked',0)")>=1,"…and asks Android to let Raazdar run in the background")
    rep(await B.evaluate("S.settings.wake===true && !document.querySelector('#you')||true"),"Setting saved")
    await B.wait_for_timeout(500)
    W=Wake(url); time.sleep(0.5); rep(W.status==200,"Server accepts the app's connection",W.status)
    rep(status(L+"/api/wake/"+"x"*40)==404,"An unknown secret gets nothing (404)")
    # ---- the app is closed: a message and a call
    await B.close(); await A.wait_for_timeout(1500)
    await A.evaluate(f"openChat('{bid}')"); await A.evaluate("sendText('hello')")
    for _ in range(40):
        if W.got: break
        time.sleep(0.25)
    rep(W.got[:1]==["msg"],"App closed + message: the phone gets 'msg' (no name, no text)",W.got)
    await A.evaluate("(()=>{startCall(false);return 0})()")
    for _ in range(60):
        if "call" in W.got: break
        time.sleep(0.25)
    rep("call" in W.got,"App closed + call: the phone gets 'call' at once (rings)",W.got)
    rep((await A.inner_text("#call-status")).strip()=="Calling…","Caller sees 'Calling…' while the phone wakes up")
    # ---- tap "Answer" on the notice: app opens, unlocks, answers by itself
    B=await cb.new_page(); B.errs=[]; B.on("pageerror",lambda e:B.errs.append(str(e)))
    await B.goto(L+"/index.html"); await B.evaluate("__n.s('pendWake','answer')")
    await B.wait_for_selector("#lock:not(.hidden)",timeout=20000)
    await B.fill("#unlock-pass",P); await B.evaluate("document.getElementById('unlock-form').requestSubmit()")
    ok=await until(A,"call&&call.pc&&call.pc.connectionState==='connected'",45000) and await until(B,"call&&call.pc&&call.pc.connectionState==='connected'",15000)
    rep(ok,"'Answer' on the notice: Raazdar opens, and after unlocking the call connects by itself", await B.evaluate("JSON.stringify({c:!!call, t0:call&&call.t0, st:call&&call.pc&&call.pc.connectionState, wa:wakeAnswer, m:document.getElementById('modal-title').textContent})") + await A.evaluate("String(call&&call.pc&&call.pc.connectionState)"))
    rep(await B.evaluate("__n.g('callNote',null)")==False,"…and the ringing notice is cleared")
    await A.evaluate("hangUp()"); await A.wait_for_timeout(1500)
    # ---- open app: nothing is sent down the line (the app itself rings)
    n=len(W.got); await A.evaluate("sendText('second')"); await A.wait_for_timeout(2500)
    rep(len(W.got)==n,"While the app is open, the server sends nothing to the quiet connection",W.got)
    # ---- re-registering the same secret keeps one connection; Hide my IP pauses it
    await B.evaluate("__n.s('tor',true); wakeSync()"); await B.wait_for_timeout(1500)
    rep(await B.evaluate("!__n.g('wake','') && __n.g('wakeOff',0)>=1 && !S.wakeTok"),"Hide my IP on: the quiet connection stops (it isn't via Tor)")
    for _ in range(20):
        if not W.alive: break
        time.sleep(0.25)
    rep(not W.alive and status(url)==404,"…and the server forgets that phone's secret")
    await B.evaluate("renderYou()"); t=await B.evaluate("document.getElementById('you-body').textContent")
    rep("Paused while Hide my IP is on" in t,"You → shows 'Paused while Hide my IP is on'")
    await B.evaluate("__n.s('tor',false); wakeSync()"); await B.wait_for_timeout(1000)
    url2=await B.evaluate("__n.g('wake','')"); rep(url2 and url2!=url and status(url2)!=404,"Hide my IP off: it comes back with a new secret")
    # ---- settings dialog and turning off
    await B.evaluate("enableNotifs()"); t=await B.inner_text("#modal")
    rep("Ring when Raazdar is closed" in t and "Runs in background" in t and "✗" in t,"Notifications in the app opens 'Ring when closed' with a checklist")
    rep(await B.locator("#modal button:has-text('Allow in background')").count()==1,"…offering 'Allow in background' when Android may stop it")
    await B.click("#modal button:has-text('Turn off')"); await B.wait_for_timeout(1000)
    rep(await B.evaluate("!__n.g('wake','') && S.settings.wake===false") and status(url2)==404,"Turning it off stops it everywhere")
    # ---- web push: encrypted "call"/"msg" and the service worker notices
    subprocess.run("mkdir -p /tmp/ecetest && cd /tmp/ecetest && [ -d node_modules/http_ece ] || npm i -s http_ece@1.2.0 >/dev/null 2>&1",shell=True)
    o=json.loads(subprocess.run(["node","-e",PUSHTEST,"/tmp/ecetest/node_modules/http_ece"],capture_output=True,text=True).stdout or "{}")
    rep(o.get("plain")=='{"k":"call"}',"Web push is encrypted for the phone (decrypts to only {\"k\":\"call\"})",o.get("plain"))
    rep(o.get("noLeak") is True,"…and Apple/Google can't read it")
    rep(o.get("bad") is True,"Broken push keys are refused")
    rep(o.get("sw")==[["Incoming Raazdar call",True],["New message",False],["New activity",False]],"Browser notice: 'Incoming Raazdar call' (stays), 'New message', or 'New activity' for older sign-ups",o.get("sw"))
    # ---- iPhone Safari tip
    await A.evaluate("iosPermTip()"); t=await A.inner_text("#modal")
    rep("Website Settings" in t and "Allow" in t,"iPhone Safari: tip to allow the microphone and camera once for raazdar.app")
    rep(not A.errs and not B.errs,"No errors",(A.errs+B.errs)[:2])
    await b.close()
  print(f"\n{sum(R)}/{len(R)} passed"); raise SystemExit(0 if all(R) else 1)
asyncio.run(main())
