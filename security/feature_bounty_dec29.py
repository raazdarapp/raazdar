# Bug-bounty fixes, 29 Dec 2026 (101 reports). Replays the reporters' attacks against a local server.
import asyncio, json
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
# the reporters' "put the removed device back" block (RZ-7CF2B6), made to report what the server said
REVIVE="""async () => {
  const wait = async (f) => { for (let i = 0; i < 120 && !f(); i++) await sleep(50); return !!f(); };
  unlinkedHere = async () => {}; mainKeyLost = () => { window.__mkRefused = true; };
  const dev = S.me.dev; delete S.me.dev;
  try { inbox.onclose = null; inbox.close(); } catch {} ready = false;
  connect(); const asMain = await wait(() => ready);
  let relisted = false;
  if (asMain) { const dl = await signDevList([dev]); relisted = (await sendDevs(dl)).ok; }
  try { inbox.onclose = null; inbox.close(); } catch {} ready = false; S.me.dev = dev;
  return { asMain, relisted, refused: !!window.__mkRefused };
}"""
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    errs=[]
    async def mk():
        c=await b.new_context(viewport={"width":1200,"height":850}); await c.add_init_script(CONSENT); pg=await c.new_page(); pg.on("pageerror",lambda e: errs.append(str(e))); return pg
    A=await mk(); B=await mk(); A2=await mk()
    a=await onboard(A,"Asha"); bb=await onboard(B,"Bilal")
    await addc(A,bb); await send(A,bb,"hello"); await until(B,"id=>(S.msgs[id]||[]).length>0",a)
    await B.evaluate("id=>{S.contacts[id].request=false;persist()}",a)
    # --- RZ-6614D5 / 5D09DE / 16B852: HTML in a group member's name must stay text in Message info
    html=await A.evaluate("""async(bid)=>{ await createGroup('G',[bid]); const gid=Object.keys(S.groups)[0];
        const c=S.contacts[bid]||S.hidden[bid]; c.name='<img src=x id=pwn1><b id=pwn2>x</b>';
        S.msgs[gid]=S.msgs[gid]||[]; const m={id:'m1',mid:'m1',me:true,text:'hi',ts:Date.now(),status:'sent',dl:[bid]}; S.msgs[gid].push(m);
        current=gid; msgInfo(m); return [!!document.querySelector('#modal-body #pwn1'), document.querySelector('#modal-body').textContent.includes('<img')] }""",bb)
    await A.evaluate("closeModal()")
    rep(html[0] is False and html[1] is True,"Message info shows a member's HTML name as text, not markup",str(html))
    # --- link a laptop, then remove it
    await A.evaluate("ACTIONS.devices()"); await A.fill("#dv-name","Office laptop")
    await A.click("#modal-actions button:has-text('Link a new device')")
    await A.wait_for_selector("#dv-link",timeout=20000); link=await A.input_value("#dv-link"); await A.evaluate("closeModal()")
    await A2.goto(link); await A2.wait_for_selector("#rp",timeout=20000); await A2.fill("#rp",P); await A2.click("#modal-actions button:has-text('Restore')")
    await until(A2,"()=>typeof S!=='undefined' && !!S && !!S.me && ready && dropReady",None,90000)
    rep(await A2.evaluate("!S.me.mkPriv && !!S.me.mkPub") and await A.evaluate("!!S.me.mkPriv"),"Main-phone key stays on the phone (the laptop only gets its public half)")
    keys=json.loads(await B.evaluate("id=>fetch(BASE()+'/api/keys/'+id).then(r=>r.text())",a))
    rep(keys.get("mk")==await A.evaluate("S.me.mkPub"),"Server pinned the main-phone key when the device was linked")
    # a linked device may not rewrite the device list (only the main phone may)
    r=await A2.evaluate("async()=>{ const dl=await signDevList([S.me.dev,'zzzzzz']); return (await sendDevs(dl)).ok }")
    rep(r is False,"A linked device can't change the device list",str(r))
    await until(B,"([id,d])=>!!((S.contacts[id]||{}).devs||{})[d]",[a,await A2.evaluate("S.me.dev")],25000)
    # remove it, but the laptop ignores the removal (the reporters' first console line)
    await A2.evaluate("()=>{ unlinkedHere = async () => {}; }")
    await A.evaluate("ACTIONS.devices()"); await A.click("[data-unlink]"); await A.click("#modal-actions button:has-text('Remove')")
    await A.wait_for_timeout(2500)
    res=await A2.evaluate(REVIVE)
    rep(not res["asMain"] and res["refused"],"Removed laptop can't sign in as the main phone with the shared identity key (RZ-7CF2B6 & co.)",str(res))
    keys=json.loads(await B.evaluate("id=>fetch(BASE()+'/api/keys/'+id).then(r=>r.text())",a))
    rep(not keys.get("dl",{}).get("devs"),"...and the device list stays empty",str(keys.get("dl",{}).get("devs")))
    # the removed laptop still has its own sessions with Bob: a message it sends must be refused
    await A2.evaluate("()=>{ dropReady=false; try{drop.onclose=null;drop.close()}catch{}; connectDrop(); }"); await until(A2,"()=>dropReady")
    await send(A2,bb,"sent from the removed laptop")
    await B.wait_for_timeout(5000)
    got=await B.evaluate("id=>(S.msgs[id]||[]).some(m=>m.text==='sent from the removed laptop')",a)
    rep(not got,"Bilal's app refuses a message from the removed laptop",str(got))
    # and the removed laptop can't start a conversation posing as the main phone
    await A2.evaluate("""async(bid)=>{ const dev=S.me.dev; delete S.me.dev; S.sessions={}; const c=S.contacts[bid]; c.devs={}; await post(c,{k:'msg',text:'posing as the main phone',mid:rid()}).catch(()=>{}); S.me.dev=dev; }""",bb)
    await B.wait_for_timeout(5000)
    got=await B.evaluate("id=>(S.msgs[id]||[]).some(m=>m.text==='posing as the main phone')",a)
    rep(not got,"...nor start a conversation posing as the main phone (no main-phone key)",str(got))
    # the real main phone still works
    await send(A,bb,"real phone still fine")
    rep(await until(B,"id=>(S.msgs[id]||[]).some(m=>m.text==='real phone still fine')",a),"The real main phone keeps working (signs in and starts chats with its key)")
    await send(B,a,"reply to phone")
    rep(await until(A,"id=>(S.msgs[id]||[]).some(m=>m.text==='reply to phone')",bb),"...and receives replies")
    # --- RZ-3A4A0D / E49E24: an erased ID can't be brought back with its public keys
    bundle=json.loads(await A.evaluate("()=>JSON.stringify({sign:S.me.signPub,ecdh:S.me.ecdhPub,sig:S.me.sig,spk:spkPublic(S.spks[S.spks.length-1]),pow:S.me.pow})"))
    await A.evaluate("()=>new Promise(r=>{onDeleted=r; inbox.send(JSON.stringify({t:'delete_account'})); setTimeout(r,3000)})")
    st=await B.evaluate("async(b)=>{ const r=await fetch(BASE()+'/api/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)}); return r.status }",bundle)
    rep(st==403,"An erased ID can't be re-registered by replaying its public key bundle",str(st))
    rep(not errs,"No page errors",str(errs[:3]))
    await b.close()
  # --- RZ-05ABEC / C59CDF / C72C63: onion visitors (own port) can't choose the address Sentry blocks
  import urllib.request, glob, os
  def get(port, ip):
    try: urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/?q=%3Cscript%3E", headers={"X-Rz-Sentry-IP": ip}), timeout=5).read()
    except Exception: pass
  get(4000, "8.8.4.4"); get(3999, "9.9.4.4"); await asyncio.sleep(1)
  log = "".join(open(f).read() for f in glob.glob("/tmp/rzstate/**/threats.log", recursive=True))
  rep("8.8.4.4" not in log and "9.9.4.4" in log, "Onion port ignores X-Rz-Sentry-IP (Caddy's port still uses it)", log.strip().splitlines()[-2:])
  print(f"\n{sum(R)}/{len(R)} passed")
asyncio.run(main())
