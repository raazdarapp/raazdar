# 7.14: group invite links. Admin makes a link; someone not in the group taps it and is added; a cancelled link fails.
import asyncio
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+(location.search?'&'+location.search.slice(1):'')+location.hash)}"
R=[]
async def unlock_if_asked(pg): # since 7.17 only a refresh keeps the app unlocked (RZ-49EE8A); opening a link asks for the passcode
    try: await pg.wait_for_selector("#unlock-pass", state="visible", timeout=8000)
    except Exception: return
    await pg.fill("#unlock-pass", P); await pg.click("#unlock-btn")
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def until(pg,expr,arg=None,t=30000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr,arg): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    errs=[]
    async def person(n):
        c=await b.new_context(viewport={"width":1200,"height":850}); await c.add_init_script(CONSENT); pg=await c.new_page(); pg.on("pageerror",lambda e: errs.append(str(e)))
        await pg.goto(L+"/app"); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name",n); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
        await pg.evaluate("(()=>{for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked&&x.offsetParent) x.click();} return 0})()")
        await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()"); pg.id=await pg.evaluate("S.me.id"); pg.ctx=c; return pg
    A=await person("Asha"); B=await person("Bilal"); C=await person("Chetan"); D=await person("Dev")
    await A.evaluate(f"addContact('{B.id}')"); await A.evaluate(f"createGroup('Ghar',['{B.id}'])")
    gid=await A.evaluate("Object.keys(S.groups)[0]")
    await until(B,"g=>!!(S.groups||{})[g]",gid)
    await A.evaluate("g=>{groupLinkMake(S.groups[g])}",gid); url=await A.input_value("#gl-url"); await A.evaluate("closeModal()")
    rep("#grp=" in url and "Ghar" not in url,"Admin gets an invite link without the group's name in it",url[:60])
    pg=C; await pg.goto(L+"/"); await pg.goto(url.replace("https://raazdar.app",L)); await unlock_if_asked(pg)
    ok=await until(pg,"()=>document.querySelector('#modal:not(.hidden)')&&/Join a group/.test(document.querySelector('#modal').textContent)",None,20000)
    rep(ok,"Tapping the link asks 'Join a group?'")
    await pg.click("#modal-actions button:has-text('Join')")
    rep(await until(pg,"g=>!!(S.groups||{})[g]&&S.groups[g].members.includes(S.me.id)&&!S.groups[g].request",gid,30000),"Joined: the group appears, not as a request")
    rep(await until(A,"([g,c])=>S.groups[g].members.includes(c)",[gid,C.id]),"Admin's group has the new member")
    rep(await until(B,"([g,c])=>S.groups[g].members.includes(c)",[gid,C.id]),"Other members see them join")
    await pg.evaluate("g=>sendTextTo(g,'namaste sab')",gid)
    rep(await until(B,"g=>msgs(g).some(m=>m.text==='namaste sab')",gid),"New member's message reaches the others")
    # cancel the link, then someone else tries
    await A.evaluate("g=>{S.groups[g].links={};persist()}",gid)
    pd=D; await pd.goto(L+"/"); await pd.goto(url.replace("https://raazdar.app",L)); await unlock_if_asked(pd)
    await until(pd,"()=>document.querySelector('#modal:not(.hidden)')&&/Join a group/.test(document.querySelector('#modal').textContent)",None,20000)
    await pd.click("#modal-actions button:has-text('Join')")
    await pd.wait_for_timeout(6000)
    rep(await pd.evaluate("g=>!(S.groups||{})[g]",gid) and await A.evaluate("([g,d])=>!S.groups[g].members.includes(d)",[gid,D.id]),"A cancelled link lets nobody in")
    rep(await until(pd,"g=>!(S.joining||{})[g]",gid,10000),"…and the person is told it expired")
    # attacker who knows the group ID (from the cancelled link) sends built-in object names instead of a link code
    for t in ("__proto__","constructor","toString"):
        await pd.evaluate("async([a,g,t])=>{const c=await ensurePeer(a); await post(c,{k:'gjoin',gid:g,t,mid:rid(),name_:'x'},null,g)}",[A.id,gid,t])
    await pd.wait_for_timeout(6000)
    rep(await A.evaluate("([g,d])=>!S.groups[g].members.includes(d)",[gid,D.id]) and await pd.evaluate("g=>!(S.groups||{})[g]",gid),"Fake link codes (__proto__, constructor) let nobody in")
    rep(await A.evaluate("()=>({}).used===undefined && (function(){}).used===undefined"),"…and don't change built-in objects on the admin's phone")
    rep(not errs,"No page errors",str(errs[:3]))
    print(f"{sum(R)}/{len(R)} passed"); await b.close()
asyncio.run(main())
