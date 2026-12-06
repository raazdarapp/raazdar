# 7.12 crypto upgrades: Argon2id vault and backups (with migration from PBKDF2), ML-KEM-1024 prekeys, envelopes
# and post-quantum ratchet (ML-KEM-768 kept for older apps), and post-quantum legacy letters. An "older app" is
# simulated by blocking pq2.js, which is exactly what an app without the new code looks like.
import asyncio, json
from playwright.async_api import async_playwright
L="http://localhost:3999"; P="river lamp mango seven"
CONSENT="if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+location.hash)}"
WS="""window.__q=[]; addEventListener('DOMContentLoaded',()=>{ const t=setInterval(()=>{ if(typeof seal==='function'&&!window.__hooked){ window.__hooked=1; const o=seal; seal=async(...a)=>{ const r=await o(...a); try{ window.__q.push(atob(JSON.parse(r).q).length); }catch(e){} return r; }; clearInterval(t);} },20); });"""
R=[]
def rep(ok,t,ev=""): R.append(bool(ok)); print(("PASS" if ok else "FAIL"),t,ev)
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def ctx(b, old=False):
    c=await b.new_context(viewport={"width":420,"height":860}); await c.add_init_script(CONSENT+WS)
    if old: await c.route("**/pq2.js", lambda r: r.abort())
    return c
async def person(c,name):
    pg=await c.new_page(); pg.errs=[]; pg.on("pageerror",lambda e: pg.errs.append(str(e)))
    await pg.goto(L+"/app"); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name",name); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
    await pg.evaluate("(()=>{for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked&&x.offsetParent) x.click();} return 0})()")
    await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=120000); await pg.evaluate("closeModal()"); pg.id=await pg.evaluate("S.me.id"); return pg
async def friends(A,B):
    for _ in range(5):
        try: await A.evaluate(f"addContact('{B.id}')"); break
        except Exception: await A.wait_for_timeout(1500)
    await A.evaluate(f"sendTextTo('{B.id}','hello {B.id}')")
    await until(B,f"!!S.contacts['{A.id}']",30000); await B.evaluate(f"S.contacts['{A.id}'].request=false; persist(); 0")
async def say(A,B,t): await A.evaluate(f"sendTextTo('{B.id}',{json.dumps(t)})"); return await until(B,f"msgs('{A.id}').some(m=>m.text==={json.dumps(t)})",30000)
SLOTS="(async()=>{await flush(); const a=await IDB.get('a'), b=await IDB.get('b'); return JSON.stringify([a&&(a.a2||{iter:a.iter}), b&&(b.a2||{iter:b.iter}), a.ct.length===b.ct.length])})()"
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    A=await person(await ctx(b),"Asha"); B=await person(await ctx(b),"Bharat")
    # ---- Argon2id vault
    sl=json.loads(await A.evaluate(SLOTS))
    rep(sl[0]==sl[1]=={"m":47104,"t":1} and sl[2],"New account: both vault slots are Argon2id (46 MiB), same size, indistinguishable",str(sl))
    bk=await A.evaluate("(async()=>{await flush(); return 'GHOST3:'+btoa(toB64Blob(await IDB.get(slot)))})()")
    rep('"a2":{"m":47104,"t":1}' in __import__("base64").b64decode(bk[7:]).decode(),"Backups are protected with Argon2id too")
    # ---- ML-KEM-1024
    rep(await A.evaluate("!!S.spks.at(-1).kem2 && atob(S.spks.at(-1).kem2).length===1568 && !!S.me.ikem"),"Prekey carries a signed ML-KEM-1024 key; account has an ML-KEM-1024 identity key")
    srv=await B.evaluate(f"fetch('/api/keys/{A.id}').then(r=>r.json()).then(j=>[!!j.spk.kem2, !!j.ikem])")
    rep(srv==[True,True],"Server stores and returns both")
    await friends(A,B)
    rep(await say(B,A,"reply 1"),"Chat works between two updated phones")
    qa=await A.evaluate("window.__q.slice()"); qb=await B.evaluate("window.__q.slice()")
    rep(qa and all(x==1568 for x in qa) and qb and all(x==1568 for x in qb),"Every envelope is sealed with ML-KEM-1024 (1568-byte ciphertext)",f"A={set(qa)} B={set(qb)}")
    # post-quantum ratchet steps with 1024 once both have said they can
    await A.evaluate(f"(id=>{{const s=S.sessions[id]; s.s[s.active].pqAt=1;}})('{B.id}')")
    for k in range(3): await say(A,B,f"a{k}"); await say(B,A,f"b{k}")
    st=await B.evaluate(f"(id=>{{const s=S.sessions[id]; const x=s.s[s.active]; return x.kemR?atob(x.kemR.ek).length:0}})('{A.id}')")
    rep(st==1568,"Post-quantum ratchet now uses ML-KEM-1024 keys",st)
    ok=await say(A,B,"after pq step") and await say(B,A,"after pq step back"); rep(ok,"…and messages keep flowing")
    # downgrade attempt: the server strips the 1024 key from A's prekey → B refuses rather than silently weakening
    await B.evaluate(f"(id=>{{S.contacts[id].spkAt=0; window.__f=window.fetch; window.fetch=(u,o)=>window.__f(u,o).then(async r=>{{ if(String(u).includes('/api/keys/')){{const j=await r.clone().json(); if(j.spk){{delete j.spk.kem2; delete j.spk.sig2;}} return new Response(JSON.stringify(j),{{status:200}});}} return r; }});}})('{A.id}')")
    e=await B.evaluate(f"refreshKeys(S.contacts['{A.id}'],true).then(()=>'ok',e=>e.message)")
    rep("went missing" in e or "tampering" in e,"A server that strips the ML-KEM-1024 key is caught (no silent downgrade)",e)
    await B.evaluate("window.fetch=window.__f; 0")
    # ---- ML-DSA-87 identity signatures (7.13)
    rep(await A.evaluate("!!S.me.dsa && atob(S.me.dsa).length===2592 && !!S.spks.at(-1).sig3"),"Account has an ML-DSA-87 identity key; its prekey is co-signed with it")
    srv=await B.evaluate(f"fetch('/api/keys/{A.id}').then(r=>r.json()).then(j=>[!!j.dsa, !!(j.spk&&j.spk.sig3)])")
    rep(srv==[True,True],"Server stores and returns the ML-DSA key and co-signature")
    rep(await B.evaluate(f"fetch('/api/keys/{A.id}').then(r=>r.json()).then(j=>S.contacts['{A.id}'].dsa===j.dsa)"),"The contact's ML-DSA key is pinned")
    # a brand-new conversation: its first message carries an ML-DSA-87 signature, and a forged one is rejected
    E=await person(await ctx(b),"Esha")
    sess=await E.evaluate(f"(async()=>{{ for(let i=0;i<5;i++){{ try{{ await addContact('{A.id}'); break; }}catch(e){{ await sleep(1500); }} }} await sendTextTo('{A.id}','hello from E'); const x=Object.values(S.sessions['{A.id}'].s)[0]; return x&&x.init?!!x.init.ds:'noinit'; }})()")
    await until(A,f"!!S.contacts['{E.id}']",30000)
    rep(sess is True,"A new conversation starts with an ML-DSA-87 signature",str(sess))
    rep(await A.evaluate(f"!!S.contacts['{E.id}'] && msgs('{E.id}').length>0"),"…which the other phone checks and accepts")
    # a server swapping in another ML-DSA key (or a forged prekey co-signature) is refused
    await B.evaluate(f"(id=>{{S.contacts[id].spkAt=0; window.__f=window.fetch; window.fetch=(u,o)=>window.__f(u,o).then(async r=>{{ if(String(u).includes('/api/keys/')){{const j=await r.clone().json(); const x=atob(j.spk.sig3).split(''); x[100]=String.fromCharCode(x[100].charCodeAt(0)^1); j.spk.sig3=btoa(x.join('')); return new Response(JSON.stringify(j),{{status:200}});}} return r; }});}})('{A.id}')")
    e=await B.evaluate(f"refreshKeys(S.contacts['{A.id}'],true).then(()=>'ok',e=>e.message)")
    rep("tampering" in e,"A prekey with a forged ML-DSA co-signature is refused",e)
    await B.evaluate(f"(id=>{{window.fetch=(u,o)=>window.__f(u,o).then(async r=>{{ if(String(u).includes('/api/keys/')){{const j=await r.clone().json(); delete j.dsa; delete j.dsig; return new Response(JSON.stringify(j),{{status:200}});}} return r; }});}})('{A.id}')")
    e=await B.evaluate(f"refreshKeys(S.contacts['{A.id}'],true).then(()=>'ok',e=>e.message)")
    rep("post-quantum identity key" in e,"A server that hides the ML-DSA key is caught (pinned)",e)
    await B.evaluate("window.fetch=window.__f; 0")
    # ---- post-quantum channel to the server
    rep(await A.evaluate("!!(inbox.tun && drop.tun)") and await B.evaluate("!!(inbox.tun && drop.tun)"),"Both connections to the server run inside an ML-KEM-1024 channel")
    # ---- notification wake-ups: the inner AES-256 layer the service worker opens
    X=await (await b.new_context(bypass_csp=True)).new_page(); await X.goto(L+"/app"); await X.wait_for_timeout(500)
    r=await X.evaluate("""(async()=>{ const k=crypto.getRandomValues(new Uint8Array(32)); await new Promise((res)=>{ const q=indexedDB.open('gc',1); q.onupgradeneeded=()=>q.result.createObjectStore('kv'); q.onsuccess=()=>{ const t=q.result.transaction('kv','readwrite'); t.objectStore('kv').put(k,'pushk'); t.oncomplete=()=>{q.result.close();res();}; }; });
      const key=await crypto.subtle.importKey('raw',k,'AES-GCM',false,['encrypt']), iv=crypto.getRandomValues(new Uint8Array(12));
      const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:new TextEncoder().encode('rz-push1')},key,new TextEncoder().encode('{"k":"call"}'.padEnd(16))));
      const x=btoa(String.fromCharCode(...iv,...ct)); const src=await (await fetch('/sw.js')).text(); const shown=[];
      const fake={addEventListener:(t,f)=>{fake['on'+t]=f},registration:{showNotification:(t)=>{shown.push(t);return Promise.resolve()}},clients:{claim(){}},skipWaiting(){}};
      new Function('self','caches','fetch',src)(fake,{},()=>{});
      const ps=[]; fake.onpush({data:{json:()=>({x})},waitUntil:(p)=>ps.push(p)}); await Promise.all(ps);
      const ps2=[]; fake.onpush({data:{json:()=>({x:x.slice(0,-4)+'AAAA'})},waitUntil:(p)=>ps2.push(p)}); await Promise.all(ps2); return shown; })()""")
    rep(r==["Incoming Raazdar call","New activity"],"Wake-up notices: the inner AES-256 layer opens on the phone; an altered one shows nothing specific",str(r))
    # ---- legacy letters: hybrid P-384 + ML-KEM-1024 to the heir's identity key
    blob=await A.evaluate(f"legacySeal('{B.id}',{{from:S.me.id,name:'Asha',text:'for you',at:Date.now(),to:'{B.id}',signPub:S.me.signPub,sig:''}})")
    j=json.loads(__import__("base64").b64decode(blob)); rep(len(__import__("base64").b64decode(j.get("q","")))==1568,"Legacy letters are sealed with the heir's ML-KEM-1024 identity key too (not only P-384)")
    t=await B.evaluate(f"legacyOpen({json.dumps(blob)}).then(p=>p.text,e=>'ERR '+e.message)"); rep(t=="for you","…and the heir can open them",t)
    # ---- older app (no pq2.js): still talks to updated phones with ML-KEM-768 + PBKDF2
    oc=await ctx(b,old=True); C=await person(oc,"Chetan")
    rep(await C.evaluate("!A2_OK() && !K1024() && !S.spks.at(-1).kem2 && !inbox.tun"),"Older app: no new code loaded (and its connection works without the new channel)")
    sl=json.loads(await C.evaluate(SLOTS)); rep(sl[0].get("iter")==600000,"Older app's vault is PBKDF2",str(sl))
    await friends(A,C)
    rep(await say(C,A,"from old app") and await say(A,C,"to old app"),"Updated ⇄ older app: messages both ways")
    qc=await A.evaluate("window.__q.slice(-3)"); rep(1088 in qc,"…sealed with ML-KEM-768 for the older app",str(qc))
    obk=await C.evaluate("(async()=>{await flush(); return 'GHOST3:'+btoa(toB64Blob(await IDB.get(slot)))})()")
    # ---- the older app updates: unlock moves the vault to Argon2id, prekey gains ML-KEM-1024
    await oc.unroute("**/pq2.js")
    await C.evaluate("(()=>{lockNow(); return 0})()"); await C.wait_for_timeout(1500)
    await C.wait_for_selector("#lock:not(.hidden)",timeout=30000); await C.fill("#unlock-pass",P); await C.click("#unlock-btn")
    ok=await until(C,"!!S && A2_OK() && vaultKdf.a2 && vaultKdf.a2.m===47104",40000)
    sl=json.loads(await C.evaluate(SLOTS))
    rep(ok and sl[0]==sl[1]=={"m":47104,"t":1},"After updating, the next unlock moves the vault (and filler slot) to Argon2id",str(sl))
    ok=await until(C,"!!S.spks.at(-1).kem2 && !!S.me.ikem",20000); rep(ok,"…and adds the ML-KEM-1024 keys")
    await C.reload(); ok=await until(C,"!!S",20000); rep(ok,"Refresh still opens without the passcode (stay-unlocked works with the new key)")
    await C.evaluate("(()=>{lockNow(); return 0})()"); await C.wait_for_timeout(1500); await C.wait_for_selector("#lock:not(.hidden)",timeout=30000)
    await C.fill("#unlock-pass","wrong passcode here"); await C.click("#unlock-btn"); await C.wait_for_timeout(2500)
    rep(await C.evaluate("!S") and "Wrong passcode" in await C.inner_text("#unlock-err"),"A wrong passcode is still refused")
    await C.fill("#unlock-pass",P); await C.click("#unlock-btn"); ok=await until(C,"!!S",40000); rep(ok,"The right passcode opens the Argon2id vault")
    rep(await say(A,C,"after update") and await say(C,A,"back after update"),"Messages still flow after the update")
    # ---- an old PBKDF2 backup restores on an updated phone and is re-locked with Argon2id
    D=await (await ctx(b)).new_page(); D.errs=[]; D.on("pageerror",lambda e: D.errs.append(str(e)))
    await D.goto(L+"/app"); await D.wait_for_selector("#onboard:not(.hidden)")
    await D.click("#ob-restore"); await D.fill("#rk",obk); await D.fill("#rp",P); await D.click("#modal-actions button:has-text('Restore')")
    ok=await until(D,f"!!S&&S.me.id==='{C.id}'",90000)
    await D.wait_for_timeout(3000); ok=ok and await until(D,"!!S",20000)
    sl=json.loads(await D.evaluate(SLOTS)) if ok else None
    rep(ok and sl[0]==sl[1]=={"m":47104,"t":1},"An old PBKDF2 backup restores and is re-locked with Argon2id",str(sl))
    for pg,n in [(A,"A"),(B,"B"),(C,"C"),(D,"D"),(E,"E")]: rep(not pg.errs,f"No page errors ({n})","; ".join(pg.errs)[:300])
    await b.close()
  print(f"\n{sum(R)}/{len(R)} passed")
asyncio.run(main())
