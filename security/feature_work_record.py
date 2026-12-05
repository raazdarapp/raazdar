# Raazdar Work confidentiality record (DPDP): an admin creates a signed record of safeguards, rules and access
# changes; anyone can check it in the app; any change to it, or a made-up Work plan, is caught.
# Run from the repo root with the test server on :3999 (RAZORPAY_KEY_SECRET=testsecret, rzp-mock).
import asyncio, re, json, hmac, hashlib, urllib.request, base64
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
    return re.search(r'class="paycode">([^<]+)',html)
async def until(pg,expr,t=20000):
    for _ in range(t//250):
        try:
            if await pg.evaluate(expr): return True
        except Exception: pass
        await pg.wait_for_timeout(250)
    return False
async def onboard(pg,name):
    await pg.goto(L+"/app"); await pg.wait_for_selector("#onboard:not(.hidden)"); await pg.fill("#ob-name",name); await pg.fill("#ob-pass",P); await pg.fill("#ob-pass2",P)
    await pg.evaluate("(()=>{const w=document.querySelector('#ob-consent-wrap'); if(w&&!w.classList.contains('hidden')){for(const id of ['#ob-consent','#ob-adult']){const x=document.querySelector(id); if(x&&!x.checked) x.click();}} return 0})()")
    await pg.click("#ob-create"); await pg.wait_for_selector(".idbox",timeout=90000); await pg.evaluate("closeModal()"); return await pg.evaluate("S.me.id")
CAPTURE="window.__saved=null; saveFileData=(m)=>{window.__saved={name:m.name,text:new TextDecoder().decode(unb64(m.data))}}; 0;"
async def main():
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    pages=[]
    for n in ["Asha","Bala","Chetan","Auditor"]:
        cx=await b.new_context(); await cx.add_init_script(CONSENT); pg=await cx.new_page(); pg.errs=[]; pg.on("pageerror",lambda e,pg=pg:pg.errs.append(str(e))); pages.append(pg)
    A,B,C,X=pages; aid=await onboard(A,"Asha"); bid=await onboard(B,"Bala"); cid=await onboard(C,"Chetan"); await onboard(X,"Auditor")
    code=pay("work-12",4).group(1)
    await A.evaluate("S.settings.stayUnlocked=false; 0")  # keep the dashboard in this window; feature_stay_unlocked_windows covers the separate window
    r=await A.evaluate(f"redeem({json.dumps(code)})"); await A.wait_for_selector("#on"); await A.fill("#on","Sharma & Associates"); await A.click("#modal button:has-text('Save')")
    rep(await until(A,"S.org&&S.org.name==='Sharma & Associates'"),"Work activated and organisation named")
    for pg,i in [(B,bid),(C,cid)]:
        await A.evaluate(f"closeModal(); orgInvite('{i}','{'Bala (Accounts)' if pg is B else 'Chetan'}')")
        await until(pg,"Object.keys(S.orgInvites||{}).length>0")
        await pg.evaluate("orgInviteDialog(Object.keys(S.orgInvites)[0])")
        if pg is B: await pg.check("#oi-w")
        await pg.click("#modal button:has-text('Join')")
    rep(await until(A,"Object.values(S.org.members).filter(m=>m.state==='active').length===2",30000),"Two colleagues joined")
    await A.evaluate("closeModal(); orgRulesDialog()"); await A.check("#r-fw"); await A.click("#modal button:has-text('Save rules')"); await A.wait_for_timeout(800)
    await A.evaluate(f"orgRemove('{cid}')"); await A.wait_for_timeout(1500)
    log=await A.evaluate("S.org.log.map(x=>x.e)")
    rep(all(e in log for e in ["named","invited","joined","rules","removed"]),"Console records naming, invites, joins, rule changes and removals",log)
    # make the record
    await A.evaluate(CAPTURE); await A.evaluate("closeModal(); orgRecordDialog()")
    t=await A.inner_text("#modal"); rep("no messages" in t and "Data Protection Board" in t,"Record dialog explains what it is and that it holds no messages")
    await A.click("#modal button:has-text('Create record')"); ok=await until(A,"!!window.__saved",10000)
    sv=await A.evaluate("window.__saved"); html=sv["text"] if sv else ""; open("/tmp/record.html","w").write(html)
    rep(ok and sv["name"].startswith("Sharma  Associates - Raazdar confidentiality record") or (sv and "confidentiality record" in sv["name"]),"Saved as an .html file",sv and sv["name"])
    rep("Safeguards in place" in html and "Office rules in force" in html and "No forwarding" in html,"Record lists safeguards and the office rules in force")
    rep("Bala (Accounts)" in html and bid in html and ">Yes<" in html,"…the people with access, with who agreed to remote erase")
    rep("Removed: access ended at once" in html and "Chetan" in html,"…and the access changes, including the removal")
    rep("Section 8(5)" in html and "not a certificate" in html,"…with the DPDP note and no over-claim")
    rep("<script>" not in html and "default-src 'none'" in html,"The file runs no code when opened")
    body=html.split('id="rz-record">')[0]
    rep("hello" not in html.lower(),"No message content")
    # the auditor checks it
    async def check(h):
        await X.evaluate("closeModal()"); await X.evaluate(f"verifyRecord({json.dumps(h)})"); await X.wait_for_timeout(1500); return await X.inner_text("#modal")
    t=await check(html); rep("Genuine record" in t and "Sharma & Associates" in t,"Anyone can check it in the app: genuine",t[:60])
    # tamper with the data
    m=re.search(r'id="rz-record">(.*?)</script>',html,re.S); j=json.loads(m.group(1)); d=json.loads(j["payload"]); d["rules"]=[]; j2=dict(j,payload=json.dumps(d))
    t=await check(html.replace(m.group(1),json.dumps(j2).replace("<","\\u003c"))); rep("changed after it was signed" in t,"A changed record is caught")
    vis=html.split('id="rz-record">')[0]; t=await check(vis.replace(">Bala (Accounts)<",">Bala (Partner)<",1)+'id="rz-record">'+html.split('id="rz-record">')[1])
    rep("text shown in this record was changed" in t,"Editing only the visible page (a name in the table) is caught too",t[:80])
    t=await check(html.replace("\n","\r\n")); rep("Genuine record" in t,"Saving with Windows line endings (Notepad) still checks as genuine")
    # forge a whole new record with a made-up organisation key and copied pass
    forged=await X.evaluate("""async (j)=>{const kp=await subtle.generateKey(ECDSA,true,["sign","verify"]); const pub=b64(new Uint8Array(await subtle.exportKey("raw",kp.publicKey)));
       const pass={...j.pass,org:pub}; const sig=b64(new Uint8Array(await subtle.sign(SIG,kp.privateKey,enc.encode("rzrecord1|"+j.payload)))); return JSON.stringify({payload:j.payload,pass,sig})}""", j)
    t=await check(html.replace(m.group(1),forged.replace("<","\\u003c"))); rep("wasn't issued by this Raazdar server" in t,"A record signed with a made-up Work key is caught")
    t=await check("<html>hello</html>"); rep("isn't a Raazdar confidentiality record" in t,"A random file is refused")
    # free user's Work screen offers the check
    await X.evaluate("closeModal(); orgDialog()"); rep(await X.locator("#modal button:has-text(\"Check a firm's record\")").count()==1,"Clients and auditors find 'Check a firm's record' under Raazdar Work")
    # co-admin gets the log
    await A.evaluate(f"makeAdmin('{bid}',true)"); ok=await until(B,"S.org&&S.org.role==='admin'&&(S.org.log||[]).some(x=>x.e==='removed')",15000)
    rep(ok,"A new admin receives the access history")
    errs=A.errs+B.errs+C.errs+X.errs; rep(not errs,"No errors",errs[:2])
    await b.close()
  print(f"\n{sum(R)}/{len(R)} passed"); raise SystemExit(0 if all(R) else 1)
asyncio.run(main())
