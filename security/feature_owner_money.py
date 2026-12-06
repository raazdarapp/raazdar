import asyncio, hmac, hashlib, re, json, urllib.request, subprocess, time
import time as _t
FOUNDING = _t.time() < _t.mktime((2027,3,31,23,59,59,0,0,-1))  # Work founding price until 31 March 2027
W12 = 1899 if FOUNDING else 2399
TOT, WORDS = ("11,204.10", "Eleven Thousand Two Hundred Four and Ten Paise") if FOUNDING else ("14,154.10", "Fourteen Thousand One Hundred Fifty Four and Ten Paise")
from playwright.async_api import async_playwright
L="http://localhost:3999"; SECRET=b"testsecret"; KEYF="/tmp/rzstate/admin.key"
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
    code=re.search(r'class="paycode">([^<]+)',html); return pid, ref, code.group(1) if code else None
async def main():
  pidP, refP, _ = pay("plus-1"); pidW, refW, codeW = pay("work-12", 3)
  async with async_playwright() as p:
    b=await p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox","--no-proxy-server"])
    pg=await b.new_page(viewport={"width":1440,"height":1000}); errs=[]; pg.on("pageerror",lambda e: errs.append(str(e)))
    await pg.goto(L+"/admin"); await pg.fill("#key",open(KEYF).read().strip()); await pg.click("#go"); await pg.wait_for_selector("#shell:not(.hidden)")
    await pg.click("[data-v=money]"); await pg.wait_for_timeout(800)
    led=await pg.inner_text("#ledger"); rep("Razorpay" in led and f"₹{3*W12}" in led.replace(",",""),f"Online payments appear in the ledger automatically (Work 12 months × 3 seats = ₹{3*W12})", led.split("\n")[0][:80])
    # record + invoice
    await pg.select_option("#rplan","work-12"); await pg.fill("#rn","5"); await pg.wait_for_timeout(100)
    rep(await pg.input_value("#ramt")==str(5*W12),f"Amount is suggested from the price list (5 × ₹{W12})")
    await pg.check("#rinv"); await pg.fill("#ibuyer","Sharma & Associates"); await pg.fill("#iaddr","Ludhiana"); await pg.check("#igst"); await pg.fill("#isgst","03ABCDE1234F1Z5")
    await pg.evaluate("window.print=()=>{window.__printed=true}")
    await pg.click("#record"); await pg.wait_for_timeout(800)
    inv=await pg.inner_text("#invoice")
    rep("Tax Invoice" in inv and "RZD/" in inv and "CGST @ 9%" in inv and TOT in inv,"Numbered GST invoice (CGST+SGST in Punjab) with total ₹"+TOT)
    rep(WORDS in inv,"Amount in words")
    rep(await pg.evaluate("window.__printed===true"),"Invoice opens the print dialog (save as PDF)")
    # refund Plus order before code made
    await pg.fill("#fpid",pidP); await pg.click("#refund"); await pg.click("#cf-yes"); await pg.wait_for_timeout(700)
    rep("Refunded ₹79" in await pg.inner_text("#fres") and "never made" in await pg.inner_text("#fres"),"Refund a Plus order whose code was never made")
    r=urllib.request.Request(L+"/api/issue",data=json.dumps({"ref":refP,"B":"0"*98}).encode(),headers={"Content-Type":"application/json"},method="POST")
    try: urllib.request.urlopen(r); st=200
    except urllib.error.HTTPError as e: st=e.code
    rep(st==410,"Refunded order can no longer make a code",str(st))
    # refund Work order: code cancelled
    await pg.fill("#fpid",pidW); await pg.click("#refund"); await pg.click("#cf-yes"); await pg.wait_for_timeout(700)
    rep("code cancelled" in await pg.inner_text("#fres"),"Refund a Work order cancels its code")
    await pg.click("[data-v=codes]"); await pg.fill("#ccode",codeW); await pg.click("#check"); await pg.wait_for_timeout(500)
    rep("Already used or cancelled" in await pg.inner_text("#cres"),"Refunded Work code no longer works")
    # double refund refused
    await pg.click("[data-v=money]"); await pg.fill("#fpid",pidW); await pg.click("#refund"); await pg.click("#cf-yes"); await pg.wait_for_timeout(600)
    rep("Already refunded" in await pg.inner_text("#fres"),"Can't refund twice")
    await pg.wait_for_timeout(500); k=await pg.inner_text("#mkpis"); rep("This month" in k,"Revenue cards", k.replace("\n"," | ")[:120])
    async with pg.expect_download() as d: await pg.click("#ledcsv")
    csv=open(await (await d.value).path()).read(); rep(csv.startswith("date,type") and "refund" in csv and "RZD/" in csv,"Ledger CSV for the accountant")
    await pg.evaluate("document.querySelector('[data-view=money]').scrollIntoView()"); await pg.screenshot(path="/tmp/adm_money.png",full_page=True)
    await pg.emulate_media(media="print"); await pg.screenshot(path="/tmp/adm_invoice.png",full_page=True); await pg.emulate_media(media="screen")
    await pg.click("[data-v=analytics]"); await pg.wait_for_timeout(700); a=await pg.inner_text("#aminis")
    rep("New IDs, 30 days" in a,"Analytics shows daily totals"); await pg.screenshot(path="/tmp/adm_analytics.png",full_page=True)
    rep(not errs,"No page errors",str(errs[:2])); await b.close()
  # survives restart
  subprocess.run("pkill -f 'node.*server.js'",shell=True); time.sleep(1)
  subprocess.Popen("cd /home/claude/ghostchat && LIC_DIR=/tmp/rzstate MAX_CONNS=300 TURN_SECRET=testsecret TURN_HOST=127.0.0.1 RAZORPAY_KEY_ID=rzp_test RAZORPAY_KEY_SECRET=testsecret PORT=3999 exec node -r /home/claude/testmock/rzp-mock.js server.js > /home/claude/test/server.log 2>&1",shell=True); time.sleep(2)
  plans=json.load(open("/tmp/rzstate/plans.json")); rep(refW in plans.get("orders",{}) and len(plans.get("ledger",[]))>=4,"Orders and ledger survive a server restart (bug fixed)")
  print(f"{sum(R)}/{len(R)} passed")
asyncio.run(main())
