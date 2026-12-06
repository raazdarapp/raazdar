"""
Raazdar: "hostile agency" interception test (MITM).

Threat model: an outside agency controls the network AND the Raazdar server (court order, hack, or a
fake server). It can read every byte the relay handles, rewrite key lookups, change, drop or replay
messages, and register its own accounts. Two phones (Alice, Bob) talk through this hostile relay.

Run:  start the server (CALLS_INSECURE_TEST=1 MAX_CONNS=300 PORT=3999 node server.js)
      python3 security/mitm_agency.py
"""
import asyncio, json, re, base64
from playwright.async_api import async_playwright

L = "http://localhost:3999"; P = "river lamp mango seven"
CONSENT = "if(location.pathname==='/signin'){location.replace('/app?c=2026-11.'+Date.now()+(location.search?'&'+location.search.slice(1):'')+location.hash)}"
LOG = []        # every WebSocket frame the agency sees: (phone, direction, text)
TAMPER = {}     # phone -> "flip" (corrupt the next delivered message)
LAST = {}       # phone -> last delivered message frame (for replay)
ROUTE = {}      # phone -> the socket the agency uses to push frames to that phone
KEYMODE = {}    # phone -> how the agency rewrites /api/keys answers
EVIL = {}       # the agency's own key bundle
RESULTS = []

def report(tid, ok, title, ev=""):
    RESULTS.append((tid, ok, title, ev)); print(f"[{'PASS' if ok else 'FAIL'}] {tid} {title}" + (f"\n        {ev}" if ev else ""))

async def wire(page, name):
    def handler(ws):
        srv = ws.connect_to_server()
        def up(m): LOG.append((name, "up", m if isinstance(m, str) else "")); srv.send(m)
        def down(m):
            # The agency runs the server, so it would see inside the 7.13 post-quantum connection channel anyway
            # (that channel protects against network eavesdroppers, not the server). Model that by not offering it.
            if isinstance(m, str) and m.startswith('{"t":"challenge"'):
                j = json.loads(m); j.pop("pk", None); m = json.dumps(j, separators=(",", ":"))
            if isinstance(m, str) and m.startswith('{"t":"msg"'):
                ROUTE[name] = ws; LAST[name] = m
                if TAMPER.get(name) == "flip":
                    TAMPER[name] = None
                    j = json.loads(m); env = json.loads(j["env"]); ct = bytearray(base64.b64decode(env["ct"]))
                    ct[len(ct) // 2] ^= 0x01; env["ct"] = base64.b64encode(bytes(ct)).decode(); j["env"] = json.dumps(env)
                    m = json.dumps(j)
            LOG.append((name, "down", m if isinstance(m, str) else "")); ws.send(m)
        ws.on_message(up); srv.on_message(down)
    await page.route_web_socket(re.compile(r".*/ws$"), handler)

    async def keys(route):
        mode = KEYMODE.get(name)
        r = await route.fetch()
        if not mode or r.status != 200: return await route.fulfill(response=r)
        k = await r.json()
        if mode == "full": k = dict(EVIL)                                   # agency's keys under the victim's ID
        elif mode == "ecdh": k["ecdh"] = EVIL["ecdh"]                       # swap only the encryption key
        elif mode == "ecdh_sig": k["ecdh"], k["sig"] = EVIL["ecdh"], EVIL["sig"]  # ...with the agency's own signature
        elif mode == "spk": k["spk"] = EVIL["spk"]                          # swap the prekey (session key)
        elif mode == "nopq": k["spk"] = {**k["spk"], "kem": None}            # strip post-quantum keys (downgrade)
        await route.fulfill(response=r, body=json.dumps(k))
    await page.route("**/api/keys/**", keys)

async def onboard(pg, n):
    await pg.goto(L + "/app"); await pg.wait_for_selector("#onboard:not(.hidden)")
    await pg.fill("#ob-name", n); await pg.fill("#ob-pass", P); await pg.fill("#ob-pass2", P); await pg.click("#ob-create")
    await pg.wait_for_selector(".idbox", timeout=90000); i = await pg.inner_text(".idbox")
    await pg.click("#modal-actions button:has-text('Close')"); return i.strip()

async def addc(pg, i):
    if await pg.locator("#modal:not(.hidden)").count():
        await pg.locator("#modal-actions button").last.click(); await pg.wait_for_timeout(300)
    await pg.click("#fab"); await pg.click("[data-nc=contact]"); await pg.fill("#add-id", i)
    await pg.click("#modal-actions button:has-text('Start chat')"); await pg.wait_for_timeout(1500)
    for _ in range(20):
        if await pg.evaluate("id => !!(S.contacts[id])", i): break
        await pg.wait_for_timeout(500)

async def send(pg, t): await pg.fill("#msg-input", t); await pg.click("#composer .send")
async def opn(pg, i): await pg.evaluate("id => openChat(id)", i); await pg.wait_for_timeout(400)
async def has(pg, i, t): return await pg.evaluate("([id,t]) => msgs(id).filter(m => m.text === t).length", [i, t])

async def call(caller, callee, cid):
    await opn(caller, cid); await caller.click("#btn-call")
    await callee.wait_for_selector("#call.ringing:not(.hidden)", timeout=30000); await callee.click("#cb-accept")
    await caller.wait_for_selector("#call.live", timeout=30000); await callee.wait_for_selector("#call.live", timeout=30000)
    await caller.wait_for_timeout(2500)

code = lambda pg: pg.evaluate("(document.querySelector('#call .callcode')||{}).textContent || ''")
async def hang(pg):
    try: await pg.click("#cb-end"); await pg.wait_for_timeout(1500)
    except Exception: pass

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox", "--no-proxy-server",
            "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream", "--autoplay-policy=no-user-gesture-required"])
        errs = []
        async def mk(name):
            c = await b.new_context(permissions=["camera", "microphone"]); await c.add_init_script(CONSENT)
            pg = await c.new_page(); pg.on("pageerror", lambda e: errs.append(f"{name}: {e}")); await wire(pg, name); return pg
        A, B, M1, M2 = await mk("alice"), await mk("bob"), await mk("agent1"), await mk("agent2")
        aid, bid = await onboard(A, "Alice"), await onboard(B, "Bob")
        m1, m2 = await onboard(M1, "Bob"), await onboard(M2, "Alice")   # agency accounts named after the victims
        EVIL.update(await M1.evaluate("id => fetch('/api/keys/' + id).then(r => r.json())", m1))
        print(f"Alice {aid} · Bob {bid} · agency accounts {m1}, {m2}\n")

        # ---------- 1. key substitution: agency answers Alice's key lookup for Bob with its own keys
        for mode, tid, title in [("full", "K1", "Agency serves its own keys under Bob's ID"),
                                 ("ecdh", "K2", "Agency swaps only Bob's encryption key"),
                                 ("ecdh_sig", "K3", "Agency swaps Bob's encryption key and signs it with its own key"),
                                 ("spk", "K4", "Agency swaps Bob's prekey (the key a new chat starts from)"),
                                 ("nopq", "K5", "Agency strips the post-quantum key (downgrade attack)")]:
            KEYMODE["alice"] = mode
            r = await A.evaluate("id => fetchVerifiedKeys(id).then(() => 'ACCEPTED', e => e.message)", bid)
            report(tid, r != "ACCEPTED", title + " → rejected", f"Alice's app said: {r}")
        KEYMODE["alice"] = "full"; await addc(A, bid)
        made = await A.evaluate("id => !!S.contacts[id]", bid)
        shown = await A.evaluate("(document.querySelector('.toast')||document.querySelector('#modal-body')||{}).textContent || ''")
        report("K6", not made, "Adding Bob while the agency fakes his keys → chat is not created", f"contact created: {made} · Alice saw: {shown.strip()[:90]}")
        KEYMODE["alice"] = None

        # ---------- legitimate chat
        await addc(A, bid); await opn(A, bid); await send(A, "hello bob"); await B.wait_for_timeout(3000)
        await opn(B, aid); await send(B, "hi alice"); await A.wait_for_timeout(2500)

        # ---------- 2. key swap in the middle of a running chat
        for mode in ["full", "ecdh", "spk"]:
            KEYMODE["alice"] = mode
            r = await A.evaluate("id => { const c = S.contacts[id]; c.spkAt = 0; return freshSpk(c).then(() => 'ACCEPTED', e => e.message); }", bid)
            report("K7-" + mode, r != "ACCEPTED", f"Mid-chat key swap ({mode}) → refused", f"Alice's app said: {r}")
        KEYMODE["alice"] = None
        await A.evaluate("id => { S.contacts[id].spkAt = 0; return freshSpk(S.contacts[id]); }", bid)

        # ---------- 3. passive wiretap of everything the relay handles
        LOG.clear(); secret = "SECRET plan: meet at Gate 4, OTP 739104"
        await opn(A, bid); await send(A, secret); await B.wait_for_timeout(3000)
        got = await has(B, aid, secret)
        wire_txt = "\n".join(x[2] for x in LOG)
        leaks = [w for w in ["SECRET", "Gate 4", "739104", base64.b64encode(secret.encode()).decode()[:20]] if w in wire_txt]
        report("W1", got == 1 and not leaks, "Wiretap of all relay traffic: message unreadable to the agency",
               f"Bob received it: {bool(got)} · plaintext fragments found on the wire: {leaks or 'none'}")
        carry = [x for x in LOG if '"env"' in x[2]]
        carry = [x for x in carry if (x[0] == "alice" and x[1] == "up" and f'"to":"{bid}"' in x[2]) or (x[0] == "bob" and x[1] == "down")]
        who = [x for x in carry if aid in x[2]]
        for x in who[:2]: print("   DEBUG", x[0], x[1], re.sub(r'"env":"[^"]{40}[^"]*"', '"env":"…"', x[2])[:300])
        report("W2", carry and not who, "Sealed sender: frames carrying the message never contain Alice's ID",
               f"{len(carry)} message frames seen, {len(who)} reveal the sender")
        LOG.clear(); await send(A, "ok"); await B.wait_for_timeout(2000); s1 = [len(json.loads(x[2])["env"]) for x in LOG if x[0] == "alice" and x[1] == "up" and f'"to":"{bid}"' in x[2]]
        LOG.clear(); await send(A, "x" * 300); await B.wait_for_timeout(2000); s2 = [len(json.loads(x[2])["env"]) for x in LOG if x[0] == "alice" and x[1] == "up" and f'"to":"{bid}"' in x[2]]
        report("W3", bool(s1) and bool(s2) and s1[0] == s2[0], "Padding: a 2-letter and a 300-letter message look the same size",
               f"frame sizes {s1[:1]} vs {s2[:1]}")

        # ---------- 4. tampering and replay
        TAMPER["bob"] = "flip"; await send(A, "tampered-one"); await B.wait_for_timeout(3000)
        t1 = await has(B, aid, "tampered-one")
        await send(A, "after-tamper"); await B.wait_for_timeout(3000); t2 = await has(B, aid, "after-tamper")
        report("T1", t1 == 0 and t2 == 1, "Agency flips one bit in a message → Bob's app drops it; the chat keeps working",
               f"tampered shown: {t1} · next message shown: {t2}")
        await send(A, "replay-me"); await B.wait_for_timeout(3000)
        frame = LAST["bob"]; ROUTE["bob"].send(frame); ROUTE["bob"].send(frame); await B.wait_for_timeout(3000)
        n = await has(B, aid, "replay-me")
        report("T2", n == 1, "Agency re-sends a captured message twice (replay) → shown only once", f"copies shown: {n}")

        # ---------- 5. impersonation: agency writes to Bob pretending to be Alice
        r = await M1.evaluate("""async ([bid, aid]) => { const c = await ensurePeer(bid); const real = S.me.id; S.me.id = aid;
            try { await post(c, { k: 'text', mid: rid(), text: 'Alice here, send me the OTP', name: 'Alice', ts: Date.now() }); return 'sent'; }
            catch (e) { return e.message; } finally { S.me.id = real; } }""", [bid, aid])
        await B.wait_for_timeout(4000)
        n = await has(B, aid, "Alice here, send me the OTP")
        anywhere = await B.evaluate("JSON.stringify(S).includes('send me the OTP')")
        sent = sum(1 for x in LOG if x[0] == "bob" and x[1] == "down" and x[2].startswith('{"t":"msg"'))
        report("I1", r == "sent" and n == 0 and not anywhere, "Agency sends a message claiming to be from Alice's ID → Bob rejects it",
               f"agency send: {r} · shown in Alice's chat: {n} · stored anywhere on Bob's phone: {anywhere}")

        # ---------- 6. full man-in-the-middle by swapping IDs (e.g. a doctored QR code or link)
        await addc(A, m1); await addc(M1, aid); await addc(B, m2); await addc(M2, bid)
        await opn(A, m1); await send(A, "relay test via agency"); await M1.wait_for_timeout(2500)
        relayed = await has(M1, aid, "relay test via agency")
        await opn(M2, bid); await send(M2, "relay test via agency"); await B.wait_for_timeout(2500)
        report("M1", relayed == 1 and await has(B, m2, "relay test via agency") == 1,
               "Agency tricks both sides into adding its accounts and relays the chat (attack set up)",
               "content flows, so the next tests must catch it")
        sn = lambda pg, i: pg.evaluate("id => safetyNumber(S.contacts[id])", i)
        real_a, real_b = await sn(A, bid), await sn(B, aid)
        fake_a, fake_b = await sn(A, m1), await sn(B, m2)
        report("S1", real_a == real_b, "Safety numbers, real chat: Alice and Bob see the SAME 60 digits", real_a.replace("\n", " "))
        report("S2", fake_a != fake_b, "Safety numbers, agency in the middle: Alice and Bob see DIFFERENT digits",
               f"Alice sees {fake_a.split()[0]}…  Bob sees {fake_b.split()[0]}…")
        idshown = await A.evaluate("id => S.contacts[id].id", m1)
        report("S3", idshown != bid, "Alice's 'Bob' also shows a different ID from Bob's real one", f"{idshown} vs real {bid}")

        # ---------- 7. calls
        await call(A, B, bid); ca, cb = await code(A), await code(B)
        report("C1", bool(ca) and ca == cb, "Call code, direct call: both phones show the same 4 pictures", f"{ca} | {cb}")
        await hang(A); await B.wait_for_timeout(1500)
        await call(A, M1, m1); await call(M2, B, bid); ca, cb = await code(A), await code(B)
        report("C2", bool(ca) and bool(cb) and ca != cb, "Call code, agency relaying the call: pictures DIFFER (the tap is exposed)",
               f"Alice sees {ca} | Bob sees {cb}")
        media = await A.evaluate("""(async () => { const s = await call.pc.getStats(); let o = {}; s.forEach(x => {
            if (x.type === 'transport') o.dtls = x.dtlsState, o.cipher = x.srtpCipher, o.tls = x.tlsVersion; }); return o; })()""")
        report("C3", media.get("dtls") == "connected" and bool(media.get("cipher")), "Call audio is DTLS-SRTP encrypted end to end", str(media))
        await hang(A); await hang(M2)

        report("E", not errs, "No crashes on any phone during the attacks", "; ".join(errs[:3]))
        ok = sum(1 for r in RESULTS if r[1]); print(f"\n{ok}/{len(RESULTS)} passed"); await b.close()

asyncio.run(main())
