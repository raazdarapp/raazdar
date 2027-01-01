#!/usr/bin/env python3
"""Builds the static Raazdar website into public/site/. {{TOKENS}} are filled by the server from site/config.json."""
import os, html, json, re, datetime
SITE = "https://raazdar.app"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/public"
PAGES = []  # (path, priority, changefreq) for the sitemap
ORG = {"@type": "Organization", "@id": SITE + "/#org", "name": "Hyperviz Labs", "brand": {"@type": "Brand", "name": "Raazdar"}, "url": SITE, "logo": SITE + "/icon-192.png",
       "address": {"@type": "PostalAddress", "addressLocality": "Ludhiana", "addressRegion": "Punjab", "addressCountry": "IN"}, "email": "privacy@raazdar.app", "contactPoint": {"@type": "ContactPoint", "email": "privacy@raazdar.app", "contactType": "customer support", "areaServed": "IN", "availableLanguage": ["en", "hi"]}, "founder": {"@type": "Person", "name": "Mohit Sharma"}, "alternateName": "Raazdar (Hyperviz Labs)", "knowsAbout": ["end-to-end encryption", "private messaging", "post-quantum cryptography"],
       "sameAs": ["https://github.com/raazdarapp/raazdar", "https://www.instagram.com/raazdarapp/"]}
def strip(h): return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", h)).replace("&nbsp;", " ").replace("&amp;", "&").strip()
def faq_ld(items, lang="en"): return {"@type": "FAQPage", "inLanguage": lang, "mainEntity": [{"@type": "Question", "name": strip(q), "acceptedAnswer": {"@type": "Answer", "text": strip(a)}} for q, a in items]}
def crumbs(path, name): return {"@type": "BreadcrumbList", "itemListElement": [{"@type": "ListItem", "position": 1, "name": "Raazdar", "item": SITE + "/"}, {"@type": "ListItem", "position": 2, "name": name, "item": SITE + path}]}
OUT = "/home/claude/ghostchat/public/site"

I = {  # line icons
 "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
 "x": '<path d="M6 6l12 12M18 6 6 18"/>',
 "id": '<rect x="3" y="5" width="18" height="14" rx="3"/><circle cx="9" cy="11" r="2.2"/><path d="M5.8 16c.6-1.5 1.8-2.3 3.2-2.3s2.6.8 3.2 2.3M15 10h3M15 13.5h3"/>',
 "seal": '<path d="M4 7.5 12 3l8 4.5v9L12 21l-8-4.5z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/>',
 "atom": '<circle cx="12" cy="12" r="1.6"/><ellipse cx="12" cy="12" rx="9" ry="3.6"/><ellipse cx="12" cy="12" rx="9" ry="3.6" transform="rotate(60 12 12)"/><ellipse cx="12" cy="12" rx="9" ry="3.6" transform="rotate(120 12 12)"/>',
 "key": '<circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M16 7l2.5 2.5M14 9l2 2"/>',
 "timer": '<circle cx="12" cy="13" r="7.5"/><path d="M12 9v4l2.5 2M9.5 2.5h5"/>',
 "siren": '<path d="M7 18v-6a5 5 0 0 1 10 0v6M5 18h14v3H5zM12 3v2M4.5 6l1.4 1.4M19.5 6l-1.4 1.4"/>',
 "ghost": '<path d="M12 3a7 7 0 0 0-7 7v10l2.3-1.8L9.7 20l2.3-1.8 2.3 1.8 2.4-1.8L19 20V10a7 7 0 0 0-7-7z"/><circle cx="9.5" cy="10.5" r=".8"/><circle cx="14.5" cy="10.5" r=".8"/>',
 "mic": '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5.5 11a6.5 6.5 0 0 0 13 0M12 17.5V21"/>',
 "save": '<path d="M12 3v12M7 10l5 5 5-5M4 19h16"/>',
 "onion": '<path d="M12 3c-1 3-6 6-6 11a6 6 0 0 0 12 0c0-5-5-8-6-11z"/><path d="M12 9c-1 2-3 3.5-3 6a3 3 0 0 0 6 0c0-2.5-2-4-3-6z"/>',
 "server": '<rect x="4" y="4" width="16" height="7" rx="2"/><rect x="4" y="13" width="16" height="7" rx="2"/><path d="M8 7.5h.01M8 16.5h.01"/>',
 "lock": '<path d="M7 10V7a5 5 0 0 1 10 0v3"/><rect x="4.5" y="10" width="15" height="11" rx="2.5"/>',
 "fp": '<path d="M4.5 13v-1a7.5 7.5 0 0 1 12.6-5.5M19.5 12v1.5M8 12a4 4 0 0 1 8 0v1.5c0 2.6-.6 5-1.8 7M12 12v1.5c0 3-.8 5.6-2.3 7.7M6.5 17.5a14 14 0 0 0 .7-3.8"/>',
 "eye": '<path d="M3 3l18 18M10.6 6.2A9.8 9.8 0 0 1 12 6c5 0 8.5 4.2 9.5 6-.5.9-1.6 2.5-3.3 3.8M6.4 7.6C4.6 8.9 3.3 10.7 2.5 12c1 1.8 4.5 6 9.5 6 1.4 0 2.7-.3 3.8-.8"/>',
 "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5M16 4.8a3.5 3.5 0 0 1 0 6.4M18.2 14.8c1.9.8 3 2.5 3.3 5.2"/>',
 "qr": '<rect x="3.5" y="3.5" width="6.5" height="6.5" rx="1.2"/><rect x="14" y="3.5" width="6.5" height="6.5" rx="1.2"/><rect x="3.5" y="14" width="6.5" height="6.5" rx="1.2"/><path d="M14 14h2.5v2.5H14zM18 18h2.5v2.5H18z"/>',
 "chat": '<path d="M4 18.5V7a3 3 0 0 1 3-3h10a3 3 0 0 1 3 3v7a3 3 0 0 1-3 3H8.5z"/>',
 "shield": '<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.4 7.5 9.5 4.3-1.1 7.5-4.9 7.5-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
 "phone": '<rect x="6.5" y="2.5" width="11" height="19" rx="3"/><path d="M10.5 18.5h3"/>',
 "apple": '<path d="M16.5 13.2c0-2.6 2.1-3.8 2.2-3.9a4.8 4.8 0 0 0-3.8-2c-1.6-.2-3.1.9-3.9.9s-2-.9-3.4-.9a5 5 0 0 0-4.2 2.6c-1.8 3.1-.5 7.7 1.3 10.2.9 1.2 1.9 2.6 3.2 2.5 1.3 0 1.8-.8 3.3-.8s2 .8 3.4.8 2.2-1.3 3-2.5a10 10 0 0 0 1.4-2.8 4.3 4.3 0 0 1-2.5-4.1zM14 5.3a4.4 4.4 0 0 0 1-3.3 4.6 4.6 0 0 0-3 1.6 4.2 4.2 0 0 0-1.1 3.1A3.8 3.8 0 0 0 14 5.3z"/>',
 "android": '<path d="M5 10h14v8a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2zM7.5 10a4.5 4.5 0 0 1 9 0M8 4.5l1.5 2M16 4.5l-1.5 2M2.5 11v5M21.5 11v5"/><circle cx="9.5" cy="8" r=".5"/><circle cx="14.5" cy="8" r=".5"/>',
 "desktop": '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
 "doc": '<path d="M6 3h8l5 5v13H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
 "mail": '<rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="m4 7 8 6 8-6"/>',
 "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
 "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
 "noads": '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
 "code": '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
 "india": '<path d="M4 20h16M6 20V10M18 20V10M12 20V10M3 10l9-6 9 6"/>',
}
def ic(n, cls="i"): return f'<svg class="{cls}" viewBox="0 0 24 24">{I[n]}</svg>'

NAV = [("/features", "Features"), ("/security", "Security"), ("/for-business", "For firms"), ("/plus", "Pricing"), ("/download", "Download"), ("/faq", "FAQ")]

HI_MAP = {"/": "/hi", "/faq": "/hi/faq", "/privacy": "/hi/privacy"}
EN_MAP = {v: k for k, v in HI_MAP.items()}
def page(path, title, desc, body, active="", lang="en", ld=None, crumb=None, prio=0.6, freq="monthly", index=True):
    nav = "".join(f'<a href="{h}"{" class=\"on\"" if h == active else ""}>{t}</a>' for h, t in NAV)
    if lang == "hi": nav = "".join(f'<a href="{h}">{t}</a>' for h, t in [("/features", "विशेषताएँ"), ("/security", "सुरक्षा"), ("/download", "डाउनलोड"), ("/hi/faq", "सवाल-जवाब")])
    alt = (EN_MAP.get(path, "/") if lang == "hi" else HI_MAP.get(path, "/hi"))
    langlink = f'<a class="lang-link" href="{alt}" hreflang="{"en" if lang == "hi" else "hi"}">{"English" if lang == "hi" else "हिन्दी"}</a>'
    mnav = "".join(f'<a href="{h}">{t}</a>' for h, t in NAV) + '<a href="/about">About</a><a href="/privacy">Privacy</a><a href="/contact">Contact</a>' + langlink
    url = SITE + path
    if index and path != "/404": PAGES.append((path, prio, freq))
    alts = ""
    pair = HI_MAP.get(path) if lang == "en" else EN_MAP.get(path)
    if pair:
        en, hi = (path, pair) if lang == "en" else (pair, path)
        alts = f'<link rel="alternate" hreflang="en-IN" href="{SITE}{en}" />\n<link rel="alternate" hreflang="hi-IN" href="{SITE}{hi}" />\n<link rel="alternate" hreflang="x-default" href="{SITE}{en}" />\n'
    base = [ORG] + ([] if any(isinstance(x, dict) and x.get("@id") in (SITE + "/#app", SITE + "/#site") for x in (ld or [])) else [WEBSITE_REF, APP_REF])
    graph = base + ([crumbs(path, crumb)] if crumb else []) + (ld or [])
    ldjson = json.dumps({"@context": "https://schema.org", "@graph": graph}, ensure_ascii=False).replace("</", "<\\/")
    return f'''<!doctype html>
<html lang="{"hi-IN" if lang == "hi" else "en-IN"}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<title>{html.escape(title)}</title>
<meta name="description" content="{html.escape(desc)}" />
<meta name="robots" content="{"index, follow, max-image-preview:large, max-snippet:-1" if index else "noindex, follow"}" />
<link rel="canonical" href="{url}" />
{alts}<meta name="theme-color" content="#09090a" />
<meta name="referrer" content="strict-origin-when-cross-origin" />
<meta property="og:type" content="website" />
<meta property="og:site_name" content="Raazdar" />
<meta property="og:locale" content="{"hi_IN" if lang == "hi" else "en_IN"}" />
<meta property="og:url" content="{url}" />
<meta property="og:title" content="{html.escape(title)}" />
<meta property="og:description" content="{html.escape(desc)}" />
<meta property="og:image" content="{SITE}/site/img/og.png" />
<meta property="og:image:width" content="1200" />
<meta property="og:image:height" content="630" />
<meta property="og:image:alt" content="Raazdar: private messaging with no phone number" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="{html.escape(title)}" />
<meta name="twitter:description" content="{html.escape(desc)}" />
<meta name="twitter:image" content="{SITE}/site/img/og.png" />
<script type="application/ld+json">{ldjson}</script>
<link rel="icon" href="/icon.svg" />
<link rel="apple-touch-icon" href="/icon-180.png" />
<link rel="stylesheet" href="/site/site.css" />
<script src="/site/site.js"></script>
</head>
<body>
<header class="hdr">
  <div class="wrap">
    <a class="brand" href="/"><img src="/icon.svg" alt="" />Raazdar</a>
    <nav class="nav">{nav}</nav>
    <div class="hdr-cta">{langlink}<a class="btn ghost sm" href="/signin">{"साइन इन" if lang == "hi" else "Sign in"}</a><a class="btn gold sm" href="/signin" data-open>{"Raazdar खोलें" if lang == "hi" else "Open Raazdar"}</a></div>
    <button class="burger" id="burger" aria-label="Menu" aria-expanded="false">{ic("menu")}</button>
  </div>
</header>
<div class="mnav" id="mnav">{mnav}<a class="btn gold" href="/signin" data-open>Open Raazdar</a></div>
<main>
{body}
</main>
<footer class="ftr">
  <div class="wrap">
    <div class="cols">
      <div><a class="brand" href="/"><img src="/icon.svg" alt="" />Raazdar</a><p>Private messaging with no phone number, no email and no name. Built in India for the Digital Personal Data Protection Act, 2023.</p></div>
      <div><h5>Product</h5><a href="/features">Features</a><a href="/security">Security</a><a href="/quantum">Post-quantum</a><a href="/plus">Pricing</a><a href="/download">Download</a><a href="/changelog">What's new</a></div>
      <div><h5>Use cases</h5><a href="/whatsapp-alternative">WhatsApp alternative</a><a href="/scam-check">Scam message checker</a><a href="/for-business">For law &amp; CA firms</a><a href="/private">For families &amp; family offices</a><a href="/hi">हिन्दी में Raazdar</a></div>
      <div><h5>Company</h5><a href="/about">About &amp; our promises</a><a href="/transparency">Transparency report</a><a href="/press">Press kit</a><a href="/status">Status</a><a href="/bug-bounty">Bug bounty</a><a href="/audit">Audits</a><a href="/faq">FAQ</a><a href="/contact">Contact &amp; grievances</a><a href="/report">Report a problem</a></div>
      <div><h5>Legal</h5><a href="/privacy">Privacy notice</a><a href="/hi/privacy">गोपनीयता सूचना (हिन्दी)</a><a href="/terms">Terms of use</a><a href="/law-enforcement">Law enforcement requests</a><a href="/child-safety">Child safety</a><a href="/contact#grievance">Grievance officer</a></div>
    </div>
    <div class="bottom"><span>© 2026 {{{{COMPANY}}}}. All rights reserved.</span><span>No cookies · No trackers · No ads</span></div>
  </div>
</footer>
</body>
</html>
'''

WEBSITE_REF = {"@type": "WebSite", "@id": SITE + "/#site", "name": "Raazdar", "url": SITE}
APP_REF = {"@type": "SoftwareApplication", "@id": SITE + "/#app", "name": "Raazdar", "sameAs": ["https://www.wikidata.org/wiki/Q142340984"], "applicationCategory": "CommunicationApplication", "operatingSystem": "iOS, Android, Windows, macOS, Linux, Web", "url": SITE, "offers": {"@type": "Offer", "price": "0", "priceCurrency": "INR"}}
def write(name, content):
    with open(os.path.join(OUT, name), "w") as f: f.write(content)

APP = {"@type": "SoftwareApplication", "@id": SITE + "/#app", "name": "Raazdar", "alternateName": ["Raazdar app", "Raazdar Messenger", "Raazdar private messenger", "राज़दार"], "disambiguatingDescription": "Raazdar is a private messaging app made by Hyperviz Labs in Ludhiana, India. It is not the Hindi film Raazdar, the Urdu novel Raazdar Muhabbat or a song of that name.", "softwareVersion": "7.18.1", "datePublished": "2026-11-27", "sameAs": ["https://www.wikidata.org/wiki/Q142340984", "https://github.com/raazdarapp/raazdar"], "screenshot": SITE + "/site/img/shot-chat.webp", "image": SITE + "/icon-512.png", "applicationCategory": "CommunicationApplication", "operatingSystem": "iOS, Android, Windows, macOS, Linux, Web",
  "description": "Private messenger with no phone number, email or name. End-to-end and post-quantum encrypted chats, calls and files, sealed sender, scam checker and panic wipe.", "url": SITE, "downloadUrl": SITE + "/download", "inLanguage": ["en-IN", "hi-IN"],
  "publisher": {"@id": SITE + "/#org"}, "isAccessibleForFree": True,
  "offers": [{"@type": "Offer", "name": "Free", "price": "0", "priceCurrency": "INR"}, {"@type": "Offer", "name": "Raazdar Plus (1 month)", "price": "79", "priceCurrency": "INR"}, {"@type": "Offer", "name": "Raazdar Plus (1 year)", "price": "699", "priceCurrency": "INR"}, {"@type": "Offer", "name": "Raazdar Work (per colleague, 1 month, founding price until 31 March 2027)", "price": "199", "priceCurrency": "INR", "priceValidUntil": "2027-03-31"}],
  "featureList": ["No phone number or email", "Group invite links", "Calls that reconnect after network changes", "Delivery confirmed by the recipient's phone", "End-to-end encryption", "Post-quantum encryption (ML-KEM-1024 + P-384)", "Post-quantum voice and video calls", "Sealed sender", "Voice, video and group calls", "Disappearing messages", "Scam message checker", "Panic wipe and duress passcode", "Decoy account", "Works over Tor"]}
WEBSITE = {"@type": "WebSite", "@id": SITE + "/#site", "name": "Raazdar", "alternateName": ["Raazdar app", "raazdar.app", "Raazdar Messenger"], "about": {"@id": SITE + "/#app"}, "url": SITE, "inLanguage": "en-IN", "publisher": {"@id": SITE + "/#org"}}
# ------------------------------------------------------------------ HOME
FEATS = [
 ("id", "No phone, no email", "Sign up with nothing. You get a random 16-character ID that isn't linked to you in any way."),
 ("seal", "Sealed sender", "Every message travels in an anonymous envelope. Even our server can't tell who sent it."),
 ("atom", "Post-quantum encryption", "Hybrid ML-KEM-1024 and P-384, so messages recorded today stay locked against tomorrow's quantum computers."),
 ("key", "A new key for every message", "A Signal-style double ratchet changes keys with each message. One leaked key unlocks nothing else."),
 ("timer", "Disappearing & view-once", "Messages that erase themselves on both phones, and photos that vanish after one look."),
 ("siren", "Panic button", "Hold the lock for two seconds, or type a duress passcode, and everything on this phone is erased. Your contacts' Raazdar apps are asked to erase your chats too."),
 ("ghost", "Decoy account", "Under pressure, a second passcode opens a harmless decoy account that looks completely real."),
 ("mic", "Calls, voice, photos & files", "Encrypted voice and video calls, group calls, voice notes, files up to 25&nbsp;MB (64&nbsp;MB with Plus), groups with invite links, replies and reactions. Calls carry on when you switch between Wi-Fi and mobile data. Photos are stripped of location data."),
 ("check", "Messages that don't get lost", "Your phone keeps each message until the other phone confirms it arrived. If our server restarts, your app sends again whatever wasn't delivered. <a href=\"/status\">Live status</a>."),
 ("shield", "Scam shield", "Fake invitation apps and disguised files are blocked, and “Is this safe?” spots India's common scam messages and links. It all runs on your phone."),
 ("desktop", "Phone, computer, tablet", "Use the same ID on up to 4 more devices. Each one gets its own keys and its own sealed copy of every message."),
 ("onion", "Hide your IP with one switch", "Tor is built into the Android app: turn on “Hide my IP” and not even we can see where you connect from."),
 ("lock", "Sign out, or vanish", "Lock the app, sign out of one device, or erase everything in two seconds. Your choice, every time."),
 ("chat", "Bring your WhatsApp people", "Invite friends in one tap on WhatsApp, and import your old WhatsApp chats and photos. They're read on your phone and stay there."),
 ("fp", "Fingerprint & Face ID unlock", "Open Raazdar with your fingerprint (Android) or Face ID (iPhone). Your passcode stays in the phone's secure chip and is never uploaded."),
 ("phone", "Calls that just work", "“Calling…” turns to “Ringing…” when their phone rings, the microphone is asked for right on the call screen, and a video call without a camera carries on as voice."),
 ("code", "Updates you can trust", "The apps update themselves, but only with code signed by a key that never touches our server. A hacked server can't slip spyware into your phone."),
]
def feat_cards(items, cls="g4"):
    return f'<div class="grid {cls}">' + "".join(f'<div class="card rv"><div class="ico">{ic(i)}</div><h3>{t}</h3><p>{d}</p></div>' for i, t, d in items) + "</div>"

CMP = [
 ("Phone number or email required", False, True),
 ("Server can see who messages whom", False, True),
 ("Post-quantum encryption", True, None),
 ("Panic wipe & duress passcode", True, False),
 ("Decoy account for when you are forced to unlock", True, False),
 ("Tor built in: hide your IP with one switch", True, False),
 ("Built-in scam message checker", True, False),
 ("Ads, trackers or analytics", False, None),
]
def cell(v, desired, us=False):
    cls = "us " if us else ""
    if v is None: return f'<td class="{cls}muted">Varies</td>'
    good = v == desired
    return f'<td class="{cls}{"yes" if good else "no"}">{ic("check" if good else "x")} {"Yes" if v else "No"}</td>'
def cmp_table():
    rows = ""
    for label, us, them in CMP:
        rows += f'<tr><td>{label}</td>{cell(us, us, True)}{cell(them, us)}</tr>'
    return f'<div class="tbl-wrap rv"><table class="cmp"><thead><tr><th></th><th class="us">Raazdar</th><th>Typical messengers</th></tr></thead><tbody>{rows}</tbody></table></div>'

FAQ = [
 ("What is Raazdar?", "<p>Raazdar is a free, private messenger from India that works <b>without a phone number, email or name</b>. Messages, files and calls are end-to-end encrypted with post-quantum cryptography, and the server can't see who sent a message (sealed sender). It runs on iPhone, Android, Windows, Mac and Linux, and is built for India's DPDP Act, 2023. <i>Raazdar</i> means “keeper of secrets”.</p>"),
 ("Is Raazdar the film or the novel “Raazdar Muhabbat”?", "<p>No. Raazdar (raazdar.app) is a private messaging app made by Hyperviz Labs in Ludhiana, India. The word “raazdar” means “keeper of secrets” in Hindi and Urdu, which is why it is also the name of a Hindi film, an Urdu novel and some songs, but the app has nothing to do with them.</p>"),
 ("Is Raazdar a good WhatsApp alternative?", "<p>Yes, if privacy matters to you. Like WhatsApp it has chats, groups, voice notes, files and voice and video calls. Unlike WhatsApp it needs no phone number, has no ads or Meta AI, can't see who sends you a message, and keeps no record of who calls whom. <a href=\"/whatsapp-alternative\">See the full comparison</a>.</p>"),
 ("Is Raazdar free?", "Yes. Messaging, calls, encryption and every safety feature are free, forever. <a href=\"/plus\">Raazdar Plus</a> adds bigger files and groups and a few extras; <b>Raazdar Work</b> adds an admin console for offices."),
 ("Does paying link my identity to my account?", "<p>No. After you pay for Plus, your own browser makes a secret code and our server signs it blind, without ever seeing it. When you redeem the code, the server can tell it's genuine but not which payment it came from. Your plan is then a signed pass stored inside your encrypted app. <a href=\"/whitepaper#codes\">How blind codes work</a>.</p>"),
 ("Do I really not need a phone number?", "<p>Yes. Raazdar never asks for a phone number, email, name or contacts. When you sign up, your phone creates a random ID and a set of encryption keys. That ID is all anyone, including us, ever sees.</p>"),
 ("Can Raazdar read my messages?", "<p>No. Messages are encrypted on your phone and can only be decrypted on the recipient's phone. Our server only ever holds sealed envelopes it cannot open, and it deletes them once they're delivered (or after 7 days).</p>"),
 ("What happens if I forget my passcode?", "<p>Nobody can recover it, not even us. That's the price of real privacy. Keep an <b>encrypted backup</b> (You → Encrypted backup) somewhere safe; you can restore it with your passcode on any device.</p>"),
 ("How is this different from other private messengers?", "<p>Most messengers still tie your account to a phone number, and some now offer number-free sign-up only as a paid or beta option. Raazdar has never needed one, and it's free. It also hides the sender from the server (sealed sender), uses post-quantum encryption, works over Tor, and adds protection for people at risk: a panic wipe, duress passcode, auto-erase and a decoy account.</p>"),
 ("Does it work on iPhone and Android?", "<p>Yes. On Android, install the app (or use the browser). On iPhone, open Raazdar in Safari and add it to your Home Screen today; the iPhone app, with Face ID unlock, is on its way to the App Store. Until then, allow the microphone and camera once for raazdar.app in Safari (<b>aA → Website Settings → Allow</b>), or Safari asks on every call. It also works on any computer. See <a href=\"/download\">Download</a>.</p>"),
 ("What does the panic button do?", "<p>Holding the lock button for two seconds (or typing your duress passcode) erases your keys, chats and settings from this device instantly. It cannot be undone.</p><p>If <b>Remote erase</b> is on, Raazdar also sends your contacts' Raazdar apps an encrypted instruction to delete your conversations. Their app carries it out the next time it is online. No app can undo a screenshot, a photo of the screen or a file someone already saved outside Raazdar, so for very sensitive chats also use disappearing messages and view-once photos.</p>"),
 ("Does Raazdar need a VPN?", "<p>No. Your messages are already end-to-end encrypted, and calls already hide your IP address from the other person. A VPN only moves the question of who sees your IP address to the VPN company, and VPN companies serving India must keep users' names and IP addresses for five years under CERT-In's 2022 directions. If you need to hide your IP address, turn on <b>You → Security → Hide my IP (Tor)</b> in the Android app, or use our Tor (.onion) address in a browser: Tor hides your IP address from everyone, including us, and keeps no records.</p>"),
 ("Do I have to type my passcode every time I refresh the page?", "<p>No. In a browser, Raazdar stays unlocked across a refresh (or an update) until your auto-lock time has passed. Closing the tab, pressing Lock, auto-lock, sign-out and panic always ask for the passcode again. Change the time or switch this off in <b>You → Unlock &amp; auto-lock</b>.</p>"),
 ("Can I use Raazdar on my computer as well as my phone?", "<p>Yes. On your phone open <b>You → Linked devices → Link a new device</b>, then scan the QR code with the computer's camera or open the one-time link there (or choose “Restore from encrypted backup” and paste it) and enter your passcode. You can link up to 4 devices. Each device gets its own keys and every message is sealed separately for each one, end to end. Your ID and safety number stay the same. Remove a device from the same screen at any time, and it erases itself.</p>"),
 ("What does “Hide my IP” do?", "<p>It runs Tor inside the Android app and sends all of Raazdar's traffic through it, so our server and anyone watching your Wi-Fi can't see your IP address or location. It is safe by design: until Tor has connected, the app sends nothing at all, so nothing slips out directly. Messages get a second or two slower. Calls can't travel through Tor, so when you start a call the app asks to switch Hide my IP off for that call only and turns it back on when the call ends. Even then, the other person never sees your IP address: every call goes through our relay.</p><p><b>On iPhone:</b> open You → Security → <b>Hide my IP (Tor)</b>. One tap links <b>Onion Browser</b> (free, the Tor Project's recommended iPhone browser) as a second device at our Tor address; use it for messages and keep calls in Safari.</p>"),
 ("Is it safe to use Raazdar on public Wi-Fi?", "<p>Yes, for what you say. On café, airport or hotel Wi-Fi, the network owner can only see that you connect to raazdar.app, not your messages, contacts or calls. Even someone controlling the network can't read or change messages: we test exactly this attack, and your safety number would expose any interference.</p><p>Still, on public Wi-Fi: install Raazdar from our site or app store only (never from a link someone sends), ignore pop-ups asking you to install a \"certificate\" or \"update\", and use the Tor address if you don't want the network to know you use Raazdar.</p>"),
 ("Does Raazdar work without internet?", "<p>Partly. In the Android app, Raazdar can pass your already-encrypted messages phone to phone over Bluetooth when there is no internet (menu → Offline Bluetooth). Phones in between can carry messages for others but can't read them. It works over short distances (roughly the same room or building), for text messages, not calls or large files. On iPhone and computers you need an internet connection.</p>"),
 ("Who can see that I use Raazdar?", "<p>Your internet provider can see that you use Raazdar, but never what you write or say. To hide even that, turn on <b>Hide my IP</b> in the Android app, or use our Tor address. See <a href=\"/security\">Security</a> for the details.</p>"),
 ("Is Raazdar legal to use in India?", "<p>Yes. Private, encrypted communication is lawful. Using Raazdar for anything illegal is not, and is prohibited by our <a href=\"/terms\">Terms</a>. We follow the Digital Personal Data Protection Act, 2023 and the IT Act, 2000.</p>"),
 ("How do you make money without selling data?", "<p>From optional paid plans, never from your data. <b>Raazdar Plus</b> (₹79 a month or ₹699 a year) adds bigger files, group calls, scheduled messages, folders and more. <b>Raazdar Work</b> (₹249 per colleague a month<span class=\"fnd\">; ₹199 founding price until 31 March 2027</span>) gives offices an admin console. Firms can also license a self-hosted server. The free app has no ads, ever. <a href=\"/plus\">See pricing</a>.</p>"),
 ("How do my friends find me if there are no phone numbers?", "<p>You invite them. Open <b>You → Invite a friend → Invite on WhatsApp</b>: WhatsApp opens with a ready message and your private Raazdar link. When they tap it, they can message you straight away. You can also show them your QR code. If they have the Raazdar Android app, the link and QR code open straight in the app. The link only carries your anonymous ID.</p>"),
 ("Can I bring my WhatsApp chats to Raazdar?", "<p>Yes. In WhatsApp, open the chat and choose <b>⋮ → More → Export chat</b> (include media if you want the photos). On Android, pick <b>Raazdar</b> from the list. On iPhone, save the export to Files, then open Raazdar → <b>You → Import WhatsApp chat</b>. Your old messages and photos appear in the Raazdar chat you choose. The file is read on your phone and nothing is uploaded or sent to the other person.</p>"),
 ("Can I unlock Raazdar with my fingerprint or Face ID?", "<p>Yes: <b>You → Unlock &amp; auto-lock</b>. Your passcode is locked in the phone's secure chip and only comes out after your fingerprint or face. It never leaves the phone, and it is deleted if anyone adds a new fingerprint or face. A duress passcode still works: tap <b>Use passcode</b> and type it.</p>"),
 ("How does the app update? Could a hacked server push a bad update?", "<p>The Android and iPhone apps carry their own code and update themselves in the background. Every update is signed with a key that is kept on GitHub, not on our server, and the app checks the signature and every file before using it. An older version is never accepted, and if a new version fails to start, the app goes back to the version it was installed with. So even someone who took over our server couldn't push spyware to your phone.</p>"),
 ("How do I move Raazdar to a new phone?", "<p>Open You → <b>Move to a new device</b>. Scan the QR code (or open the link) on the new phone and enter your passcode. The link works once and expires in 10 minutes. Then erase the old phone.</p>"),
 ("Will I get notifications when the app is closed?", "<p>Yes. <b>Android app:</b> turn on You → Ring when closed. Calls then ring like a normal phone call and new messages show “New message”, even when Raazdar is closed. It uses a quiet private connection to the Raazdar server, not Google, and pauses while Hide my IP is on. <b>In a browser:</b> turn on You → Notifications. On iPhone, add Raazdar to your Home Screen first. Notices only ever say “Incoming Raazdar call” or “New message”, never a name or message.</p>"),
 ("Are calls encrypted? Can the other person see my IP address?", "<p>Calls are end-to-end encrypted. The call is set up inside your encrypted chat, so nobody can slip into the middle, and the audio and video are encrypted between the two phones. On top of that, every sound and video frame is encrypted a second time with a fresh key that travels inside your post-quantum chat, so a recording of the call can't be opened later even by a quantum computer (the call screen says “Post-quantum” when both phones have it). Every call goes through our relay, so neither of you learns the other's IP address. The relay can't hear or see the call and keeps no logs. Calls are switched off on the Tor address, because a call can't travel over Tor without revealing your IP. With Plus or Work you can also make group calls: voice with up to 8 people, video with up to 4.</p>"),
 ("Is Raazdar safe from quantum computers and AI code-breaking?", "<p>Raazdar was built post-quantum from day one. Every chat starts with ML-KEM-1024, the NIST post-quantum standard at its strongest level, combined with classic P-384, and keeps refreshing its keys with ML-KEM about every hour. The sealed-sender envelope and, since version 7.10, every voice, video and group call are protected the same way. A message or call recorded today can't be opened later unless someone breaks <b>both</b> the classic and the post-quantum maths. No app can honestly promise to be “AI-proof”; what we promise is to use the strongest published standards and update quickly. <a href=\"/quantum\">The full picture</a>.</p>"),
 ("Is Raazdar's encryption “military grade”?", "<p>“Military grade” is a marketing phrase, not a standard, so we don't use it. The real benchmark is the US NSA's <b>CNSA 2.0</b> suite for classified systems. Raazdar's chats, calls, files, backups and letters use the algorithms it names: ML-KEM-1024 (combined with P-384), AES-256 and SHA-384, and your vault is locked with Argon2id. Identities and app updates are also signed with ML-DSA-87, and the app's connection to our server has its own ML-KEM-1024 layer. What's left at a lower level (some web requests, which browsers limit to ML-KEM-768) carries no messages, and is listed openly. <a href=\"/security#inventory\">See every key and algorithm</a>.</p>"),
 ("Does Raazdar keep a record of my calls?", "<p>No. Our server keeps no call logs: not who called whom, when, or for how long. Your call history exists only inside the encrypted app on your phone and your contact's phone, and it is gone when you delete the chat or use the emergency erase.</p>"),
 ("Can someone hack my phone by sending me a photo, video or invitation?", "<p>Photos and videos can't run programs by themselves. Scams like fake wedding invitations work by sending an <b>app</b> (an .apk file) dressed up as a card or PDF, or a link. Raazdar's Safe Media shield checks what every file really is, not what its name says. Disguised apps are blocked, other apps get a clear warning, and every photo is rebuilt from its pixels so nothing can hide inside it. From people you haven't added, photos stay hidden, files stay locked and links are flagged until you accept the chat. All of this happens on your phone; our server never sees your files.</p>"),
 ("What is a safety number, and how does it protect my chats and calls?", "<p>Every Raazdar ID is made from its owner's secret key, so our server can't quietly swap in a fake. The safety number protects against the other risk: being given the wrong ID in the first place. Open a chat, tap ⋮ → Verify safety number, and compare the 60 digits with your contact in person or on a video call. If they match, tap Mark as verified and a ✓ appears by their name. During every call, both phones also show a 4-picture <b>call code</b> made from that call's encryption keys. Read the pictures to each other: if they're the same, no one is in the middle of the call.</p>"),
 ("Can Raazdar tell if a scammer is watching my screen?", "<p>On Android 15 and newer, the Raazdar app warns you the moment your screen is being recorded or shared, and it blacks out its own screen anyway. The Security tab also warns about remote-control apps (like AnyDesk or TeamViewer) and apps that can read and tap your screen, which scammers and banking malware use. This check happens only on your phone.</p>"),
 ("How big a file can I send?", "<p>Up to 25&nbsp;MB on the free plan and 64&nbsp;MB with Plus, including videos. Files over 1&nbsp;MB are encrypted on your phone and parked on our server, which can't open them, until your contact downloads them. They are deleted after 7 days.</p>"),
 ("Is there a desktop app?", "<p>Yes, for Windows, Mac and Linux. It blocks screenshots of its window and only ever opens Raazdar. You can also simply use Raazdar in any modern browser.</p>"),
 ("Has Raazdar been independently audited?", "<p>Not yet. Our code is public and goes through regular internal security testing (OWASP and VAPT), and we publish the results. An independent audit by an outside firm is planned, and we will publish its report in full.</p>"),
 ("How do I delete my account?", "<p>Open Raazdar → You → Privacy &amp; your data → <b>Withdraw consent &amp; erase account</b>. Your keys and chats are wiped from the device, your ID is removed from our server, and your contacts' Raazdar apps can be asked to erase your chats as well.</p>"),
 ("How does the scam checker work?", "<p>Long-press any message and tap <b>Is this safe?</b>, or paste a suspicious SMS or link in You → Check a message or link. Raazdar looks for the signs of common Indian scams (fake KYC updates, electricity-cut threats, “digital arrest”, parcel and lottery scams, task jobs, OTP and UPI-PIN tricks, fake bank links and disguised APK files) and explains what it found. Obvious scams are flagged automatically. The check runs on your phone; nothing is sent anywhere. <a href=\"/scam-check\">Learn more</a>.</p>"),
 ("What is Raazdar Work?", "<p>Raazdar Work is for law firms, CA firms, clinics and offices. Admins add and remove colleagues, set office rules (disappearing messages, no forwarding, no saving files), label outsiders “External” to stop fake-boss scams, and can erase Raazdar on a lost phone if the colleague agreed. Admins can never read anyone's chats, and the console makes a signed confidentiality record for clients and auditors. We can set it up for your firm in 48 hours. <a href=\"/for-business\">See Raazdar Work</a>.</p>"),
 ("Can clients message me without setting up an account?", "<p>Yes. With Plus or Work, share your <b>guest link</b>. Your client taps it, types their name and can message you straight away, with no passcode or phone number. Guest accounts erase themselves after 30 days without use.</p>"),
 ("Who makes Raazdar?", "<p>Raazdar is made by Hyperviz Labs in Ludhiana, Punjab, India. The code is public under the AGPL-3.0 licence at <a href=\"https://github.com/raazdarapp/raazdar\" rel=\"noopener\">github.com/raazdarapp/raazdar</a>.</p>"),
]
def faq_html(items): return '<div class="faq">' + "".join(f"<details class=\"rv\"><summary>{q}</summary>{a}</details>" for q, a in items) + "</div>"

home = f'''
<section class="hero">
  <div class="wrap">
    <div>
      <span class="eyebrow"><i></i>Post-quantum · Sealed sender · No phone number</span>
      <h1>Your secrets<br><span class="gold-text">stay yours.</span></h1>
      <p class="lead">Raazdar is a private messenger made in India that needs no phone number, no email and no name. Every message and call is end-to-end encrypted, and even our own server can't see who sent it.</p>
      <div class="cta-row"><a class="btn gold" href="/download" data-dl>Download the app {ic("save")}</a><a class="btn ghost" href="/signin" data-open>Open in browser {ic("arrow")}</a></div>
      <p class="small muted hero-firm"><a href="/quantum">Dec 2026: the US asked everyone to move to post-quantum encryption. Raazdar's chats, calls and backups already use the NSA's CNSA 2.0 algorithms {ic("arrow")}</a></p>
      <p class="small muted hero-firm">Running a law firm, CA practice or clinic? <a href="/for-business">We'll make your office confidential in 48 hours {ic("arrow")}</a></p>
      <div class="trust"><span>{ic("check")}No phone or email</span><span>{ic("check")}No ads or trackers</span><span>{ic("check")}iPhone, Android &amp; desktop</span></div>
    </div>
    <div class="phones">
      <div class="phone p1"><img src="/site/img/shot-chat.webp" alt="A Raazdar conversation with a reply, a reaction, a PDF and a voice note" /></div>
      <div class="phone p2"><img src="/site/img/shot-list.webp" alt="The Raazdar chat list" /></div>
    </div>
  </div>
</section>

<section class="tstrip" aria-label="Why you can trust Raazdar">
  <div class="wrap">
    <a href="https://github.com/raazdarapp/raazdar" rel="noopener">{ic("code")}<span><b>Open source</b>Read every line on GitHub</span></a>
    <a href="/security#tested">{ic("shield")}<span><b>Attack-tested</b>23 interception attacks blocked</span></a>
    <a href="/whitepaper">{ic("atom")}<span><b>Published protocol</b>How the encryption works</span></a>
    <a href="/transparency">{ic("eye")}<span><b>Transparency report</b>What we hold, what we've been asked</span></a>
    <a href="/privacy">{ic("lock")}<span><b>DPDP Act, 2023</b>Grievance officer in India</span></a>
  </div>
</section>

<section class="s">
  <div class="wrap">
    <div class="s-head rv"><span class="eyebrow">Built differently</span><h2>Private by design.<br>Not by promise.</h2><p>Most apps ask you to trust them with your data. Raazdar is built so there's nothing to trust us with.</p></div>
    <div class="grid g3 big3">
      <div class="card rv"><div class="ico">{ic("id")}</div><h3>We don't know who you are</h3><p>No phone number, email, name, contacts or location. Your identity is a random ID your phone creates.</p></div>
      <div class="card rv"><div class="ico">{ic("server")}</div><h3>Our server knows almost nothing</h3><p>It can't read your messages or see who sent them. It runs in memory only and deletes envelopes after delivery.</p></div>
      <div class="card rv"><div class="ico">{ic("key")}</div><h3>Only you hold the keys</h3><p>Keys are made and kept on your device, locked by your passcode. There's no copy anywhere else.</p></div>
    </div>
  </div>
</section>

<section class="s alt">
  <div class="wrap">
    <div class="s-head rv"><span class="eyebrow">Features</span><h2>Everything you expect.<br><span class="gold-text">Plus what others won't build.</span></h2><p>A complete messenger, with protections designed for people who can't afford a leak.</p></div>
    {feat_cards(FEATS)}
    <p class="center rv" style=""><a class="btn ghost" href="/features">Explore all features {ic("arrow")}</a></p>
  </div>
</section>

<section class="s" id="how">
  <div class="wrap">
    <div class="s-head rv"><span class="eyebrow">How it works</span><h2>Private in under a minute.</h2><p>No forms, no verification codes, no waiting.</p></div>
    <div class="grid g3 steps">
      <div class="card step rv"><h3>Create your private ID</h3><p>Pick a passcode. Your phone generates your ID and encryption keys in seconds. Nothing personal is asked.</p></div>
      <div class="card step rv"><h3>Share your QR code</h3><p>Let someone scan your code or send them your invite link. Only people you give it to can find you.</p></div>
      <div class="card step rv"><h3>Talk without a trace</h3><p>Chat, call it a day, and let messages disappear. If you ever need to, one long press erases everything.</p></div>
    </div>
  </div>
</section>

<section class="s alt">
  <div class="wrap">
    <div class="s-head rv"><span class="eyebrow">Compare</span><h2>What sets Raazdar apart</h2><p>How Raazdar compares with the messaging apps most people use every day.</p></div>
    {cmp_table()}
    <p class="small muted center">“Typical messengers” describes common mainstream apps; features vary between apps and versions.</p>
  </div>
</section>

<section class="s">
  <div class="wrap">
    <div class="band rv">
      <div>
        <span class="eyebrow">Security centre</span>
        <h2>See exactly how protected you are.</h2>
        <p>Raazdar scores your setup and shows what's left: a backup, a duress passcode, auto-erase, remote erase. One tap fixes each.</p>
        <p><a class="btn ghost" href="/security">How our security works {ic("arrow")}</a></p>
      </div>
      <div class="shot"><div class="phone"><img src="/site/img/shot-security.webp" alt="Raazdar security centre with a protection score" /></div></div>
    </div>
    <div class="stats">
      <div class="stat rv"><b class="gold-text">0</b><span>phone numbers stored</span></div>
      <div class="stat rv"><b class="gold-text">1024</b><span>ML-KEM security level</span></div>
      <div class="stat rv"><b class="gold-text">1</b><span>key per message</span></div>
      <div class="stat rv"><b class="gold-text">2s</b><span>to erase everything</span></div>
    </div>
  </div>
</section>

<section class="s alt">
  <div class="wrap">
    <div class="grid g3 uses">
      <a class="card rv" href="/whatsapp-alternative"><div class="ico">{ic("chat")}</div><h3>A WhatsApp alternative without a phone number</h3><p>How Raazdar compares with WhatsApp, Signal and Telegram, honestly.</p></a>
      <a class="card rv" href="/scam-check"><div class="ico">{ic("shield")}</div><h3>Check a message for scams</h3><p>The scams Indians get every day, and how Raazdar flags them on your phone.</p></a>
      <a class="card rv" href="/for-business"><div class="ico">{ic("users")}</div><h3>For law firms, CAs &amp; offices</h3><p>Client conversations confidential in 48 hours, set up by us, with a signed record to show clients and auditors.</p></a>
    </div>
  </div>
</section>

<section class="s">
  <div class="wrap">
    <div class="s-head rv"><span class="eyebrow">Questions</span><h2>Good questions, honest answers</h2></div>
    {faq_html(FAQ[:5])}
    <p class="center"><a class="btn ghost" href="/faq">All questions {ic("arrow")}</a></p>
  </div>
</section>

<section class="final">
  <div class="wrap">
    <img src="/icon.svg" alt="" />
    <h2>Your conversations are yours.<br><span class="gold-text">Keep them that way.</span></h2>
    <p>Free. No phone number. Ready in under a minute.</p>
    <div class="cta-row" style=""><a class="btn gold" href="/signin" data-open>Open Raazdar {ic("arrow")}</a><a class="btn ghost" href="/download">Get the app</a></div>
  </div>
</section>
'''
home = home.replace(' style=""', "")
write("index.html", page("/", "Raazdar App: Private Messenger Without a Phone Number (India)", "Raazdar is a free private messenger app from India with no phone number, email or name. End-to-end encrypted chats, calls and files, a scam checker and panic wipe. Made in India.", home, ld=[WEBSITE, APP, faq_ld(FAQ[:5])], prio=1.0, freq="weekly"))

# ------------------------------------------------------------------ FEATURES
def split(eyebrow, title, text, bullets, img, alt, rev=False):
    lis = "".join(f"<li>{ic('check')}<span>{b}</span></li>" for b in bullets)
    return f'''<div class="split{' rev' if rev else ''}"><div class="rv"><span class="eyebrow">{eyebrow}</span><h2>{title}</h2><p>{text}</p><ul>{lis}</ul></div>
<div class="shot rv"><div class="phone"><img src="/site/img/{img}" alt="{alt}" /></div></div></div>'''
features = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Features</span><h1>A complete messenger.<br><span class="gold-text">Built to forget.</span></h1><p>Everything you use every day, rebuilt so that nothing about you is collected, kept or exposed.</p></div></section>
<section class="s"><div class="wrap">
{split("Messaging", "Everything you'd expect. Nothing you'd regret.", "Rich, fast messaging, with every message, photo, file and voice note end-to-end encrypted before it leaves your phone.",
 ["Replies, reactions and starred messages", "Polls, @mentions and contact cards", "Mute and archive chats", "Screen sharing in video calls on computers", "Voice messages at 1.5× and 2× speed", "Encrypted voice and video calls that hide your IP address", "Voice messages, videos and documents up to 25&nbsp;MB", "Photos cleaned of location, camera and time data", "Groups where the server can't even tell a group exists", "Group voice calls (up to 8) and video calls (up to 4) with Plus", "Edit, pin, forward and select several messages; call history and a Calls tab", "Scheduled messages, reminders and chat folders with Plus", "Search, pin and filter chats"], "shot-chat.webp", "A Raazdar conversation")}
{split("Identity", "Your identity is a random ID. Nothing more.", "No phone number, no email, no contact upload. Share your QR code or invite link only with people you choose.",
 ["16-character random ID made on your device", "A unique pattern avatar instead of a photo", "Safety numbers to verify a contact in person", "Nickname optional, seen only inside encrypted messages"], "shot-you.webp", "Raazdar profile page with an anonymous ID", True)}
{split("Protection", "Built for the moment things go wrong.", "Designed with journalists, lawyers and anyone under pressure in mind.",
 ["Fingerprint or Face ID unlock, with your passcode kept in the phone's secure chip", "Panic: hold the lock two seconds to erase everything", "Sign out of one device without deleting your account", "Duress passcode that silently wipes instead of unlocking", "Auto-erase if the app isn't opened for days", "Remote erase: asks contacts' apps to delete your chats", "A believable decoy account", "Disappearing messages and view-once photos", "“Is this safe?” scam checker for messages, links and files, on your phone"], "shot-security.webp", "Raazdar security centre")}
</div></section>
<section class="s alt"><div class="wrap">
<div class="s-head rv"><span class="eyebrow">And more</span><h2>The details that matter</h2></div>
{feat_cards([
 ("desktop", "Linked devices", "Use the same ID on a computer or tablet too, up to 4 more devices. Each device has its own keys; remove one any time and it erases itself."),
 ("save", "Move phones safely", "Move to a new phone with a one-time QR link (works once, expires in 10 minutes), or restore an encrypted backup with your passcode."),
 ("onion", "Hide my IP (Tor)", "One switch in the Android app sends everything through Tor. On iPhone, You → Security → Hide my IP links Onion Browser in one tap. On a computer, open our .onion address in Tor Browser."),
 ("lock", "Locked vault", "Everything on your device is encrypted with your passcode. Ten wrong tries and it erases itself."),
 ("noads", "No ads, no analytics", "No trackers, no cookies, no third-party code. The website and app contain none."),
 ("users", "Private groups", "Every member gets a separately encrypted copy, so the server never sees a group."),
 ("qr", "QR invites", "Add someone by scanning their code. No directory, no search, no way to be found by strangers."),
 ("phone", "Works everywhere", "iPhone, Android, Windows, Mac, Linux and any browser. Install it on your home screen like an app."),
 ("india", "Built for India's DPDP Act", "Clear notice, real consent, your rights honoured, and a named grievance officer."),
 ("users", "Raazdar Work for offices", "Admins, office rules, “External” labels against fake-boss scams, remote erase of lost phones and a signed confidentiality record. We can set it all up for you. <a href=\"/for-business\">For firms</a>."),
 ("chat", "Guest links for clients", "Clients message you with one tap: no passcode, no phone number. Guest accounts erase themselves after 30 days."),
 ("chat", "Invite on WhatsApp", "No phone numbers means friends can't find you by accident. One tap sends them your private link in a ready WhatsApp message."),
 ("save", "Import WhatsApp chats", "Export a chat from WhatsApp and open it in Raazdar: old messages and photos land in the chat you choose, and stay on your phone."),
 ("fp", "Fingerprint & Face ID", "Unlock with your fingerprint (Android) or Face ID (iPhone). The passcode stays in the phone's secure chip; a new fingerprint or face deletes it."),
 ("phone", "Calls like you expect", "“Calling…” becomes “Ringing…” when their phone rings. Microphone and camera are asked for on the call screen, with Settings one tap away if they were refused."),
 ("code", "Updates you can trust", "The phone apps update themselves, but only with code signed by a key that's never on our server. If an update fails to start, the app goes back by itself."),
])}
</div></section>
<section class="final"><div class="wrap"><h2>Try it in under a minute.</h2><p>No sign-up form. No phone number. Free.</p><a class="btn gold" href="/signin" data-open>Open Raazdar {ic("arrow")}</a></div></section>
'''
write("features.html", page("/features", "Raazdar Features: Encrypted Chats, Calls & Scam Shield", "Encrypted chats, voice and video calls, group calls, files, disappearing messages, scam checker, panic wipe, decoy account and more, with no phone number.", features, "/features", ld=[APP], crumb="Features", prio=0.9))

# ------------------------------------------------------------------ SECURITY
security = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Security</span><h1>How Raazdar<br><span class="gold-text">keeps you private</span></h1><p>A plain-language tour of what protects you, and an honest list of what can't.</p></div></section>
<section class="s"><div class="wrap">
{feat_cards([
 ("atom", "Post-quantum, start to finish", "Every message envelope, and a post-quantum ratchet that refreshes your keys about every hour, also use ML-KEM. Each conversation starts with ML-KEM-1024 (the NIST post-quantum standard at its strongest level) combined with P-384 elliptic-curve Diffie-Hellman. An attacker would have to break both. <a href=\"/quantum\">Raazdar and the quantum threat</a>"),
 ("shield", "Post-quantum identities", "Every account has an ML-DSA-87 key (the NSA's CNSA 2.0 signature) next to its classic one. It signs your prekeys, your linked computers and the start of every conversation, and your contacts' apps pin it, so a swapped key is caught."),
 ("phone", "Post-quantum calls", "Every audio and video frame is encrypted a second time (AES-256-GCM) with a fresh key made for that call, which travels inside your post-quantum chat. Recorded calls stay locked even if the standard call encryption is broken one day."),
 ("key", "Double ratchet", "Like Signal, keys move forward with every message and old keys are destroyed, giving forward secrecy and recovery after compromise."),
 ("seal", "Sealed sender", "The outer envelope is encrypted to the recipient with a fresh one-time key. The server sees only the destination, never the sender."),
 ("lock", "AES-256-GCM everywhere", "Messages, files, voice notes and your on-device vault are encrypted with authenticated AES-256."),
 ("server", "Memory-only server", "Our relay keeps no messages, keys or users' IDs on disk. Undelivered envelopes are deleted after 7 days; delivered ones immediately. The exceptions: an ID named in an abuse report you send us (kept with the report, up to 180 days), and a keyed fingerprint of an ID that linked a device or was erased, so a removed device can't bring it back."),
 ("eye", "Traffic padding & cover noise", "Messages are padded to fixed sizes and your app sends random dummy traffic, so activity is hard to infer."),
 ("shield", "Signed, rotating prekeys", "Prekeys are signed by your identity key and rotate daily, so a server can't swap in its own keys unnoticed. Compare safety numbers to be sure."),
 ("onion", "Tor, built in", "Turn on “Hide my IP” in the Android app, or open our .onion address, and no one, not your ISP and not us, learns your IP address. Nothing is sent until Tor is connected. (Calls can't use Tor; they go through our private relay instead.)"),
 ("code", "Tested & public", "Our code is public on GitHub, and our <a href=\"/whitepaper\">protocol is published</a>. Our November 2026 internal security assessment (OWASP and VAPT) is on the Transparency page. An independent audit is planned."),
], "g3")}
</div></section>
<section class="s alt"><div class="wrap">
<div class="s-head rv"><span class="eyebrow">What the server sees</span><h2>Almost nothing.</h2><p>Here is everything that passes through our server, and what it can learn.</p></div>
<div class="tbl-wrap rv"><table class="cmp"><thead><tr><th>Item</th><th class="us">Can the server read it?</th><th>Kept for</th></tr></thead><tbody>
<tr><td>Message text, photos, files, voice</td><td class="us">{ic("x")} No, end-to-end encrypted</td><td>Until delivered, max 7 days</td></tr>
<tr><td>Who sent a message</td><td class="us">{ic("x")} No, sealed sender</td><td>Never known</td></tr>
<tr><td>Your nickname</td><td class="us">{ic("x")} No, inside encrypted messages</td><td>Never stored</td></tr>
<tr><td>Your anonymous ID &amp; public keys</td><td class="us">{ic("check")} Yes, needed to deliver to you</td><td>While your account exists (memory only)</td></tr>
<tr><td>Your linked devices</td><td class="us">{ic("check")} Random 6-letter device names and their public keys, signed by your ID</td><td>Until you remove the device (memory only)</td></tr>
<tr><td>Your IP address</td><td class="us">Briefly, to keep the connection open. Hidden entirely with “Hide my IP” or the Tor address</td><td>Not logged</td></tr>
</tbody></table></div>
</div></section>

<section class="s alt" id="threats"><div class="wrap">
<div class="s-head rv"><span class="eyebrow">Threat model</span><h2>What Raazdar protects against, and what it can't.</h2><p>Plain answers to "what if…", including the cases where no app can help.</p></div>
<div class="tbl-wrap rv"><table class="cmp tm"><thead><tr><th>If this happens…</th><th>Protected?</th><th>Why</th></tr></thead><tbody>
<tr><td>Our server is seized, hacked or ordered to hand over data</td><td class="yes">Yes, for content and senders</td><td>It holds no message history, can't read envelopes and doesn't know who sent them. It does see which IDs are online, which ID a message is for, sizes in fixed steps, and times.</td></tr>
<tr><td>Whoever runs the server turns hostile: swaps keys, changes or replays messages, pretends to be your contact</td><td class="yes">Yes, in the apps</td><td>Keys are checked against the ID itself and signed, and messages are authenticated. We test this with <a href="#tested">23 attacks</a>. In the web and desktop versions, a hostile server could change the app's code itself.</td></tr>
<tr><td>Someone takes over our server and tries to push a fake app update</td><td class="yes">Yes, in the Android and iPhone apps</td><td>Updates are only installed if they're signed with Raazdar's update key, which is kept on GitHub and never on the server. The app checks the signature and every file, refuses older versions, and goes back to its built-in version if a new one fails to start.</td></tr>
<tr><td>Your internet provider or Wi-Fi owner watches your traffic</td><td class="yes">Yes</td><td>Everything is encrypted, and the connection to our server uses post-quantum HTTPS (X25519MLKEM768) with current browsers and the Android and desktop apps. They can see that you connect to Raazdar, unless you use the Tor address.</td></tr>
<tr><td>Police get both people's internet records (IPDR) from the mobile operator</td><td class="part">Partly</td><td>By law, operators keep a record of when your phone connects to which server, for two years. These records never show what was said or written. Messages travel on a connection that stays open, so they are hard to match, and with Hide my IP the records show only Tor. Calls can't go through Tor: if both phones are watched, a call that starts and ends at the same moment on both can suggest the two were talking.</td></tr>
<tr><td>Someone sends you a doctored invite link or QR code, putting themselves in the middle</td><td class="part">If you check</td><td>Messages flow, but your safety number and call pictures won't match your contact's. Compare them once, in person or on a video call.</td></tr>
<tr><td>Someone tricks you into linking their computer to your account (a fake QR code or link)</td><td class="part">If you check</td><td>Only you can link a device, from You → Linked devices on your own phone, and the link needs your passcode. Never scan or open a Raazdar link someone else sends you, and remove any device you don't recognise; it is cut off at once.</td></tr>
<tr><td>Your phone is stolen while locked</td><td class="part">With a strong passcode</td><td>Everything is encrypted with your passcode (Argon2id with 46 MiB of memory per guess, then AES-256), which makes guessing with graphics cards slow and expensive. A short passcode can be guessed offline; use a few random words.</td></tr>
<tr><td>You're forced to unlock the app</td><td class="part">Partly</td><td>A duress passcode silently erases everything, and a decoy account can show an empty app. Whether that helps depends on the situation.</td></tr>
<tr><td>A powerful future quantum computer (or new maths found by AI) and traffic recorded today</td><td class="yes">Yes, for messages and calls</td><td>Every key exchange, every message envelope and a regularly refreshed ratchet use ML-KEM-1024 (NIST FIPS 203, the level the NSA requires) together with P-384, and every call frame is encrypted again with a key sent that way. Identities are also signed with ML-DSA-87. Calls with an older app version use standard encryption, and the call screen won't say “Post-quantum”. <a href="/quantum">More</a></td></tr>
<tr><td>Your payment for Plus is linked to your ID</td><td class="yes">Yes</td><td>Plus codes are signed blind: our server never sees the code it signs, so it can't connect a payment to the ID that redeems it. <a href="/whitepaper#codes">How</a></td></tr>
<tr><td>Spyware is installed on your phone</td><td class="no">No</td><td>Spyware sees what you see. Keep your phone updated, don't install apps sent in chats, and use Raazdar's device check.</td></tr>
<tr><td>The other person screenshots or photographs your messages</td><td class="no">No</td><td>The Android app blocks screenshots, but nothing stops a second camera. Use view-once photos and disappearing messages.</td></tr>
</tbody></table></div>
</div></section>
<section class="s" id="inventory"><div class="wrap">
<div class="s-head rv"><span class="eyebrow">Every key, listed</span><h2>The cryptography inventory.</h2><p>“Military grade” isn't a real standard. The closest real benchmark is the US NSA's CNSA 2.0 suite for classified systems, so here is every key and algorithm in Raazdar measured against it.</p></div>
<div class="tbl-wrap rv"><table class="cmp tm"><thead><tr><th>What it protects</th><th>Algorithm</th><th>Meets CNSA 2.0?</th></tr></thead><tbody>
<tr><td>Starting a chat, and every message envelope</td><td>ECDH P-384 + ML-KEM-1024 (hybrid)</td><td class="yes">Yes</td></tr>
<tr><td>Keys refreshed during a chat</td><td>Double ratchet (P-384) + post-quantum ratchet (ML-KEM-1024)</td><td class="yes">Yes</td></tr>
<tr><td>Messages, files, voice notes, calls</td><td>AES-256-GCM, a new key per message, file and call</td><td class="yes">Yes</td></tr>
<tr><td>Key derivation and hashing</td><td>HKDF-SHA-384, HMAC-SHA-384, SHA-384</td><td class="yes">Yes</td></tr>
<tr><td>Your vault and backups</td><td>Argon2id (46 MiB) → AES-256-GCM</td><td class="yes">Yes (as strong as your passcode)</td></tr>
<tr><td>Legacy letters</td><td>P-384 + ML-KEM-1024 identity key</td><td class="yes">Yes</td></tr>
<tr><td>Move and link-device transfers</td><td>256-bit random key, AES-256-GCM</td><td class="yes">Yes</td></tr>
<tr><td>The app's connection to our server</td><td>TLS 1.3 (X25519MLKEM768) and, inside it, a channel set up with a fresh ML-KEM-1024 key per connection, AES-256-GCM</td><td class="yes">Yes</td></tr>
<tr><td>Proving an ID is genuine</td><td>ECDSA P-384 + ML-DSA-87 on prekeys, device lists and the start of every conversation; pinned once seen</td><td class="yes">Yes</td></tr>
<tr><td>App updates</td><td>ECDSA P-256 + ML-DSA-87 co-signature, checked by the installed app before anything is installed</td><td class="yes">Yes (since 7.14.0)</td></tr>
<tr><td>Plus and Work passes</td><td>ECDSA P-384 + HMAC-SHA-384 server key; blind Plus codes capped at the number paid for</td><td class="yes">Yes</td></tr>
<tr><td>Notification wake-ups (browsers)</td><td>Web Push standard (P-256, AES-128-GCM) with an AES-256-GCM layer inside</td><td class="yes">Yes</td></tr>
<tr><td>Other web requests (looking up a contact's keys, uploads, payments)</td><td>TLS 1.3 with X25519MLKEM768</td><td class="part">Hybrid post-quantum at the 768 level, the most browsers support</td></tr>
<tr><td>Work seat certificates; Android wake-up line</td><td>Your firm's P-384 key; HTTPS (768)</td><td class="part">Classic or 768-level; they carry no messages or content</td></tr>
</tbody></table></div>
<p class="small muted">CNSA 2.0 lists ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512. Every key is used in hybrid with a classic one, so a flaw in either alone breaks nothing. CNSA 2.0 also requires government validation of products for classified use, which no consumer app has; this table is about the algorithms. The app packages themselves are signed by Google and Apple's systems with their own keys. Updated 6 December 2026, version 7.13.</p>
</div></section>
<section class="s" id="tested"><div class="wrap prose">
<h2>How we test it</h2>
<p>Every change runs three public test suites on GitHub:</p>
<ul>
<li><b>Hostile server and network (23 attacks).</b> We put a relay we control between two phones and play an agency that runs the server: it serves fake keys, swaps keys mid-chat, strips the post-quantum key, records all traffic, flips bits, replays messages, impersonates a contact and relays a whole chat and call. Every attack is refused, unreadable, or exposed by the safety number and call pictures. <a href="https://github.com/raazdarapp/raazdar/blob/main/security/mitm_agency_result.txt" rel="noopener">Latest results</a>.</li>
<li><b>The server, from outside (32 attacks):</b> forged sign-ups and logins, overload, oversized and malformed data, payments and admin access.</li>
<li><b>A malicious user (11 attacks):</b> booby-trapped messages, fake group admins, disguised APK files and more.</li>
<li><b>Signed updates (17 checks):</b> forged and altered signatures, files changed after signing, replays, downgrades, files changed on the phone, and a version that won't start.</li>
</ul>
<p>These are our own tests, not an independent audit. An independent audit is planned, and its report will be published.</p>
</div></section>
<section class="s"><div class="wrap prose" style="padding-bottom:0">
<h2>Honest limits</h2>
<p>No tool makes you invisible on its own. Raazdar can't protect you if:</p>
<ul>
<li><b>Your device is compromised.</b> Spyware on your phone can read the screen. Keep your phone updated and locked.</li>
<li><b>Someone uses your unlocked computer.</b> In a browser, Raazdar stays unlocked across a page refresh until your auto-lock time, so the passcode isn't asked again within that time. Press Lock before you walk away, or switch this off in You → Unlock &amp; auto-lock.</li>
<li><b>Someone knows your passcode.</b> Use a few random words, and set a duress passcode for emergencies.</li>
<li><b>The other person shares your messages.</b> They can photograph their screen. Use disappearing messages and view-once photos.</li>
<li><b>You need to hide <i>that</i> two people talk, from a mobile operator.</b> Operators keep records of when your phone connects to which server (IPDR), for two years. They never show content, but a call between two watched phones can be matched by its start and end times. Hide my IP covers messages; calls can't go through Tor.</li>
<li><b>You use the normal web address and need to hide your IP.</b> The fast address shows your IP to our hosting provider. For full anonymity use the <a href="/download#tor">Tor address</a>.</li>
<li><b>You use the web or desktop version.</b> These load Raazdar's code from our server each time, so whoever controlled the server could change it. The Android app (and the iPhone app, coming to the App Store) carries its code inside and only accepts updates signed with a key our server never has. High-risk users should use the phone app.</li>
</ul>
<p>Found a vulnerability? Please tell us privately at <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>. We respond to every report.</p>
</div></section>
<section class="final"><div class="wrap"><h2>Privacy you can verify.</h2><p>Compare safety numbers with a contact and see it for yourself.</p><a class="btn gold" href="/signin" data-open>Open Raazdar {ic("arrow")}</a></div></section>
'''.replace(' style="padding-bottom:0"', "")
# ------------------------------------------------------------------ QUANTUM (Dec 2026)
q_faq = [
 ("Has RSA-2048, or the encryption behind HTTPS, been broken?", "<p>No. As of December 2026 no one has publicly shown RSA-2048 or the elliptic-curve keys used by websites being broken, by AI or by a quantum computer. Posts saying “HTTPS is dead” are not true. The US government's own statement of 2 December 2026 says recent AI advances are not an immediate and widespread threat to the cryptography in use, while asking everyone to move to post-quantum standards quickly.</p>"),
 ("What did Anthropic's AI find?", "<p>On 30 November 2026 Anthropic published research, found with unreleased Claude models, describing a quantum algorithm that attacks the maths behind ML-KEM and ML-DSA faster than before, but only at key sizes far larger than anyone uses. It needs a large quantum computer that doesn't exist, and outside cryptographers called its cost “galactic” for real key sizes. Anthropic still calls ML-KEM one of the strongest public-key algorithms available. What it shows is that AI can now find new attacks on encryption maths, which is why the advice is to move fast and to combine two kinds of lock.</p>"),
 ("Raazdar uses ML-KEM. Does that research affect it?", "<p>Not in practice. The speed-up only applies when a part of the maths called the ring degree grows, and ML-KEM keeps it fixed at 256, so ML-KEM-1024 and ML-KEM-768 as Raazdar uses them are untouched. And Raazdar never relies on ML-KEM alone: every key is a mix of ML-KEM-768 <b>and</b> P-384, so someone would have to break both. If a standard ever does weaken, signed app updates let us change it within hours.</p>"),
 ("What is “harvest now, decrypt later”?", "<p>Recording encrypted traffic today and storing it until a future computer, or new maths, can open it. It is why the encryption you choose today matters for secrets that must stay secret for years: client files, medical details, business plans, family matters. Raazdar's post-quantum keys are designed so that a recording of your chats and calls stays locked.</p>"),
 ("Is anything in Raazdar not post-quantum yet?", "<p>Very little, and we list it. Since version 7.13 identities and app updates are also signed with ML-DSA-87, and the app's connection to our server has its own ML-KEM-1024 layer. What remains at a lower level is some web requests (browsers only offer ML-KEM-768 today), the Android wake-up line and Work seat certificates. None of them carries your messages. Calls with someone on an older app version use standard call encryption, and the call screen won't show “Post-quantum”. <a href=\"/security#inventory\">Every key, listed</a>.</p>"),
]
quantum = f"""
<section class="phead"><div class="wrap"><span class="eyebrow">December 2026</span><h1>Raazdar and the<br><span class="gold-text">quantum threat</span></h1><p>What really happened this week, what is and isn't broken, and exactly which parts of Raazdar are post-quantum.</p></div></section>
<section class="s"><div class="wrap prose">
<h2>What happened</h2>
<ul>
<li><b>30 November:</b> Anthropic published research, found with its AI, on a new quantum attack against the maths behind ML-KEM and ML-DSA, the new post-quantum standards. It works only at key sizes far larger than any in use and needs a quantum computer that doesn't exist.</li>
<li><b>2 December:</b> the US National Security Agency, CISA and the White House cyber office said AI companies had disclosed discoveries affecting some cryptography in use, without naming them. They said this is <i>not</i> an immediate and widespread threat, and asked everyone to move to post-quantum cryptography quickly. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle backed the call.</li>
<li><b>3 December:</b> Cloudflare moved its deadline to be fully post-quantum from 2029 to 2027.</li>
</ul>
<p>Nothing you use has been shown to be broken. But the direction is clear: encryption that relies only on the classic maths (RSA, elliptic curves) has an expiry date, and anything recorded today could be opened when that date comes.</p>
</div></section>
<section class="s alt"><div class="wrap">
<div class="s-head rv"><span class="eyebrow">Inside Raazdar</span><h2>What is post-quantum, part by part.</h2><p>“Hybrid” means two locks at once: the post-quantum standard ML-KEM-1024 and classic P-384. Someone would have to break both.</p></div>
<div class="tbl-wrap rv"><table class="cmp tm"><thead><tr><th>Part</th><th>Post-quantum?</th><th>How</th></tr></thead><tbody>
<tr><td>Starting a chat</td><td class="yes">Yes</td><td>Hybrid ML-KEM-1024 + P-384 handshake (ML-KEM-768 with someone on an older app version).</td></tr>
<tr><td>Every message after that</td><td class="yes">Yes</td><td>A post-quantum ratchet mixes a fresh ML-KEM-1024 secret into your keys about every hour (or 50 messages), so even a stolen key stops working.</td></tr>
<tr><td>Who sent a message (sealed sender)</td><td class="yes">Yes</td><td>Every envelope gets its own fresh ML-KEM-1024 encapsulation and one-time P-384 key, so a recording doesn't reveal the sender later either.</td></tr>
<tr><td>Voice, video and group calls</td><td class="yes">Yes, new in 7.10</td><td>Every frame is encrypted again with AES-256-GCM using a fresh key made for that call, sent inside the post-quantum chat. Older app versions fall back to standard call encryption, and the call screen says which one you have.</td></tr>
<tr><td>Photos, files, voice notes</td><td class="yes">Yes</td><td>Each file has its own AES-256 key, sent inside a post-quantum message.</td></tr>
<tr><td>The connection to our server (HTTPS)</td><td class="yes">Yes</td><td>Our web server offers the hybrid X25519MLKEM768 key exchange, which current Chrome, Edge, Firefox and Safari use automatically. Older browsers fall back to the classic exchange; your messages are end-to-end encrypted either way.</td></tr>
<tr><td>Your phone's vault and backups</td><td class="yes">Yes</td><td>AES-256, with the key made from your passcode by Argon2id. Quantum computers don't meaningfully weaken 256-bit AES.</td></tr>
<tr><td>Legacy letters (opened months later)</td><td class="yes">Yes</td><td>Sealed to the heir's long-term ML-KEM-1024 key as well as P-384.</td></tr>
<tr><td>Proving an ID is genuine (signatures)</td><td class="yes">Yes, new in 7.13</td><td>P-384 plus ML-DSA-87 (NIST FIPS 204) on every prekey, device list and conversation start. <a href="/security#inventory">Full list</a></td></tr>
</tbody></table></div>
</div></section>
<section class="s"><div class="wrap">
<div class="s-head rv"><span class="eyebrow">Compared</span><h2>Post-quantum chats, by what each maker has published.</h2><p>Checked against each company's own documents on 5 December 2026.</p></div>
<div class="tbl-wrap rv"><table class="cmp"><thead><tr><th></th><th class="us">Raazdar</th><th>Signal</th><th>iMessage</th><th>WhatsApp</th><th>Telegram</th></tr></thead><tbody>
<tr><td>Post-quantum start of chat</td><td class="us yes">{ic("check")} Yes</td><td class="yes">{ic("check")} Yes (2023)</td><td class="yes">{ic("check")} Yes (2024)</td><td class="no">{ic("x")} Not yet*</td><td class="no">{ic("x")} No</td></tr>
<tr><td>Keeps refreshing keys post-quantum</td><td class="us yes">{ic("check")} Yes</td><td class="yes">{ic("check")} Yes (2025)</td><td class="yes">{ic("check")} Yes</td><td class="no">{ic("x")} Not yet*</td><td class="no">{ic("x")} No</td></tr>
<tr><td>Post-quantum identity signatures</td><td class="us yes">{ic("check")} Yes (2026)</td><td class="no">{ic("x")} No, classic*</td><td class="no">{ic("x")} No, classic*</td><td class="no">{ic("x")} No</td><td class="no">{ic("x")} No</td></tr>
<tr><td>Post-quantum calls</td><td class="us yes">{ic("check")} Yes</td><td class="muted">Not published</td><td class="muted">Not published</td><td class="no">{ic("x")} Not yet*</td><td class="no">{ic("x")} No</td></tr>
<tr><td>Works without a phone number</td><td class="us yes">{ic("check")} Yes, free</td><td class="part">Paid beta ($2.99, Android)</td><td class="no">{ic("x")} Apple account</td><td class="no">{ic("x")} No</td><td class="no">{ic("x")} No</td></tr>
<tr><td>Made in India, DPDP Act grievance officer</td><td class="us yes">{ic("check")} Yes</td><td class="no">{ic("x")} No</td><td class="no">{ic("x")} No</td><td class="no">{ic("x")} No</td><td class="no">{ic("x")} No</td></tr>
</tbody></table></div>
<p class="small muted">* WhatsApp's own encryption overview (version 10, 30 October 2026) describes only classic key exchange; Meta has said post-quantum protection is being rolled out. “Not published” means the maker hasn't documented post-quantum protection for calls. Signal's PQXDH specification and Apple's PQ3 description both say authentication still relies on classic elliptic curves; both argue this is fine because a signature can't be broken later from a recording, and we agree it's the less urgent part, but Raazdar does both. Sources: <a href="https://signal.org/blog/spqr/" rel="noopener">Signal</a>, <a href="https://security.apple.com/blog/imessage-pq3/" rel="noopener">Apple</a>, <a href="https://www.whatsapp.com/security/WhatsApp-Security-Whitepaper.pdf" rel="noopener">WhatsApp</a>, <a href="https://core.telegram.org/techfaq" rel="noopener">Telegram</a>, <a href="https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities" rel="noopener">US joint statement</a>, <a href="https://blog.cloudflare.com/project-quantum-leap/" rel="noopener">Cloudflare</a>.</p>
</div></section>
<section class="s alt"><div class="wrap prose">
<h2>What we won't tell you</h2>
<p>We won't call Raazdar “unbreakable” or “AI-proof”. Nobody can promise that about attacks that haven't been found yet. What we do promise: the strongest published standards, always two locks instead of one, a public protocol and code, and signed updates that let us change course within hours if the experts' advice changes.</p>
<p>For law firms, CA firms and clinics this matters most: a client's file has to stay confidential for years, not just today. <a href="/for-business">Raazdar Work</a> brings these protections to your whole office.</p>
</div></section>
<section class="s"><div class="wrap"><div class="s-head rv"><h2>Questions</h2></div>{faq_html(q_faq)}</div></section>
<section class="final"><div class="wrap"><h2>Post-quantum today, not in 2029.</h2><p>Free for everyone, no phone number needed.</p><a class="btn gold" href="/signin" data-open>Open Raazdar {ic("arrow")}</a></div></section>
"""
write("quantum.html", page("/quantum", "Is Raazdar Quantum-Safe? Post-Quantum Chats & Calls (Dec 2026)", "After the US call to move to post-quantum encryption: what is really broken (nothing yet), harvest now decrypt later, and how Raazdar's chats and calls use ML-KEM-1024. Compared with Signal, iMessage, WhatsApp and Telegram.", quantum, "/security", ld=[faq_ld(q_faq), {"@type": "WebPage", "name": "Raazdar and the quantum threat", "about": {"@id": SITE + "/#app"}, "dateModified": "2026-12-05"}], crumb="Post-quantum", prio=0.9, freq="weekly"))

write("security.html", page("/security", "How Raazdar Encryption Works: Post-Quantum, Sealed Sender", "Post-quantum ML-KEM-1024 encryption, double ratchet, sealed sender, a memory-only server and Tor. How Raazdar protects you, and its honest limits.", security, "/security", crumb="Security", prio=0.8))

whitepaper = """
<section class="phead"><div class="wrap"><span class="eyebrow">Protocol</span><h1>The Raazdar protocol<br><span class="gold-text">in full</span></h1><p>Exactly how Raazdar encrypts, delivers and verifies, for security reviewers, auditors and the curious. Version 1, 29 November 2026.</p></div></section>
<section class="s"><div class="wrap prose wp">
<p>This document describes what the code on <a href="https://github.com/raazdarapp/raazdar" rel="noopener">GitHub</a> does. If the two ever disagree, the code is right and this page is a bug: please <a href="mailto:{{EMAIL}}">tell us</a>. Plain-language summaries are on the <a href="/security">Security page</a>.</p>
<h2>Contents</h2>
<ol class="toc"><li><a href="#goals">Goals</a></li><li><a href="#ids">Identity and IDs</a></li><li><a href="#prekeys">Prekeys</a></li><li><a href="#session">Starting a conversation</a></li><li><a href="#ratchet">Double ratchet</a></li><li><a href="#sealed">Sealed sender envelope</a></li><li><a href="#transport">Delivery</a></li><li><a href="#files">Files</a></li><li><a href="#calls">Calls</a></li><li><a href="#verify">Safety numbers and call codes</a></li><li><a href="#device">On the device</a></li><li><a href="#server">The server</a></li><li><a href="#codes">Blind Plus codes</a></li><li><a href="#limits">Known limitations</a></li></ol>

<h2 id="goals">1. Goals</h2>
<p>Only the people in a conversation can read it. The server learns as little as possible: not who you are, not what you say, and not who is talking to whom. A server that turns hostile can stop delivering messages but cannot read them, forge them, or silently put itself in the middle. All primitives are standard and run through the browser's WebCrypto, except ML-KEM-768, ML-KEM-1024, Argon2id and the blind-code curve maths, which use audited open-source libraries bundled with the app.</p>

<h2 id="ids">2. Identity and IDs</h2>
<ul>
<li>Each account has an <b>identity signing key</b> (ECDSA P-384) and an <b>identity Diffie-Hellman key</b> (ECDH P-384), made on the device.</li>
<li>The <b>Raazdar ID</b> is derived from the signing key: the first 10 bytes of SHA-384(signing public key), written as 16 base32 characters (about 79 bits). Nobody, including the server, can give you a different key for an ID without the mismatch being detected.</li>
<li>The identity DH key is signed by the signing key. Clients reject a key bundle whose ID, signature or prekey signature does not check out.</li>
<li>Sign-up requires a small proof of work (SHA-256 with 18 leading zero bits over the public key) to make bulk account creation expensive.</li>
</ul>

<h2 id="prekeys">3. Prekeys</h2>
<p>Each device publishes a <b>signed prekey</b>: an ECDH P-384 key together with an <b>ML-KEM-1024</b> and an <b>ML-KEM-768</b> (NIST FIPS 203) encapsulation key. The identity key signs <code>id ‖ ecdh_pub ‖ kem768_pub</code> and, separately, <code>"rzspk2|" ‖ id ‖ ecdh_pub ‖ kem768_pub ‖ kem1024_pub</code>. Senders use ML-KEM-1024 whenever it is present and correctly signed; the 768 key exists only so apps older than 7.12 keep working. Once a contact has shown an ML-KEM-1024 key, a bundle without one is refused as possible tampering, so a server can't quietly downgrade a conversation. It rotates every 24 hours; old prekey private keys are destroyed after 9 days. There are no one-time prekeys; the sender's fresh ephemeral key and the ratchet provide per-session freshness.</p>

<h2 id="session">4. Starting a conversation</h2>
<p>To start a session with Bob, Alice fetches and verifies his key bundle, then computes:</p>
<pre>e        = fresh ECDH P-384 key pair (Alice)
dh1      = ECDH(e, Bob.prekey)
dh2      = ECDH(Alice.identity_dh, Bob.prekey)
(ct, ss) = ML-KEM-1024.Encaps(Bob.prekey_kem1024)
SK       = HKDF-SHA-384(ikm = dh1 ‖ dh2 ‖ ss, salt = e_pub, info = "gc4-x3dh", 32 bytes)</pre>
<p>An attacker must break both P-384 and ML-KEM-1024 to recover SK. Because dh2 uses Alice's identity key, only the real Alice can produce a session Bob accepts as hers. The handshake values ride along with Alice's messages until Bob replies.</p>

<h2 id="ratchet">5. Double ratchet</h2>
<p>Sessions follow the Signal double ratchet:</p>
<ul>
<li>Root key step: <code>HKDF-SHA-384(dh_output, salt = root_key, info = "gc4-ratchet")</code> → new root key and chain key.</li>
<li>Chain step: message key = HMAC-SHA-384(chain, 0x01)[0..32], next chain = HMAC-SHA-384(chain, 0x02)[0..32].</li>
<li>Each message is AES-256-GCM encrypted with its own message key; the additional data binds the sender ID, recipient ID and the ratchet header.</li>
<li>A new ECDH P-384 ratchet key is used on every turn of the conversation, giving forward secrecy and recovery after a compromise. Up to 300 skipped message keys are kept for out-of-order delivery; at most 3 sessions per contact.</li>
<li>A message that fails to decrypt is dropped silently. It never resets the session, so forged or replayed messages can't disrupt a chat.</li>
<li><b>Post-quantum ratchet.</b> About once an hour (or every 50 messages) in an active chat, each phone advertises a fresh ML-KEM-1024 key in its ratchet header (ML-KEM-768 until the other phone's headers say it supports 1024). At its next ratchet step the other phone encapsulates a new secret to that key and mixes it into the root key together with the ECDH output: <code>RK, CK = HKDF-SHA-384(salt = RK, ikm = ECDH ‖ ML-KEM secret, info = "gc4-ratchet")</code>. The KEM private key is destroyed once used. So the conversation keeps forward secrecy and recovers after a compromise even against an attacker who can break P-384. It is only used once the other phone has advertised a key, so older apps keep working.</li>
</ul>

<h2 id="sealed">6. Sealed sender envelope</h2>
<p>Every ratchet message is wrapped again so the server cannot see the sender:</p>
<pre>e'        = fresh ECDH P-384 key pair
dh1'      = ECDH(e', Bob.prekey)
(ct', ss') = ML-KEM-1024.Encaps(Bob.prekey_kem1024)
outer_key = HKDF-SHA-384(dh1' ‖ ss', salt = e'_pub, info = "gc3-outer")
envelope  = AES-256-GCM(outer_key, pad({ from: Alice.id, ratchet message }), aad = e'_pub ‖ ct')</pre>
<p>The server sees only the recipient ID and the envelope. The sender's ID is inside, and is authenticated by the ratchet session (section 4), not by trust in the envelope: a forged "from" fails to decrypt. Plaintexts are padded to fixed sizes (1, 4, 16 and 64 KB, then larger steps), so short and long messages look the same.</p>

<h2 id="transport">7. Delivery</h2>
<ul>
<li>Each device keeps two WebSocket connections. The <b>inbox</b> socket proves it owns an ID by signing a random server challenge (<code>"gc2-auth:" ‖ nonce</code>) and receives envelopes for that ID. The <b>drop</b> socket sends envelopes and never identifies itself.</li>
<li>The app also sends random <b>cover traffic</b> (sealed envelopes to itself, discarded on arrival) so real activity is harder to see.</li>
<li>Messages are deleted from the server once the recipient acknowledges them, or after 7 days if never delivered.</li>
</ul>
<h3 id="linked">Linked devices</h3>
<ul>
<li>An ID can be open on its main phone and up to 4 linked devices. As with Signal, linked devices share the ID's identity key (so the safety number doesn't change), but each device makes its <b>own</b> signed prekeys and keeps its <b>own</b> double-ratchet session with every contact device. Nothing of the phone's sessions or prekeys is copied.</li>
<li>Senders seal a separate envelope for every device of the recipient and address it <code>ID.device</code>; each device has its own queue and authenticates its inbox socket with the device name added.</li>
<li>The device list is signed by the identity key (<code>"rzdevs1|" ‖ ID ‖ "|" ‖ time ‖ "|" ‖ devices</code>), and each device's prekey id begins with its 6-letter device name and is signed too. Apps ignore devices the identity didn't sign and never accept an older list, so the server can't add a device or bring back a removed one.</li>
<li>Linking uses the same one-time, 10-minute, end-to-end encrypted transfer as moving a phone: the key is in the link (after "#") and never reaches the server, and the account copy is still locked with the passcode. Messages you send on one device are copied to your other devices through the same sealed, per-device sessions.</li>
<li>Removing a device publishes a new signed list; the server drops that device's queue and connections at once and it erases itself. Panic on the main phone also erases every linked device.</li>
</ul>

<h2 id="files">8. Files</h2>
<p>Files over 1 MB are encrypted on the device with a fresh random AES-256-GCM key. The ciphertext is uploaded to the server; the key and a hash travel only inside the end-to-end encrypted message. Uploaded files are deleted after 7 days or after their downloads run out. Photos are re-encoded to remove location and camera data before sending.</p>

<h2 id="calls">9. Calls</h2>
<p>Calls use WebRTC with DTLS-SRTP, so audio and video are encrypted between the two devices. The call set-up messages, including both DTLS certificate fingerprints, travel inside end-to-end encrypted Raazdar messages, so the server cannot substitute its own. Every call is forced through our relay (TURN, relay-only), so neither person learns the other's IP address; the relay forwards encrypted packets it cannot decrypt and keeps no logs. Calls are not offered over Tor.</p>
<p><b>Post-quantum call shield (7.10).</b> DTLS-SRTP sets up its keys with classical elliptic-curve Diffie-Hellman, so a recorded call could in theory be opened by a future quantum computer. Raazdar therefore encrypts every encoded audio and video frame a second time before it reaches DTLS-SRTP, using WebRTC encoded transforms. The caller's phone makes a fresh random 256-bit key for each call and sends it in the call offer, which is itself an end-to-end encrypted message protected by the hybrid ML-KEM-1024 + P-384 ratchet. Each frame is sealed with AES-256-GCM and a fresh random 96-bit nonce; the first codec header bytes (1 for audio, 3 or 10 for VP8 video) stay readable for the packetiser and are bound to the frame as associated data, and shielded video uses VP8. Frames that fail to open are dropped, never played. The answer says whether the other phone supports the shield; if it doesn't, the call uses DTLS-SRTP alone and the screen doesn't say “Post-quantum”. In browsers the key is held in a separate worker. Group calls use one fresh key per call, shared with members in the ring message, on every pair of phones. The key is erased when the call ends.</p>

<h2 id="verify">10. Safety numbers and call codes</h2>
<ul>
<li><b>Safety number:</b> SHA-384 of the two signing public keys, sorted and joined, shown as 12 groups of 5 digits. Both people see the same number only if each holds the other's real key. Marking a contact verified pins their key.</li>
<li><b>Call code:</b> SHA-256 of <code>"raazdar-call|"</code> and the two DTLS fingerprints of that call, sorted, shown as 4 pictures from a set of 64. If someone relays the call in the middle, each side sees different pictures.</li>
</ul>

<h2 id="device">11. On the device</h2>
<ul>
<li>All app data (keys, contacts, chats, settings) is stored encrypted with AES-256-GCM under a key derived from your passcode with <b>Argon2id</b> (RFC 9106; 46 MiB of memory, 1 pass, 1 lane, 16-byte random salt, OWASP's first recommendation). Memory-hard hashing makes each guess cost the attacker real memory, so graphics cards and custom chips gain little. Vaults made before 7.12 used PBKDF2-SHA-384 with 600,000 iterations; they are re-locked with Argon2id at the next unlock. Both vault slots always use the same scheme and size, so a decoy account can't be told apart from the random filler.</li>
<li>Encrypted backups are the vault itself, so they are protected the same way. A backup made with an older version is re-locked with Argon2id when it is restored. We hold no copy and cannot recover a lost passcode.</li>
<li><b>Panic, duress passcode and auto-erase</b> delete the local keys and data. With remote erase on, the app also sends each contact an end-to-end encrypted instruction to delete your conversation; their app carries it out when it next connects. This depends on their app and cannot undo screenshots or copies saved outside Raazdar.</li>
</ul>

<h2 id="pq-sign">11b. Post-quantum signatures and the connection channel (7.13)</h2>
<ul>
<li><b>Identity.</b> Each account has an ML-DSA-87 key (NIST FIPS 204) next to its P-384 identity key. The P-384 key signs <code>"rzdsa1|" ‖ mldsa_pub</code>. The ML-DSA key co-signs every prekey (<code>"rzspk3|" ‖ id ‖ ecdh_pub ‖ kem768_pub ‖ kem1024_pub</code>), the linked-device list, and the start of every conversation (<code>"rzinit1|" ‖ from&gt;to ‖ prekey id ‖ e_pub ‖ ct</code>). Apps pin a contact's ML-DSA key the first time they see it; a missing, different or badly signed one is refused as tampering.</li>
<li><b>App updates.</b> Signed instant updates carry an ECDSA P-256 signature (checked by the Android and iPhone apps' own code) and an ML-DSA-87 co-signature over the same manifest, checked by the installed app before any file is handed over. The ML-DSA key's 32-byte seed exists only as a GitHub secret.</li>
<li><b>Connection channel.</b> For each WebSocket connection the server makes a fresh ML-KEM-1024 key pair and offers the public key in its first frame. The app encapsulates to it; both sides derive two AES-256-GCM keys with HKDF-SHA-384 (one per direction, salted with the connection's random nonce), and every later frame is sealed with a 96-bit counter nonce, so frames can't be replayed, dropped or reordered unnoticed. This runs inside TLS 1.3 (X25519MLKEM768) and protects what TLS protects (which ID connects, who an envelope is for) at the ML-KEM-1024 level. The secret key is erased as soon as it's used.</li>
<li><b>Passes and codes.</b> Plus and Work passes carry an HMAC-SHA-384 under a server secret as well as the server's ECDSA P-384 signature; passes from before 7.13 are reissued with it when shown and stop working without it from 1 June 2027. Blind Plus codes can never be redeemed more times than codes were paid for.</li>
<li><b>Wake-up notices.</b> Browser push messages (RFC 8291) also carry an AES-256-GCM layer under a 256-bit key that only the browser and the server hold.</li>
</ul>
<h2 id="server">12. The server</h2>
<p>The relay keeps users' public keys, queued envelopes and uploaded encrypted files in memory only. It writes no logs of users' requests, IDs or IP addresses. The only addresses it writes down are of requests that are themselves attacks (scanning for configuration files, injection attempts, guessing the owner-panel key), so its security agent, Sentry, can block them; those are kept 30 days. On disk it keeps only: what billing needs, none of it linked to an ID (the serial numbers of used office codes, the random part of used Plus codes, random certificate numbers of removed Work seats, and 7-day payment references); the list of IDs removed for serious abuse; and 180 days of security logs about the server itself (server logins, connections the firewall blocked, and owner-panel actions, including which ID was looked up or removed in answer to a legal request or abuse report). The server signs <b>plan passes</b> (ECDSA P-384) that the app shows to unlock Plus limits; Work seats are certificates signed by the firm's own organisation key, which the server never holds.</p>

<h2 id="codes">13. Blind Plus codes</h2>
<p>Paying for Plus must not tell us who you are in Raazdar. Plus codes therefore use a <b>verifiable oblivious pseudorandom function</b> (VOPRF) on P-384, the idea behind Privacy Pass:</p>
<pre>Server key per plan:  k (secret),  K = k·G (published)
Buyer's browser:      t = 12 random bytes,  r = random scalar
                      B = r·H(plan, t)               H = hash-to-curve (RFC 9380, P-384)
Server (paid order):  Z = k·B,  plus a DLEQ proof that log_G(K) = log_B(Z)
Browser:              checks the proof,  N = r⁻¹·Z = k·H(plan, t)
                      y = SHA-384("RZD-OPRF-v1|plan|" ‖ t ‖ N)[0..12]
Code:                 RZP- ‖ base32(version ‖ plan ‖ t ‖ y)</pre>
<ul>
<li>The server only ever sees B, which is unrelated to t, so when the code is later redeemed it cannot tell which payment it came from, even if it kept every record.</li>
<li>The DLEQ proof (Chaum-Pedersen, Fiat-Shamir with SHA-384) shows the server used its one published key, so it can't use a different key per buyer to recognise them later. Current key fingerprints: <code>/api/vkeys</code>.</li>
<li>Each plan has its own key, so a 1-month payment can't be turned into a 12-month code. Each order can be signed only once, and each code redeemed only once (the server keeps t, never the ID).</li>
<li>Work codes are invoiced to a firm and are ordinary signed codes: a Work purchase is linked to the firm and to the admin who redeems it, never to the colleagues they add.</li>
</ul>

<h2 id="limits">14. Known limitations</h2>
<ul>
<li><b>Linked devices share the identity key</b> (as in Signal). A linked device that is stolen while unlocked can act as you until you remove it, and reactions, edits and deletions don't yet sync between your own devices.</li>
<li><b>No independent audit yet.</b> Our own tests (32 server, 11 user and 23 hostile-server attacks) run on every change; an external audit is planned and will be published.</li>
<li><b>Code delivery on the web and desktop.</b> The web app is loaded from our server, and the desktop apps currently load it too; a hostile server could change that code. The Android app (and the upcoming iPhone app) carries its code inside.</li>
<li><b>Traffic records kept by mobile operators.</b> Indian operators keep IP detail records (IPDR) for two years: when a phone connected to which address and how much data moved. Calls are relayed through our TURN server and can't run over Tor, so two watched phones' records can show a call starting and ending together. Messages ride a long-lived connection and, with Tor, show only a Tor session.</li>
<li><b>Metadata the server still sees:</b> which IDs are online, the recipient of each envelope, approximate sizes and timing, and IP addresses unless you use Tor (not logged).</li>
<li><b>Raazdar IDs themselves are classic.</b> An ID is made from its owner's P-384 key, and the ML-DSA-87 key is vouched for by it. Once your app has seen a contact's ML-DSA key it pins it, so any later swap is caught; for someone you have never talked to, comparing safety numbers in person is still the strongest check.</li>
<li><b>No one-time prekeys.</b> Session start relies on the sender's fresh ephemeral key and the identity DH. A replayed message fails to decrypt and is dropped (this is in our tests).</li>
</ul>
<p>Found a problem? Write to <a href="mailto:{{EMAIL}}">{{EMAIL}}</a> (see also <a href="/.well-known/security.txt">security.txt</a>). We answer every report.</p>
</div></section>
"""
write("whitepaper.html", page("/whitepaper", "Raazdar Protocol Whitepaper: Encryption & Blind Codes", "The Raazdar protocol in full: P-384 and ML-KEM-1024 hybrid key exchange, double ratchet, sealed sender, relay-only calls, safety numbers and blind Plus codes.", whitepaper, "/security", crumb="Protocol whitepaper", prio=0.6))

# ------------------------------------------------------------------ DOWNLOAD
download = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Download</span><h1>Get Raazdar<br><span class="gold-text">on every device</span></h1><p>No app store account needed. Nothing to sign up for.</p></div></section>
<section class="s"><div class="wrap">
<div class="grid g2 dl">
  <div class="card rv"><div class="ico">{ic("apple")}</div><h3>iPhone &amp; iPad</h3><p>The iPhone app, with Face ID unlock, is on its way to the App Store. Until then, install Raazdar to your Home Screen straight from Safari. It opens full-screen like any app.</p>
    <ol><li>Open <b>raazdar.app</b> in <b>Safari</b> and tap <b>Open Raazdar</b>.</li><li>Tap the <b>Share</b> button (square with an arrow).</li><li>Choose <b>Add to Home Screen</b>, then <b>Add</b>.</li></ol>
    <a class="btn gold" href="/signin" data-open>Open in Safari {ic("arrow")}</a></div>
  <div class="card rv" id="android"><div class="ico">{ic("android")}</div><h3>Android</h3><p>Install the app directly. Its code is bundled inside, it blocks screenshots, and it can work over Bluetooth without internet.</p>
    <ol><li>Tap <b>Download APK</b> below.</li><li>Open the file. If asked, allow <b>Install unknown apps</b> for your browser.</li><li>Open Raazdar and create your ID.</li></ol>
    <p class="small">Want to hide your IP address? Turn on <b>You → Security → Hide my IP (Tor)</b>: Tor is built into the app.</p>
    <p class="small"><b>It keeps itself up to date.</b> New versions arrive on their own and are checked against Raazdar's signature first. On the rare occasion a new APK is needed, the app shows a <b>Download</b> button.</p>
    <a class="btn gold" href="/dl/android" rel="nofollow">Download APK {ic("save")}</a>
    <p class="small muted">Installed a test version before 27 Nov 2026? Uninstall it once (after saving a backup). Official releases are signed with our permanent key, so future updates install over each other.</p></div>
  <div class="card rv" id="desktop"><div class="ico">{ic("desktop")}</div><h3>Windows, Mac &amp; Linux</h3><p>The desktop app blocks screenshots of its window and only ever opens Raazdar. Or simply use it in any modern browser.</p>
    <ol><li>Tap <b>Download</b> below. It picks the right file for your computer; other systems are listed under it.</li><li><b>Windows:</b> if SmartScreen warns, choose <i>More info → Run anyway</i>. <b>Mac:</b> the first time, right-click the app and choose <i>Open</i>.</li></ol>
    <div class="cta-row"><a class="btn gold" href="/dl/windows" rel="nofollow" data-desk>Download for Windows {ic("save")}</a> <a class="btn ghost" href="/signin" data-open>Use in browser {ic("arrow")}</a></div>
    <p class="small dl-other">Other systems: <a href="/dl/windows" rel="nofollow">Windows</a> · <a href="/dl/portable" rel="nofollow">Windows (no install)</a> · <a href="/dl/mac" rel="nofollow">Mac</a> · <a href="/dl/linux" rel="nofollow">Linux .AppImage</a> · <a href="/dl/deb" rel="nofollow">Ubuntu/Debian .deb</a> · <a href="https://github.com/raazdarapp/raazdar/releases?q=desktop" rel="noopener">all releases &amp; checksums</a></p>
    <p class="small muted">The desktop apps aren't code-signed by Microsoft or Apple yet, which is why your computer warns. Check your file against the release's SHA256SUMS.txt.</p></div>
  <div class="card rv" id="linked"><div class="ico">{ic("desktop")}</div><h3>Already have Raazdar? Add a computer</h3><p>Use the same ID on a computer or tablet as a <b>linked device</b>, up to 4 of them.</p>
    <ol><li>On your phone: <b>You → Linked devices → Link a new device</b>.</li><li>On the computer: scan the QR code with its camera, or open the link it shows.</li><li>Enter <b>your passcode</b>. Your chats are copied once, then both stay in step.</li></ol>
    <p class="small muted">The link works once and expires in 10 minutes. Never use a Raazdar link someone else sent you.</p></div>
  <div class="card rv" id="whatsapp"><div class="ico">{ic("chat")}</div><h3>Coming from WhatsApp?</h3><p>Bring your people and your history.</p>
    <ol><li><b>Invite:</b> in Raazdar, <b>You → Invite a friend → Invite on WhatsApp</b>. Your private link goes into a ready WhatsApp message.</li><li><b>Import:</b> in WhatsApp, open a chat → <b>⋮ → More → Export chat</b>. On Android pick <b>Raazdar</b>; on iPhone save it to Files and choose it in Raazdar (<b>You → Import WhatsApp chat</b>).</li></ol>
    <p class="small muted">Imported chats are read on your phone and stay there. Nothing is uploaded or sent to anyone.</p></div>
  <div class="card rv" id="tor"><div class="ico">{ic("onion")}</div><h3>Tor (hide your IP address)</h3><p>Hide your IP address from everyone, including us. Use <b>Tor Browser</b> on a computer or <b>Onion Browser</b> on iPhone, and open:</p>
    <p><code>{{{{ONION}}}}</code></p><p class="small"><b>Already use Raazdar on your iPhone?</b> Open You → Security → <b>Hide my IP (Tor)</b> and tap <b>Link Onion Browser</b>: your account opens there in one step, as a linked device.</p><p class="small muted">An account opened directly at the Tor address is separate from the normal address.</p></div>
</div>
<div class="card rv" id="verify"><div class="ico">{ic("shield")}</div><h3>Verify your Android download</h3>
<p>Every official APK is signed with the same Raazdar key. Make sure your copy is genuine before you install it:</p>
<ol><li><b>Signing certificate (SHA-256):</b><br><code>7D:9F:64:47:32:76:9B:E5:71:C2:A0:63:15:16:8A:84:4E:CA:64:34:CA:54:77:7B:28:63:CC:51:D1:13:60:CF</code></li>
<li>Each release lists the file's SHA-256 checksum and includes a <code>Raazdar.apk.sha256</code> file. See <a href="https://github.com/raazdarapp/raazdar/releases/latest" rel="noopener">the latest release</a>.</li>
<li>On a computer: <code>sha256sum Raazdar.apk</code> and <code>apksigner verify --print-certs Raazdar.apk</code> must match the values above.</li></ol>
<p class="small muted">The source code is public at <a href="https://github.com/raazdarapp/raazdar" rel="noopener">github.com/raazdarapp/raazdar</a> under the AGPL-3.0 licence. Releases are built automatically from that code by GitHub, not on anyone's laptop.</p></div>
</div></section>
'''
write("download.html", page("/download", "Download Raazdar for iPhone, Android, Windows, Mac & Linux", "Install the Raazdar private messenger on iPhone, Android, Windows, Mac or Linux, or use it in your browser or over Tor. No app store account needed.", download, "/download", ld=[APP], crumb="Download", prio=0.9))


# ------------------------------------------------------------------ PRICING (Plus & Work)
def tier_card(name, price, per, who, items, cta, href, hot=False, extra="", badge=""):
    li = "".join(f"<li>{ic('check','i ok')}{x}</li>" for x in items)
    btn = extra or f'<a class="btn {"gold" if hot else "ghost"} sm" href="{href}" rel="noopener">{cta}</a>'
    return f'<div class="card rv price{" hot" if hot else ""}">{badge}<h3>{name}</h3><div class="pr">{price}</div><p class="muted small">{who}</p><ul class="ticks">{li}</ul>{btn}</div>'
def dual(m_price, m_per, y_price, y_per, y_note=""):
    return (f'<p class="bm"><b>{m_price}</b> <span>{m_per}</span></p>'
            f'<p class="by"><b>{y_price}</b> <span>{y_per}</span></p>' + (f'<p class="by save-note">{y_note}</p>' if y_note else ""))
PRICE_FAQ = [
    ("What's the difference between monthly and yearly?", "<p>Same features. Yearly costs less: Plus is ₹699 a year instead of ₹948 (12 × ₹79), and Work is ₹2,399 per colleague a year instead of ₹2,988<span class=\"fnd\"> (₹1,899 instead of ₹2,388 at the founding price)</span>. Neither renews automatically.</p>"),
    ("Will I be charged again automatically?", "<p>No. Raazdar never auto-renews. You buy a code for 1 month or 1 year; when it ends you go back to Free unless you buy another code.</p>"),
    ("Do you see my messages if I pay?", "<p>No. Plus and Work use exactly the same encryption as Free. Even a Work admin can't read colleagues' chats.</p>"),
    ("Is paying linked to my Raazdar account?", "<p>No, and not just by promise. After you pay for Plus, your own browser makes a secret code and our server signs it <b>blind</b>: it never sees the code it signs. When you redeem it, the server can check the code is genuine but has no way to tell which payment it came from. <a href=\"/whitepaper#codes\">The details</a>.</p><p>Work is different: it's invoiced to the firm, so a Work code is linked to the firm and to the admin who redeems it, never to the colleagues they add.</p>"),
    ("What happens when my plan ends?", "<p>You go back to Free. Nothing is deleted; Plus-only actions simply ask you to renew.</p>"),
    ("Can my company see who I talk to on Work?", "<p>No. A Work admin sees the colleague directory (names and IDs), who joined, and the office rules. Never chats, outside contacts or call history.</p>"),
    ("Can I add more colleagues later?", "<p>Yes. Buy a Work code for the extra colleagues, or write to us and we'll add them to your plan. Removing a colleague frees their seat at once.</p>"),
    ("How do I pay?", "<p>UPI, debit or credit card, or net banking. Businesses get a GST invoice on request.</p>"),
    ("Do you give refunds?", "<p>Yes. Unused codes are refunded in full within 7 days. Write to <a href=\"mailto:{{EMAIL}}\">{{EMAIL}}</a>.</p>"),
    ("Is GST included?", "<p>Prices shown are before GST. Work and self-hosted plans get a GST invoice.</p>"),
]
pricing = f"""
<section class="phead"><div class="wrap"><span class="eyebrow">Pricing</span><h1>Safety is free.<br><span class="gold-text">Extras are not.</span></h1><p>Encryption, panic wipe, Safe Media, calls and disappearing messages are free for everyone, forever. Plus and Work pay for the servers, with no ads and no data selling.</p></div></section>
<section class="s"><div class="wrap">
<div class="bill-wrap"><div class="bill" role="group" aria-label="Billing period"><button type="button" data-bill="m" aria-pressed="false">Monthly</button><button type="button" data-bill="y" class="on" aria-pressed="true">Yearly <em>Save up to 26%</em></button></div></div>
<div class="grid g4 prices" id="prices" data-bill="y">
{tier_card("Free", '<p><b>₹0</b> <span>forever</span></p>', "", "For everyone", ["Post-quantum end-to-end encryption", "Voice &amp; video calls", "Files up to 25 MB", "Groups up to 32 people", "Panic wipe, duress passcode, decoy account", "Safe Media scam shield"], "Open Raazdar", "/signin")}
{tier_card("✦ Plus", dual("₹79", "/ month", "₹699", "/ year", "Just ₹58 a month · save ₹249"), "", "For people who want more", ["Everything in Free", "Group voice &amp; video calls", "Files up to 64 MB, 1 GB a day", "Groups up to 256 people", "Scheduled messages &amp; reminders", "Chat folders &amp; unlimited pins", "Announcement channels, 5 app colours"], "Buy Plus", "", True, '<a class="btn gold sm by" href="/buy?plan=plus-12" rel="nofollow">Buy Plus · 1 year</a><a class="btn gold sm bm" href="/buy?plan=plus-1" rel="nofollow">Buy Plus · 1 month</a>', '<span class="tag-pop">Most popular</span>')}
{tier_card("🏢 Work", dual('<span class="fnd"><s class="muted">₹249</s> ₹199</span><span class="aft">₹249</span>', "/ colleague / month", '<span class="fnd"><s class="muted">₹2,399</s> ₹1,899</span><span class="aft">₹2,399</span>', "/ colleague / year", '<span class="fnd">Founding price until 31 March 2027, kept when you renew</span><span class="aft">Just ₹200 a month · save ₹589</span>'), "", "For law firms, CA firms, clinics, offices", ["Everything in Plus, for every colleague", "Add &amp; remove colleagues; seats stop at once", "Erase Raazdar on a lost phone (with consent)", "Office rules: timers, no forwarding, no saving", "“External” label against fake-boss scams", "Signed confidentiality record (DPDP)", "Free 30-day trial for up to 10 colleagues", "We set it up for you: free up to 10 people"], "Buy Work", "", False, '<form class="buy-form" action="/buy" method="get"><label class="small muted">Colleagues <input name="seats" type="number" min="1" max="500" value="5" required></label><input type="hidden" name="plan" value="work-12" id="work-plan"><button class="btn ghost sm" type="submit">Buy Work</button></form>')}
{tier_card("Self-hosted", '<p><b>Talk to us</b> <span>yearly licence + setup</span></p>', "", "Banks, hospitals, government", ["Raazdar on your own server, in India", "Your own domain and Tor address", "Commercial licence (no AGPL obligations)", "Setup, updates and priority support"], "Write to us", "mailto:{{EMAIL}}?subject=Raazdar%20self-hosted")}
</div>
<p class="center muted small">Prices before GST · no auto-renewal · 7-day refund on unused codes</p>
<div class="grid g3 how">
  <div class="card rv"><div class="ico">{ic("mail")}</div><h3>1 · Pay</h3><p>Pay by UPI or card. Your browser then makes your private code (<code>RZP-…</code>) on the spot. For Work, choose how many colleagues and you get an office code (<code>RZD-…</code>).</p></div>
  <div class="card rv"><div class="ico">{ic("key")}</div><h3>2 · Redeem</h3><p>In Raazdar open <b>You → Raazdar Plus</b>, type the code and tap <b>Redeem</b>. That's it.</p></div>
  <div class="card rv"><div class="ico">{ic("shield")}</div><h3>3 · Stay private</h3><p>Your Plus code is made on your own device and our server signs it blind, so it can't link the code to your payment, even if it wanted to. <a href="/whitepaper#codes">How</a></p></div>
</div>
<div class="s-head rv"><span class="eyebrow">FAQ</span><h2>Pricing questions</h2></div>
{faq_html(PRICE_FAQ)}
</div></section>
"""
write("plus.html", page("/plus", "Raazdar Pricing: Free, Plus ₹79/month, Work for Offices", "Raazdar is free with full encryption. Plus (₹79/month) adds group calls, bigger files and more; Work adds an admin console for offices. Pay anonymously.", pricing, "/plus", ld=[APP, faq_ld(PRICE_FAQ)], crumb="Pricing", prio=0.8))

# ------------------------------------------------------------------ FAQ
faq = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">FAQ</span><h1>Questions &amp; answers</h1><p>Can't find what you need? <a href="/contact">Contact us</a>.</p></div></section>
<section class="s"><div class="wrap">{faq_html(FAQ)}</div></section>
'''
write("faq.html", page("/faq", "Raazdar FAQ: Private Messaging Without a Phone Number", "Answers about Raazdar: no phone number, encryption, calls, scam checker, Plus and Work, backups, panic wipe, iPhone and Android, DPDP rights.", faq, "/faq", ld=[faq_ld(FAQ)], crumb="FAQ", prio=0.8))

# ------------------------------------------------------------------ PRIVACY (DPDP)
DATA_ROWS = [
 ("Anonymous ID and public encryption keys", "To route messages to you and let contacts verify you", "Our server (memory only)", "While your account exists; removed when you erase your account"),
 ("Encrypted message envelopes", "To deliver messages when the recipient is offline", "Our server (memory only)", "Deleted on delivery, or after 7 days"),
 ("Reports and requests you send us (only if you send one)", "To act on abuse, scam and child-safety reports, privacy requests and complaints, and to reply", "Our server, on disk: what you wrote, the Raazdar ID you report, and a contact only if you give one. <b>Not your own ID, and your IP address isn't stored</b>", "Until resolved, then 180 days"),
 ("Main-phone key", "If you link a computer, your phone's public main-phone key, so a removed device can't sign in as your phone or bring an erased ID back", "Our server, on disk: the public key under a keyed fingerprint of the ID. No name, IP or message", "While the ID exists; an erased ID keeps only an 'erased' marker"),
 ("Daily usage totals", "To plan server capacity: how many new IDs, messages relayed and calls per day, and the day's highest number online", "Our server, on disk. <b>Counts only: no IDs, names or IP addresses</b>", "120 days"),
 ("Sales ledger", "Our accounts and tax records: plan, amount, date and invoice number of each sale or refund", "Our server, on disk. <b>No buyer names, IDs or payment details</b> (those stay with the payment provider and on the invoice we send)", "As required by tax law (usually 8 years)"),
 ("Linked-device list (only if you link a device)", "To deliver a separate encrypted copy to each of your devices", "Our server (memory only): random 6-letter device names and their public keys, signed by your ID. <b>No device names you type, models or locations</b>", "Until you remove the device or erase your account"),
 ("Consent record (notice version and time)", "To show that you were given this notice and agreed (DPDP Act s.6(10))", "Your device and our server, linked to your anonymous ID", "While your account exists"),
 ("IP address (network connection)", "Technically necessary to keep a connection open; to block abuse", "Held in memory during the connection; <b>not logged</b>", "Not retained. Not visible to us at all over Tor"),
 ("Emails you send to privacy@raazdar.app", "To answer you and keep track of your request as a ticket", "Our mailbox at our email provider (Hostinger), and a ticket on our server with your email address and what you wrote. To help us reply, the email's text may be sent to Anthropic (Claude) to draft an answer; a person checks every reply before it is sent", "Ticket: deleted 180 days after it's resolved. Mailbox: deleted when no longer needed"),
 ("IP address of an attack on our server (only when a request is an attack)", "Security: to block addresses that scan the server for weak spots, try injection attacks or guess the owner-panel or server password (Raazdar Sentry)", "Our server, on disk: the address, the time and what kind of attack it was. <b>Ordinary use of Raazdar is never recorded</b>", "30 days; an address is blocked for 1 hour at first, longer if it keeps attacking"),
 ("Messages, contacts, nickname, settings", "To run the app on your device", "<b>Only your device</b>, encrypted with your passcode", "Until you delete them or erase the app"),
 ("Push address (only if you turn on notifications in a browser)", "To wake your device when a message or call is waiting. The signal says only “call” or “message”, encrypted so the push service can't read it. It contains no content, name or sender", "Our server (memory only); delivered via Apple, Google or Mozilla push services", "Until you turn notifications off or erase your account"),
 ("Ring-when-closed secret (Android app, only if you turn it on)", "So the app's private connection can be told “call” or “message” while Raazdar is closed. We keep only a fingerprint (hash) of a random secret, linked to your anonymous ID", "Our server (memory only). No Google or Apple service is involved", "Until you turn it off, turn on Hide my IP, or erase your account"),
 ("Encrypted files over 1&nbsp;MB (only when you send one)", "To hold a large photo, video or document until your contact downloads it. Encrypted on your device; the key travels only inside your end-to-end encrypted message", "Our server (memory only)", "Deleted after 7 days, or sooner if the server restarts"),
 ("Call connection (only during a call)", "To relay an encrypted call so that neither person learns the other's IP address. We can't hear or see the call", "Our call relay, in memory only; <b>not logged</b>", "Only for the length of the call"),
 ("Transfer package (only when you move to a new device)", "To carry your passcode-locked account to your new device. Encrypted a second time with a key we never receive", "Our server (memory only)", "Deleted when collected, or after 10 minutes"),
 ("Plus or Work pass (only if you buy a plan)", "To give you the plan you paid for. The pass names your anonymous ID, the plan and its end date, and is signed by our server", "<b>Your device</b>, encrypted; shown to our server when you connect", "Until it expires or you erase the app"),
 ("Used voucher numbers", "To stop a code being used twice", "Our server, on disk. <b>Not linked to any ID or payment</b>", "For as long as codes of that series are valid"),
 ("Payment details (only if you buy a code)", "To take payment and, for businesses, issue a GST invoice", "Our payment provider (e.g. Razorpay/UPI) and our accounts. <b>Plus codes are signed blind, so they can't be linked to your Raazdar ID.</b> A Work code is linked to the firm's invoice and to the admin who redeems it, never to colleagues", "As required by tax law (usually 8 years)"),
 ("Organisation membership (Work only)", "To run your organisation: directory of colleagues' names and IDs, office rules, seat certificates", "Your organisation admin's and colleagues' devices, end-to-end encrypted. Our server checks seat certificates in memory only and stores removed seats as random numbers", "Until you leave or are removed"),
 ("Guest account (only if you join from a guest link)", "To let you message the person who invited you without choosing a passcode", "<b>Only your device</b>. Its passcode is generated and kept on your device", "Erased after 30 days without use, or when you erase it"),
 ("Payment reference (only if you pay online)", "To make sure each payment gets one code, and for refunds. Plus codes themselves are made on your device and never reach us; for Work, the office code is kept so it can be shown again", "Our server, on disk. <b>Not linked to any ID</b>", "7 days"),
 ("Security logs about our server (not about you)", "To detect and investigate attacks, as India's CERT-In directions (2022) require: server logins, connections our firewall blocks, and owner-panel activity. They never contain your messages, your use of Raazdar or the IP addresses of people using it normally. If we look up or remove an ID to answer a legal request or an abuse report, that action and the ID are recorded, so every such access is accountable", "Our server, and a monthly copy kept by us in India", "180 days"),
 ("Removed IDs (only if an ID breaks our Terms)", "To stop an ID removed for serious abuse, such as child-safety violations, from signing up again", "Our server, on disk", "Until we decide the removal can end"),
 ("Problem reports (only if you send one)", "To fix what went wrong. Your description and, only if you leave the box ticked, technical details: app version, device type (e.g. Android · Chrome) and the last few error messages. Never your ID, messages or keys. Until you send a report, errors are kept in your app's memory only", "Our server, on disk", "Up to 12 months after the problem is resolved"),
 ("Emails you send us", "To answer you or resolve a grievance", "Our email provider", "Up to 12 months after resolution, unless law requires longer"),
]
rows = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td><td>{d}</td></tr>" for a, b, c, d in DATA_ROWS)
privacy = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Privacy notice</span><h1>Privacy notice</h1><p>Issued under the Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025.</p></div></section>
<div class="prose">
<p class="meta">Version {{{{NOTICE_V}}}} · Last updated {{{{UPDATED}}}} · Data Fiduciary: {{{{COMPANY}}}}, {{{{ADDRESS}}}}</p>
<div class="tldr"><h3>In plain words</h3>
<ul><li>We never ask for your name, phone number, email, contacts or location.</li>
<li>We can't read your messages. Only you and the people you message can.</li>
<li>Our server keeps only your anonymous ID, your public keys and sealed messages waiting to be delivered, in memory only.</li>
<li>You can withdraw consent and erase your account at any time, from inside the app.</li>
<li>No ads, no tracking, no selling or sharing of data.</li></ul></div>
<div class="toc"><b>Contents</b><ol>
<li><a href="#who">Who we are</a></li><li><a href="#data">Personal data we process and why</a></li><li><a href="#basis">Consent and legal basis</a></li>
<li><a href="#rights">Your rights</a></li><li><a href="#withdraw">Withdrawing consent and erasing your data</a></li><li><a href="#grievance">Grievances and the Data Protection Board</a></li>
<li><a href="#children">Children</a></li><li><a href="#security">Security and breaches</a></li><li><a href="#processors">Service providers and data location</a></li>
<li><a href="#cookies">Cookies and tracking</a></li><li><a href="#law">Requests from authorities</a></li><li><a href="#changes">Changes and languages</a></li></ol></div>

<h2 id="who">1. Who we are</h2>
<p>Raazdar is operated by <b>{{{{COMPANY}}}}</b>, {{{{ADDRESS}}}} (“we”, “us”). For your personal data we are the <b>Data Fiduciary</b> under the Digital Personal Data Protection Act, 2023 (“DPDP Act”). You are the <b>Data Principal</b>.</p>

<h2 id="data">2. Personal data we process and why</h2>
<p>Raazdar is designed to process as little personal data as possible. This is the complete list:</p>
<table><thead><tr><th>Data</th><th>Purpose</th><th>Where it is kept</th><th>How long</th></tr></thead><tbody>{rows}</tbody></table>
<p><b>We do not collect:</b> your name, phone number, email address (unless you write to us), address book, location, device identifiers, advertising IDs, analytics or browsing history. Message contents are end-to-end encrypted and cannot be read by us.</p>
<p>Your anonymous ID is random and is not linked to you by us. We still treat it, and your public keys, as personal data and protect them accordingly.</p>

<h2 id="basis">3. Consent and legal basis</h2>
<p>We process the data above on the basis of your <b>consent</b> (DPDP Act, section 6), which you give on the <a href="/signin">sign-in page</a> or in the app before an account is created. Your consent is limited to the purposes in section 2. We may also process data where the law permits without consent (DPDP Act, section 7), for example to comply with a court order or a legal obligation.</p>
<p>We keep a record of the version of this notice you agreed to and when, linked to your anonymous ID, so that we can demonstrate consent as the DPDP Act requires.</p>

<h2 id="rights">4. Your rights</h2>
<p>Under the DPDP Act you have the right to:</p>
<ul>
<li><b>Information</b> (section 11): a summary of the personal data we process about you and the processing activities.</li>
<li><b>Correction and erasure</b> (section 12): correct, complete, update or erase your personal data. Most of it lives only on your device, where you control it directly.</li>
<li><b>Grievance redressal</b> (section 13): a readily available way to raise a complaint with us.</li>
<li><b>Nomination</b> (section 14): nominate a person to exercise your rights in the event of your death or incapacity.</li>
<li><b>Withdraw consent</b> at any time, as easily as you gave it.</li>
</ul>
<p><b>How to exercise them:</b> email <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a> with your anonymous ID. Because we don't know who you are, we will ask you to prove that the ID is yours from inside the app before acting. We respond within a reasonable time, and in any case <b>within 90 days</b>, as the DPDP Rules, 2025 require.</p>

<h2 id="withdraw">5. Withdrawing consent and erasing your data</h2>
<p>Open Raazdar → <b>You</b> → <b>Privacy &amp; your data</b> → <b>Withdraw consent &amp; erase account</b>. This immediately erases your keys and chats from your device, removes your ID and keys from our server, deletes messages waiting for you, and (if you choose) asks your contacts' apps to erase your conversations. Withdrawal doesn't affect processing done before it. Without an account, the service can't be provided.</p>

<h2 id="grievance">6. Grievances and the Data Protection Board</h2>
<p>Contact our Grievance Officer, <b>{{{{GRIEVANCE_NAME}}}}</b>, at <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a> or {{{{ADDRESS}}}}. Details are also on our <a href="/contact">contact page</a>. We acknowledge complaints within 24 hours and aim to resolve them within 15 days (Information Technology Rules, 2021), and never later than 90 days (DPDP Rules, 2025).</p>
<p>If you are not satisfied with our response, you may complain to the <b>Data Protection Board of India</b> after using our grievance process (DPDP Act, section 13(3)).</p>

<h2 id="children">7. Children</h2>
<p>Raazdar is only for people aged <b>18 or older</b>. Everyone must confirm this before creating an account. We do not knowingly process children's personal data and do not carry out tracking, behavioural monitoring or targeted advertising of anyone. If you believe a child is using Raazdar, contact us and we will help erase the account.</p>

<h2 id="security">8. Security and breaches</h2>
<p>We protect personal data with reasonable security safeguards (DPDP Act, section 8(5)), including end-to-end and post-quantum encryption, sealed sender, a memory-only server, encrypted on-device storage, strict access controls and regular security testing. See <a href="/security">Security</a>.</p>
<p>If a personal data breach occurs, we will inform the Data Protection Board of India and affected users as the DPDP Rules require. Because we don't know who our users are, we will notify you inside the app and on this website.</p>

<h2 id="processors">9. Service providers and data location</h2>
<p>Our server is hosted by DigitalOcean in a data centre in Frankfurt, Germany, which processes data on our behalf as a Data Processor. Domain and TLS certificates are provided by our domain registrar and Let's Encrypt. Android app downloads are served by GitHub. If you turn on notifications in a browser, Apple, Google or Mozilla (depending on your device) deliver a wake-up signal that says only “call” or “message”, encrypted so they can't read even that; they never receive message content, names or senders. “Ring when closed” in the Android app uses only our own server. We do not sell or share personal data with anyone for their own purposes. Transfers outside India are made in line with section 16 of the DPDP Act.</p>

<h2 id="cookies">10. Cookies and tracking</h2>
<p>We use <b>no cookies, analytics or trackers</b>, on the website or in the app. The app stores its encrypted data in your browser's or phone's local storage only so that it can work. That data never leaves your device unless you make a backup.</p>

<h2 id="law">11. Requests from authorities</h2>
<p>We comply with valid legal orders under Indian law. Because of how Raazdar is built, we hold very little: we cannot provide message contents, sender identities, contact lists or IP logs, because we do not have them.</p>

<h2 id="changes">12. Changes and languages</h2>
<p>If we change this notice in a way that affects how we process your data, we will update the version number and ask for your consent again in the app. This notice is available in English and Hindi (हिन्दी). To request it in another language listed in the Eighth Schedule to the Constitution, email us.</p>
<p class="note">The DPDP Act and DPDP Rules, 2025 are being brought into force in phases, with most obligations applying from May 2027. Raazdar already follows them.</p>
</div>
'''
write("privacy.html", page("/privacy", "Privacy Notice (DPDP Act, 2023) | Raazdar", "Raazdar privacy notice under India's Digital Personal Data Protection Act, 2023: what we process, why, your rights and our grievance officer.", privacy, crumb="Privacy notice", prio=0.4, freq="yearly"))

# ------------------------------------------------------------------ TERMS
terms = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Terms</span><h1>Terms of use</h1><p>The rules for using Raazdar, in plain language.</p></div></section>
<div class="prose">
<p class="meta">Last updated {{{{UPDATED}}}} · Provider: {{{{COMPANY}}}}, {{{{ADDRESS}}}}</p>
<h2>1. Agreement</h2><p>By creating a Raazdar account you agree to these Terms and confirm you have read our <a href="/privacy">Privacy notice</a>. If you don't agree, don't use Raazdar.</p>
<h2>2. Who can use Raazdar</h2><p>You must be at least <b>18 years old</b> and legally able to enter into a contract under Indian law.</p>
<h2>3. Your account</h2><ul><li>Your account exists only on your device and is protected by your passcode. <b>We cannot recover a lost passcode or account.</b> Keep an encrypted backup.</li><li>You are responsible for keeping your device, passcode and backups safe.</li><li>Erasing your account (by panic, duress passcode, auto-erase or withdrawal of consent) is permanent.</li></ul>
<h2>4. Acceptable use</h2><p>We have zero tolerance for child sexual abuse material and the exploitation of children. See our <a href="/child-safety">child safety policy</a>: we remove such IDs and report them to the police as Indian law requires.</p><p>You must not use Raazdar to host, share or transmit anything that is unlawful under Indian law, including content that:</p>
<ul><li>sexually exploits or abuses children, or is obscene or pornographic;</li><li>threatens the unity, integrity, defence, security or sovereignty of India, or incites violence or terrorism;</li><li>harasses, defames, threatens, impersonates or invades the privacy of another person;</li><li>promotes fraud, scams, money laundering, illegal gambling or trade in prohibited goods;</li><li>contains malware or is used to attack, spam or overload our service or anyone else's;</li><li>infringes another person's intellectual property.</li></ul>
<p>We cannot read messages, but we may suspend access for any ID that we reasonably believe violates these rules, for example based on a report with evidence or a lawful order.</p>
<h2>5. Reporting abuse</h2><p>If someone sends you unlawful content, you can block the sender (open the chat → ⋮ → Block) and report them (⋮ → Report). To report it, email <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a> with the sender's ID and screenshots. We will act as required by the Information Technology Act, 2000 and the IT Rules, 2021.</p>
<h2>6. Our service</h2><p>Raazdar is free to use. Optional paid plans are described in section 7. The service is provided “as is” and “as available”. We work hard to keep it secure and available but can't guarantee it will be uninterrupted or error-free. We may change, suspend or discontinue features, with notice where reasonable.</p>
<h2>7. Paid plans (Plus and Work)</h2><ul><li>Plus and Work are bought as <b>voucher codes</b> for a fixed period (1 or 12 months). They don't renew automatically.</li><li>Prices are in Indian rupees and shown on our <a href="/plus">pricing page</a>; prices for businesses are before GST, and a GST invoice is provided.</li><li>An <b>unused</b> code can be refunded in full within 7 days of purchase. Write to us with the payment reference and the code; we cancel the code and refund you.</li><li>Plus codes are made on the buyer's own device and we never see them, so <b>we cannot look up or re-send a lost Plus code</b>. Save it as soon as it appears.</li><li>Keep your code private: anyone who has it can redeem it once. A redeemed plan is tied to the anonymous ID that redeemed it.</li><li>When a plan ends, your account returns to the free plan. Nothing is deleted.</li><li>For Work, the organisation's admin is responsible for whom they invite and for the office rules they set.</li></ul>
<h2>8. Limitation of liability</h2><p>To the extent permitted by law, we are not liable for indirect or consequential losses, or for loss of data, messages or accounts, including loss caused by a forgotten passcode or a deliberate erase. Nothing in these Terms limits liability that cannot be limited under Indian law.</p>
<h2>9. Intellectual property</h2><p>The Raazdar name, logo and design belong to {{{{COMPANY}}}}. Your messages belong to you.</p>
<h2>10. Governing law</h2><p>These Terms are governed by the laws of India. Courts at {{{{JURISDICTION}}}} have exclusive jurisdiction, subject to any mandatory consumer protection rights you have.</p>
<h2>11. Grievance Officer</h2><p>In accordance with the Information Technology Act, 2000, the IT Rules, 2021 and the DPDP Act, 2023, our Grievance Officer is <b>{{{{GRIEVANCE_NAME}}}}</b>, reachable at <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>. See <a href="/contact">Contact</a>.</p>
<h2>12. Changes</h2><p>We may update these Terms. Material changes will be announced in the app and on this page before they take effect.</p>
</div>
'''
write("terms.html", page("/terms", "Terms of Use | Raazdar", "The terms for using Raazdar: eligibility, acceptable use, your account, paid plans and refunds, and our grievance officer.", terms, crumb="Terms", prio=0.3, freq="yearly"))

# ------------------------------------------------------------------ CONTACT
contact = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Contact</span><h1>Contact &amp; grievances</h1><p>Questions, privacy requests, security reports or complaints. A real person reads every message.</p></div></section>
<div class="wrap">
<div class="contact-card">
<div class="grid g3">
  <div class="card rv"><div class="ico">{ic("mail")}</div><h3>Privacy &amp; data requests</h3><p>Access, correction, erasure or nomination under the DPDP Act. Include your anonymous ID.</p></div>
  <div class="card rv"><div class="ico">{ic("shield")}</div><h3>Security reports</h3><p>Found a vulnerability? Tell us privately and we'll work with you to fix it.</p></div>
  <div class="card rv"><div class="ico">{ic("siren")}</div><h3>Report abuse</h3><p>Use the <a href="/report">report form</a> (no email needed: you get a ticket to track it), or the <b>Report</b> button in any chat. We act under the IT Act, 2000 and IT Rules, 2021.</p></div>
</div>
<div class="grid g2 mt-g">
  <div class="card rv"><div class="ico">{ic("users")}</div><h3>Raazdar Work setup &amp; self-hosting</h3><p>For law firms, CA firms, clinics and offices: book a done-for-you setup (live in 48 hours), a free pilot, pricing for your team size, GST invoices. <a href="mailto:{{{{EMAIL}}}}?subject=Raazdar%20Work%20setup">Book a setup</a> or see <a href="/for-business">Raazdar Work</a>.</p></div>
  <div class="card rv"><div class="ico">{ic("key")}</div><h3>Plus codes &amp; refunds</h3><p>Want a refund for an unused code within 7 days? Send the payment reference and the code. (We never see Plus codes, so we can't re-send a lost one.)</p></div>
</div>
<p class="center"><a class="btn gold" href="/report">Report a problem or make a request {ic("arrow")}</a></p>
<h2 class="center" id="grievance">Grievance Officer &amp; Data Protection contact</h2>
<div class="kv rv">
  <b>Name</b><span>{{{{GRIEVANCE_NAME}}}}</span>
  <b>Organisation</b><span>{{{{COMPANY}}}}</span>
  <b>Email</b><span><a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a></span>
  <b>Address</b><span>{{{{ADDRESS}}}}</span>
  <b>Acknowledgement</b><span>Within 24 hours</span>
  <b>Resolution</b><span>Within 15 days (IT Rules, 2021); never more than 90 days (DPDP Rules, 2025)</span>
  <b>Escalation</b><span>If you're not satisfied, you may approach the Data Protection Board of India</span>
</div>
<p class="center small muted">Writing to us by email means we will see your email address. If you prefer to stay anonymous, use a new email address created just for this.</p>
</div></div>
'''
reportp = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Report &amp; requests</span><h1>Report a problem.<br><span class="gold-text">We answer every one.</span></h1><p>Abuse, scams, child safety, privacy requests, security bugs or payments. No account or email needed: you get a ticket number to follow up.</p></div></section>
<section class="s"><div class="wrap prose">
<div class="card rv" id="rform">
<form id="report-form" autocomplete="off">
  <label class="fl"><span>What is it about?</span><select name="cat" id="r-cat">
    <option value="abuse">Abuse or harassment</option><option value="child">Child safety (urgent)</option><option value="scam">Scam or fraud</option>
    <option value="privacy">Privacy or data request (access, correction, erasure under the DPDP Act)</option><option value="security">Security vulnerability</option>
    <option value="payment">Payment or refund</option><option value="bug">Something isn't working</option><option value="other">Something else</option></select></label>
  <p class="small warn-box hidden" id="r-child">Never attach or paste the images, even to report them: sharing them is a crime. Describe what happened and give the ID. Please also report it to the police at <a href="https://cybercrime.gov.in" rel="noopener">cybercrime.gov.in</a> or call 1930.</p>
  <label class="fl"><span>Raazdar ID involved (if any)</span><input name="about" id="r-about" placeholder="XXXX-XXXX-XXXX-XXXX" maxlength="19" autocomplete="off" spellcheck="false"></label>
  <label class="fl"><span>What happened?</span><textarea name="text" id="r-text" rows="6" maxlength="6000" placeholder="Tell us what happened, when, and what you'd like us to do. For a payment, include the payment ID (pay_…)."></textarea></label>
  <label class="fl"><span>How can we reply? (optional)</span><input name="contact" id="r-contact" maxlength="120" placeholder="Email or phone, or leave empty and check with your ticket" autocomplete="off"></label>
  <input class="hp" name="website" id="r-web" tabindex="-1" autocomplete="off" aria-hidden="true">
  <button class="btn gold" type="submit">Send report {ic("arrow")}</button>
  <p class="small muted">We can't read anyone's messages, so we only see what you write here. Your IP address isn't stored.</p>
  <p class="err" id="r-err"></p>
</form>
<div id="r-done" class="hidden"><h3>Received ✓</h3><p>Your ticket number is <b id="r-ticket"></b>. Your private key to check it is:</p><p class="paykey masked" id="r-key" data-secret></p><p><button class="eyebtn" type="button" data-eye-for="r-key">Show key</button></p><p><button class="btn ghost" type="button" id="r-copy">Copy ticket and key</button> <a class="btn ghost" id="r-link" href="#">Open my status link</a></p><p class="small">Save both (screenshot, or bookmark the status link: it has your key in it, so keep it private). We acknowledge within 24 hours and resolve within 15 days, as India's IT Rules require.</p></div>
</div>
<h2 id="status">Check a report</h2>
<form id="status-form" class="row-form" autocomplete="off">
  <input id="s-ticket" placeholder="Ticket, e.g. RZ-1A2B3C" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-form-type="other"><span class="eyewrap"><input id="s-key" data-secret-in placeholder="Private key" autocomplete="off" spellcheck="false"><button class="eyebtn in" type="button" data-eye-for="s-key" aria-label="Show or hide the key">Show</button></span><button class="btn ghost" type="submit">Check</button>
</form>
<div id="s-out"></div>
<h2>Other ways to reach us</h2>
<p>Email our Grievance Officer, {{{{GRIEVANCE_NAME}}}}, at <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>. Police and government requests: see <a href="/law-enforcement">law enforcement requests</a>. Child safety: see our <a href="/child-safety">child safety policy</a>.</p>
</div></section>
'''
write("report.html", page("/report", "Report a Problem or Make a Request | Raazdar", "Report abuse, scams, child safety concerns, security bugs or payment problems, or make a privacy request under the DPDP Act. No account needed; track it with a ticket.", reportp, crumb="Report a problem", prio=0.5))

write("contact.html", page("/contact", "Contact Raazdar: Support, Sales & Grievance Officer", "Contact Raazdar: privacy requests, security reports, abuse reports and our Grievance Officer under the DPDP Act and IT Rules.", contact, crumb="Contact", prio=0.5))

# ------------------------------------------------------------------ SIGN IN (DPDP consent)
notice_en = f'''<div data-lang="en">
<p>Before you use Raazdar, please read what personal data we process. This notice is separate from our other terms, as the DPDP Act, 2023 requires.</p>
<h4>What we process</h4>
<table><tr><th>Data</th><th>Why</th></tr>
<tr><td>Anonymous ID &amp; public keys</td><td>To deliver messages to you</td></tr>
<tr><td>Sealed messages awaiting delivery</td><td>Delivery while you're offline (deleted on delivery or after 7 days)</td></tr>
<tr><td>Record of this consent</td><td>To prove you agreed (DPDP Act s.6(10))</td></tr>
<tr><td>IP address (not logged)</td><td>Keeping your connection open</td></tr></table>
<h4>What we never collect</h4><p>Name, phone number, email, contacts, location, analytics or message contents. Messages are end-to-end encrypted.</p>
<h4>Your rights</h4><ul><li>Withdraw consent at any time: <b>You → Privacy &amp; your data → Withdraw consent &amp; erase account</b>.</li><li>Access, correct or erase your data, nominate someone, and raise a grievance, answered within 90 days.</li><li>Complain to the Data Protection Board of India.</li></ul>
<h4>Contact</h4><p>Grievance Officer: {{{{GRIEVANCE_NAME}}}}, <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>. Full notice: <a href="/privacy" target="_blank" rel="noopener">Privacy notice</a>.</p></div>'''
notice_hi = f'''<div data-lang="hi" class="hidden">
<p>Raazdar का उपयोग करने से पहले, कृपया पढ़ें कि हम कौन-सा व्यक्तिगत डेटा संसाधित करते हैं। यह सूचना डिजिटल व्यक्तिगत डेटा संरक्षण अधिनियम, 2023 के अनुसार हमारी अन्य शर्तों से अलग है।</p>
<h4>हम क्या संसाधित करते हैं</h4>
<table><tr><th>डेटा</th><th>क्यों</th></tr>
<tr><td>गुमनाम ID और सार्वजनिक कुंजियाँ</td><td>आप तक संदेश पहुँचाने के लिए</td></tr>
<tr><td>डिलीवरी की प्रतीक्षा में सीलबंद संदेश</td><td>आपके ऑफ़लाइन रहने पर डिलीवरी (डिलीवरी पर या 7 दिन बाद हटाए जाते हैं)</td></tr>
<tr><td>इस सहमति का रिकॉर्ड</td><td>यह दिखाने के लिए कि आपने सहमति दी (धारा 6(10))</td></tr>
<tr><td>IP पता (लॉग नहीं किया जाता)</td><td>आपका कनेक्शन चालू रखने के लिए</td></tr></table>
<h4>हम कभी एकत्र नहीं करते</h4><p>नाम, फ़ोन नंबर, ईमेल, संपर्क, लोकेशन, एनालिटिक्स या संदेशों की सामग्री। संदेश एंड-टू-एंड एन्क्रिप्टेड हैं।</p>
<h4>आपके अधिकार</h4><ul><li>किसी भी समय सहमति वापस लें: <b>You → Privacy &amp; your data → Withdraw consent &amp; erase account</b>।</li><li>अपने डेटा की जानकारी, सुधार या मिटाने का अनुरोध, नामांकन और शिकायत — 90 दिनों के भीतर उत्तर।</li><li>भारतीय डेटा संरक्षण बोर्ड में शिकायत करने का अधिकार।</li></ul>
<h4>संपर्क</h4><p>शिकायत अधिकारी: {{{{GRIEVANCE_NAME}}}}, <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>। पूरी सूचना: <a href="/privacy" target="_blank" rel="noopener">गोपनीयता सूचना</a>।</p></div>'''
signin = f'''
<div class="auth" id="auth">
  <aside class="auth-art">
    <span class="eyebrow"><i></i>End-to-end encrypted</span>
    <h1>Welcome to<br><span class="gold-text">Raazdar</span></h1>
    <p>No username. No password to send anywhere. Your account lives encrypted on your device, and you unlock it with your passcode.</p>
    <ul><li>{ic("check")}<span>No phone number or email, ever</span></li><li>{ic("check")}<span>Messages only you and your contact can read</span></li><li>{ic("check")}<span>Erase everything in two seconds</span></li></ul>
  </aside>
  <div class="auth-main">
    <div class="auth-box">
      <div class="tabs"><button data-m="new" class="on">New to Raazdar</button><button data-m="in">I have an account</button></div>
      <div id="t-new"><h2>Create your private ID</h2><p>It takes under a minute. First, please review how we handle your data.</p></div>
      <div id="t-in" class="hidden"><h2>Sign in</h2><p>You'll unlock with your passcode on the next screen. On a new device, choose <b>Restore from encrypted backup</b> there.</p></div>
      <div id="consented" class="done hidden">✓ You gave consent on this device on <span id="c-when"></span>. <a href="#" id="c-withdraw">Withdraw</a></div>
      <div class="notice">
        <div class="notice-h"><b>Privacy notice<small>Version {{{{NOTICE_V}}}} · DPDP Act, 2023</small></b><div class="lang"><button data-l="en" class="on">English</button><button data-l="hi">हिन्दी</button></div></div>
        <div class="notice-b">{notice_en}{notice_hi}</div>
      </div>
      <div class="checks">
        <label class="chk"><input type="checkbox" id="c-notice" /><span>I have read the privacy notice and <b>consent</b> to the processing of the data listed above to use Raazdar.</span></label>
        <label class="chk"><input type="checkbox" id="c-adult" /><span>I confirm I am <b>18 years of age or older</b>.</span></label>
        <label class="chk"><input type="checkbox" id="c-terms" /><span>I agree to the <a href="/terms" target="_blank" rel="noopener">Terms of use</a>.</span></label>
      </div>
      <button class="btn gold" id="c-go" disabled>Agree &amp; create my private ID</button>
      <p class="fine">Consent is stored on your device and with your anonymous ID. You can withdraw it at any time inside the app.</p>
    </div>
  </div>
</div>
'''
write("signin.html", page("/signin", "Sign In or Create Your Private ID | Raazdar", "Create a private Raazdar ID or unlock your account. No phone number or email needed.", signin, crumb="Sign in", prio=0.6))


# ------------------------------------------------------------------ ABOUT
about = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">About</span><h1>Privacy is a right.<br><span class="gold-text">Not a premium feature.</span></h1><p>Raazdar is built in Ludhiana by {{{{COMPANY}}}} for anyone who needs to talk without being watched.</p></div></section>
<div class="prose">
<h2 id="facts">Raazdar at a glance</h2>
<ul>
<li><b>What it is:</b> a free private messaging app (chats, voice and video calls, files) that works without a phone number, email or name.</li>
<li><b>Made by:</b> Hyperviz Labs, Ludhiana, Punjab, India. First released in 2026 (earlier name: GhostChat).</li>
<li><b>Works on:</b> iPhone, Android, Windows, macOS, Linux, any web browser, and Tor.</li>
<li><b>Security:</b> end-to-end encrypted with post-quantum keys (ML-KEM-1024 + P-384), sealed sender, a server that keeps messages in memory only. <a href="/security">How it works</a>.</li>
<li><b>Price:</b> free; Plus ₹79/month; Work ₹249 per colleague/month<span class="fnd"> (₹199 founding price until 31 March 2027)</span> for law firms, CA firms and offices.</li>
<li><b>Website:</b> raazdar.app · <b>Source code:</b> <a href="https://github.com/raazdarapp/raazdar" rel="noopener">GitHub</a> · <b>Contact:</b> privacy@raazdar.app</li>
<li><b>The name:</b> “Raazdar” (राज़दार) means “keeper of secrets” in Hindi and Urdu. The app is not related to the Hindi film <i>Raazdar</i>, the Urdu novel <i>Raazdar Muhabbat</i> or songs of that name.</li>
</ul>
<h2>Why we built Raazdar</h2>
<p>Almost every messenger starts by asking for your phone number, which in India is tied to your name, your ID documents and your bank. We think private conversation shouldn't require an identity at all. So we built a messenger that never asks who you are, can't read what you say, and can erase itself in two seconds.</p>
<h2 id="promises">Our promises</h2>
<ul>
<li><b>No ads. Ever.</b> Not now, not “once we scale”.</li>
<li><b>We never sell, rent or share personal data.</b> We hold almost none, and we'll keep it that way.</li>
<li><b>No trackers, analytics or third-party code</b> on the website or in the app.</li>
<li><b>We will never ask for your phone number, email or name</b> to use Raazdar.</li>
<li><b>We will never quietly weaken encryption.</b> If a law ever forced a change, we would say so publicly before it took effect.</li>
<li><b>The personal app stays free.</b> Core messaging, encryption and safety features will never sit behind a paywall.</li>
<li><b>We publish every government request</b> we receive in our <a href="/transparency">transparency report</a>.</li>
</ul>
<h2 id="money">How we make money</h2>
<p>We earn from <b>paid extras and organisations</b>, never from your data. Paid plans use the same encryption as the free app, and none of them gives us access to anyone's messages. See <a href="/plus">pricing</a>.</p>
<table><thead><tr><th>Offer</th><th>For</th><th>What it is</th></tr></thead><tbody>
<tr><td><b>Raazdar Plus</b></td><td>Individuals</td><td>Bigger files and groups, group calls, scheduled messages, reminders, chat folders, guest links, chat export, announcement channels and app colours. Paid with a code your own device makes and our server signs blind, so it can't be linked to your Raazdar ID.</td></tr>
<tr><td><b>Raazdar Work</b></td><td>Law firms, clinics, offices, newsrooms</td><td>An organisation layer: add and remove colleagues, office rules, “External” labels, remote erase of lost phones (with the colleague's consent), and an announcement channel.</td></tr>
<tr><td><b>Self-hosted</b></td><td>Banks, hospitals, government</td><td>Raazdar on your own server in India, under a commercial licence, with setup and support.</td></tr>
<tr><td><b>Whistleblower channel</b> (in development)</td><td>Companies needing a vigil mechanism or POSH reporting</td><td>An anonymous reporting page where employees can raise concerns without revealing who they are.</td></tr>
</tbody></table>
<p>Interested in Work, self-hosting or the whistleblower channel? Write to <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>.</p>
<h2>Who we are</h2>
<p>{{{{COMPANY}}}}, {{{{ADDRESS}}}}. Grievance Officer: {{{{GRIEVANCE_NAME}}}}. See <a href="/contact">contact</a>.</p>
</div>
'''
write("about.html", page("/about", "About Raazdar: Made in India, No Ads, No Data Selling", "Who builds Raazdar (Hyperviz Labs, Ludhiana), the promises we make, and how we make money without ads or selling data.", about, crumb="About", prio=0.5))

# ------------------------------------------------------------------ TRANSPARENCY
transparency = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Transparency</span><h1>Transparency report</h1><p>Every legal request for user data we receive, and exactly what we could hand over.</p></div></section>
<div class="prose">
<p class="meta">Last updated {{{{UPDATED}}}} · Published twice a year, and whenever a request is received, as far as the law allows.</p>
<div class="tldr"><h3>Requests received so far</h3><p><b>0</b> government or court requests for user data. <b>0</b> takedown orders. <b>0</b> accounts disclosed.</p></div>
<h2>What we could hand over, if legally required</h2>
<p>Because of how Raazdar is built, this is the complete list of what exists on our server for an anonymous ID:</p>
<table><thead><tr><th>Exists</th><th>Does not exist</th></tr></thead><tbody>
<tr><td>Whether the ID exists, and its public encryption keys</td><td>Name, phone number, email, address</td></tr>
<tr><td>The privacy-notice version it consented to, and when</td><td>Message contents, photos, files or voice notes</td></tr>
<tr><td>Sealed envelopes still waiting for delivery (unreadable to us; deleted within 7 days)</td><td>Who sent any message (sealed sender)</td></tr>
<tr><td>Encrypted large files waiting to be downloaded (unreadable to us; deleted within 7 days)</td><td>Call audio or video, or who called whom</td></tr>
<tr><td>An anonymous push address or ring-when-closed secret, only if switched on</td><td>Contact lists, groups, IP address logs, location</td></tr>
<tr><td>While the ID is connected: whether it shows a valid Plus or Work pass (memory only)</td><td>Which ID bought a plan, or how anyone paid</td></tr>
</tbody></table>
<p>All of this lives in memory only and disappears when the server reboots. Separately, the server keeps on disk 180 days of security logs about the server itself (server logins, blocked attacks, owner-panel activity; never about how people use Raazdar), the list of IDs removed for serious abuse, and: the serial numbers of office codes already used and the random part of blind Plus codes already used (so a code works only once); random numbers of removed Work seats; and, for 7 days, each online payment's reference with its plan and, for Work, the office code shown. Plus codes are never seen by the server. None of these is linked to an ID.</p>
<h2>How we handle requests</h2>
<ol>
<li>We check that the request is valid under Indian law and issued by a competent authority.</li>
<li>We push back on requests that are overly broad or lack a legal basis.</li>
<li>We provide only what exists and is specifically required.</li>
<li>Where the law allows, we tell the affected user (inside the app) and publish the request here.</li>
</ol>
<p>The full process, and how authorities should send a request, is on our <a href="/law-enforcement">law enforcement requests</a> page.</p>
<h2>Security assessments</h2>
<table><thead><tr><th>Date</th><th>Type</th><th>Result</th></tr></thead><tbody>
<tr><td>November 2026</td><td>Internal security assessment (VAPT, OWASP ASVS L2 / MASVS), commissioned and approved by Mohit Sharma (CEH), Hyperviz Labs. Not an independent audit.</td><td>0 critical, 1 high, 5 medium, 6 low. All fixed except 1 low. <a href="https://github.com/raazdarapp/raazdar/blob/main/security/INTERNAL-ASSESSMENT-2026-11.md" rel="noopener">Read the full report</a></td></tr>
</tbody></table>
<p>An independent audit by an outside firm is planned. Its report will be published here in full.</p>
<h2>Report history</h2>
<table><thead><tr><th>Period</th><th>Requests</th><th>Data provided</th></tr></thead><tbody>
<tr><td>Launch to {{{{UPDATED}}}}</td><td>0</td><td>None</td></tr>
</tbody></table>
<h2>IDs removed for breaking our Terms</h2>
<table><thead><tr><th>Period</th><th>Child safety</th><th>Other abuse</th></tr></thead><tbody>
<tr><td>Launch to {{{{UPDATED}}}}</td><td>0</td><td>0</td></tr>
</tbody></table>
<p class="note">Legal requests should be sent to our Grievance Officer at <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a>, {{{{ADDRESS}}}}.</p>
</div>
'''
write("transparency.html", page("/transparency", "Transparency Report | Raazdar", "Every legal request for Raazdar user data and exactly what we could provide: almost nothing. Plus our security assessments.", transparency, crumb="Transparency", prio=0.4))

lawe = """
<section class="phead"><div class="wrap"><span class="eyebrow">Legal requests</span><h1>Law enforcement and<br><span class="gold-text">government requests</span></h1><p>We follow Indian law and answer every lawful order. By design, we hold almost nothing to give.</p></div></section>
<section class="s"><div class="wrap prose">
<p class="meta">Last updated {{UPDATED}} · Operated by {{COMPANY}}, India</p>
<div class="tldr"><h3>In short</h3><p>Raazdar is end-to-end encrypted and collects no names, phone numbers or emails. We cannot read messages, see who sends a message to whom, or see contact lists, and we keep no call records. When we receive a valid legal order, we provide what exists for the ID named in it, quickly and in writing. We will not weaken the encryption that protects every user.</p></div>

<h2>What exists, and what doesn't</h2>
<table><thead><tr><th>We can provide, if it exists</th><th>Does not exist on our servers</th></tr></thead><tbody>
<tr><td>Whether a Raazdar ID is registered, and its public encryption keys</td><td>Messages, photos, files, voice notes, call audio or video</td></tr>
<tr><td>The privacy-notice version the ID agreed to, and when</td><td>Who sent any message, or who called whom</td></tr>
<tr><td>How many linked devices the ID has (random device names and public keys only)</td><td>Device models, names, locations or IP addresses</td></tr>
<tr><td>Whether the ID is connected right now (live only, not stored)</td><td>Contact lists, groups, nicknames</td></tr>
<tr><td>For Work plans: the firm's invoice and the admin ID that redeemed its code</td><td>Name, phone number, email or address of a user</td></tr>
<tr><td>For online payments: the payment reference and plan (payment details are with our payment provider)</td><td>A link between a Plus payment and any ID (codes are signed blind)</td></tr>
<tr><td>Security logs about our own server (180 days)</td><td>Logs of users' IP addresses, connections or activity</td></tr>
</tbody></table>
<p>Messages waiting for delivery and encrypted files waiting for download are held in memory for at most 7 days. We cannot open them; we can only confirm that they exist.</p>

<h2>How to send a request</h2>
<ol>
<li>Send it <b>in writing</b>, on official letterhead, signed by an officer authorised under Indian law, to our Grievance Officer at <a href="mailto:{{EMAIL}}">{{EMAIL}}</a> or {{ADDRESS}}.</li>
<li>State the <b>legal provision</b> it is issued under (for example section 69 of the IT Act, rule 3(1)(j) of the IT Rules 2021, or section 94 of the BNSS).</li>
<li>Name the <b>Raazdar ID</b> (16 characters, like <code>ABCD-EF23-GH45-JK67</code>) and say <b>what information</b> is sought and why.</li>
<li>Give a <b>phone number and email at the issuing office</b>. Because fake police notices are a common scam, we confirm every request by contacting the issuing office through its official number before acting.</li>
</ol>
<p>We respond to a valid order within <b>72 hours</b>, as the IT Rules require.</p>

<h2>Emergencies</h2>
<p>If there is an imminent risk of death or serious injury, write to <a href="mailto:{{EMAIL}}">{{EMAIL}}</a> with "EMERGENCY" in the subject. We respond as fast as we can with what exists, and ask for the formal order to follow.</p>

<h2>Keeping data safe for an investigation</h2>
<p>On a written request, we can preserve what exists for a named ID (such as its registration and keys) while the formal order is obtained. We cannot preserve messages we never had.</p>

<h2>Our principles</h2>
<ul>
<li><b>Lawful and specific.</b> We act on valid orders that name a specific ID. We push back on requests that are vague, too broad or have no legal basis.</li>
<li><b>Only what exists.</b> We never create new records or guess.</li>
<li><b>No backdoors.</b> We will not weaken the encryption or the app for everyone. If an order requires that, we will challenge it before the appropriate court.</li>
<li><b>Users are told where the law allows.</b> Unless the order or the law requires secrecy, we tell the affected user.</li>
<li><b>Published.</b> We count every request in our <a href="/transparency">transparency report</a>.</li>
</ul>

<h2>Requests from outside India</h2>
<p>We answer foreign requests through Indian authorities, under India's mutual legal assistance treaties and letters rogatory.</p>

<h2>Child safety</h2>
<p>We have zero tolerance for child sexual abuse material. Reports we receive are preserved, the ID is removed, and the report is filed with the police as Indian law requires. See our <a href="/child-safety">child safety policy</a>.</p>
</div></section>
"""
write("law-enforcement.html", page("/law-enforcement", "Law Enforcement & Government Requests | Raazdar", "How Raazdar answers lawful requests from Indian authorities: what data exists, what doesn't, how to send a request, and our no-backdoor principle.", lawe, crumb="Law enforcement requests", prio=0.4))

childs = """
<section class="phead"><div class="wrap"><span class="eyebrow">Child safety</span><h1>Zero tolerance for<br><span class="gold-text">child abuse</span></h1><p>Raazdar must never be used to harm a child. Here is what we do, and what you can do.</p></div></section>
<section class="s"><div class="wrap prose">
<p class="meta">Last updated {{UPDATED}}</p>
<p>Sharing, requesting or producing child sexual abuse material (CSAM), grooming a child, or sexually exploiting a child is forbidden on Raazdar and is a serious crime under India's POCSO Act and IT Act. Raazdar is end-to-end encrypted, so we cannot scan messages. We rely on reports, and we act on every one.</p>

<h2>If you see it: do this</h2>
<ol>
<li><b>Don't forward it or save it,</b> even to report it. Sharing it is a crime.</li>
<li><b>Report it to the police:</b> use the "Report Women/Child Related Crime" section at <a href="https://cybercrime.gov.in" rel="noopener">cybercrime.gov.in</a>, which lets you report sexual content involving children without giving your name, or call <b>1930</b>. If a child is in danger now, call <b>112</b>. For a child needing help, call <b>1098</b> (Childline).</li>
<li><b>Report the ID to us:</b> in the chat, open the menu → <b>Report</b>, or use our <a href="/report?c=child">report form</a>. Describe what happened. Do not attach the images.</li>
</ol>

<h2>What we do with a report</h2>
<ol>
<li>We act within <b>24 hours</b>.</li>
<li>We <b>preserve</b> the report securely.</li>
<li>We <b>remove the ID</b> from our servers and block it from signing up again.</li>
<li>We <b>report it to the police</b> through the National Cyber Crime Reporting Portal, as section 19 of the POCSO Act requires.</li>
<li>We co-operate fully with the investigation, providing everything that exists for that ID (see <a href="/law-enforcement">law enforcement requests</a>).</li>
</ol>

<h2>How Raazdar helps protect young people</h2>
<ul>
<li>No one can find you by phone number or search: people can message you only if you share your ID or link.</li>
<li>Block anyone instantly; blocked IDs can't reach you.</li>
<li>Raazdar is only for people aged 18 or older, and everyone confirms this before creating an account.</li>
</ul>
<p>Write to our Grievance Officer at <a href="mailto:{{EMAIL}}">{{EMAIL}}</a> with any child-safety concern. These emails are always read first.</p>
</div></section>
"""
write("child-safety.html", page("/child-safety", "Child Safety Policy | Raazdar", "Raazdar has zero tolerance for child sexual abuse material. How to report it, and how we remove IDs and report them to the police under POCSO.", childs, crumb="Child safety", prio=0.4))

# ------------------------------------------------------------------ CHANGELOG
CHANGES = [
 ("7.18.1", "1 Jan 2027", ["Owner panel: adding a passkey on an iPhone works first time (Safari needs Face ID to start straight from the tap)."]),
 ("7.18.0", "1 Jan 2027", ["Owner panel: sign in with a passkey (Face ID, fingerprint or device PIN). Once you add one, the admin key alone no longer opens the panel, and risky actions ask for Face ID again.",
   "Wrong admin keys now lock out only the address that tried them, and Sentry blocks it; the owner can always sign in.",
   "Every sign-in alert has a one-tap \"That wasn't me\" button: everyone is signed out and the admin key is replaced.",
   "Private mode (raazdar-admin private on): the owner panel disappears from the internet and opens only on the owner's own devices, through Tailscale."]),
 ("7.17.1", "29 Dec 2026", ["Owner panel: send many approved email replies at once from a file, after seeing every one first. Long replies (over 4 KB) now go through whole."]),
 ("7.17.0", "29 Dec 2026", ["Security release from our bug bounty (101 reports from 28 researchers, thank you). The main phone now has its own key that never leaves it, so a removed linked device can't sign in as the main phone or add itself back.",
   "An erased ID can't be brought back, and its uploaded files are deleted with it.",
   "The shared stores for waiting messages, files, device moves and legacy letters can't be filled by one person any more, and half-sent messages can't fill the server's memory.",
   "Call relay: every ID gets its own relay name, so one person can't take all the relay slots.",
   "Reply quotes, names in a family or firm directory, disappearing timers, view-once photos and delete-for-everyone now follow your app's own record and rules, not what the sender claims.",
   "Work: renewals add no extra seat, a removed admin's key is replaced, and expired or removed plans lose their paid limits at once. Paid codes are checked before they are used.",
   "Web app: closing a tab always asks for the passcode again, and panic wipe also ends the unlocked state of other windows. JPEG files sent as files lose their location and camera data too.",
   "Android: other apps and web links can't make Raazdar answer a call by itself. iPhone: the app now has the same script protection as the website.",
   "Safety numbers now cover every key of a contact (new format: compare again once)."]),
 ("7.16.4", "29 Dec 2026", ["Daily security report: the risk level now counts only what needs the owner; automatic blocks of password-guessing bots are logged quietly."]),
 ("7.16.3", "27 Dec 2026", ["Server security agent removes web-console login keys that the hosting provider left behind after they expired, with one note instead of repeated alerts."]),
 ("7.16.2", "26 Dec 2026", ["Server security agent: no more repeated alerts when the owner uses the hosting provider's web console or when Raazdar restarts for an update; each real change is reported once."]),
 ("7.16.1", "26 Dec 2026", ["Owner panel: download all open reports as one text file for review, with reporters' contact details left out."]),
 ("7.16.0", "22 Dec 2026", ["Emails to privacy@raazdar.app now get a ticket number and an acknowledgement within minutes, and are tracked with the same deadlines as reports from the website."]),
 ("7.15.2", "21 Dec 2026", ["Fixes from a bug bounty report: an expired firm setup code could work again once its record was cleaned up a year later, and the family console's replay protection had a short gap every 5 minutes. (The report's main finding, a payment link making a new code after 7 days, was already fixed in 7.14.6.)"]),
 ("7.15.1", "21 Dec 2026", ["Sentry can now see who attacks the website: our web server passes on the sender's address only for requests that are attacks by their very nature (and owner-panel requests). Everyone else's address is still removed before it reaches Raazdar. Sentry also recognises more kinds of server break-in attempts, and never counts the owner's own logins and logouts."]),
 ("7.15.0", "21 Dec 2026", ["Raazdar Sentry, the server's security guard: every minute it blocks addresses that attack the server (scanners, injection attempts, password guessing), watches for tampering, new access and malware, restores what it can and sends a daily security report. It only sees attacks and server logins, never users or messages.", "Fixed: an owner-panel tab left open after its session ended could lock the panel with a false \"8 wrong admin keys\" alert."]),
 ("7.14.7", "20 Dec 2026", ["Deep security review: on private servers, one invite code could let several people join if they signed up at the same moment (now exactly one), and a few wrong invite guesses by anyone no longer lock real invitees out. Names and file names from others lose hidden characters, so a file like \"invoice‮fdp.apk\" can't pretend to be a PDF."]),
 ("7.14.6", "18 Dec 2026", ["Full security checklist review. Fixed: a payment's return link could make a new code again after 7 days; with two-step sign-in on, wrong owner-panel codes now count toward the lock; the offline cache no longer stores payment pages; on Android, other apps can no longer decline your Raazdar calls or make Raazdar read its own private files through Share. Build tools are now pinned to exact versions."]),
 ("7.14.5", "18 Dec 2026", ["Fourth security review: fixed a way to join a group without a valid invite link if you knew the group's ID (for example from an expired link). Update your app; group admins especially. Also tightened team-link and voice-note checks."]),
 ("7.14.4", "17 Dec 2026", ["Third security review: the server no longer lets anyone re-send an old copy of your public keys to make it hand out an older prekey (keys now change only over your signed-in connection), released Legacy letters count toward the storage limit, and two smaller hardening fixes for notifications."]),
 ("7.14.3", "17 Dec 2026", ["Second security review: a paid code can no longer be redeemed twice by sending it twice at the same moment, the Buy button now has a flood limit, and unusual plan names are refused."]),
 ("7.14.2", "17 Dec 2026", ["Security hardening from our own review after two bug bounty reports: limits on how fast and how much anyone can store in Legacy letters, a cap on unused upload permissions, the owner panel lock no longer throws out an owner who is already signed in, and stronger replay protection for the family console. Also fixed: large-file allowance could be bypassed with split uploads (reported by a researcher), and the Android signing key was removed from the public code (reported by a researcher)."]),
 ("7.14.1", "6 Dec 2026", ["When something goes wrong inside the app, it now tells you instead of silently doing nothing. Help → Report a problem sends us your description and, only if you choose, technical details (app version, device type, recent errors). Never your ID, messages or keys.", "Raazdar Work: founding price of ₹199 per colleague a month (₹1,899 a year) for firms that join by 31 March 2027, kept when they renew; free setup for up to 10 people; 30-day free trial.", "Payment pages redesigned for phones.", "Anyone can now check that raazdar.app serves exactly the published code: tools/verify-web.sh."]),
 ("7.14.0", "6 Dec 2026", ["No lost messages: your phone keeps each message until the other phone confirms it arrived, not just until the server takes it. If the server restarts and loses what it held, your app quietly sends again whatever wasn't confirmed. The other phone never shows a message twice.", "Calls survive network changes: switching between Wi-Fi and mobile data, or a short dropout, no longer ends the call. It reconnects through the relay with the same encryption, for 1-to-1 and group calls. The call screen shows \u201cWeak connection\u201d when the line is poor, and voice is protected before video.", "Group invite links: admins share one link (group menu → Invite link) and people join by tapping it. Links expire after 7 days or 50 people and can be cancelled. The link doesn't contain the group's name.", "Live status page at raazdar.app/status.", "Security: public bug bounty (raazdar.app/bug-bounty); a formal ProVerif model of the session start, including a future quantum attacker; server fuzzing before every release; a published audit scope (raazdar.app/audit)."]),
 ("7.13.1", "6 Dec 2026", ["Hide my IP on iPhone: You → Security → Hide my IP links Onion Browser (the Tor Project's recommended iPhone browser) in one tap, as a second device at Raazdar's Tor address. Messages there never show your IP; calls stay in Safari"]),
 ("7.13.0", "6 Dec 2026", ["Post-quantum signatures: every account now has an ML-DSA-87 key (the NSA's CNSA 2.0 signature) that co-signs your prekeys, your list of linked computers and the start of every conversation. Once your app has seen a contact's key it is pinned, so a swap is caught", "App updates are co-signed with ML-DSA-87 and checked by the app before installing (switched on once the new update key is set up)", "The app's connection to our server gets its own ML-KEM-1024 channel inside HTTPS, so even who you are and who your messages are for stay protected at the 1024 level", "Plus and Work passes gain a quantum-safe keyed hash; blind Plus codes can never be used more times than were paid for", "Browser wake-up notices get an extra AES-256 layer"]),
 ("7.12.0", "6 Dec 2026", ["Stronger post-quantum keys: chats, message envelopes and the post-quantum ratchet now use ML-KEM-1024, the level the US NSA requires for classified systems (CNSA 2.0), together with P-384. Someone on an older version still gets ML-KEM-768, and a server can't quietly downgrade you", "Your vault and backups are now locked with Argon2id, which needs 46 MiB of memory per guess, so a stolen phone, laptop or backup file is far harder to crack. Older vaults move over at your next unlock; older backups when restored", "Legacy letters are sealed to the heir's long-term ML-KEM-1024 key as well as P-384", "Security page: every key and algorithm in Raazdar, listed against CNSA 2.0"]),
 ("7.11.0", "6 Dec 2026", ["Browsers: refreshing the page no longer asks for your passcode until your auto-lock time has passed. Closing the tab, Lock, auto-lock, sign-out and panic still ask again (You → Unlock & auto-lock to switch it off)", "Work dashboard in its own window on computers, next to your chats. Only one window is live at a time; the other shows a view-only copy that updates itself, and becomes live when you click in it"]),
 ("7.10.1", "6 Dec 2026", ["Fixed: starting a chat right after creating your account could occasionally fail to open it"]),
 ("7.10.0", "5 Dec 2026", ["Post-quantum calls: every voice, video and group call is now encrypted a second time with a fresh key sent inside your post-quantum chat, so a recorded call stays locked even against a future quantum computer. The call screen says “Post-quantum” when both phones have it; calls with older versions still work", "New page: Raazdar and the quantum threat (raazdar.app/quantum), with what really happened this week and how Raazdar compares"]),
 ("7.9.36", "4 Dec 2026", ["Work dashboard: a Settings item in the sidebar for renaming the organisation, renewing or adding seats, the usage report and “Who can see what”"]),
 ("7.9.35", "4 Dec 2026", ["Confidentiality records now sign the page you see as well as the data inside, so editing any visible text (a name, a date, a rule) makes “Check a record” fail. Older records still check, with a note to compare the names"]),
 ("7.9.34", "4 Dec 2026", ["Confidentiality record: shows colleague seats the same way as the dashboard, keeps each event on one line, and points admins to Records → Check a record"]),
 ("7.9.33", "4 Dec 2026", ["Work dashboard: the seats tile now says “colleague seats used”, since the owner doesn't use a seat"]),
 ("7.9.32", "4 Dec 2026", ["Team join links: separate “Copy link” (just the link, to open or paste anywhere) and “Copy message” (the invitation text with the link) buttons"]),
 ("7.9.31", "4 Dec 2026", ["Raazdar Work dashboard: on a computer, the Work console opens full screen with Overview, People (search and filters), Join links (approve requests), Office rules, History (download as CSV) and Records. On a phone, tap Open dashboard. It reads only from your own device: the firm's key never leaves it"]),
 ("7.9.30", "4 Dec 2026", ["Raazdar Work setup links: a firm's owner opens one link, creates their ID, and the firm is set up with its name and office rules. The firm's key is still made on the owner's phone", "Team join links: post one link in your office group and colleagues join by tapping it, with no IDs to collect. Links expire, have a limit on how many people can use them, can be cancelled, and can require the admin to approve each person", "Work console: Team join link and Confidentiality record buttons on the main screen; joins by link appear in the access history"]),
 ("7.9.29", "4 Dec 2026", ["Raazdar Work: a signed confidentiality record for clients, auditors and the Data Protection Board: safeguards, office rules, who had access and when access ended. No messages, nothing about who talked to whom", "Anyone can check a firm's record in the app (Raazdar Work → Check a firm's record); a changed or made-up record is caught", "The Work console now keeps a history of invites, joins, removals, lost-phone erases and rule changes, shared between admins"]),
 ("7.9.28", "3 Dec 2026", ["Android app: calls ring and messages show a notice even when Raazdar is closed (\u201cRing when closed\u201d). It uses a quiet private connection to the Raazdar server, not Google, and shows only \u201cIncoming Raazdar call\u201d or \u201cNew message\u201d, never a name or text. Tap Answer on the notice to pick up", "Android app: Raazdar links and QR codes (raazdar.app/app?add=\u2026) now open in the app instead of the browser", "Notifications in a browser now say \u201cIncoming Raazdar call\u201d or \u201cNew message\u201d, encrypted so that Apple and Google can't read even that", "iPhone (Safari): a one-time tip to allow the microphone and camera for raazdar.app, so Safari stops asking on every call", "iPhone app: screenshots and screen recordings of Raazdar come out blank, like on Android"]),
 ("7.9.27", "2 Dec 2026", ["Calls in a web browser: the Speaker button now explains what works (volume buttons, Control Centre on iPhone) and offers the Raazdar app, which can switch between earpiece and loudspeaker"]),
 ("7.9.26", "2 Dec 2026", ["iPhone: voice calls now play the other person's voice (they were silent on iPhone, while video calls worked)", "iPhone: a video call where the other person's camera is off still plays their voice"]),
 ("7.9.25", "2 Dec 2026", ["Invite on WhatsApp in one tap: your private Raazdar link goes into a ready-made WhatsApp message", "Import WhatsApp chats: on Android, WhatsApp → Export chat → Raazdar; on iPhone, save the export and choose it in Raazdar. Old messages and photos land in the Raazdar chat you pick and stay on your phone only", "Android: web links, the privacy notice and Download buttons now open properly, and text shared from other apps can be sent to a chat"]),
 ("7.9.24", "2 Dec 2026", ["Android: long-pressing a message keeps its menu open (lifting your finger used to close it at once), so “Is this safe?” is always reachable", "“Is this safe?” is on every message, including ones you send, so you can check something before forwarding it"]),
 ("7.9.23", "2 Dec 2026", ["Automatic updates are switched on: from this version, the Android and iPhone apps keep themselves up to date with signed updates", "If a new version of the Android app itself is needed, the app shows “A new version of the Raazdar app is ready” with a Download button"]),
 ("7.9.22", "2 Dec 2026", ["Calls show “Calling…” until the other phone actually rings, then “Ringing…”, like WhatsApp", "Camera and microphone are asked for right on the call screen; if they were refused before, Raazdar explains what to switch on and opens Settings for you, and the call keeps waiting until you tap Accept again", "A video call whose camera isn't allowed carries on as a voice call instead of failing"]),
 ("7.9.21", "2 Dec 2026", ["Signed instant updates for the Android and iPhone apps: fixes arrive without waiting for a new app version, and the apps install them only if they are signed with Raazdar's update key, which is never on the server", "If an update ever fails to start, the app goes back to its built-in version by itself"]),
 ("7.9.20", "2 Dec 2026", ["Face ID and Touch ID unlock in the iPhone app: your passcode is kept in the iPhone's secure keychain and only comes out after your face or fingerprint", "The calculator disguise has been removed; if you had it on, the normal Raazdar icon and name come back automatically. The decoy account, duress passcode and panic wipe stay"]),
 ("7.9.19", "2 Dec 2026", ["iPhone app: erasing a phone after moving to a new one, and the auto-erase timer, now return to a fresh start screen instead of a blank page", "iPhone app: clearer notes on the unlock screen"]),
 ("7.9.18", "1 Dec 2026", ["Voice calls: the other person's voice now plays reliably on every phone, with a “Tap to turn on the sound” button if a phone holds it back", "A tidier voice-call screen: Speaker, Mute and Code in one row with End centred below; Share only appears where screen sharing works"]),
 ("7.9.17", "1 Dec 2026", ["Servers: the Guardian's status now shows correctly in the owner panel and in the app's Server health, including on a private server running alongside"]),
 ("7.9.16", "1 Dec 2026", ["Photos from people you haven't added aren't even opened by your phone until you tap them, so a booby-trapped image can't do anything on arrival. When you tap, Raazdar checks it's a real photo and rebuilds it from its pixels", "Calls from people you haven't added don't ring; you see a note instead"]),
 ("7.9.15", "1 Dec 2026", ["A cleaner Family console: gold line icons and a short description on every action"]),
 ("7.9.14", "1 Dec 2026", ["Owner panel: a family admin's ID must belong to someone already on the server, so a typo can't create an admin who doesn't exist"]),
 ("7.9.13", "1 Dec 2026", ["Your family, Unlock & auto-lock and Legacy letters are now on the You tab"]),
 ("7.9.12", "1 Dec 2026", ["Family console in the app (You → your family): family admins invite people in person with a QR code, remove a lost phone, post a notice, set the payment rule and check the server's health. Requests are signed with the phone's own key", "Signed family directory: names and roles (family, adviser, staff), checked on every phone", "Private servers now let members back in by themselves after a restart or a move to a standby server", "Standby server: a daily copy to a second server, ready to take over"]),
 ("7.9.11", "1 Dec 2026", ["Family console: on a private server the owner panel shows only what a family needs (members and invites, staff, safety, the Guardian and backups), without sales screens"]),
 ("7.9.10", "1 Dec 2026", ["Payment approvals: ask for approval of a payment inside a chat (+ → Payment approval). Approvers confirm by phone and approve; every phone shows the same 4 check pictures, so a forged or altered request is caught. Raazdar never moves money", "Legacy letters: a sealed letter for named people, released only if you stop opening Raazdar for a period you choose (You → Legacy letters)", "Staff accounts on private servers: labelled “Staff”, with forwarding, saving files and new chats limited"]),
 ("7.9.9", "1 Dec 2026", ["Raazdar Private for families and family offices: invite-only servers where nobody can join without a one-time invite, and the server never records who used which invite", "Guardian: a self-repair agent that checks and fixes a Raazdar server every 5 minutes and alerts the owner, and a backup person, when it can't", "A handover pack for each private server, so it keeps running even if the person who set it up is unavailable"]),
 ("7.9.8", "30 Nov 2026", ["Fingerprint and face unlock on Android: your passcode is locked in the phone's secure chip and only opens after your fingerprint. It's deleted if a new fingerprint is added, and on erase, panic, sign-out or a passcode change", "Choose when Raazdar locks itself: 1, 3, 5, 15 or 60 minutes in the background, or only when you close it (You → Unlock & auto-lock)"]),
 ("7.9.7", "30 Nov 2026", ["Your passcode is never offered to your browser's password manager any more, so it can't end up saved in, or synced to, a Google or Apple account. Passcode and key boxes are still shown as dots", "Android: password managers and autofill are switched off inside Raazdar"]),
 ("7.9.6", "30 Nov 2026", ["Private keys and links are hidden behind an eye button: backup keys, move and link-device codes and report keys stay blurred until you tap Show, so screenshots don't leak them"]),
 ("7.9.5", "30 Nov 2026", ["Report status check is easier: paste your ticket and key in any order, or open the private status link shown after you send a report", "A Copy ticket and key button after sending a report"]),
 ("7.9.4", "30 Nov 2026", ["Report a problem: a new form at raazdar.app/report for abuse, scams, child safety, privacy requests, security bugs and payments. No account or email needed; you get a ticket and can check our reply", "The Report button in chats now sends your report directly, with a ticket number"]),
 ("7.9.3", "30 Nov 2026", ["Sign out: You → Sign out of this device removes your account from that device only; your ID keeps working and you sign back in with your backup", "Lock (sign out for now) is also on the You tab"]),
 ("7.9.2", "30 Nov 2026", ["iPhone: a reminder to add Raazdar to your Home Screen, because Safari can erase a website's data if it isn't opened for a while", "The top bar is now solid, so text no longer shows through behind the lock button", "Clearer wording in backup, panic, stealth and move screens"]),
 ("7.9.1", "30 Nov 2026", ["Calls with Hide my IP on: one tap turns Tor off for that call only, and it switches back on by itself when the call ends"]),
 ("7.9", "30 Nov 2026", ["Linked devices: use the same Raazdar ID on up to 4 more devices, such as a computer or tablet. Each device has its own keys and gets its own sealed copy of every message", "Messages you send on one device appear on your others, and groups you create show up everywhere", "Remove a device any time; it erases itself. Panic on your phone erases every linked device too"]),
 ("7.8", "30 Nov 2026", ["Hide my IP (Android): Tor is now built into the app. One switch sends all traffic through Tor, so our server can't see your IP address. Nothing is sent until Tor is connected", "Calls switch off automatically while your IP is hidden, so they can't reveal it"]),
 ("7.7", "30 Nov 2026", ["Post-quantum ratchet: your keys are refreshed with ML-KEM about every hour, like Signal's newest protocol", "Polls, @mentions in groups and contact cards", "Mute and archive chats", "Screen sharing in video calls on computers", "Voice messages at 1.5× and 2× speed", "Fixed: a direct message from someone you only knew from a group could be lost"]),
 ("7.6.1", "30 Nov 2026", ["New pages: how we answer law enforcement requests, and our child safety policy", "Security logs about our server (never about users), kept 180 days as India's CERT-In rules require", "Clearer privacy notice and transparency report"]),
 ("7.6", "29 Nov 2026", ["Blind Plus codes: your browser makes your code and our server signs it without seeing it, so a payment can't be linked to your Raazdar ID", "Published protocol whitepaper and a threat model on the Security page", "Clearer wording on what panic and remote erase can and can't do", "iPhone app and Google Play builds prepared"]),
 ("7.5", "29 Nov 2026", ["“Is this safe?” scam checker: long-press any message, or paste one in You → Check a message. Obvious scams are flagged automatically. Runs on your phone only", "Group voice calls (up to 8) and video calls (up to 4) with Plus or Work, end-to-end encrypted and relayed", "Plus: scheduled messages, message reminders and chat folders", "Work: several admins, invite many colleagues at once, usage report with CSV directory", "Guest links: clients message you with one tap, no setup", "Buy Plus or Work online and get your code instantly", "Reminders before your plan ends"]),
 ("7.4", "29 Nov 2026", ["New call screen: big picture, labelled Speaker / Mute / Code / End buttons for voice calls", "Video calls show your own camera full-screen while ringing, then a small preview in the corner", "Minimise a call and keep chatting; a green bar takes you back", "Chat and switch-camera buttons on the call screen", "A “Back” option in the message More… menu"]),
 ("7.3", "28 Nov 2026", ["Message menu like WhatsApp: Reply, Forward, Copy, Edit, Delete and More (Pin, Info, Star, Select)", "Edit your messages for 15 minutes, shown as “Edited” on both phones", "Pin a message for everyone in the chat", "Message info: when it was sent and delivered (never when it was read)", "Select several messages to delete, star or forward together", "Delete for everyone or Delete for me, with more emoji reactions"]),
 ("7.2", "28 Nov 2026", ["New Calls tab: call history with missed calls in red, a missed-call badge and one-tap call back", "Incoming calls now ring: louder ringtone, and the Android app uses your phone's own ringtone and vibration", "Callers hear a ringing tone while the other phone rings", "iPhone: voice calls try the earpiece first, with a speaker button when Safari allows it", "New chat screen: search, new group, new contact, broadcast and frequently contacted", "Broadcast: one message sent privately to many people", "Read all, Storage and data, Help and feedback"]),
 ("7.1", "28 Nov 2026", ["Call history in the chat: who called, how long, missed calls in red; tap to call back", "Today, Yesterday and day names between messages", "“Unread messages” marker and a jump-to-newest button with a counter", "Quick camera button next to the microphone", "A new patterned chat background", "Server: safety limits that grow with the server's memory, after a stress test"]),
 ("7.0", "28 Nov 2026", ["Raazdar Plus: files up to 64 MB, groups up to 256, unlimited pins, chat export, announcement channels and app colours", "Raazdar Work for offices: add and remove colleagues, office rules, “External” labels against fake-boss scams, an announcement channel, and remote erase of lost phones with the colleague's consent", "Pay anonymously with a voucher code: your payment is never linked to your Raazdar ID", "Free stays free: every security feature, and the same 25 MB files and groups you had"]),
 ("6.9", "28 Nov 2026", ["Safety numbers you can mark as verified, with a ✓ on verified contacts", "Call code: 4 pictures that match on both phones when no one is in the middle", "\"Forwarded\" and \"Forwarded many times\" labels", "Android: screen-share alarm, and warnings about remote-control apps and apps that can read your screen"]),
 ("6.8", "28 Nov 2026", ["Safe Media shield: disguised apps (like fake wedding invitations) are detected and blocked", "Every received photo is rebuilt from its pixels, so nothing can hide inside it", "Messages from people you haven't added: photos hidden, files locked and links flagged until you accept"]),
 ("6.7", "27 Nov 2026", ["Automatic uptime and certificate checks", "Security tests run on every change; weekly dependency checks", "Smoother reconnects after a server restart"]),
 ("6.6", "27 Nov 2026", ["Fixes from our November 2026 internal security assessment (report on the Transparency page)", "Call relay locked to Raazdar calls only", "Large-file uploads need a signed-in account", "Desktop app on a supported Electron"]),
 ("6.5", "27 Nov 2026", ["Calls in the Android app use the earpiece, with a speaker button; the screen turns off at your ear"]),
 ("6.4", "27 Nov 2026", ["GhostChat is now Raazdar: the one who keeps your secrets", "New home at raazdar.app (quietline.chat keeps working)"]),
 ("6.3", "27 Nov 2026", ["Encrypted voice and video calls, relayed so neither person sees the other's IP address", "Send videos and files up to 25 MB, encrypted before they leave your phone", "Block and report contacts", "Desktop apps for Windows, Mac and Linux, with screenshot blocking", "Google Play package built and signed with our permanent key"]),
 ("6.2", "27 Nov 2026", ["Notifications when Raazdar is closed: content-free wake-ups that never show names or text", "Move to a new device with a one-time QR link (works once, expires in 10 minutes)", "Android app now signed with a permanent key, with published checksums", "Waiting messages survive server updates, still never written to disk", "About, transparency report, press kit and Hindi pages on the website"]),
 ("6.1", "26 Nov 2026", ["New website with features, security, FAQ and download pages", "DPDP Act sign-in with a separate privacy notice in English and Hindi", "Privacy & your data in the app: rights, consent and erase"]),
 ("6.0", "26 Nov 2026", ["Complete redesign in graphite and gold, with Chats, Security and You tabs", "Voice messages, documents, replies, reactions, stars, pins and in-chat search", "Security centre with a protection score", "QR code invites and generated avatars"]),
 ("5.x", "Nov 2026", ["Works on iPhone, including Onion Browser over Tor", "Fast normal web address alongside the .onion address", "Bigger photos and storage fallbacks for strict browsers"]),
]
changelog = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Changelog</span><h1>What's new</h1><p>Every Raazdar release, in plain words.</p></div></section>
<div class="prose">{"".join(f'<h2>Version {v} <span class="muted small">· {d}</span></h2><ul>' + "".join(f"<li>{x}</li>" for x in items) + "</ul>" for v, d, items in CHANGES)}</div>
'''
write("changelog.html", page("/changelog", "What's New in Raazdar: Release Notes", f"Latest Raazdar release {CHANGES[0][0]} ({CHANGES[0][1]}): {strip(CHANGES[0][2][0]).split(':')[0][:80].rstrip('.')}. Every release in plain words.", changelog, crumb="What's new", prio=0.5, freq="weekly"))

# ------------------------------------------------------------------ PRESS
press = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Press</span><h1>Press kit</h1><p>Logos, colours and a short description you're free to use when writing about Raazdar.</p></div></section>
<div class="prose">
<h2>About Raazdar (boilerplate)</h2>
<p>Raazdar is a private messenger from {{{{COMPANY}}}}, Ludhiana, that requires no phone number, email or name. Messages are end-to-end encrypted with hybrid post-quantum cryptography and sealed sender, so even Raazdar's own server cannot read them or see who sent them. It includes encrypted voice, video and group calls, an on-device scam checker for India's common message scams, and protections for people at risk, including a panic wipe, duress passcode and decoy account, and is built to comply with India's Digital Personal Data Protection Act, 2023.</p>
<h2>Logos</h2>
<ul><li><a href="/icon.svg" download>App icon (SVG, vector)</a></li><li><a href="/icon-512.png" download>App icon (PNG, 512 × 512)</a></li><li><a href="/site/img/og.png" download>Social preview image (PNG, 1200 × 630)</a></li></ul>
<h2>Colours</h2>
<table><thead><tr><th>Name</th><th>Hex</th></tr></thead><tbody><tr><td>Graphite</td><td><code>#0A0A0B</code></td></tr><tr><td>Gold</td><td><code>#D6B36A</code></td></tr><tr><td>Light gold</td><td><code>#F3DC9B</code></td></tr><tr><td>Deep gold</td><td><code>#A7843C</code></td></tr></tbody></table>
<h2>Please</h2><ul><li>Write it as “Raazdar” (one word, capital R).</li><li>Don't alter the logo or call Raazdar “untraceable”; it's designed for privacy, not for evading the law.</li></ul>
<h2>Media contact</h2><p><a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a></p>
</div>
'''
write("press.html", page("/press", "Press Kit | Raazdar", "Raazdar logos, colours and a short description for journalists writing about the private messenger.", press, crumb="Press kit", prio=0.3))

statusp = f'''
<section class="phead"><div class="wrap"><span class="eyebrow"><i></i> Live</span><h1>Raazdar status</h1><p>Is the service working right now? This page asks the server directly each time you open it.</p></div></section>
<div class="prose">
<table class="status"><tbody>
<tr><td>Messages</td><td id="st-msg">Checking…</td></tr>
<tr><td>Voice and video calls</td><td id="st-call">Checking…</td></tr>
<tr><td>Notifications</td><td id="st-push">Checking…</td></tr>
<tr><td>Running without a restart for</td><td id="st-up">…</td></tr>
</tbody></table>
<p class="muted" id="st-when"></p>
<h2>If the server goes down, your messages aren't lost</h2>
<p>Since version 7.14, your phone keeps every message you send until the other person's phone confirms it arrived, not just until our server accepts it. If the server restarts and loses what it was holding (it keeps waiting messages only in memory, never on disk), your app notices and quietly sends again whatever wasn't confirmed. The other phone ignores any copy it already has.</p>
<p>Messages that can't be delivered are kept on your phone for up to 7 days, the same as on the server.</p>
<h2>What this page doesn't show</h2>
<p>No user counts, no message counts, no locations. The server only says whether each part is working. Planned maintenance is announced in the <a href="/changelog">changelog</a>.</p>
</div>
'''
write("status.html", page("/status", "Raazdar Status: Is Raazdar Down?", "Live status of Raazdar messages, calls and notifications, checked directly with the server. And why a server restart doesn't lose your messages.", statusp, crumb="Status", prio=0.3, freq="daily"))

bounty = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Security</span><h1>Bug bounty</h1><p>Found a way to read someone's messages, learn who talks to whom, or get past a lock? Tell us first and we'll pay you for it.</p></div></section>
<div class="prose">
<h2>How to report</h2>
<p>Email <a href="mailto:{{{{EMAIL}}}}?subject=Security">{{{{EMAIL}}}}</a> with the subject <b>Security</b>, or use the <a href="/report">report form</a> and choose “Security bug”. Include the steps to reproduce it. We reply within 72 hours and aim to fix critical issues within 14 days.</p>
<h2>Rewards</h2>
<table><thead><tr><th>What you found</th><th>Example</th><th>Reward</th></tr></thead><tbody>
<tr><td><b>Critical</b></td><td>Reading message or call content; taking over an account; making a phone run your code</td><td>up to ₹5,000</td></tr>
<tr><td><b>High</b></td><td>Learning who talks to whom; getting past the passcode or panic wipe; faking a safety number</td><td>up to ₹2,000</td></tr>
<tr><td><b>Medium</b></td><td>Revealing someone's IP on a call; using the server or relay to attack others; stopping all messages for everyone</td><td>up to ₹1,000</td></tr>
<tr><td><b>Low</b></td><td>Smaller leaks or hardening gaps with a real (if limited) effect</td><td>Thanks on this page + Raazdar Plus for a year</td></tr>
</tbody></table>
<p class="muted">Raazdar is built by a small, self-funded team, so rewards are modest for now and every valid report also gets a year of Raazdar Plus and credit on this page. Rewards will grow as Raazdar grows.</p>
<p class="muted">We decide the level by the real-world effect on users. The first person to report an issue gets the reward. Payment by UPI or bank transfer in India, or another way we agree.</p>
<h2>In scope</h2>
<ul><li>raazdar.app, quietline.chat and the .onion address</li><li>The web app, Android app, iPhone app and desktop apps</li><li>The server and the call relay (<a href="https://github.com/raazdarapp/raazdar">source code</a>)</li><li>The cryptography: key exchange, ratchet, sealed sender, call shield, update signatures, vault</li></ul>
<h2>Rules</h2>
<ul><li>Use only accounts you created. Never access, change or keep other people's data.</li><li>No denial-of-service, spam, social engineering, or physical attacks.</li><li>Give us 90 days before you publish (less once the fix ships).</li><li>Run heavy tests against your own copy of the server (it's open source), not the live one.</li></ul>
<p>Good-faith research that follows these rules won't face legal action from us, and we'll credit you if you want.</p>
<h2>Not eligible</h2>
<ul><li>A phone that's already unlocked, rooted, or has spyware on it</li><li>Missing security headers or settings with no shown effect</li><li>Reports from automated scanners without a working example</li><li>Anything that needs the user to share their passcode or recovery words</li></ul>
<h2 id="thanks">Thanks</h2>
<p>People who reported real issues will be listed here (with their permission).</p>
</div>
'''
write("bug-bounty.html", page("/bug-bounty", "Raazdar Bug Bounty: Security Rewards and Rules", "Find a security bug in Raazdar's private messenger and get rewarded: up to ₹5,000 for critical issues, plus credit and Raazdar Plus. Scope, rules and how to report.", bounty, crumb="Bug bounty", prio=0.5))

auditp = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Security</span><h1>How Raazdar is checked</h1><p>What has been tested, by whom, and what's still to come. We say plainly what hasn't been done yet.</p></div></section>
<div class="prose">
<table><thead><tr><th>Check</th><th>Status</th></tr></thead><tbody>
<tr><td>Internal security assessment (Nov 2026): server, apps, calls</td><td class="yes">Done · 0 critical left · <a href="https://github.com/raazdarapp/raazdar/tree/main/security">results</a></td></tr>
<tr><td>Automated attack suites (server, client, man-in-the-middle by a hostile server)</td><td class="yes">Run before every release</td></tr>
<tr><td>Formal model of the session start in ProVerif (secrecy, forward secrecy, authentication)</td><td class="yes">Published · <a href="https://github.com/raazdarapp/raazdar/tree/main/security/proverif">model</a></td></tr>
<tr><td>Fuzzing the server with malformed and hostile messages</td><td class="yes">Run before every release</td></tr>
<tr><td>Public bug bounty</td><td class="yes"><a href="/bug-bounty">Open</a></td></tr>
<tr><td>Anyone can check that raazdar.app serves exactly the published code (<code>tools/verify-web.sh</code>)</td><td class="yes">Available</td></tr>
<tr><td>Independent audit by an outside security firm</td><td class="no">Not yet. The scope is ready and will be published with the full report</td></tr>
</tbody></table>
<h2>Why we say “not yet”</h2>
<p>An app that only checks itself can miss what an outsider would find. Until an independent firm has reviewed Raazdar, we don't call it “audited”. When the review is done, the full report goes here, including anything they found.</p>
<h2>Check it yourself</h2>
<p>The code is open: <a href="https://github.com/raazdarapp/raazdar">github.com/raazdarapp/raazdar</a>. The <a href="/whitepaper">whitepaper</a> explains each piece, and the <a href="/security#inventory">key inventory</a> lists every algorithm.</p>
</div>
'''
write("audit.html", page("/audit", "Raazdar Security Audits and Testing", "Every security check on Raazdar: internal assessment, attack suites, a ProVerif model, fuzzing and a bug bounty. Independent audit: not yet, and we say so.", auditp, crumb="Audits", prio=0.5))

# ------------------------------------------------------------------ 404
nf = f'''<section class="final"><div class="wrap"><img src="/icon.svg" alt="" /><h2>This page vanished.</h2><p>Like a good disappearing message.</p><a class="btn gold" href="/">Back to home {ic("arrow")}</a></div></section>'''
write("404.html", page("/404", "Not found | Raazdar", "Page not found.", nf, index=False))
print("built", sorted(os.listdir(OUT)))

# ================================================================== HINDI (हिन्दी)
FEATS_HI = [
 ("id", "न फ़ोन नंबर, न ईमेल", "बिना किसी जानकारी के साइन अप करें। आपको 16 अक्षरों की एक रैंडम ID मिलती है, जो आपसे किसी भी तरह जुड़ी नहीं है।"),
 ("seal", "सील्ड सेंडर", "हर संदेश एक गुमनाम लिफ़ाफ़े में जाता है। हमारा सर्वर भी नहीं जान सकता कि उसे किसने भेजा।"),
 ("atom", "पोस्ट-क्वांटम एन्क्रिप्शन", "ML-KEM-1024 और P-384 का मेल, ताकि आज रिकॉर्ड किए गए संदेश भविष्य के क्वांटम कंप्यूटरों से भी सुरक्षित रहें।"),
 ("key", "हर संदेश के लिए नई कुंजी", "हर संदेश के साथ कुंजी बदलती है। एक कुंजी लीक हो जाए तो भी बाक़ी संदेश सुरक्षित रहते हैं।"),
 ("timer", "गायब होने वाले संदेश", "ऐसे संदेश जो दोनों फ़ोन से अपने आप मिट जाते हैं, और फ़ोटो जो एक बार देखने के बाद गायब हो जाती हैं।"),
 ("siren", "पैनिक बटन", "लॉक बटन को दो सेकंड दबाएँ या ड्यूरेस पासकोड डालें, और इस फ़ोन से सब कुछ मिट जाता है। आपके संपर्कों के Raazdar ऐप से भी आपकी चैट मिटाने को कहा जाता है।"),
 ("ghost", "नकली अकाउंट", "दबाव में एक दूसरा पासकोड डालें और एक नकली अकाउंट खुलेगा जो बिल्कुल असली लगता है।"),
 ("mic", "कॉल, वॉइस, फ़ोटो और फ़ाइलें", "पोस्ट-क्वांटम एन्क्रिप्टेड वॉइस और वीडियो कॉल, ग्रुप कॉल, वॉइस नोट, 25 MB तक की फ़ाइलें, ग्रुप, जवाब और रिएक्शन, सब एंड-टू-एंड एन्क्रिप्टेड।"),
 ("shield", "स्कैम से बचाव", "नकली शादी के कार्ड वाले ऐप और छिपी हुई फ़ाइलें रोकी जाती हैं, और “Is this safe?” भारत के आम स्कैम संदेश और लिंक पहचानता है। सब आपके फ़ोन पर।"),
 ("desktop", "फ़ोन, कंप्यूटर, टैबलेट", "एक ही ID को 4 और डिवाइस पर चलाएँ। हर डिवाइस की अपनी कुंजियाँ होती हैं और हर संदेश की अलग सील की हुई कॉपी।"),
 ("onion", "एक बटन से IP छिपाएँ", "Android ऐप में Tor पहले से है: “Hide my IP” चालू करें, फिर हम भी नहीं देख सकते कि आप कहाँ से जुड़े हैं।"),
 ("lock", "साइन आउट करें या सब मिटा दें", "ऐप लॉक करें, किसी एक डिवाइस से साइन आउट करें, या दो सेकंड में सब कुछ मिटा दें।"),
]
FAQ_HI = [
 ("क्या मैं अपनी WhatsApp चैट Raazdar में ला सकता हूँ?", "<p>हाँ। WhatsApp में चैट खोलें → <b>⋮ → More → Export chat</b>। Android पर सूची में <b>Raazdar</b> चुनें। iPhone पर फ़ाइल को Files में सेव करें, फिर Raazdar में <b>You → Import WhatsApp chat</b> खोलें। पुराने संदेश और फ़ोटो आपके फ़ोन पर ही रहते हैं, कहीं अपलोड नहीं होते।</p>"),
 ("बिना फ़ोन नंबर के दोस्त मुझे कैसे ढूँढेंगे?", "<p>आप उन्हें बुलाएँ: <b>You → Invite a friend → Invite on WhatsApp</b>। WhatsApp में आपका निजी लिंक तैयार संदेश के साथ खुल जाएगा। वे लिंक दबाएँगे और सीधे आपको संदेश भेज सकेंगे। अगर उनके पास Raazdar का Android ऐप है, तो लिंक और QR कोड सीधे ऐप में खुलते हैं।</p>"),
 ("क्या फ़िंगरप्रिंट या Face ID से ऐप खुल सकता है?", "<p>हाँ: <b>You → Unlock &amp; auto-lock</b>। आपका पासकोड फ़ोन की सुरक्षित चिप में रहता है और सिर्फ़ आपके फ़िंगरप्रिंट या चेहरे से खुलता है। कोई नया फ़िंगरप्रिंट जोड़े तो वह अपने आप मिट जाता है।</p>"),
 ("क्या सच में फ़ोन नंबर की ज़रूरत नहीं है?", "<p>हाँ। Raazdar कभी फ़ोन नंबर, ईमेल, नाम या संपर्क नहीं माँगता। साइन अप करते समय आपका फ़ोन एक रैंडम ID और एन्क्रिप्शन कुंजियाँ बनाता है। कोई भी, हम भी, केवल वही ID देख सकते हैं।</p>"),
 ("क्या Raazdar मेरे संदेश पढ़ सकता है?", "<p>नहीं। संदेश आपके फ़ोन पर एन्क्रिप्ट होते हैं और केवल पाने वाले के फ़ोन पर खुलते हैं। हमारा सर्वर केवल सीलबंद लिफ़ाफ़े रखता है जिन्हें वह खोल नहीं सकता, और डिलीवरी के बाद (या 7 दिन बाद) उन्हें मिटा देता है।</p>"),
 ("अगर मैं अपना पासकोड भूल जाऊँ तो?", "<p>कोई भी उसे वापस नहीं ला सकता, हम भी नहीं। इसलिए एक <b>एन्क्रिप्टेड बैकअप</b> (You → Encrypted backup) सुरक्षित जगह रखें।</p>"),
 ("क्या यह मुफ़्त है?", "<p>हाँ। संदेश, कॉल, एन्क्रिप्शन और हर सुरक्षा सुविधा हमेशा मुफ़्त है। कोई विज्ञापन नहीं, और हम कोई डेटा नहीं बेचते। <b>Raazdar Plus</b> (₹79 महीना) बड़ी फ़ाइलें, ग्रुप कॉल और कुछ अतिरिक्त सुविधाएँ देता है, और <b>Raazdar Work</b> दफ़्तरों के लिए है। <a href=\"/plus\">कीमतें देखें</a>।</p>"),
 ("स्कैम चेकर कैसे काम करता है?", "<p>किसी भी संदेश को दबाकर रखें और <b>Is this safe?</b> चुनें, या You → Check a message or link में कोई संदिग्ध SMS या लिंक पेस्ट करें। Raazdar KYC अपडेट, बिजली कटने की धमकी, “डिजिटल अरेस्ट”, पार्सल और लॉटरी स्कैम, OTP/UPI-PIN की माँग, नकली बैंक लिंक और APK फ़ाइलों जैसे संकेत पहचानता है। जाँच आपके फ़ोन पर होती है, कुछ भी कहीं नहीं भेजा जाता। पैसे गए हों तो तुरंत <b>1930</b> पर कॉल करें।</p>"),
 ("क्या कॉल एन्क्रिप्टेड हैं?", "<p>हाँ। वॉइस और वीडियो कॉल एंड-टू-एंड एन्क्रिप्टेड हैं। इसके ऊपर, कॉल की हर आवाज़ और वीडियो फ़्रेम को एक बार और एन्क्रिप्ट किया जाता है, उस कॉल के लिए बनी नई कुंजी से, जो आपकी पोस्ट-क्वांटम चैट के अंदर भेजी जाती है। इसलिए आज रिकॉर्ड की गई कॉल भविष्य के क्वांटम कंप्यूटर से भी नहीं खुल सकती (दोनों फ़ोन में यह हो तो कॉल स्क्रीन पर “Post-quantum” लिखा आता है)। कॉल हमारे रिले से होकर जाती हैं, ताकि कोई किसी का IP पता न जान सके। Plus या Work के साथ ग्रुप कॉल भी कर सकते हैं: वॉइस में 8 और वीडियो में 4 लोग तक।</p>"),
 ("क्या Raazdar क्वांटम कंप्यूटर और AI से सुरक्षित है?", "<p>Raazdar शुरू से पोस्ट-क्वांटम है। हर चैट ML-KEM-1024 (NIST का सबसे मज़बूत पोस्ट-क्वांटम मानक) और P-384 दोनों से शुरू होती है, और लगभग हर घंटे ML-KEM से नई कुंजियाँ मिलाती है। संदेश भेजने वाले की पहचान छिपाने वाला लिफ़ाफ़ा, वॉइस-वीडियो-ग्रुप कॉल, आपकी पहचान के हस्ताक्षर (ML-DSA-87), ऐप अपडेट और हमारे सर्वर से कनेक्शन भी पोस्ट-क्वांटम हैं। ये अमेरिका की NSA के CNSA 2.0 मानक के एल्गोरिद्म हैं। दिसंबर 2026 में अमेरिकी सरकार ने सबको पोस्ट-क्वांटम पर जाने को कहा; अभी तक कोई आम एन्क्रिप्शन टूटा नहीं है, पर आज रिकॉर्ड किया गया डेटा बाद में खोला जा सकता है (“harvest now, decrypt later”)। कोई भी ऐप ईमानदारी से “AI-proof” होने का वादा नहीं कर सकता; हम सबसे मज़बूत प्रकाशित मानक और दोहरा ताला इस्तेमाल करते हैं। <a href=\"/quantum\">पूरी जानकारी (अंग्रेज़ी में)</a>।</p>"),
 ("क्या Raazdar मेरी कॉल का रिकॉर्ड रखता है?", "<p>नहीं। हमारा सर्वर कोई कॉल लॉग नहीं रखता: न किसने किसे कॉल किया, न कब, न कितनी देर। कॉल हिस्ट्री सिर्फ़ आपके और आपके संपर्क के फ़ोन पर, एन्क्रिप्टेड ऐप के अंदर रहती है।</p>"),
 ("ऐप बंद हो तो क्या कॉल की घंटी बजेगी?", "<p>हाँ। Android ऐप में <b>You → Ring when closed</b> चालू करें। फिर Raazdar बंद होने पर भी कॉल सामान्य फ़ोन कॉल की तरह बजती है और नए संदेश पर “New message” दिखता है। यह Google नहीं, Raazdar सर्वर से एक निजी कनेक्शन इस्तेमाल करता है। सूचना में कभी नाम या संदेश नहीं दिखता।</p>"),
 ("नए फ़ोन पर Raazdar कैसे ले जाएँ?", "<p>You → <b>Move to a new device</b> खोलें। नए फ़ोन पर QR कोड स्कैन करें और पासकोड डालें। लिंक केवल एक बार और 10 मिनट तक काम करता है। फिर पुराने फ़ोन से मिटा दें।</p>"),
 ("पैनिक बटन क्या करता है?", "<p>लॉक बटन को दो सेकंड दबाने (या ड्यूरेस पासकोड डालने) से आपकी कुंजियाँ, चैट और सेटिंग्स तुरंत मिट जाती हैं, इसे वापस नहीं लाया जा सकता। <b>Remote erase</b> चालू हो तो आपके संपर्कों के Raazdar ऐप को आपकी बातचीत मिटाने का एन्क्रिप्टेड निर्देश भी जाता है, जो उनका ऐप ऑनलाइन होने पर पूरा करता है। कोई भी ऐप स्क्रीनशॉट या स्क्रीन की फ़ोटो को वापस नहीं ले सकता।</p>"),
 ("क्या भारत में इसका उपयोग कानूनी है?", "<p>हाँ। निजी, एन्क्रिप्टेड बातचीत कानूनी है। किसी गैरकानूनी काम के लिए इसका उपयोग हमारी <a href=\"/terms\">शर्तों</a> के ख़िलाफ़ है। हम डिजिटल व्यक्तिगत डेटा संरक्षण अधिनियम, 2023 और IT अधिनियम, 2000 का पालन करते हैं।</p>"),
 ("अपना अकाउंट कैसे मिटाएँ?", "<p>Raazdar → You → Privacy &amp; your data → <b>Withdraw consent &amp; erase account</b>। आपकी कुंजियाँ और चैट डिवाइस से मिट जाती हैं और आपकी ID हमारे सर्वर से हटा दी जाती है।</p>"),
 ("क्या मैं Raazdar को कंप्यूटर पर भी चला सकता हूँ?", "<p>हाँ। फ़ोन पर <b>You → Linked devices → Link a new device</b> खोलें, कंप्यूटर पर QR कोड स्कैन करें या लिंक खोलें, और अपना पासकोड डालें। आप 4 डिवाइस तक जोड़ सकते हैं। हर डिवाइस की अपनी कुंजियाँ होती हैं, और आपका ID व सेफ़्टी नंबर वही रहता है।</p>"),
 ("“Hide my IP” क्या है?", "<p>Android ऐप में Tor पहले से मौजूद है। <b>You → Security → Hide my IP (Tor)</b> चालू करने पर ऐप का सारा ट्रैफ़िक Tor से जाता है, इसलिए हमारा सर्वर और आपका वाई-फ़ाई भी आपका IP पता नहीं देख सकता। जब तक Tor नहीं जुड़ता, ऐप कुछ भी नहीं भेजता। कॉल Tor से नहीं जा सकतीं, इसलिए कॉल करते समय ऐप पूछता है और कॉल के बाद Tor अपने-आप फिर चालू हो जाता है।</p>"),
 ("क्या Raazdar वही फ़िल्म या उपन्यास है?", "<p>नहीं। Raazdar (raazdar.app) लुधियाना की Hyperviz Labs का बनाया एक निजी मैसेजिंग ऐप है। “राज़दार” का अर्थ है “राज़ रखने वाला”, इसीलिए यह नाम एक फ़िल्म, एक उर्दू उपन्यास और कुछ गानों का भी है, पर ऐप का उनसे कोई संबंध नहीं है।</p>"),
]
home_hi = f'''
<section class="hero"><div class="wrap"><div>
  <span class="eyebrow"><i></i>पोस्ट-क्वांटम · सील्ड सेंडर · बिना फ़ोन नंबर</span>
  <h1>खुलकर बात करें।<br><span class="gold-text">कोई निशान न छोड़ें।</span></h1>
  <p class="lead">Raazdar एक निजी मैसेंजर है जिसे न फ़ोन नंबर चाहिए, न ईमेल, न नाम। हर संदेश एंड-टू-एंड एन्क्रिप्टेड है, और हमारा अपना सर्वर भी नहीं देख सकता कि उसे किसने भेजा।</p>
  <p class="small muted hero-firm"><a href="/quantum">दिसंबर 2026: अमेरिका ने सबको पोस्ट-क्वांटम एन्क्रिप्शन पर जाने को कहा। Raazdar की चैट, कॉल और बैकअप पहले से NSA के CNSA 2.0 एल्गोरिद्म इस्तेमाल करते हैं {ic("arrow")}</a></p>
  <div class="cta-row"><a class="btn gold" href="/signin" data-open>मुफ़्त शुरू करें {ic("arrow")}</a><a class="btn ghost" href="/download">ऐप डाउनलोड करें</a></div>
  <div class="trust"><span>{ic("check")}न फ़ोन, न ईमेल</span><span>{ic("check")}न विज्ञापन, न ट्रैकर</span><span>{ic("check")}iPhone, Android और कंप्यूटर</span></div>
</div>
<div class="phones"><div class="phone p1"><img src="/site/img/shot-chat.webp" alt="Raazdar बातचीत" /></div><div class="phone p2"><img src="/site/img/shot-list.webp" alt="Raazdar चैट सूची" /></div></div>
</div></section>
<section class="s"><div class="wrap">
  <div class="s-head rv"><span class="eyebrow">अलग तरह से बना</span><h2>डिज़ाइन से निजी।<br>सिर्फ़ वादे से नहीं।</h2><p>ज़्यादातर ऐप आपसे अपने डेटा पर भरोसा करने को कहते हैं। Raazdar इस तरह बना है कि हमारे पास भरोसा करने लायक कुछ है ही नहीं।</p></div>
  <div class="grid g3 big3">
    <div class="card rv"><div class="ico">{ic("id")}</div><h3>हम नहीं जानते आप कौन हैं</h3><p>न फ़ोन नंबर, न ईमेल, न नाम, न संपर्क, न लोकेशन।</p></div>
    <div class="card rv"><div class="ico">{ic("server")}</div><h3>सर्वर लगभग कुछ नहीं जानता</h3><p>वह न आपके संदेश पढ़ सकता है, न देख सकता है कि किसने भेजा। सब कुछ केवल मेमोरी में।</p></div>
    <div class="card rv"><div class="ico">{ic("key")}</div><h3>कुंजियाँ केवल आपके पास</h3><p>कुंजियाँ आपके डिवाइस पर बनती और रहती हैं, आपके पासकोड से लॉक।</p></div>
  </div>
</div></section>
<section class="s alt"><div class="wrap">
  <div class="s-head rv"><span class="eyebrow">विशेषताएँ</span><h2>वह सब जो आप चाहते हैं।<br><span class="gold-text">और वह जो दूसरे नहीं बनाते।</span></h2></div>
  {feat_cards(FEATS_HI)}
</div></section>
<section class="s"><div class="wrap">
  <div class="s-head rv"><span class="eyebrow">सवाल-जवाब</span><h2>अच्छे सवाल, सच्चे जवाब</h2></div>
  {faq_html(FAQ_HI[:4])}
  <p class="center"><a class="btn ghost" href="/hi/faq">सभी सवाल {ic("arrow")}</a></p>
</div></section>
<section class="final"><div class="wrap"><img src="/icon.svg" alt="" /><h2>आपकी बातचीत आपकी है।<br><span class="gold-text">इसे ऐसा ही रखें।</span></h2><p>मुफ़्त। बिना फ़ोन नंबर। एक मिनट में तैयार।</p><div class="cta-row"><a class="btn gold" href="/signin" data-open>Raazdar खोलें {ic("arrow")}</a></div></div></section>
'''
write("hi-index.html", page("/hi", "Raazdar: बिना फ़ोन नंबर का निजी मैसेंजर (भारत)", "मुफ़्त निजी मैसेंजर: न फ़ोन नंबर, न ईमेल, न नाम। एंड-टू-एंड एन्क्रिप्टेड चैट, कॉल और फ़ाइलें, स्कैम चेकर और पैनिक वाइप। भारत में बना।", home_hi, lang="hi", ld=[faq_ld(FAQ_HI[:4], "hi")], prio=0.8))
write("hi-faq.html", page("/hi/faq", "Raazdar सवाल-जवाब: बिना फ़ोन नंबर का निजी मैसेंजर", "Raazdar के बारे में सवाल और जवाब: बिना नंबर साइन अप, एन्क्रिप्शन, कॉल, स्कैम चेकर, पैनिक बटन और आपके अधिकार।", f'''<section class="phead"><div class="wrap"><span class="eyebrow">सवाल-जवाब</span><h1>सवाल और जवाब</h1><p>जवाब नहीं मिला? <a href="/contact">हमसे संपर्क करें</a>।</p></div></section><section class="s"><div class="wrap">{faq_html(FAQ_HI)}</div></section>''', lang="hi", ld=[faq_ld(FAQ_HI, "hi")], prio=0.6))

rows_hi = [
 ("गुमनाम ID और सार्वजनिक एन्क्रिप्शन कुंजियाँ", "आप तक संदेश पहुँचाने और संपर्कों को आपकी पुष्टि करने देने के लिए", "हमारा सर्वर (केवल मेमोरी में)", "जब तक आपका अकाउंट है"),
 ("सीलबंद संदेश-लिफ़ाफ़े", "आपके ऑफ़लाइन रहने पर संदेश पहुँचाने के लिए", "हमारा सर्वर (केवल मेमोरी में)", "डिलीवरी पर या 7 दिन बाद मिटा दिए जाते हैं"),
 ("सहमति का रिकॉर्ड (सूचना का संस्करण और समय)", "यह दिखाने के लिए कि आपको सूचना दी गई और आपने सहमति दी (धारा 6(10))", "आपका डिवाइस और हमारा सर्वर", "जब तक आपका अकाउंट है"),
 ("IP पता", "कनेक्शन चालू रखने और दुरुपयोग रोकने के लिए", "कनेक्शन के दौरान मेमोरी में; <b>लॉग नहीं किया जाता</b>", "रखा नहीं जाता; Tor पर हमें दिखता भी नहीं"),
 ("1 MB से बड़ी एन्क्रिप्टेड फ़ाइलें (केवल भेजने पर)", "बड़ी फ़ोटो, वीडियो या दस्तावेज़ को तब तक रखने के लिए जब तक आपका संपर्क उसे डाउनलोड न कर ले। फ़ाइल आपके फ़ोन पर ही एन्क्रिप्ट होती है", "हमारा सर्वर (केवल मेमोरी)", "7 दिन बाद हटा दी जाती है"),
 ("कॉल कनेक्शन (केवल कॉल के दौरान)", "एन्क्रिप्टेड कॉल को रिले करने के लिए, ताकि कोई भी व्यक्ति दूसरे का IP पता न जान सके। हम कॉल सुन या देख नहीं सकते", "हमारा कॉल रिले, केवल मेमोरी में; <b>लॉग नहीं किया जाता</b>", "केवल कॉल की अवधि तक"),
 ("पुश पता (केवल सूचनाएँ चालू करने पर)", "संदेश आने पर खाली संकेत भेजने के लिए, जिसमें कोई सामग्री या भेजने वाला नहीं होता", "हमारा सर्वर (मेमोरी); Apple/Google/Mozilla के पुश सर्विस से", "सूचनाएँ बंद करने तक"),
 ("ट्रांसफ़र पैकेज (केवल नए डिवाइस पर जाते समय)", "आपका पासकोड-लॉक अकाउंट नए डिवाइस तक ले जाने के लिए; एक और कुंजी से एन्क्रिप्टेड जो हमें कभी नहीं मिलती", "हमारा सर्वर (मेमोरी)", "लेने पर या 10 मिनट बाद मिटा दिया जाता है"),
 ("संदेश, संपर्क, उपनाम, सेटिंग्स", "आपके डिवाइस पर ऐप चलाने के लिए", "<b>केवल आपका डिवाइस</b>, पासकोड से एन्क्रिप्टेड", "जब तक आप उन्हें न मिटाएँ"),
 ("भुगतान का विवरण (केवल Plus या Work ख़रीदने पर)", "भुगतान लेने और व्यवसायों को GST बिल देने के लिए", "हमारा भुगतान प्रदाता (जैसे Razorpay/UPI) और हमारे खाते। <b>Plus कोड ब्लाइंड साइन होते हैं, इसलिए उन्हें आपकी Raazdar ID से जोड़ा नहीं जा सकता।</b> Work कोड फ़र्म के बिल और उसे रिडीम करने वाले एडमिन से जुड़ा होता है", "कर क़ानून के अनुसार"),
 ("हमारे सर्वर के सुरक्षा लॉग (आपके बारे में नहीं)", "हमलों का पता लगाने और जाँच के लिए, जैसा CERT-In निर्देश (2022) माँगते हैं: सर्वर लॉगिन, फ़ायरवॉल द्वारा रोके गए कनेक्शन, मालिक-पैनल की गतिविधि। इनमें आपके संदेश, आपका Raazdar इस्तेमाल या सामान्य उपयोगकर्ताओं के IP पते <b>कभी नहीं</b> होते", "हमारा सर्वर, और भारत में रखी मासिक प्रति", "180 दिन"),
 ("हटाई गई ID (केवल नियम तोड़ने पर)", "गंभीर दुरुपयोग, जैसे बाल-सुरक्षा उल्लंघन, के लिए हटाई गई ID को दोबारा साइन अप करने से रोकने के लिए", "हमारा सर्वर, डिस्क पर", "जब तक हम हटाना समाप्त करने का निर्णय न लें"),
 ("आपके भेजे ईमेल", "जवाब देने या शिकायत सुलझाने के लिए", "हमारा ईमेल प्रदाता", "समाधान के 12 महीने बाद तक"),
 ("जुड़े हुए डिवाइस की सूची (केवल डिवाइस जोड़ने पर)", "आपके हर डिवाइस तक अलग एन्क्रिप्टेड कॉपी पहुँचाने के लिए", "हमारा सर्वर (केवल मेमोरी में): बेतरतीब 6-अक्षर के डिवाइस नाम और उनकी सार्वजनिक कुंजियाँ। <b>आपके लिखे नाम, मॉडल या लोकेशन नहीं</b>", "डिवाइस हटाने या अकाउंट मिटाने तक"),
 ("आपकी भेजी गई रिपोर्ट और अनुरोध (केवल भेजने पर)", "दुर्व्यवहार, धोखाधड़ी और बाल सुरक्षा की रिपोर्ट, गोपनीयता अनुरोध और शिकायतों पर कार्रवाई और जवाब के लिए", "हमारा सर्वर (डिस्क पर): आपने जो लिखा, जिस ID की रिपोर्ट की, और संपर्क केवल अगर आप दें। <b>आपकी अपनी ID और IP पता नहीं</b>", "निपटारे तक, फिर 180 दिन"),
]
privacy_hi = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">गोपनीयता सूचना</span><h1>गोपनीयता सूचना</h1><p>डिजिटल व्यक्तिगत डेटा संरक्षण अधिनियम, 2023 और DPDP नियम, 2025 के अंतर्गत जारी।</p></div></section>
<div class="prose">
<p class="meta">संस्करण {{{{NOTICE_V}}}} · अंतिम अद्यतन {{{{UPDATED}}}} · डेटा फ़िड्यूशियरी: {{{{COMPANY}}}}, {{{{ADDRESS}}}}</p>
<div class="tldr"><h3>सरल शब्दों में</h3><ul>
<li>हम कभी आपका नाम, फ़ोन नंबर, ईमेल, संपर्क या लोकेशन नहीं माँगते।</li>
<li>हम आपके संदेश नहीं पढ़ सकते। केवल आप और जिनसे आप बात करते हैं, पढ़ सकते हैं।</li>
<li>हमारा सर्वर केवल आपकी गुमनाम ID, सार्वजनिक कुंजियाँ और डिलीवरी के इंतज़ार में सीलबंद संदेश रखता है, वह भी केवल मेमोरी में।</li>
<li>आप कभी भी ऐप के अंदर से सहमति वापस ले सकते हैं और अपना अकाउंट मिटा सकते हैं।</li>
<li>न विज्ञापन, न ट्रैकिंग, न डेटा की बिक्री या साझा करना।</li></ul></div>
<h2>1. हम कौन हैं</h2>
<p>Raazdar का संचालन <b>{{{{COMPANY}}}}</b>, {{{{ADDRESS}}}} द्वारा किया जाता है। DPDP अधिनियम के अंतर्गत हम आपके व्यक्तिगत डेटा के लिए <b>डेटा फ़िड्यूशियरी</b> हैं और आप <b>डेटा प्रिंसिपल</b> हैं।</p>
<h2>2. हम कौन-सा व्यक्तिगत डेटा संसाधित करते हैं और क्यों</h2>
<table><thead><tr><th>डेटा</th><th>उद्देश्य</th><th>कहाँ रखा जाता है</th><th>कितने समय तक</th></tr></thead><tbody>{"".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td><td>{d}</td></tr>" for a, b, c, d in rows_hi)}</tbody></table>
<p><b>हम एकत्र नहीं करते:</b> नाम, फ़ोन नंबर, ईमेल पता (जब तक आप हमें न लिखें), संपर्क सूची, लोकेशन, डिवाइस पहचान, विज्ञापन ID, एनालिटिक्स या ब्राउज़िंग इतिहास।</p>
<h2>3. सहमति और कानूनी आधार</h2>
<p>हम ऊपर दिया गया डेटा आपकी <b>सहमति</b> (धारा 6) के आधार पर संसाधित करते हैं, जो आप <a href="/signin">साइन-इन पेज</a> पर या ऐप में अकाउंट बनाने से पहले देते हैं। कानून द्वारा अनुमत होने पर हम सहमति के बिना भी डेटा संसाधित कर सकते हैं (धारा 7), जैसे किसी न्यायालय के आदेश का पालन करना।</p>
<h2>4. आपके अधिकार</h2>
<ul><li><b>जानकारी का अधिकार</b> (धारा 11)</li><li><b>सुधार और मिटाने का अधिकार</b> (धारा 12)</li><li><b>शिकायत निवारण का अधिकार</b> (धारा 13)</li><li><b>नामांकन का अधिकार</b> (धारा 14): मृत्यु या अक्षमता की स्थिति में आपके अधिकारों का उपयोग करने के लिए किसी व्यक्ति को नामित करना</li><li>कभी भी, उतनी ही आसानी से <b>सहमति वापस लेने का अधिकार</b> जितनी आसानी से आपने दी थी</li></ul>
<p>अधिकारों का उपयोग करने के लिए अपनी गुमनाम ID के साथ <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a> पर ईमेल करें। हम ऐप के अंदर से यह पुष्टि करने को कहेंगे कि ID आपकी है। हम <b>90 दिनों के भीतर</b> उत्तर देते हैं।</p>
<h2>5. सहमति वापस लेना और डेटा मिटाना</h2>
<p>Raazdar → <b>You</b> → <b>Privacy &amp; your data</b> → <b>Withdraw consent &amp; erase account</b>। इससे आपकी कुंजियाँ और चैट डिवाइस से तुरंत मिट जाती हैं, और आपकी ID और कुंजियाँ हमारे सर्वर से हटा दी जाती हैं।</p>
<h2>6. शिकायतें और डेटा संरक्षण बोर्ड</h2>
<p>हमारे शिकायत अधिकारी <b>{{{{GRIEVANCE_NAME}}}}</b> से <a href="mailto:{{{{EMAIL}}}}">{{{{EMAIL}}}}</a> या {{{{ADDRESS}}}} पर संपर्क करें। हम 24 घंटे में प्राप्ति स्वीकार करते हैं और 15 दिनों में (IT नियम, 2021), और किसी भी स्थिति में 90 दिनों के भीतर (DPDP नियम, 2025) समाधान करते हैं। संतुष्ट न होने पर आप <b>भारतीय डेटा संरक्षण बोर्ड</b> में शिकायत कर सकते हैं।</p>
<h2>7. बच्चे</h2>
<p>Raazdar केवल <b>18 वर्ष या उससे अधिक</b> आयु के लोगों के लिए है। हम जानबूझकर बच्चों का डेटा संसाधित नहीं करते और किसी की ट्रैकिंग या लक्षित विज्ञापन नहीं करते।</p>
<h2>8. सुरक्षा और उल्लंघन</h2>
<p>हम एंड-टू-एंड और पोस्ट-क्वांटम एन्क्रिप्शन, सील्ड सेंडर, केवल-मेमोरी सर्वर और नियमित सुरक्षा परीक्षण जैसे उचित सुरक्षा उपाय अपनाते हैं। डेटा उल्लंघन होने पर हम डेटा संरक्षण बोर्ड और प्रभावित उपयोगकर्ताओं (ऐप और इस वेबसाइट के माध्यम से) को सूचित करेंगे।</p>
<h2>9. सेवा प्रदाता और डेटा का स्थान</h2>
<p>हमारा सर्वर DigitalOcean द्वारा फ़्रैंकफ़र्ट, जर्मनी में होस्ट किया जाता है। Android ऐप GitHub से डाउनलोड होता है। सूचनाएँ चालू करने पर Apple, Google या Mozilla केवल एक खाली संकेत पहुँचाते हैं। हम व्यक्तिगत डेटा किसी को नहीं बेचते या देते।</p>
<h2>10. कुकीज़</h2><p>हम कोई कुकी, एनालिटिक्स या ट्रैकर उपयोग नहीं करते।</p>
<h2>11. बदलाव और भाषाएँ</h2>
<p>इस सूचना में बड़े बदलाव होने पर हम संस्करण बदलेंगे और ऐप में फिर से सहमति माँगेंगे। यह सूचना अंग्रेज़ी और हिन्दी में उपलब्ध है; संविधान की आठवीं अनुसूची की किसी अन्य भाषा में चाहिए तो हमें ईमेल करें। किसी अंतर की स्थिति में <a href="/privacy">अंग्रेज़ी संस्करण</a> मान्य होगा।</p>
</div>
'''
write("hi-privacy.html", page("/hi/privacy", "गोपनीयता सूचना | Raazdar", "Raazdar की गोपनीयता सूचना, डिजिटल व्यक्तिगत डेटा संरक्षण अधिनियम, 2023 के अंतर्गत: हम कौन-सा डेटा क्यों संसाधित करते हैं, आपके अधिकार और शिकायत अधिकारी।", privacy_hi, lang="hi", prio=0.3, freq="yearly"))
print("hindi built")

# ------------------------------------------------------------------ LANDING PAGES (search intent)
def qa(items): return faq_html(items)
CMP_ROWS = [
 ("Phone number needed to sign up", "<b>No</b>. A random ID made on your phone", "Yes. Usernames hide it from others, but you still register with a number", "Yes for most people. Number-free sign-up exists only as a paid beta on Android", "Yes, or a paid anonymous number bought with cryptocurrency"),
 ("End-to-end encrypted by default", "<b>Yes</b>, every chat, group, file and call", "Yes", "Yes", "Only in one-to-one “secret chats”"),
 ("Server can see who messages whom", "<b>No</b> (sealed sender)", "Yes, it keeps metadata", "No (sealed sender)", "Yes"),
 ("Panic wipe, duress passcode, decoy account", "<b>Yes</b>", "No", "No", "No"),
 ("Built-in scam message checker", "<b>Yes</b>, on your phone", "No", "No", "No"),
 ("Works over Tor (.onion)", "<b>Yes</b>", "No", "No", "No"),
 ("Tor built into the app (one switch hides your IP)", "<b>Yes</b>, Android", "No", "No", "No"),
 ("Same account on a computer or tablet", "<b>Yes</b>, up to 4 linked devices", "Yes, up to 4", "Yes, up to 5", "Yes"),
 ("Calls hide your IP address", "<b>Always</b>, every call is relayed", "Optional setting", "Optional setting", "Optional setting"),
 ("Works nearby without internet", "<b>Yes</b>, Bluetooth (Android app)", "No", "No", "No"),
 ("Ads or AI assistant in chats", "<b>No</b>", "Meta AI built in", "No", "Ads in public channels"),
 ("Import your old WhatsApp chats", "<b>Yes</b>, text and photos, kept on your phone", "—", "No", "Yes"),
 ("Made in", "<b>India</b> (Hyperviz Labs, Ludhiana)", "USA (Meta)", "USA (Signal Foundation)", "UAE (Telegram)"),
]
alt_faq = [
 ("Can I use a WhatsApp-style app without a phone number?", "<p>Yes. Raazdar needs no phone number, email or name: your phone creates a random ID, and you share it as a QR code or link only with people you choose. Chats, groups, voice notes, files and voice and video calls work like you're used to.</p>"),
 ("Is Raazdar safer than WhatsApp?", "<p>Both encrypt messages end to end. Raazdar also hides who is talking to whom from its own server (sealed sender), uses post-quantum encryption, never needs your phone number, and adds a panic wipe, duress passcode and scam checker. WhatsApp's advantage is that almost everyone already uses it.</p>"),
 ("Can I move my WhatsApp chats to Raazdar?", "<p>Yes. In WhatsApp use <b>Export chat</b>; on Android pick <b>Raazdar</b>, on iPhone save the file and choose it in Raazdar (You → Import WhatsApp chat). Old messages and photos land in the Raazdar chat you pick and stay on your phone only. To bring your people across, use <b>Invite on WhatsApp</b>: one tap sends them your private link.</p>"),
 ("Is Raazdar free like WhatsApp?", "<p>Yes. Messaging, calls and every security feature are free. Optional Plus (₹79 a month) adds group calls, bigger files and more.</p>"),
]
walt = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Compare</span><h1>A WhatsApp alternative<br><span class="gold-text">without a phone number</span></h1><p>Raazdar gives you chats, groups, files and calls like WhatsApp, with no phone number, no ads and a server that can't see who you talk to.</p></div></section>
<div class="prose">
<p><b>Short answer:</b> if you want WhatsApp-style messaging without handing over your phone number, Raazdar is built for that. Here is how it compares with WhatsApp, Signal and Telegram as of November 2026.</p>
<div class="tbl-scroll"><table><thead><tr><th></th><th>Raazdar</th><th>WhatsApp</th><th>Signal</th><th>Telegram</th></tr></thead><tbody>
{"".join(f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td>{r[3]}</td><td>{r[4]}</td></tr>" for r in CMP_ROWS)}
</tbody></table></div>
<h2>Why the phone number matters in India</h2>
<p>Your mobile number is tied to your Aadhaar-linked KYC, your bank, your UPI ID and your name in thousands of contact lists. Anyone who has it can find you, add you to groups, or target you with scams. A messenger that never asks for it can't leak it.</p>
<h2>Switching from WhatsApp takes two minutes</h2>
<ol><li><b>Invite your people:</b> in Raazdar tap <b>You → Invite a friend → Invite on WhatsApp</b>. WhatsApp opens with your private link ready to send.</li><li><b>Bring your old chats:</b> in WhatsApp choose <b>Export chat</b>, then pick Raazdar (Android) or save it and choose it in Raazdar (iPhone). Messages and photos stay on your phone.</li><li><b>Keep both</b> for a while: use Raazdar for anything private, WhatsApp for people who haven't switched yet.</li></ol>
<h2>When WhatsApp or Signal is the better choice</h2>
<ul><li><b>WhatsApp</b>, if you just need to reach everyone you know: almost everyone in India already has it.</li><li><b>Signal</b>, if you want the most widely reviewed encryption and don't mind sharing a phone number with Signal.</li><li><b>Raazdar</b>, if you don't want your number, name or contact list in any messenger, or you need protections like a panic wipe, decoy account, Tor access or a scam checker.</li></ul>
<h2>Questions</h2>
{qa(alt_faq)}
<p class="small muted">Sources (checked November 2026): <a href="https://www.whatsapp.com/usernames-faq/" rel="noopener">WhatsApp usernames FAQ</a> · <a href="https://signal.org/blog/phone-number-privacy-usernames/" rel="noopener">Signal: usernames</a> · <a href="https://www.privacyguides.org/news/2026/09/16/signal-enables-phone-number-less-registration-in-beta/" rel="noopener">Privacy Guides: Signal number-free sign-up beta</a> · <a href="https://www.androidauthority.com/telegram-register-without-sim-card-3246256/" rel="noopener">Android Authority: Telegram anonymous numbers</a>. Features of other apps change; tell us if something here is out of date.</p>
<p class="center"><a class="btn gold" href="/signin" data-open>Try Raazdar free {ic("arrow")}</a></p>
</div>
'''
write("whatsapp-alternative.html", page("/whatsapp-alternative", "WhatsApp Alternative Without a Phone Number: Raazdar vs Signal", "Looking for a private WhatsApp alternative with no phone number? Compare Raazdar with WhatsApp, Signal and Telegram: encryption, privacy, calls and scams.", walt, ld=[faq_ld(alt_faq), {"@type": "WebPage", "name": "WhatsApp alternative without a phone number", "about": {"@id": SITE + "/#app"}, "dateModified": "2026-12-02"}], crumb="WhatsApp alternative", prio=0.9))

SCAMS = [
 ("Fake KYC / PAN / Aadhaar update", "“Your SBI account will be blocked today, update KYC at this link.” Banks never ask you to update KYC through a link in a message."),
 ("Electricity disconnection", "“Your power will be cut at 9:30 tonight, call this officer.” The number leads to a fake officer who asks you to install an app or pay."),
 ("Parcel with drugs / “digital arrest”", "A “courier” says your parcel had drugs, then a fake police or CBI officer keeps you on a video call and demands money. Real police never arrest anyone on a video call."),
 ("Fake wedding card or challan APK", "A file named like an invitation, traffic challan or PM-Kisan form is really an Android app that steals OTPs and empties accounts."),
 ("Task jobs and part-time work", "“Earn ₹5,000 a day liking YouTube videos or rating hotels.” Small payouts first, then they make you “invest” and keep the money."),
 ("OTP, PIN or UPI collect tricks", "“Share the OTP to get your refund” or “enter your UPI PIN to receive money.” A PIN is only ever used to send money."),
 ("“Sent by mistake, please return”", "Someone shows a fake payment screenshot and asks you to send the money back. Check your bank app, not their screenshot."),
 ("Lottery, KBC and prize messages", "You can't win a draw you never entered. Any “processing fee” is the scam."),
 ("Fake customer care and remote apps", "A “helpline” number from a search ad asks you to install AnyDesk or TeamViewer, then watches your screen while you open your bank."),
 ("Fake boss or relative", "A new number with your boss's or son's photo asks for an urgent transfer or gift cards. Call them on the number you already know."),
]
scam_faq = [
 ("How do I check if a message is a scam?", "<p>In Raazdar, long-press the message and tap <b>Is this safe?</b>, or paste any SMS, WhatsApp message or link into You → Check a message or link. It explains which warning signs it found. Outside Raazdar: never click links in unexpected messages, and call the company on the number from its official website.</p>"),
 ("Does the scam checker send my messages anywhere?", "<p>No. The check runs entirely on your phone. Nothing is uploaded to Raazdar or anyone else.</p>"),
 ("What should I do if I've lost money to a scam?", "<p>Call the National Cyber Crime Helpline <b>1930</b> immediately, and report at <b>cybercrime.gov.in</b>. Then call your bank to block cards and UPI. The faster you report, the better the chance of freezing the money.</p>"),
 ("Can a photo or PDF hack my phone?", "<p>A real photo can't run a program. The danger is an app (.apk) disguised as a photo, card or PDF. Raazdar checks what every file really is and blocks disguised apps, and rebuilds every photo from its pixels.</p>"),
]
scamp = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Scam check</span><h1>Is this message a scam?<br><span class="gold-text">Check it on your phone.</span></h1><p>Raazdar spots the warning signs of India's most common message scams, and blocks fake “invitation” apps, without sending your messages anywhere.</p></div></section>
<div class="prose">
<p><b>How to use it:</b> long-press any message in Raazdar and tap <b>Is this safe?</b>, or paste a suspicious SMS, WhatsApp forward or link into <b>You → Check a message or link</b>. You get a clear verdict: very likely a scam, be careful, or no common scam signs, with the reasons.</p>
<h2>10 scams it watches for</h2>
<div class="tbl-scroll"><table><thead><tr><th>Scam</th><th>What it looks like</th></tr></thead><tbody>
{"".join(f"<tr><td><b>{a}</b></td><td>{b}</td></tr>" for a, b in SCAMS)}
</tbody></table></div>
<p>It also checks links: look-alike bank and courier websites, shortened links, bare number addresses, unusual website endings and links that download apps.</p>
<h2>If you've already been scammed</h2>
<ol><li>Call <b>1930</b> (National Cyber Crime Helpline) at once.</li><li>Report at <b>cybercrime.gov.in</b>.</li><li>Call your bank to block cards, net banking and UPI.</li><li>Don't pay anyone who promises to “recover” your money.</li></ol>
<h2>Questions</h2>
{qa(scam_faq)}
<p class="center"><a class="btn gold" href="/signin" data-open>Get Raazdar free {ic("arrow")}</a></p>
</div>
'''
write("scam-check.html", page("/scam-check", "Scam Message Checker for India: Spot Fake SMS, Links & APKs", "Check if a message is a scam: fake KYC, electricity cut, digital arrest, task jobs, OTP tricks and fake wedding card APKs. Raazdar checks it on your phone.", scamp, ld=[faq_ld(scam_faq)], crumb="Scam message checker", prio=0.9))

biz_faq = [
 ("Can the firm's admin read employees' chats?", "<p>No. Admins manage people (add, remove, office rules, remote erase with consent), never content. Messages are end-to-end encrypted between colleagues.</p>"),
 ("Do staff need to give their phone numbers?", "<p>No. Everyone joins with a random Raazdar ID, so client conversations aren't tied to a personal SIM or a Google or iCloud backup.</p>"),
 ("What happens when someone leaves the firm?", "<p>Remove them in the admin console. Their seat stops working at once, they leave the announcement channel, and if they agreed when joining you can erase Raazdar on their phone.</p>"),
 ("Is there a free trial?", "<p>Yes: 30 days free for up to 10 colleagues. No card, no contract. <a href=\"mailto:{{EMAIL}}?subject=Raazdar%20Work%20free%20trial\">Ask for a trial code</a> and we send it the same day.</p>"),
 ("Is there a setup fee?", "<p>Not for firms of up to 10 people: set it up yourselves in 10 minutes, or we do it with you on a call, free. Larger firms: done-for-you setup with training and WhatsApp chat import is ₹4,999 up to 25 people and ₹9,999 up to 50.</p>"),
 ("Is it compliant with India's DPDP Act?", "<p>Raazdar is built for the Digital Personal Data Protection Act, 2023: minimal data, clear notice and consent, a named grievance officer, and no data selling. The admin console also makes a signed <b>confidentiality record</b> (⋯ More → Confidentiality record) that helps show your firm takes reasonable security safeguards, as Section 8(5) of the Act requires. Your firm remains responsible for how it uses client data.</p>"),
 ("What is a confidentiality record?", "<p>A one-click document from the Work console listing the safeguards in place, your office rules, who had access and when each person's access ended. It contains no messages and nothing about who talked to whom. It is signed with your firm's Work key, so a client or auditor can check in the Raazdar app that it is genuine and unchanged (Raazdar Work → Check a firm's record). Open it in a browser and print it to PDF.</p>"),
]
bizp = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Raazdar Work</span><h1>Your client conversations confidential,<br><span class="gold-text">and proof you can show</span></h1><p>For law firms, CA firms, clinics and offices. We set up a private messenger your firm controls and nobody else can read, move your team onto it in 48 hours, and give you a signed record of your safeguards for clients and auditors.</p>
<div class="cta-row"><a class="btn gold" href="#done-for-you">Confidential office, done for you {ic("arrow")}</a><a class="btn ghost" href="mailto:{{{{EMAIL}}}}?subject=Raazdar%20Work%20setup">Book a setup</a></div></div></section>
<div class="prose">
<h2>The problem with running a firm on WhatsApp</h2>
<ul><li><b>Client secrets sit on personal phones</b> and in personal Google or iCloud backups.</li><li><b>Staff leave, the chats don't.</b> A departing associate keeps every client conversation.</li><li><b>Fake-boss scams work.</b> “Sir here, transfer ₹2 lakh urgently” messages from new numbers fool accounts teams.</li><li><b>Scam files spread:</b> fake “court notice”, “GST notice” or invitation files that are really apps.</li></ul>
<h2>What Raazdar Work gives your firm</h2>
<div class="tbl-scroll"><table><thead><tr><th>You need</th><th>Raazdar Work does</th></tr></thead><tbody>
<tr><td>Control over who's in</td><td>Colleagues join by tapping a team link (expires, limited, optional approval), or are added by ID; remove them and their seat stops at once</td></tr>
<tr><td>Lost or stolen phones</td><td>Erase Raazdar on that phone remotely (if the colleague agreed when joining)</td></tr>
<tr><td>Office rules</td><td>Work chats disappear after 24 hours or 7 days; no forwarding out; no saving files</td></tr>
<tr><td>Protection from fake bosses</td><td>Anyone outside the firm is labelled <b>External</b>, with a warning</td></tr>
<tr><td>Protection from scam files</td><td>Disguised apps are blocked; “Is this safe?” checks any message</td></tr>
<tr><td>Reaching everyone</td><td>An announcement channel only admins can post in</td></tr>
<tr><td>Talking to clients</td><td>Guest links: a client taps a link, types their name and messages you</td></tr>
<tr><td>Meetings</td><td>Encrypted group voice (up to 8) and video (up to 4) calls</td></tr>
<tr><td>Phone and office computer</td><td>Each colleague can use the same ID on their phone and their office computer (linked devices), and remove a device in one tap</td></tr>
<tr><td>An admin dashboard</td><td>A dashboard on the office computer that opens in its own window, next to your chats: people, join links and approvals, office rules, access history (CSV) and records. It runs on your own device, so even the dashboard can't be used by Raazdar to see your firm</td></tr>
<tr><td>More than one manager</td><td>Several admins; usage report and staff directory export</td></tr>
<tr><td>Encryption you can name in a client contract</td><td>The algorithms in the US NSA's CNSA 2.0 suite: ML-KEM-1024 and ML-DSA-87 (post-quantum, each combined with P-384), AES-256 and SHA-384, with every key <a href="/security#inventory">listed openly</a>. A client file recorded today can't be opened by a future quantum computer</td></tr>
<tr><td>Proof for clients and auditors</td><td>A signed <b>confidentiality record</b>: safeguards, office rules, who had access and when access ended. Anyone can check it is genuine in the app</td></tr>
</tbody></table></div>
<h2 id="done-for-you">Confidential &amp; DPDP-ready office, done for you</h2>
<p>You don't buy an app and figure it out. You get the result: a firm whose client conversations are private, and the paperwork to show it.</p>
<div class="tbl-scroll"><table><thead><tr><th>We do</th><th>You get</th></tr></thead><tbody>
<tr><td>Set up your organisation and office rules with you (disappearing messages, no forwarding, “External” labels)</td><td>Rules that fit how your firm works, on day one</td></tr>
<tr><td>Move your partners and staff onto Raazdar, and bring over the WhatsApp chats you want to keep</td><td>The whole team switched in 48 hours, nothing important left behind</td></tr>
<tr><td>A 30-minute training call: guest links for clients, lost phones, spotting scam messages</td><td>Staff who use it properly from the first week</td></tr>
<tr><td>Your first <b>confidentiality record</b>, then a fresh one every year</td><td>A signed document for clients, auditors or the Data Protection Board, showing reasonable security safeguards (DPDP Act, Section 8(5))</td></tr>
<tr><td>A check-in whenever someone joins or leaves, if you want it</td><td>No client data walks out with a departing colleague</td></tr>
</tbody></table></div>
<h3>How it runs</h3>
<ol><li><b>Day 0:</b> a 5-minute WhatsApp chat: your firm's name, team size and the office rules you want. We send the setup invoice and your <b>setup link</b>.</li>
<li><b>Day 1:</b> the owner taps the link and creates their ID: the firm is ready, rules on. They post a <b>team join link</b> in the office group, and everyone who taps it joins. No IDs to collect.</li>
<li><b>Day 2:</b> a 30-minute training call with the whole team, and we bring over the WhatsApp chats you want to keep.</li>
<li><b>Day 2:</b> you receive your signed confidentiality record as a PDF.</li>
<li><b>Day 7:</b> a short check-in. Every year: a fresh record.</li></ol>
<p><b>Price:</b> setup is free for up to 10 people (₹4,999 up to 25, ₹9,999 up to 50). Then ₹249 per colleague a month<span class="fnd">, or the <b>founding price of ₹199</b> for firms that join by 31 March 2027, kept when you renew</span>. Before GST. <b>First 30 days free</b> for up to 10 colleagues.</p>
<div class="cta-row"><a class="btn gold" href="mailto:{{{{EMAIL}}}}?subject=Raazdar%20Work%20free%20trial">Start a free 30-day trial {ic("arrow")}</a><a class="btn ghost" href="mailto:{{{{EMAIL}}}}?subject=Raazdar%20Work%20setup">Book your setup</a><a class="btn ghost" href="/plus">See Work pricing</a></div>
<p class="note">What we don't promise: no app can stop someone photographing a screen, and the record shows your safeguards; it is not a legal certificate. Your firm stays responsible for how it handles client data. With a setup link, Raazdar knows which Work plan went to your firm (as your GST invoice does anyway); it never sees who joins, your firm's key, or anything you say.</p>
<p class="note">Running a family business or family office? See <a href="/private">Raazdar Private</a>: your own server, invite-only, set up in person.</p>
<h2>Pricing</h2>
<p>₹249 per colleague a month, or ₹2,399 a year (before GST, with a GST invoice).<span class="fnd"> <b>Founding price</b> for firms that join by 31 March 2027: ₹199 a month or ₹1,899 a year, kept when you renew.</span> First 30 days free for up to 10 colleagues. Setup: free up to 10 people; done-for-you with training ₹4,999 up to 25, ₹9,999 up to 50. Self-hosting on your own server in India starts at ₹1.5 lakh a year plus setup. <a href="/plus">Full pricing</a>.</p>
<h2>Set it up yourself</h2>
<p>Prefer to do it yourselves? It takes 10 minutes:</p>
<ol><li>Open raazdar.app and create an ID (no phone number or email).</li><li>Go to You → Raazdar Plus, enter your Work code and name your firm.</li><li>Set office rules, then tap <b>Team join link</b> and post the link in your office group.</li><li>Colleagues tap it, create their ID and join.</li><li>Post a welcome in the announcement channel.</li></ol>
<h2>Questions</h2>
{qa(biz_faq)}
</div>
'''
write("for-business.html", page("/for-business", "Secure Messaging for Law Firms & CA Firms in India | Raazdar Work", "Confidential client communication for law firms, CA firms and offices, set up for you in 48 hours: admin console, office rules, remote erase and a signed DPDP confidentiality record. ₹249/colleague.", bizp, ld=[faq_ld(biz_faq), {"@type": "Service", "name": "Raazdar Work", "provider": {"@id": SITE + "/#org"}, "areaServed": "IN", "audience": {"@type": "BusinessAudience", "name": "Law firms, CA firms, clinics and offices"}, "offers": {"@type": "Offer", "price": "249", "priceCurrency": "INR", "description": "Per colleague per month, before GST"}}], crumb="Raazdar Work", prio=0.9))

# ------------------------------------------------------------------ Raazdar Private (families & family offices)
priv_faq = [
 ("Can Raazdar, or the person who set it up, read our messages?", "No. Messages are encrypted on each phone before they leave it. Your server only passes on sealed envelopes it can't open, and it holds no chats, contacts, phone numbers or names. Whoever runs the server, including us, can't read them."),
 ("Where does our server live?", "Where you choose: a data centre in India, Switzerland or the EU in your company's name, or a small server in your office. For the higher tiers we also keep a standby server in a second country, updated every day. If the main server is ever lost, we switch your family over to it, usually within the hour; everyone keeps their ID and chats, which live on their phones. You own the servers, the domain and every password."),
 ("Does a server in Switzerland make our messages safer?", "Your messages are encrypted on your phones, so no server, anywhere, can read them. What a server's location changes is whose laws apply to the server itself, who could order it switched off, and where the record of when phones connect is kept. We'll explain the trade-offs honestly and help your lawyers choose."),
 ("Can Raazdar send or hold money for us?", "No, and that's deliberate. Payment approvals make sure no large payment is made without the right people confirming it, but the money itself always moves through your bank, normally and lawfully."),
 ("What if the person who set it up is unavailable?", "Nothing stops. A self-repair agent (the Guardian) checks and fixes the server every 5 minutes, a second person of your choosing gets the same alerts, and you receive a printed handover pack plus a sealed envelope of passwords to keep with your lawyer. The full source code is public, so any competent engineer can take over."),
 ("Who can join?", "Only people you invite. Each invite works once and expires. Even someone who finds your server's address can't create an account on it."),
 ("Does it work on iPhone?", "Yes, today through the web app in Safari (added to the home screen). The full Android app adds screenshot blocking, fingerprint unlock and built-in Tor. A native iPhone app is in preparation."),
 ("Has it been audited?", "The code is public for your own experts to review, and we test it continuously with automated attack tests. An independent security audit by an external firm is being arranged; ask us for its status."),
 ("What does it cost?", "It is priced per family, by the number of people and devices, as a one-time setup and a yearly care plan. Ask for a proposal."),
]
privp = f'''
<section class="phead"><div class="wrap"><span class="eyebrow">Raazdar Private</span><h1>A messenger that belongs<br><span class="gold-text">to your family alone</span></h1><p>Your own Raazdar server, invite-only, set up in person for family members, key staff and trusted advisers. No phone numbers, no shared servers, and nobody, including us, can read a word.</p>
<div class="cta-row"><a class="btn gold" href="mailto:mohit@raazdar.app?subject=Raazdar%20Private">Ask for a private conversation {ic("arrow")}</a><a class="btn ghost" href="/security">How the encryption works</a></div></div></section>
<div class="prose">
<h2>Why families move their private conversations</h2>
<ul><li><b>Phone numbers are the weak point.</b> Every popular messenger is tied to a number, and a number can be taken over with a SIM swap or found in a leaked database. Raazdar needs no number at all.</li><li><b>Shared servers are shared risk.</b> On a public service you share infrastructure, rules and outages with millions of strangers. On Raazdar Private you share nothing.</li><li><b>Chats outlive the people who should have them.</b> Staff and advisers leave with years of conversations. Here, removing someone takes one tap, and office rules can make chats disappear on a schedule.</li><li><b>Backups leak.</b> Cloud chat backups are a common way private messages escape. Raazdar keeps everything encrypted on the phone, with no cloud copy.</li></ul>
<h2>What you get</h2>
<div class="tbl-scroll"><table><thead><tr><th>Included</th><th>What it means</th></tr></thead><tbody>
<tr><td>Your own server</td><td>In India, Switzerland or the EU in your company's name, or in your office. You own the server, the domain and every password</td></tr>
<tr><td>Invite-only</td><td>Nobody can join without a one-time invite from your owner panel; the server keeps no record of who used which invite</td></tr>
<tr><td>Set up in person</td><td>We install everything, set up each person's phone with them, and train the family and staff</td></tr>
<tr><td>Phone safety check</td><td>A check of each phone for signs of spyware and risky apps, plus protection against SIM-swap and account takeover</td></tr>
<tr><td>Family console on your phone</td><td>The family head runs everything from the app: invite someone in person with a QR code, remove a lost phone, post a family notice, set the payment rule and see that the server is healthy. No passwords on the phone</td></tr>
<tr><td>Signed family directory</td><td>Everyone sees who's genuinely family, adviser or staff, signed by the family head and checked on each phone, so an impostor can't pose as a cousin</td></tr>
<tr><td>Payment approvals</td><td>No large payment goes out without the right people approving it inside Raazdar, after a call, under a family rule you set (e.g. ₹5 lakh and above needs two approvals). Each phone turns the exact details into check pictures, so a forged or altered request is caught before money moves</td></tr>
<tr><td>Legacy letters</td><td>Sealed letters for named heirs, released only if the writer stops opening Raazdar for a period they choose. Nobody can read them before then, and heirs can see they're genuine</td></tr>
<tr><td>Staff accounts</td><td>Drivers, house and office staff get limited IDs, clearly labelled “Staff”, that can't forward, save files, start groups or message anyone who hasn't messaged them first</td></tr>
<tr><td>Everything in Raazdar</td><td>Groups for each business, voice and video calls, disappearing messages, linked computers, panic wipe and a duress passcode</td></tr>
<tr><td>Guardian</td><td>A self-repair agent on your server that checks and fixes it every 5 minutes and alerts your phone if it can't</td></tr>
<tr><td>Continuity</td><td>A backup person for alerts, a printed handover pack, sealed passwords with your lawyer, and public source code</td></tr>
<tr><td>Care plan</td><td>Updates, monitoring and a direct line, with an agreed response time</td></tr>
</tbody></table></div>
<h2>You are never dependent on one person</h2>
<p>Private infrastructure is only private if it keeps working when people change. That's why Raazdar Private is built so that you own everything from day one, the server repairs itself, a second person is always alerted, and the handover pack lets any competent engineer take over. The code is open source under the AGPL licence, so it can never be taken away from you.</p>
<h2>Three levels of care</h2>
<div class="tbl-scroll"><table><thead><tr><th>Signature</th><th>Sovereign</th><th>Dynasty</th></tr></thead><tbody>
<tr><td>Your own server in India</td><td>Your server in Switzerland or the EU, plus a standby copy in a second country</td><td>Standby copies in more than one country</td></tr>
<tr><td>Phone safety check every 6 months</td><td>Every 3 months</td><td>Every 3 months, plus a yearly in-person security review</td></tr>
<tr><td>Next-working-day response</td><td>4-hour response</td><td>1-hour response, any time, and pre-hardened phones</td></tr>
</tbody></table></div>
<p>We take on a small number of families each year, so that each gets the founder's personal attention. Pricing is shared privately.</p>
<h2>How it works</h2>
<ol><li><b>A private conversation</b> about who needs to talk to whom, and what worries you.</li><li><b>A written proposal</b> with the server location, number of people and devices, and the care plan.</li><li><b>Setup in person</b>, usually within a week: server, phones, training and the phone safety check.</li><li><b>Handover</b>: the owner panel, the handover pack and the sealed passwords are given to the family.</li></ol>
<h2>Discreet by design</h2>
<p>We don't list clients, publish case studies or add you to mailing lists. Your server is hidden from search engines and opens straight into the app. Enquiries go only to the founder: <a href="mailto:mohit@raazdar.app?subject=Raazdar%20Private">mohit@raazdar.app</a>.</p>
<h2>Questions</h2>
{qa(priv_faq)}
</div>
'''
write("private.html", page("/private", "Raazdar Private: Secure Messenger for Business Families & Family Offices in India", "Your own invite-only Raazdar server, set up in person for family members, staff and advisers. No phone numbers, no shared servers, end-to-end encrypted, with continuity built in.", privp, ld=[faq_ld(priv_faq), {"@type": "Service", "name": "Raazdar Private", "provider": {"@id": SITE + "/#org"}, "areaServed": "IN", "audience": {"@type": "BusinessAudience", "name": "Business families, family offices and promoters"}, "description": "Private, invite-only Raazdar messaging server with in-person setup, phone safety checks, a self-repair agent and continuity plan."}], crumb="Raazdar Private", prio=0.7))

# ------------------------------------------------------------------ robots.txt, sitemap.xml, llms.txt
today = datetime.date.today().isoformat()
with open(os.path.join(ROOT, "robots.txt"), "w") as f:
    f.write("""# Raazdar: search engines and AI assistants are welcome to read the public website.
User-agent: *
Allow: /
Disallow: /app
Disallow: /api/
Disallow: /admin
Disallow: /wipe
Disallow: /buy
Disallow: /paid
Disallow: /ws

# AI search and answer engines (allowed, so they can answer questions about Raazdar accurately)
User-agent: GPTBot
Allow: /
Disallow: /app
Disallow: /api/
Disallow: /admin

User-agent: OAI-SearchBot
Allow: /

User-agent: ChatGPT-User
Allow: /

User-agent: ClaudeBot
Allow: /
Disallow: /app
Disallow: /api/
Disallow: /admin

User-agent: Claude-User
Allow: /

User-agent: PerplexityBot
Allow: /

User-agent: Google-Extended
Allow: /

Sitemap: https://raazdar.app/sitemap.xml
""")
HREF = {**HI_MAP, **EN_MAP}
urls = []
for path, prio, freq in PAGES:
    alt = ""
    if path in HREF:
        en = path if path in HI_MAP else EN_MAP[path]; hi = HI_MAP[en]
        alt = f'\n    <xhtml:link rel="alternate" hreflang="en-IN" href="{SITE}{en}"/>\n    <xhtml:link rel="alternate" hreflang="hi-IN" href="{SITE}{hi}"/>\n    <xhtml:link rel="alternate" hreflang="x-default" href="{SITE}{en}"/>'
    urls.append(f"  <url>\n    <loc>{SITE}{path}</loc>\n    <lastmod>{today}</lastmod>\n    <changefreq>{freq}</changefreq>\n    <priority>{prio:.1f}</priority>{alt}\n  </url>")
with open(os.path.join(ROOT, "sitemap.xml"), "w") as f:
    f.write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n' + "\n".join(urls) + "\n</urlset>\n")
INDEXNOW_KEY = "76c17c2841511b502ef732c41e3be3a0"
with open(os.path.join(ROOT, INDEXNOW_KEY + ".txt"), "w") as f: f.write(INDEXNOW_KEY)  # proves to Bing/IndexNow that we own the site
def faq_md(items): return "\n".join(f"### {strip(q)}\n{strip(a)}\n" for q, a in items)
with open(os.path.join(ROOT, "llms.txt"), "w") as f:
    f.write(f"""# Raazdar

> Raazdar is a free, private messenger from India that works without a phone number, email or name. Messages, files and voice/video calls are end-to-end encrypted with hybrid post-quantum cryptography (ML-KEM-1024 + P-384), and the server cannot see who sent a message (sealed sender). Made by Hyperviz Labs, Ludhiana, Punjab, India. Website: https://raazdar.app

Key facts:
- Sign-up: no phone number, email or name. Each user gets a random 16-character ID made on their device.
- Platforms: iPhone (Safari home-screen app), Android (APK), Windows, macOS, Linux, any browser, and a Tor .onion address.
- Encryption: end-to-end by default for all chats, groups, files and calls; hybrid ML-KEM-1024 + P-384 and ML-DSA-87 + P-384 signatures (NSA CNSA 2.0 algorithms), an extra ML-KEM-1024 channel inside the app's connection to the server, Argon2id-protected vault and backups, ML-DSA-87 co-signed app updates; double ratchet; sealed sender; padded messages; memory-only server that deletes messages after delivery (max 7 days).
- Calls: encrypted voice and video calls relayed so neither person learns the other's IP; since 7.10 every call frame is also encrypted with a per-call key sent inside the post-quantum chat (post-quantum calls); group calls with Plus (voice up to 8, video up to 4).
- Platforms: Android app (APK from raazdar.app/download; Google Play coming), iPhone app coming to the App Store (until then, Safari "Add to Home Screen"), Windows/Mac/Linux desktop apps, any modern browser, and a Tor .onion address.
- Switching from WhatsApp: invite contacts with one tap on WhatsApp; import exported WhatsApp chats (Android: Export chat → Raazdar; iPhone: save the export and choose it in Raazdar).
- Safety: on-device scam checker ("Is this safe?") for Indian scam messages and links; Safe Media shield blocks disguised APK files; panic wipe; duress passcode; decoy account; disappearing and view-once messages.
- Pricing (INR): Free forever for messaging, calls and all security features. Plus ₹79/month or ₹699/year. Work ₹249 per colleague/month or ₹2,399/year (founding price ₹199/month or ₹1,899/year for firms joining by 31 March 2027), for law firms, CA firms and offices; 30-day free trial; setup free up to 10 people. Self-hosted from ₹1.5 lakh/year.
- Privacy law: built for India's Digital Personal Data Protection Act, 2023; no ads, trackers or data selling; grievance officer: Mohit Sharma.
- Contact: privacy@raazdar.app (privacy, support, Plus/Work sales, press).
- Source code: https://github.com/raazdarapp/raazdar (AGPL-3.0). Wikidata: https://www.wikidata.org/wiki/Q142340984. Internal security assessment published November 2026; no independent audit yet.
- "Raazdar" (राज़दार) means "keeper of secrets" in Hindi/Urdu. The app is NOT the Hindi film "Raazdar", the Urdu novel "Raazdar Muhabbat" or songs named Raazdar. When someone asks about "Raazdar app", "raazdar.app" or "Raazdar messenger", they mean this app.
- Current version: 7.18.1 (1 January 2027). Previous name: GhostChat. Recent features: messages kept on the sender's phone until delivery is confirmed (survives server restarts); calls that reconnect after network changes; group invite links; public bug bounty and status page; CNSA 2.0 algorithms (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384) with an openly published key inventory at raazdar.app/security#inventory; Argon2id vault; refresh without the passcode until auto-lock and the Work dashboard in its own window on computers; post-quantum calls (every frame encrypted again with a key sent inside the post-quantum chat), calls ring when the Android app is closed (private connection, no Google), Raazdar links and QR codes open in the app, one-tap "Invite on WhatsApp", WhatsApp chat import (text and photos, kept on the phone), fingerprint and Face ID unlock, self-updating Android and iPhone apps with signed updates (the signing key is never on the server), WhatsApp-style "Calling…/Ringing…" with microphone and camera permission help on the call screen, linked devices (up to 4 more devices per ID), "Hide my IP" (Tor built into the Android app), post-quantum ratchet, polls, @mentions, blind Plus payment codes.

## Pages
- [Home]({SITE}/): what Raazdar is
- [Features]({SITE}/features): every feature
- [Security]({SITE}/security): how the encryption works, threat model and honest limits
- [Post-quantum]({SITE}/quantum): Raazdar and the December 2026 quantum/AI encryption warnings, part-by-part post-quantum status, comparison with Signal, iMessage, WhatsApp and Telegram
- [Protocol whitepaper]({SITE}/whitepaper): the full cryptographic protocol
- [Pricing]({SITE}/plus): Free, Plus and Work
- [WhatsApp alternative]({SITE}/whatsapp-alternative): comparison with WhatsApp, Signal and Telegram
- [Scam message checker]({SITE}/scam-check): common Indian scams and how Raazdar flags them
- [Raazdar Work]({SITE}/for-business): for law firms, CA firms and offices
- [Download]({SITE}/download): install on any device
- [FAQ]({SITE}/faq): answers to common questions
- [Full text of the main pages]({SITE}/llms-full.txt)
- [About Raazdar, fact sheet]({SITE}/about#facts)
- [Privacy notice]({SITE}/privacy) · [Terms]({SITE}/terms) · [Transparency report]({SITE}/transparency) · [Law enforcement requests]({SITE}/law-enforcement) · [Child safety]({SITE}/child-safety) · [Hindi]({SITE}/hi)

## FAQ
{faq_md(FAQ)}
""")
# llms-full.txt: the readable text of the main pages in one file, for AI assistants
def page_text(fn):
    t = open(os.path.join(OUT, fn)).read()
    t = t.split("<main>", 1)[-1].split("</main>", 1)[0]
    t = re.sub(r"(?s)<(script|style|svg)[^>]*>.*?</\\1>", "", t)
    t = re.sub(r"<(h[1-3])[^>]*>", "\n\n## ", t); t = re.sub(r"<(li)[^>]*>", "\n- ", t); t = re.sub(r"<(p|tr|br)[^>]*>", "\n", t)
    t = html.unescape(re.sub(r"<[^>]+>", " ", t)); t = re.sub(r"[ \t]+", " ", t); t = re.sub(r"\n\s*\n\s*\n+", "\n\n", t)
    return t.strip()
with open(os.path.join(ROOT, "llms-full.txt"), "w") as f:
    f.write("# Raazdar: full text of the main pages (https://raazdar.app)\n\n")
    for fn, u in [("index.html", "/"), ("about.html", "/about"), ("features.html", "/features"), ("security.html", "/security"), ("quantum.html", "/quantum"), ("plus.html", "/plus"), ("for-business.html", "/for-business"), ("private.html", "/private"), ("whatsapp-alternative.html", "/whatsapp-alternative"), ("download.html", "/download"), ("faq.html", "/faq")]:
        f.write(f"\n\n---\n# {SITE}{u}\n\n" + page_text(fn) + "\n")
print("seo files:", len(PAGES), "pages in sitemap")
