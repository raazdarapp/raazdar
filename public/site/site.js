// Raazdar website — small, dependency-free, no trackers, no cookies.
document.documentElement.classList.add("js");
(function () {
  // Old invite links (/?add=ID) and home-screen installs that still start at "/" go straight to the app.
  var qs = new URLSearchParams(location.search);
  var standalone = (window.matchMedia && matchMedia("(display-mode: standalone)").matches) || navigator.standalone;
  if (location.pathname === "/" && (qs.get("add") || standalone)) { location.replace("/app" + location.search); }
})();

var NOTICE_V = "2026-11";
function consent() { try { var c = JSON.parse(localStorage.getItem("gc3_consent") || "null"); return c && c.v === NOTICE_V ? c : null; } catch (e) { return null; } }
function hasAccount() { try { return !!localStorage.getItem("gc3_seen"); } catch (e) { return false; } }

document.addEventListener("DOMContentLoaded", function () {
  // mobile menu
  var b = document.getElementById("burger"), m = document.getElementById("mnav");
  if (b && m) b.onclick = function () { var o = m.classList.toggle("open"); b.setAttribute("aria-expanded", o); document.body.style.overflow = o ? "hidden" : ""; };

  // reveal on scroll
  var els = document.querySelectorAll(".rv");
  if ("IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (es) { es.forEach(function (e) { if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); } }); }, { rootMargin: "0px 0px -60px 0px" });
    els.forEach(function (e) { io.observe(e); });
  } else els.forEach(function (e) { e.classList.add("in"); });

  // pricing: monthly / yearly switch
  var pr = document.getElementById("prices");
  if (pr) document.querySelectorAll(".bill button").forEach(function (t) {
    t.onclick = function () {
      var v = t.dataset.bill; pr.dataset.bill = v;
      document.querySelectorAll(".bill button").forEach(function (x) { var on = x === t; x.classList.toggle("on", on); x.setAttribute("aria-pressed", on); });
      var wp = document.getElementById("work-plan"); if (wp) wp.value = v === "y" ? "work-12" : "work-1";
    };
  });

  // Main "Download" button: point it at the right app for this device
  var dl = document.querySelector("[data-dl]");
  if (dl) {
    var ua = navigator.userAgent, ios = /iP(hone|ad|od)/.test(ua) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
    var lbl = dl.firstChild, set = function (t, h) { if (lbl && lbl.nodeType === 3) lbl.nodeValue = t + " "; dl.setAttribute("href", h); };
    if (/Android/.test(ua)) set("Get the Android app", "/download#android");
    else if (ios) set("Install on iPhone", "/download#iphone");
    else if (/Windows/.test(ua)) set("Download for Windows", "/download#desktop");
    else if (/Mac/.test(ua)) set("Download for Mac", "/download#desktop");
    else if (/Linux/.test(ua)) set("Download for Linux", "/download#desktop");
  }

  // Download page: the desktop button downloads the right file for this computer
  var dk = document.querySelector("[data-desk]");
  if (dk) {
    var u2 = navigator.userAgent, l2 = dk.firstChild, put = function (t, h) { if (l2 && l2.nodeType === 3) l2.nodeValue = t + " "; dk.setAttribute("href", h); };
    if (/Mac/.test(u2) && !(navigator.maxTouchPoints > 1)) put("Download for Mac", "/dl/mac");
    else if (/Linux/.test(u2) && !/Android/.test(u2)) put("Download for Linux", "/dl/linux");
  }

  // "Open app" buttons: straight to the app once consent was given on this device
  document.querySelectorAll("[data-open]").forEach(function (a) { if (consent()) a.setAttribute("href", "/app"); });

  // ---------- sign-in page ----------
  var box = document.getElementById("auth");
  if (!box) return;
  var go = document.getElementById("c-go"), checks = ["c-notice", "c-adult", "c-terms"].map(function (id) { return document.getElementById(id); });
  var mode = hasAccount() ? "in" : "new";
  function sync() { go.disabled = !checks.every(function (c) { return c.checked; }); }
  checks.forEach(function (c) { c.onchange = sync; });
  function setMode(m2) {
    mode = m2;
    document.querySelectorAll(".tabs button").forEach(function (t) { t.classList.toggle("on", t.dataset.m === m2); });
    document.getElementById("t-new").classList.toggle("hidden", m2 !== "new");
    document.getElementById("t-in").classList.toggle("hidden", m2 !== "in");
    go.textContent = m2 === "new" ? "Agree & create my anonymous ID" : "Agree & continue to unlock";
    if (consent()) go.textContent = m2 === "new" ? "Continue to create my ID" : "Continue to unlock";
  }
  document.querySelectorAll(".tabs button").forEach(function (t) { t.onclick = function () { setMode(t.dataset.m); }; });
  document.querySelectorAll(".lang button").forEach(function (l) {
    l.onclick = function () {
      document.querySelectorAll(".lang button").forEach(function (x) { x.classList.toggle("on", x === l); });
      document.querySelectorAll("[data-lang]").forEach(function (x) { x.classList.toggle("hidden", x.dataset.lang !== l.dataset.l); });
    };
  });
  var c = consent();
  if (c) {
    document.getElementById("consented").classList.remove("hidden");
    document.getElementById("c-when").textContent = new Date(c.ts).toLocaleString([], { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
    checks.forEach(function (x) { x.checked = true; });
  }
  setMode(mode); sync();
  go.onclick = function () {
    if (go.disabled) return;
    var lang = (document.querySelector(".lang button.on") || {}).dataset;
    if (!consent()) try { localStorage.setItem("gc3_consent", JSON.stringify({ v: NOTICE_V, ts: Date.now(), lang: lang ? lang.l : "en", via: "web" })); } catch (e) {}
    var add = new URLSearchParams(location.search).get("add"), rec = consent() || { v: NOTICE_V, ts: Date.now() };
    // the consent also travels in the link, in case this browser blocks storage
    location.href = "/app?c=" + rec.v + "." + rec.ts + (add ? "&add=" + encodeURIComponent(add) : "") + location.hash;
  };
  var w = document.getElementById("c-withdraw");
  if (w) w.onclick = function (e) {
    e.preventDefault();
    if (hasAccount()) { alert("To withdraw consent, open Raazdar → You → Privacy & your data → Withdraw consent & erase account. This erases your account everywhere."); return; }
    try { localStorage.removeItem("gc3_consent"); } catch (x) {}
    location.reload();
  };
});

// Report a problem: send the form to our own server (no third parties) and show the ticket
document.addEventListener("DOMContentLoaded", function () {
  var f = document.getElementById("report-form"); if (!f) return;
  var cat = document.getElementById("r-cat"), q = new URLSearchParams(location.search);
  if (q.get("c") && cat.querySelector('option[value="' + q.get("c").replace(/[^a-z]/g, "") + '"]')) cat.value = q.get("c");
  var sync = function () { document.getElementById("r-child").classList.toggle("hidden", cat.value !== "child"); }; cat.onchange = sync; sync();
  var post = function (u, b) { return fetch(u, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(b) }).then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || "Something went wrong"); return j; }); }); };
  f.onsubmit = function (e) {
    e.preventDefault(); var err = document.getElementById("r-err"); err.textContent = "";
    var btn = f.querySelector("button"); btn.disabled = true;
    post("/api/report", { cat: cat.value, about: document.getElementById("r-about").value, text: document.getElementById("r-text").value, contact: document.getElementById("r-contact").value, website: document.getElementById("r-web").value, src: "web" })
      .then(function (j) { f.classList.add("hidden"); document.getElementById("r-ticket").textContent = j.ticket; document.getElementById("r-key").textContent = j.token; document.getElementById("r-done").classList.remove("hidden");
        var link = location.origin + location.pathname + "#t=" + encodeURIComponent(j.ticket) + "&k=" + encodeURIComponent(j.token);
        document.getElementById("r-link").href = link;
        document.getElementById("r-copy").onclick = function () { var b = this, txt = "Raazdar report\nTicket: " + j.ticket + "\nPrivate key: " + j.token + "\nCheck status: " + link;
          (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () { b.textContent = "Copied ✓"; }, function () { b.textContent = "Select and copy the text above"; }); }; })
      .catch(function (x) { err.textContent = x.message; }).then(function () { btn.disabled = false; });
  };
  var st = document.getElementById("s-ticket"), sk = document.getElementById("s-key"), TK = /\bRZ-[0-9A-F]{6}\b/i;
  // Accept the ticket and key in either box, both pasted into one box, or the whole copied note
  var tidy = function () {
    var all = (st.value + " " + sk.value).trim(), m = all.match(TK), ticket = "", key = "";
    if (m) { ticket = m[0].toUpperCase(); all = all.replace(m[0], " "); }
    var k = all.replace(/(raazdar report|ticket|private key|key|check status)\s*:?/gi, " ").split(/\s+/).filter(function (w) { return /^[A-Za-z0-9_-]{16}$/.test(w); });
    key = k[0] || sk.value.trim(); st.value = ticket || st.value.trim(); sk.value = key;
    return { ticket: st.value, token: sk.value };
  };
  document.getElementById("status-form").onsubmit = function (e) {
    e.preventDefault(); var out = document.getElementById("s-out"), b0 = tidy();
    var hint = !TK.test(b0.ticket) ? "The ticket starts with RZ- (for example RZ-1A2B3C). Put it in the first box." : !b0.token ? "Put your private key (16 letters and numbers) in the second box." : "";
    if (hint) { out.innerHTML = ""; var h = document.createElement("p"); h.className = "err"; h.textContent = hint; out.appendChild(h); return; }
    var names = { new: "Received, waiting for review", ack: "Acknowledged, we're working on it", resolved: "Resolved", closed: "Closed" };
    post("/api/report/status", b0)
      .then(function (j) { out.innerHTML = ""; var d = document.createElement("div"); d.className = "stbox"; var b = document.createElement("b"); b.textContent = names[j.status] || j.status; d.appendChild(b);
        var p = document.createElement("p"); p.className = "small muted"; p.textContent = "Sent " + new Date(j.at).toLocaleString("en-IN"); d.appendChild(p);
        if (j.reply) { var r = document.createElement("p"); r.textContent = "Our reply: " + j.reply; d.appendChild(r); } out.appendChild(d); })
      .catch(function (x) { out.innerHTML = ""; var d = document.createElement("p"); d.className = "err"; d.textContent = x.message; out.appendChild(d); });
  };
  var hp = new URLSearchParams(location.hash.slice(1));
  if (hp.get("t") && hp.get("k")) { st.value = hp.get("t"); sk.value = hp.get("k"); history.replaceState(null, "", location.pathname + location.search); st.scrollIntoView({ block: "center" }); document.getElementById("status-form").requestSubmit(); }
});

// Passcodes and keys must never end up in the browser's password manager (and from there in a
// synced Google/Apple account). Browsers offer to save any type="password" field, so on computers
// and in our own apps they become plain text boxes that are drawn as dots instead. On phone
// browsers we keep type="password", because there it also stops the keyboard learning what you type.
var SECRET_SEL = "input[type=password]:not([data-sec]), input[data-secret-in]:not([data-sec])";
function hardenSecret(i) {
  var wasPwd = i.type === "password"; i.setAttribute("data-sec", "1");
  ["autocomplete", "off", "autocorrect", "off", "autocapitalize", "off", "spellcheck", "false", "data-lpignore", "true", "data-1p-ignore", "true", "data-bwignore", "true", "data-form-type", "other"].forEach(function (v, k, a) { if (k % 2 === 0) i.setAttribute(v, a[k + 1]); });
  i.name = "x" + Math.random().toString(36).slice(2, 8);
  var dots = window.CSS && CSS.supports && CSS.supports("-webkit-text-security", "disc");
  var keepPwd = !dots || (typeof NATIVE_APP === "undefined" || !NATIVE_APP) && matchMedia("(pointer: coarse)").matches && wasPwd;
  if (keepPwd) i.type = "password"; else { i.type = "text"; i.classList.add("secret-in"); }
}
function hardenAll(root) { Array.prototype.forEach.call((root || document).querySelectorAll(SECRET_SEL), hardenSecret); }
function secretShown(i) { return i.type === "text" && !i.classList.contains("secret-in") || i.classList.contains("shown"); }
function toggleSecret(i) { if (i.classList.contains("secret-in") || i.classList.contains("shown")) i.classList.toggle("shown"); else i.type = i.type === "password" ? "text" : "password"; }
document.addEventListener("DOMContentLoaded", function () { hardenAll(); });

// Eye buttons: private keys stay hidden until you tap Show, so screenshots don't leak them
document.addEventListener("DOMContentLoaded", function () {
  Array.prototype.forEach.call(document.querySelectorAll("[data-eye-for]"), function (b) {
    var el = document.getElementById(b.getAttribute("data-eye-for")); if (!el) return;
    var isIn = el.tagName === "INPUT", hidden = function () { return isIn ? !secretShown(el) : el.classList.contains("masked"); };
    var set = function () { b.textContent = hidden() ? (isIn ? "Show" : "Show key") : (isIn ? "Hide" : "Hide key"); };
    b.onclick = function () { if (isIn) toggleSecret(el); else el.classList.toggle("masked"); set(); };
    if (!isIn) el.onclick = function () { if (hidden()) { el.classList.remove("masked"); set(); } };
    set();
  });
});

// /status: ask the server directly (only coarse health, nothing about users)
document.addEventListener("DOMContentLoaded", function () {
  var m = document.getElementById("st-msg"); if (!m) return;
  function put(id, ok, yes, no) { var e = document.getElementById(id); e.textContent = ok ? yes : no; e.className = ok ? "yes" : "no"; }
  function check() {
    fetch("/api/status", { cache: "no-store" }).then(function (r) { return r.json(); }).then(function (j) {
      put("st-msg", j.messaging, "✓ Working", "Busy: messages are waiting on phones and will be sent");
      put("st-call", j.calls, "✓ Working", "Not available on this server");
      put("st-push", j.push, "✓ Working", "Not available");
      var h = +j.upH || 0; document.getElementById("st-up").textContent = h < 1 ? "less than an hour" : h < 48 ? h + " hours" : Math.floor(h / 24) + " days";
      document.getElementById("st-when").textContent = "Checked " + new Date().toLocaleTimeString() + ". Refreshes every minute.";
    }).catch(function () {
      put("st-msg", false, "", "Can't reach the server right now. Your messages wait on your phone and go when it's back.");
      document.getElementById("st-when").textContent = "Checked " + new Date().toLocaleTimeString() + ".";
    });
  }
  check(); setInterval(check, 60000);
});

// Work founding price: shown until 31 March 2027 (India time), then the regular price
(function () {
  if (Date.now() > Date.parse("2027-03-31T23:59:59+05:30")) document.documentElement.classList.add("fnd-over");
})();

// Work "Buy" form: go to the payment by a normal link, because the site's security policy blocks
// form submissions (form-action 'none') and that would leave the button doing nothing.
function wireBuy() { document.querySelectorAll("form.buy-form").forEach(function (f) {
  f.addEventListener("submit", function (e) {
    e.preventDefault();
    var seats = Math.max(1, Math.min(500, Math.floor(+(f.querySelector("[name=seats]") || {}).value || 1)));
    var plan = (f.querySelector("[name=plan]") || {}).value || "work-12";
    location.href = "/buy?plan=" + encodeURIComponent(plan) + "&seats=" + seats;
  });
}); }
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", wireBuy); else wireBuy();
