"use strict";
// Raazdar owner panel. Signing in swaps the admin key (plus a 6-digit code when two-step sign-in is on)
// for a session token that lives only in this tab and expires after 30 idle minutes.
const $ = (s) => document.querySelector(s), $$ = (s) => [...document.querySelectorAll(s)];
let SESSION = sessionStorage.getItem("rzsess") || "";
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const sum = (o) => Object.values(o || {}).reduce((a, b) => a + b, 0);
const nf = (n) => Number(n || 0).toLocaleString("en-IN");
const dur = (s) => s >= 86400 ? Math.floor(s / 86400) + "d " + Math.floor((s % 86400) / 3600) + "h" : s >= 3600 ? Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m" : Math.max(1, Math.floor(s / 60)) + "m";

async function api(op, body = {}, extra = {}, retried = false) {
  const r = await fetch("/api/admin/" + op, { method: "POST", headers: { "Content-Type": "application/json", ...(SESSION ? { "X-Admin-Session": SESSION } : {}), ...extra }, body: JSON.stringify(body) });
  if ((r.headers.get("content-type") || "").includes("json")) {
    const j = await r.json().catch(() => ({}));
    if (r.status === 403 && j.error === "stepup" && !retried) { await stepUp(); return api(op, body, extra, true); }
    if (!r.ok) { const e = new Error(j.msg || j.error || "Error " + r.status); e.status = r.status; e.code = j.error; throw e; }
    return j;
  }
  if (!r.ok) { const e = new Error("Error " + r.status); e.status = r.status; throw e; }
  return r.blob();
}
function toast(msg, kind = "") { const t = document.createElement("div"); t.className = "toast " + kind; t.textContent = msg; $("#toasts").appendChild(t); setTimeout(() => t.remove(), 4200); }
function confirmBox(title, body, yes = "Confirm") {
  return new Promise((res) => {
    $("#cf-t").textContent = title; $("#cf-b").textContent = body; $("#cf-yes").textContent = yes; $("#confirm").classList.remove("hidden");
    const done = (v) => { $("#confirm").classList.add("hidden"); $("#cf-yes").onclick = $("#cf-no").onclick = null; res(v); };
    $("#cf-yes").onclick = () => done(true); $("#cf-no").onclick = () => done(false);
  });
}
function download(blob, name) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }
const handle = (e) => { if (e.status === 401 || e.status === 429) { signOut(); $("#lerr").textContent = e.status === 429 ? e.message : "Session ended. Sign in again."; } else toast(e.message, "bad"); };

// ---------- passkeys (WebAuthn) ----------
const b2u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const u2b = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(s).length + 3) % 4)), (c) => c.charCodeAt(0));
const PK_OK = !!(window.PublicKeyCredential && navigator.credentials);
async function pkGet(o) { // Face ID -> proof for the server
  const c = await navigator.credentials.get({ publicKey: { challenge: u2b(o.challenge), rpId: o.rpId, allowCredentials: o.allow.map((id) => ({ type: "public-key", id: u2b(id) })), userVerification: "required", timeout: 120000 } });
  return { id: c.id, clientDataJSON: b2u(c.response.clientDataJSON), authenticatorData: b2u(c.response.authenticatorData), signature: b2u(c.response.signature) };
}
const pkErr = (e, adding) => e && e.name === "NotAllowedError" ? (adding ? "The passkey wasn't saved. Tap the button again and approve with Face ID. Still failing? On your iPhone check Settings → your name → iCloud → Passwords (Keychain) is on." : "Cancelled, or Face ID didn't go through. Tap the button and try again.") : e && e.name === "InvalidStateError" ? "This device already has a passkey for this panel." : (e && e.message) || "Passkey didn't work";
// The sign-in challenge is fetched before the tap, so Safari lets Face ID start straight from the button.
let pkLogin = null, pkTimer = 0;
async function pkPrepare() {
  clearTimeout(pkTimer); if (!PK_OK || SESSION) return;
  try {
    const j = await api("pk_login_begin"); pkLogin = j.none ? null : j;
    $("#pk-login").classList.toggle("hidden", !pkLogin); $("#login-form").classList.toggle("hidden", !!pkLogin && !$("#login-form").dataset.forced);
    if (j.none && j.any) $("#lerr").textContent = "The passkeys for this panel belong to another address. Open the panel there, or sign in with the key if no passkey is set.";
    if (pkLogin) pkTimer = setTimeout(pkPrepare, 100e3); // challenges last 2 minutes
  } catch {}
}
$("#pkgo").onclick = async () => {
  $("#lerr").textContent = ""; if (!pkLogin) return pkPrepare();
  try {
    const proof = await pkGet(pkLogin); pkLogin = null;
    const j = await api("pk_login_finish", proof); SESSION = j.session; sessionStorage.setItem("rzsess", SESSION); await enter();
  } catch (e) { $("#lerr").textContent = e.status ? e.message : pkErr(e); pkPrepare(); }
};
$("#pkusekey").onclick = (e) => { e.preventDefault(); $("#login-form").dataset.forced = "1"; $("#login-form").classList.remove("hidden"); $("#key").focus(); };
let suPending = null;
async function stepUp() { // risky action: Face ID again (covers 10 minutes)
  const o = await api("stepup_begin", {}, {}, true);
  if (o.none) { const e = new Error("This action needs a passkey made on this address. Add one in Security & server."); throw e; }
  $("#su-err").textContent = ""; $("#stepup").classList.remove("hidden");
  return new Promise((res, rej) => {
    const close = () => { $("#stepup").classList.add("hidden"); $("#su-go").onclick = $("#su-no").onclick = null; };
    $("#su-no").onclick = () => { close(); rej(Object.assign(new Error("Cancelled"), { status: 0 })); };
    $("#su-go").onclick = async () => {
      try { const proof = await pkGet(o); await api("stepup_finish", proof, {}, true); close(); res(); }
      catch (e) { $("#su-err").textContent = e.status ? e.message : pkErr(e); if (e.status) { close(); rej(e); } }
    };
  });
}
async function loadPasskeys() {
  try {
    const j = await api("pk_list"), n = j.passkeys.length;
    $("#pkpill").className = "pill " + (n ? "ok" : "warn"); $("#pkpill").textContent = n ? n + " on" : "None";
    $("#pklist").innerHTML = j.passkeys.map((k) => `<div class="pkrow"><div><b>${esc(k.name)}</b><div class="tiny muted">${esc(k.rp)}${k.here ? "" : " (another address)"} · added ${new Date(k.added).toLocaleDateString("en-IN")}${k.last ? " · last used " + new Date(k.last).toLocaleString("en-IN") : ""}</div></div><button class="btn ghost sm" data-pkrm="${esc(k.id)}">Remove</button></div>`).join("") || `<p class="tiny muted">No passkeys yet. Right now the admin key${j.here ? "" : ""} opens this panel.</p>`;
    $$("[data-pkrm]").forEach((b) => b.onclick = async () => {
      if (!(await confirmBox("Remove this passkey?", n === 1 ? "It's the last one: the admin key alone will open the panel again." : "That device will no longer open the panel.", "Remove"))) return;
      try { await api("pk_remove", { id: b.dataset.pkrm }); toast("Passkey removed", "ok"); loadPasskeys(); } catch (e) { handle(e); }
    });
    $("#pkprivate").textContent = j.private ? "Private mode is on: the panel opens only on your own devices (Tailscale)." : "Private mode is off: anyone can reach this sign-in page (it can't be opened without your passkey or key). To hide it completely, run on the server: raazdar-admin private on";
    pkPrepAdd(); $("#pkadd").disabled = !PK_OK; if (!PK_OK) $("#pkadd").textContent = "This browser can't make passkeys";
  } catch (e) { handle(e); }
}
// Safari (iPhone) starts Face ID only straight from a tap, with no waiting for the server in between. So the
// challenge is fetched beforehand (and renewed every 100 s), and the tap goes directly to Face ID.
let pkAddOpts = null, pkAddTimer = 0;
async function pkPrepAdd() {
  clearTimeout(pkAddTimer); pkAddOpts = null; if (!PK_OK || !SESSION) return;
  try { pkAddOpts = await api("pk_begin_add"); pkAddTimer = setTimeout(pkPrepAdd, 100e3); } catch {}
}
$("#pkadd").onclick = async () => {
  try {
    const o = pkAddOpts || await api("pk_begin_add"); pkAddOpts = null;
    const c = await navigator.credentials.create({ publicKey: { challenge: u2b(o.challenge), rp: o.rp, user: { id: u2b(o.user.id), name: o.user.name, displayName: o.user.displayName },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
      attestation: "none", excludeCredentials: o.exclude.map((id) => ({ type: "public-key", id: u2b(id) })), timeout: 120000 } });
    const j = await api("pk_add", { name: $("#pkname").value.trim(), clientDataJSON: b2u(c.response.clientDataJSON), attestationObject: b2u(c.response.attestationObject) });
    $("#pkname").value = ""; pkPrepAdd();
    toast(j.first ? "Passkey added. From now on the panel opens with Face ID; add a backup on a second device." : "Passkey added", "ok"); loadPasskeys();
  } catch (e) { pkPrepAdd(); if (e.status !== undefined) handle(e); else toast(pkErr(e, true), "bad"); }
};

// ---------- sign in / out ----------
async function signIn(ev) {
  if (ev) ev.preventDefault();
  $("#lerr").textContent = ""; $("#go").disabled = true;
  try {
    const key = $("#key").value.trim(), otp = $("#otp").value.trim();
    if (!key) throw new Error("Paste your admin key");
    const j = await api("login", {}, { "X-Admin-Key": key, ...(otp ? { "X-Admin-OTP": otp } : {}) });
    SESSION = j.session; sessionStorage.setItem("rzsess", SESSION); $("#key").value = ""; $("#otp").value = "";
    await enter();
  } catch (e) {
    if (e.code === "passkey") { $("#lerr").textContent = e.message; pkPrepare(); }
    else if (e.message === "otp") { $("#otp-wrap").classList.remove("hidden"); $("#otp").focus(); $("#lerr").textContent = "Enter the 6-digit code from your authenticator app."; }
    else $("#lerr").textContent = e.message;
  } finally { $("#go").disabled = false; }
}
async function enter() {
  if (!(await refresh())) return;
  $("#login").classList.add("hidden"); $("#shell").classList.remove("hidden");
  loadHistory(); loadActivity();
}
async function signOut() {
  if (SESSION) api("logout").catch(() => {});
  SESSION = ""; sessionStorage.removeItem("rzsess");
  $("#shell").classList.add("hidden"); $("#login").classList.remove("hidden"); $("#otp-wrap").classList.add("hidden");
  pkPrepare();
}
$("#login-form").onsubmit = signIn;
$("#out").onclick = signOut;

// ---------- navigation ----------
const VIEWS = { overview: ["Overview", "Live server health. Refreshes every 15 seconds."], money: ["Money", "Revenue, refunds, invoices and the ledger for your accountant."], reports: ["Reports", "Abuse reports, privacy requests and complaints, with their legal deadlines."], analytics: ["Analytics", "Daily totals for the last 30 days. Counts only, never people."], codes: ["Codes & plans", "Make, check and cancel voucher codes."], safety: ["Safety & notices", "Lawful requests, abuse removals and the in-app notice."], activity: ["Activity & logs", "Audit trail and CERT-In security logs."], settings: ["Security & server", "Two-step sign-in, admin key and backups."], private: ["Private & continuity", "Invite-only server, the Guardian self-repair agent, a backup person and the handover pack."] };
function show(v) {
  $$("#nav a").forEach((a) => a.classList.toggle("on", a.dataset.v === v));
  $$(".view").forEach((s) => s.classList.toggle("hidden", s.dataset.view !== v));
  $("#vtitle").textContent = VIEWS[v][0]; $("#vsub").textContent = VIEWS[v][1];
  if (v === "activity") loadActivity();
  if (v === "settings") { loadAlerts(); loadSentry(); }
  if (v === "private" && self.loadPrivate) loadPrivate();
  if (v === "money") loadMoney();
  if (v === "reports") loadReports();
  if (v === "analytics") loadAnalytics();
  if (v === "codes") loadSetups();
  history.replaceState(null, "", "#" + v);
}
$$("#nav a").forEach((a) => (a.onclick = () => show(a.dataset.v)));

// ---------- overview ----------
const IC = {
  users: '<svg viewBox="0 0 24 24"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6 6 0 0 1 3.5 6"/></svg>',
  live: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7"/></svg>',
  mail: '<svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>',
  chip: '<svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>',
};
let HIST = [];
function spark(key) {
  const pts = HIST.map((p) => +p[key] || 0); if (pts.length < 2) return '<svg class="spark"></svg>';
  const max = Math.max(...pts, 1), min = Math.min(...pts, 0), w = 200, h = 38, k = (w - 2) / (pts.length - 1);
  const xy = pts.map((v, i) => [1 + i * k, h - 3 - ((v - min) / (max - min || 1)) * (h - 8)]);
  const line = xy.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><defs><linearGradient id="sg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#e2c27a" stop-opacity=".28"/><stop offset="1" stop-color="#e2c27a" stop-opacity="0"/></linearGradient></defs><path class="a" d="${line} L${w - 1} ${h} L1 ${h} Z"/><path class="l" d="${line}"/></svg>`;
}
function kpi(icon, label, val, sub, key, pct) {
  return `<div class="kpi"><div class="lbl">${IC[icon]}${esc(label)}</div><div class="val">${esc(val)}</div><div class="sub">${esc(sub)}</div>${pct !== undefined ? `<div class="bar${pct > 85 ? " bad" : pct > 70 ? " warn" : ""}"><b data-w="${Math.min(100, pct)}"></b></div>` : spark(key)}</div>`;
}
const mini = (label, val, cls = "") => `<div class="mini"><span>${esc(label)}</span><b class="${cls}">${esc(val)}</b></div>`;
let LAST = null;
async function refresh() {
  try {
    const s = await api("stats"); LAST = s;
    const ramPct = Math.round((1 - s.freeMB / s.ramTotalMB) * 100), diskPct = s.disk ? Math.round((1 - s.disk.freeGB / s.disk.totalGB) * 100) : 0;
    const warn = [];
    if (s.tight) warn.push("Memory is low: new sign-ups and big files are being refused until it frees up");
    if (s.disk && s.disk.freeGB < 2) warn.push("Disk almost full (" + s.disk.freeGB + " GB free)");
    if (!s.calls) warn.push("Calls relay is off: voice and video calls won't connect");
    if (!s.passkeys) warn.push("No passkey yet: anyone with the admin key" + (s.twoStep ? " and your 6-digit code" : "") + " can open this panel. Add one in Security & server");
    if (s.sockets > s.caps.sockets * 0.8) warn.push("Connections near the limit");
    const rp = s.reports || {};
    if (rp.child) warn.unshift(rp.child + " open child-safety report" + (rp.child > 1 ? "s" : "") + ": act now (Reports)");
    if (rp.overdue) warn.push(rp.overdue + " report" + (rp.overdue > 1 ? "s" : "") + " past the 15-day deadline");
    if (rp.fresh && !rp.child) warn.push(rp.fresh + " new report" + (rp.fresh > 1 ? "s" : "") + " waiting (Reports)");
    if (!s.alerts) warn.push("Phone alerts are off (Security & server)");
    $("#rbadge").textContent = rp.open || ""; $("#rbadge").classList.toggle("hidden", !rp.open); $("#rbadge").classList.toggle("gold", !rp.child && !rp.overdue);
    $("#health").className = "banner" + (warn.length ? " warn" : "");
    $("#health").innerHTML = warn.length ? `<svg viewBox="0 0 24 24"><path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17h.01"/></svg><div>${warn.length} thing${warn.length > 1 ? "s" : ""} to look at<small>${warn.map(esc).join(" · ")}</small></div>`
      : `<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/></svg><div>All systems normal<small>${esc(s.version)} · up ${dur(s.uptime)} · ${s.online} online</small></div>`;
    $("#kpis").innerHTML = kpi("users", "Registered IDs", nf(s.users), `of ${nf(s.caps.users)} capacity`, "users") + kpi("live", "Online now", nf(s.online), `${s.sockets} connections`, "online")
      + kpi("mail", "Messages waiting", s.queueMB + " MB", `${s.files} files · ${s.filesMB} MB`, "queueMB") + kpi("chip", "Memory used", ramPct + "%", `${s.freeMB} MB free of ${nf(s.ramTotalMB)} MB`, null, ramPct);
    $$(".bar b[data-w]").forEach((b) => (b.style.width = b.dataset.w + "%")); // set by script: the panel's CSP allows no inline styles
    applyEdition(s);
    $("#minis").innerHTML = (s.private ? mini("Invite-only", "On", "ok") + mini("Linked devices", s.linked ?? 0) + mini("Calls relay", s.calls ? "On" : "Off", s.calls ? "ok" : "bad") + mini("Backups", "Daily (Guardian)")
      : mini("Plus online", s.onlinePlus) + mini("Work online", s.onlineWork) + mini("Linked devices", s.linked ?? 0) + mini("Calls relay", s.calls ? "On" : "Off", s.calls ? "ok" : "bad")
      + mini("Online payments", s.payments ? "Razorpay on" : "Not connected", s.payments ? "ok" : "off")) + mini("CPU load", s.load) + mini("Disk", s.disk ? `${s.disk.freeGB} GB free` : "n/a", diskPct > 90 ? "bad" : "") + mini("Removed IDs", s.banned ?? 0);
    const plans = new Set([...Object.keys(s.issued || {}), ...Object.keys(s.redeemed || {}), ...Object.keys(s.paid || {})]);
    $("#plans").innerHTML = plans.size ? `<table class="tbl"><thead><tr><th>Plan</th><th>Codes made</th><th>Paid online</th><th>Redeemed</th></tr></thead><tbody>${[...plans].sort().map((p) => `<tr><td>${esc(p.replace("-", " · ").replace(/(\d+)m$/, (x, n) => n + (n === "1" ? " month" : " months")).replace("plus", "Plus").replace("work", "Work"))}</td><td>${nf((s.issued || {})[p])}</td><td>${nf((s.paid || {})[p])}</td><td>${nf((s.redeemed || {})[p])}</td></tr>`).join("")}</tbody></table><p class="tiny muted">${nf(s.used)} codes used or cancelled in total.</p>` : `<p class="muted">No codes made or redeemed yet.</p>`;
    $("#ver").textContent = s.version + " · Node " + (s.node || "");
    $("#live").className = "pill ok"; $("#live").innerHTML = "<i></i>Live · " + new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    if (document.activeElement !== $("#notice")) { $("#notice").value = s.notice || ""; previewNotice(); }
    settings(s);
    return true;
  } catch (e) { if (e.status === 401 || e.status === 429) { signOut(); $("#lerr").textContent = e.status === 429 ? e.message : ""; } else { $("#live").className = "pill bad"; $("#live").innerHTML = "<i></i>Offline"; } return false; }
}
// A family's private server shows a simpler "Family console": no sales, codes or revenue screens,
// and it opens on Members & continuity.
let EDITION = "";
function applyEdition(s) {
  const fam = !!s.private, key = fam ? "family:" + s.private.name : "public"; if (EDITION === key) return;
  const first = !EDITION; EDITION = key;
  document.body.classList.toggle("family", fam);
  for (const v of ["money", "codes", "analytics"]) { const a = $(`#nav a[data-v="${v}"]`); if (a) a.classList.toggle("hidden", fam); }
  const pc = $("#plans") && $("#plans").closest(".card"); if (pc) pc.classList.toggle("hidden", fam);
  $(".brand span").textContent = fam ? (s.private.name || "Family") + " · Family console" : "Owner panel";
  document.title = fam ? "Raazdar · Family console" : "Raazdar · Owner panel";
  const pa = $('#nav a[data-v="private"]'); if (pa) pa.lastChild.textContent = fam ? "Members & continuity" : "Private & continuity";
  VIEWS.private[0] = fam ? "Members & continuity" : "Private & continuity";
  VIEWS.overview[1] = fam ? "Your family's private server. Refreshes every 15 seconds." : "Live server health. Refreshes every 15 seconds.";
  VIEWS.safety[1] = fam ? "Remove a lost phone's ID, replies to authorities and a notice to everyone." : VIEWS.safety[1];
  const cur = ($("#nav a.on") || {}).dataset; if (fam && first && (!cur || cur.v === "overview") && !location.hash) show("private"); else if (cur) show(cur.v);
}
async function loadHistory() { try { HIST = (await api("history")).points || []; if (LAST) refresh(); } catch {} }
setInterval(() => { if (SESSION && !document.hidden) refresh(); }, 15000);
setInterval(() => { if (SESSION) loadHistory(); }, 5 * 60e3);

// ---------- codes ----------
let TIER = "plus", last = null;
$$("#tierseg button").forEach((b) => (b.onclick = () => { TIER = b.dataset.t; $$("#tierseg button").forEach((x) => x.classList.toggle("on", x === b)); $("#seatsl").classList.toggle("hidden", TIER !== "work"); }));
$("#make").onclick = async () => {
  try {
    last = await api("vouchers", { tier: TIER, months: +$("#months").value, seats: +$("#seats").value, count: +$("#count").value });
    $("#codelist").innerHTML = last.codes.map(esc).join("<br>"); remask($("#codelist")); $("#codes").classList.remove("hidden");
    toast(`${last.codes.length} code${last.codes.length > 1 ? "s" : ""} made. Save them now: they're shown only once`, "ok"); refresh();
  } catch (e) { handle(e); }
};
$("#copy").onclick = async () => { try { await navigator.clipboard.writeText(last.codes.join("\n")); toast("Copied", "ok"); } catch { toast("Select the codes and copy them", "bad"); } };
$("#csv").onclick = () => {
  if (!last) return;
  const rows = ["code,plan,months,seats,made"].concat(last.codes.map((c) => `${c},${last.tier},${last.months},${last.seats || ""},${new Date().toISOString().slice(0, 10)}`));
  download(new Blob([rows.join("\n")], { type: "text/csv" }), `raazdar-${last.tier}-${last.months}m-${Date.now()}.csv`);
};
$("#check").onclick = async () => {
  try {
    const r = await api("check", { code: $("#ccode").value.trim() });
    $("#cres").innerHTML = !r.valid ? `<div class="result bad">Not a valid Raazdar code</div>`
      : `<div class="result ${r.used ? "bad" : "ok"}"><b>${r.used ? "Already used or cancelled" : "Valid, not used yet"}</b><div class="kv"><b>Plan</b><span>${esc(r.tier)}${r.blind ? " (blind, paid online)" : ""}</span><b>Length</b><span>${r.months} months</span>${r.tier === "work" ? `<b>Seats</b><span>${r.seats}</span>` : ""}${r.serial ? `<b>Serial</b><span>#${esc(r.serial)}</span>` : ""}</div></div>`;
  } catch (e) { handle(e); }
};
$("#cancel").onclick = async () => {
  if (!(await confirmBox("Cancel this code?", "It can never be used after this. Use it for refunds or leaked codes.", "Cancel code"))) return;
  try { await api("cancel", { code: $("#ccode").value.trim() }); $("#cres").innerHTML = `<div class="result ok">Cancelled</div>`; toast("Code cancelled", "ok"); refresh(); } catch (e) { handle(e); }
};

// ---------- firm setup links ----------
const b64u = (str) => btoa(unescape(encodeURIComponent(str))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dt = (t) => new Date(t).toLocaleString("en-IN", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
let SU_LINK = "";
async function loadSetups() {
  try {
    const r = await api("setups"), lab = { waiting: "Waiting", used: "Set up ✓", expired: "Expired", cancelled: "Cancelled" };
    $("#su-list").innerHTML = r.setups.length ? r.setups.map((x) => `<tr><td>${esc(x.name)}</td><td>${x.seats}</td><td>${x.months} mo</td><td>${dt(x.made)}</td><td>${lab[x.status]}${x.status === "waiting" ? `<div class="tiny muted">until ${dt(x.exp)}</div>` : ""}</td><td>${x.status === "waiting" ? `<button class="btn ghost sm su-x" data-k="${esc(x.key)}">Cancel</button>` : ""}</td></tr>`).join("") : `<tr><td colspan="6" class="muted">None yet</td></tr>`;
    $$(".su-x").forEach((b) => b.addEventListener("click", async () => {
      if (!(await confirmBox("Cancel this setup link?", "The link and its Work code stop working at once.", "Cancel link"))) return;
      try { await api("setup_cancel", { key: b.dataset.k }); toast("Setup link cancelled", "ok"); loadSetups(); } catch (e) { handle(e); }
    }));
  } catch (e) { handle(e); }
}
$("#su-make").onclick = async () => {
  const name = $("#su-name").value.trim(); if (!name) return toast("Type the firm's name", "bad");
  const rules = { timer: +$("#su-timer").value, noForward: $("#su-fw").checked, noSave: $("#su-sv").checked, external: $("#su-ex").checked };
  try {
    const r = await api("setup_make", { name, seats: +$("#su-seats").value, months: +$("#su-months").value, hours: +$("#su-hours").value });
    SU_LINK = `${location.origin}/app#setup=${b64u(JSON.stringify({ v: 1, c: r.code, n: name, r: rules, x: r.exp }))}`;
    $("#su-link").textContent = SU_LINK; $("#su-exp").textContent = dt(r.exp); $("#su-out").classList.remove("hidden");
    toast("Setup link made", "ok"); loadSetups(); refresh();
  } catch (e) { handle(e); }
};
$("#su-copy").onclick = async () => { try { await navigator.clipboard.writeText(SU_LINK); toast("Copied", "ok"); } catch { toast("Select the link and copy it", "bad"); } };
$("#su-wa").onclick = () => window.open("https://wa.me/?text=" + encodeURIComponent(`Your firm's Raazdar Work is ready to set up. Open this link on your phone, create your Raazdar ID, and your firm is set up with its office rules. The link works once, until ${$("#su-exp").textContent}:\n${SU_LINK}`), "_blank", "noopener");

// ---------- safety ----------
const idv = () => $("#banid").value.trim().toUpperCase();
$("#lookup").onclick = async () => {
  try {
    const j = await api("lookup", { id: idv() });
    const row = (k, v) => `<b>${esc(k)}</b><span>${v}</span>`;
    $("#lookupout").innerHTML = `<div class="result"><div class="kv sens">${row("ID", esc(j.id))}${row("Registered", j.registered ? "Yes" : "No")}${row("Removed", j.removed ? "Yes" : "No")}${row("Online now", j.online ? "Yes" : "No")}${row("Consent", j.consent ? esc(j.consent.version + " · " + j.consent.at) : "none recorded")}${row("Waiting messages", nf(j.waitingMessages) + " (encrypted, unreadable)")}${row("Linked devices", nf(j.linkedDevices))}${row("Notifications", j.notifications ? "On" : "Off")}${j.staff ? row("Staff account", "Yes (joined with a staff invite)") : ""}${row("Public keys", j.keys ? "<code>" + esc(j.keys.sign.slice(0, 24)) + "…</code>" : "none")}${row("Checked at", esc(j.checkedAt))}</div><p class="tiny muted">This is everything that exists on the server for this ID. Messages, contacts and names don't exist here.</p><button class="btn ghost sm" id="lkcopy">Copy as text</button></div>`;
    $("#lkcopy").onclick = () => navigator.clipboard.writeText(JSON.stringify(j, null, 2)).then(() => toast("Copied", "ok"));
  } catch (e) { handle(e); }
};
for (const op of ["ban", "unban"]) $("#" + op).onclick = async () => {
  const id = idv();
  if (op === "ban" && !(await confirmBox("Remove " + id + "?", "The ID is deleted from the server and can't sign up again. Do this only after saving the report and filing it with the police.", "Remove ID"))) return;
  try { await api(op, { id }); toast((op === "ban" ? "Removed " : "Allowed again: ") + id, "ok"); refresh(); } catch (e) { handle(e); }
};
function previewNotice() { const t = $("#notice").value.trim(); $("#nbar").textContent = t || "No notice is showing."; $("#nbar").classList.toggle("empty", !t); }
$("#notice").oninput = previewNotice;
$("#savenotice").onclick = async () => { try { await api("notice", { text: $("#notice").value }); toast($("#notice").value.trim() ? "Notice is live in every app" : "Notice removed", "ok"); } catch (e) { handle(e); } };
$("#clearnotice").onclick = async () => { $("#notice").value = ""; previewNotice(); $("#savenotice").onclick(); };

// ---------- activity ----------
async function loadActivity() {
  try {
    const { lines } = await api("activity");
    $("#feed").innerHTML = lines.length ? lines.map((l) => {
      const t = new Date(l.slice(0, 24)), msg = l.slice(25).replace(/^owner panel: /, "");
      const bad = /wrong|locked/i.test(msg), ok = /signed in/i.test(msg);
      return `<li class="${bad ? "bad" : ok ? "ok" : ""}"><time>${isNaN(t) ? "" : t.toLocaleString([], { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" })}</time><span>${esc(msg.charAt(0).toUpperCase() + msg.slice(1))}</span></li>`;
    }).join("") : `<li><span class="muted">No activity yet.</span></li>`;
  } catch (e) { if (e.status === 401) handle(e); }
}
$("#actrefresh").onclick = loadActivity;
$("#seclogs").onclick = async () => {
  $("#seclogmsg").textContent = "Preparing…";
  try { download(await api("seclogs"), "raazdar-security-logs-" + new Date().toISOString().slice(0, 10) + ".txt"); $("#seclogmsg").textContent = "Downloaded. Keep it with last month's copies."; loadActivity(); }
  catch (e) { $("#seclogmsg").textContent = ""; handle(e); }
};

// ---------- reports ----------
let REPS = [], RF = "open";
const DAY = 864e5, ST = { new: "New", ack: "Acknowledged", resolved: "Resolved", closed: "Closed" };
$$("#rfilter button").forEach((b) => (b.onclick = () => { RF = b.dataset.f; $$("#rfilter button").forEach((x) => x.classList.toggle("on", x === b)); drawReports(); }));
function exportReports() {
  const open = REPS.filter((r) => !["resolved", "closed"].includes(r.status)).sort((a, b) => a.t - b.t);
  if (!open.length) return toast("No open reports", "ok");
  const who = new Map(), tag = (r) => { const k = ((r.mail && r.mail.from) || r.contact || "").toLowerCase().trim(); if (!k) return "Reporter (no contact)"; if (!who.has(k)) who.set(k, who.size + 1); return "Reporter " + who.get(k); };
  const strip = (x) => String(x || "").replace(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g, "[email]").replace(/\+?\d[\d\s-]{8,}\d/g, "[number]");
  const out = ["Raazdar open reports, exported " + new Date().toLocaleString("en-IN") + " · " + open.length + " reports", "Contacts removed. Same Reporter number = same sender.", ""];
  for (const r of open) {
    out.push("=".repeat(70), `${r.ticket} · ${r.catName} · ${new Date(r.t).toLocaleString("en-IN")} · ${r.mail ? "email" : r.src === "app" ? "app" : "website"} · ${tag(r)} · status ${ST[r.status]}`);
    if (r.mail && r.mail.subject) out.push("Subject: " + strip(r.mail.subject));
    out.push("", strip(r.text));
    for (const m of (r.thread || []).slice(1)) if (m.dir === "in") out.push("", "--- follow-up " + new Date(m.t).toLocaleString("en-IN") + " ---", strip(m.text));
    out.push("");
  }
  download(new Blob([out.join("\n")], { type: "text/plain" }), "raazdar-open-reports-" + new Date().toISOString().slice(0, 10) + ".txt");
  toast("Downloaded " + open.length + " reports", "ok");
}
if ($("#rexport")) $("#rexport").onclick = exportReports;
// Send many approved replies at once: a file of {kind:"raazdar-replies", replies:[{ticket, text, also:[tickets]}], resolve:[tickets]}.
// Every email is shown first; nothing goes out until the owner taps Send all. Each goes through the same mail_send as the
// per-ticket Send button (Mail Desk sends it in the reporter's own thread), and the listed extra tickets are marked resolved.
async function importReplies(file) {
  const box = $("#rimportbox");
  let d = null; try { d = JSON.parse(await file.text()); } catch {}
  if (!d || d.kind !== "raazdar-replies" || !Array.isArray(d.replies)) return toast("That isn't a replies file", "bad");
  try { REPS = (await api("reports")).reports || []; } catch (e) { return handle(e); }
  const known = new Map(REPS.map((r) => [r.ticket, r])), send = [], skip = [];
  for (const x of d.replies) {
    const r = known.get(String(x && x.ticket)), text = String((x && x.text) || "").trim();
    if (!r) skip.push(`${x && x.ticket}: no such ticket`);
    else if (!r.mail) skip.push(`${r.ticket}: didn't come by email`);
    else if (text.length < 5 || /\[(CHECK|OWNER)/i.test(text)) skip.push(`${r.ticket}: reply not finished`);
    else if ((r.thread || []).some((m) => m.dir === "out" && !m.auto && m.text === text)) skip.push(`${r.ticket}: already sent`);
    else send.push({ ticket: r.ticket, text, to: r.mail.from || "" });
  }
  const extra = [...new Set([...d.replies.flatMap((x) => (Array.isArray(x && x.also) ? x.also : [])), ...(Array.isArray(d.resolve) ? d.resolve : [])].map(String))]
    .filter((t) => known.has(t) && !["resolved", "closed"].includes(known.get(t).status));
  box.classList.remove("hidden");
  box.innerHTML = `<div class="card"><h3>${send.length} email${send.length === 1 ? "" : "s"} ready to send</h3>
    <p class="tiny muted">Each goes from privacy@raazdar.app to the person who wrote that ticket, in their own email thread, within 2 minutes. That ticket is marked resolved${extra.length ? `, and ${extra.length} other ticket${extra.length === 1 ? "" : "s"} they cover will be marked resolved too` : ""}.</p>
    ${skip.length ? `<p class="tiny err">Skipped: ${esc(skip.join(" · "))}</p>` : ""}
    ${send.map((x) => `<details class="imp"><summary><b>${esc(x.ticket)}</b> → ${esc(x.to)} · ${esc(x.text.split("\n").filter(Boolean)[1] || "").slice(0, 90)}…</summary><pre style="white-space:pre-wrap">${esc(x.text)}</pre></details>`).join("")}
    <div class="row"><button class="btn gold" id="imp-go" ${send.length ? "" : "disabled"}>Send all ${send.length}</button><button class="btn ghost" id="imp-no">Cancel</button></div>
    <p class="tiny" id="imp-st"></p></div>`;
  $("#imp-no").onclick = () => { box.classList.add("hidden"); box.innerHTML = ""; };
  $("#imp-go").onclick = async () => {
    if (!(await confirmBox(`Send ${send.length} emails?`, "They go from privacy@raazdar.app within 2 minutes. This can't be undone.", "Send all"))) return;
    $("#imp-go").disabled = true; $("#imp-no").disabled = true;
    let ok = 0, fail = [];
    for (const x of send) {
      $("#imp-st").textContent = `Sending ${ok + fail.length + 1} of ${send.length}…`;
      try { await api("mail_send", { ticket: x.ticket, text: x.text, status: "resolved" }); ok++; } catch (e) { if (e.status === 401) return handle(e); fail.push(x.ticket); }
    }
    let done = 0; for (const t of extra) { try { await api("report_update", { ticket: t, status: "resolved" }); done++; } catch {} }
    $("#imp-st").textContent = `Sent ${ok} of ${send.length}. ${done} other tickets marked resolved.` + (fail.length ? ` Not sent: ${fail.join(", ")} (try those again).` : "");
    toast(`Sent ${ok} emails`, fail.length ? "bad" : "ok"); await loadReports();
  };
}
if ($("#rimport")) { $("#rimport").onclick = () => $("#rimportf").click(); $("#rimportf").onchange = (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) importReplies(f); }; }
async function loadReports() { try { REPS = (await api("reports")).reports || []; drawReports(); } catch (e) { handle(e); } }
function drawReports() {
  const open = REPS.filter((r) => !["resolved", "closed"].includes(r.status)), now = Date.now();
  const urgent = open.some((r) => r.cat === "child" || now - r.t > 15 * DAY);
  $("#rbadge").textContent = open.length || ""; $("#rbadge").classList.toggle("hidden", !open.length); $("#rbadge").classList.toggle("gold", !urgent);
  $("#rminis").innerHTML = mini("Open", open.length, open.length ? "" : "ok") + mini("New, not acknowledged", REPS.filter((r) => r.status === "new").length, REPS.some((r) => r.status === "new") ? "bad" : "")
    + mini("Child safety open", open.filter((r) => r.cat === "child").length, open.some((r) => r.cat === "child") ? "bad" : "") + mini("Past 15-day deadline", open.filter((r) => now - r.t > 15 * DAY).length, open.some((r) => now - r.t > 15 * DAY) ? "bad" : "");
  const list = REPS.filter((r) => RF === "all" ? true : RF === "done" ? ["resolved", "closed"].includes(r.status) : RF === "child" ? r.cat === "child" : !["resolved", "closed"].includes(r.status));
  $("#rlist").innerHTML = list.length ? list.map((r) => {
    const left = 15 - Math.floor((now - r.t) / DAY), done = ["resolved", "closed"].includes(r.status);
    const due = done ? `<span class="due">Done ${r.doneAt ? new Date(r.doneAt).toLocaleDateString("en-IN") : ""}</span>` : `<span class="due ${left < 0 ? "late" : left <= 3 ? "soon" : ""}">${left < 0 ? Math.abs(left) + " days overdue" : left + " days left"}</span>`;
    return `<div class="rep${r.cat === "child" ? " child" : ""}" data-t="${esc(r.ticket)}"><div class="rep-h"><b>${esc(r.ticket)}</b><span class="st ${r.status}">${ST[r.status]}</span><span>${esc(r.catName)}</span><span class="muted tiny">${new Date(r.t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" })} · ${r.src === "app" ? "from the app" : "website"}</span>${due}</div>
      <div class="rep-body">
        ${r.about ? `<p class="tiny muted">About ID <code class="sens">${esc(r.about)}</code> <button class="btn ghost sm" data-lk="${esc(r.about)}">Look up / remove</button></p>` : ""}
        <div class="rep-text sens">${esc(r.text)}</div>
        <p class="tiny muted">Reply to: ${r.contact ? `<span class="sens">${esc(r.contact)}</span>` : "no contact given (they can read your reply below with their ticket)"}</p>
        ${r.notes.length ? `<div class="notes">${r.notes.map((n) => `<div>${new Date(n.t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" })} · ${esc(n.n)}</div>`).join("")}</div>` : ""}
        ${r.mail ? `<div class="mailbox">
          <p class="tiny muted">Email from <b class="sens">${esc(r.mail.name ? r.mail.name + " <" + r.mail.from + ">" : r.mail.from)}</b>${r.mail.subject ? " · " + esc(r.mail.subject) : ""}</p>
          ${(r.thread || []).length > 1 ? `<div class="notes">${r.thread.map((m) => `<div><span class="tiny muted">${new Date(m.t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" })} · ${m.dir === "in" ? "They wrote" : m.auto ? "Automatic acknowledgement" + (m.ok === false ? " (not sent)" : "") : m.pending ? "Your reply (sending…)" : m.ok === false ? "Your reply: NOT SENT, " + esc(m.err || "") : "Your reply (sent)"}</span><div class="sens" style="white-space:pre-wrap">${esc(m.text).slice(0, 1500)}</div></div>`).join("")}</div>` : ""}
          <label class="field"><span>${r.draft ? "Email reply: Claude's draft. Check it, fix anything marked [CHECK], then send" : "Email reply"}</span><textarea rows="${r.draft ? 9 : 4}" data-mail>${esc(r.draft || "")}</textarea></label>
          <button class="btn gold sm" data-send>Send email</button> <span class="tiny muted">Goes from privacy@raazdar.app as a reply in their thread. Nothing is sent until you click.</span>
        </div>` : ""}
        ${r.mail ? "" : `<label class="field"><span>Reply the reporter can see with their ticket</span><textarea rows="2" data-reply>${esc(r.reply)}</textarea></label>`}
        <label class="field"><span>Private note (only you see it)</span><input data-note autocomplete="off" placeholder="e.g. ID removed, FIR filed at Cyber Cell"></label>
        <div class="row"><div class="seg sm" data-st>${Object.entries(ST).map(([k, v]) => `<button data-s="${k}" class="${k === r.status ? "on" : ""}">${v}</button>`).join("")}</div><button class="btn gold sm" data-save>Save</button><button class="btn danger sm" data-del>Delete</button></div>
      </div></div>`;
  }).join("") : `<p class="muted">Nothing here. ${RF === "open" ? "All caught up ✓" : ""}</p>`;
  $$("#rlist .rep").forEach((el) => {
    const t = el.dataset.t; let st = REPS.find((r) => r.ticket === t).status;
    el.querySelector(".rep-h").onclick = () => el.classList.toggle("open");
    el.querySelectorAll("[data-s]").forEach((b) => (b.onclick = () => { st = b.dataset.s; el.querySelectorAll("[data-s]").forEach((x) => x.classList.toggle("on", x === b)); }));
    el.querySelector("[data-save]").onclick = async () => {
      try { await api("report_update", { ticket: t, status: st, reply: el.querySelector("[data-reply]") ? el.querySelector("[data-reply]").value : undefined, note: el.querySelector("[data-note]").value }); toast("Saved " + t, "ok"); await loadReports(); refresh(); const n = $(`.rep[data-t="${t}"]`); if (n) n.classList.add("open"); } catch (e) { handle(e); }
    };
    el.querySelector("[data-del]").onclick = async () => { if (!(await confirmBox("Delete " + t + "?", "Only delete spam. Keep real reports until resolved (they're removed automatically 180 days after).", "Delete"))) return; try { await api("report_delete", { ticket: t }); loadReports(); refresh(); } catch (e) { handle(e); } };
    const sendBtn = el.querySelector("[data-send]");
    if (sendBtn) sendBtn.onclick = async () => {
      const text = el.querySelector("[data-mail]").value.trim();
      if (/\[CHECK/i.test(text)) return toast("Fix the parts marked [CHECK] first", "bad");
      if (!(await confirmBox("Send this email?", "It goes from privacy@raazdar.app to the sender of " + t + " within 2 minutes.", "Send"))) return;
      try { await api("mail_send", { ticket: t, text, status: st === "new" ? "ack" : st }); toast("Sending " + t, "ok"); await loadReports(); refresh(); const n = $(`.rep[data-t="${t}"]`); if (n) n.classList.add("open"); } catch (e) { handle(e); }
    };
    const lk = el.querySelector("[data-lk]"); if (lk) lk.onclick = () => { show("safety"); $("#banid").value = lk.dataset.lk; $("#lookup").onclick(); };
  });
}

// ---------- phone alerts ----------
const MUTES = [["key", "Sign-ins"], ["bar_chart", "Daily summary"], ["inbox_tray", "Ordinary reports"]];
function drawAlerts(a) {
  $("#alpill").className = "pill " + (a.on ? "ok" : "warn"); $("#alpill").textContent = a.on ? "On" : "Off";
  $("#al-on").classList.toggle("hidden", !a.on); $("#al-off").classList.toggle("hidden", a.on);
  if (a.on) {
    $("#alurl").textContent = a.url; $("#alqr").innerHTML = self.QR ? self.QR(a.url, "#111") : "";
    $("#almute").innerHTML = MUTES.map(([t, l]) => `<label class="check"><input type="checkbox" data-mute="${t}" ${a.mute && a.mute[t] ? "" : "checked"}> ${l}</label>`).join("") + `<span class="tiny muted">Urgent alerts (child safety, locked panel, low memory or disk) are always sent.</span>`;
    $$("[data-mute]").forEach((c) => (c.onchange = () => api("alerts", { action: "mute", tag: c.dataset.mute, on: !c.checked }).catch(handle)));
  }
}
async function loadSentry() {
  let g; try { g = await api("sentry"); } catch (e) { return handle(e); }
  const when = (t) => new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" });
  if (!g.installed) { $("#snpill").textContent = "Starts after the next update"; $("#snpill").className = "pill warn"; $("#snbody").innerHTML = `<b>Status</b><span>Run <code>ghostchat-update</code> on the server</span>`; return; }
  const late = Date.now() - g.t > 5 * 60e3, sev = { critical: "bad", high: "bad", medium: "warn", low: "", info: "" };
  $("#snpill").textContent = late ? "Not reporting" : g.ok ? "All clear" : "Needs attention"; $("#snpill").className = "pill " + (late || !g.ok ? "bad" : "ok");
  $("#snbody").innerHTML = `<b>Last check</b><span>${esc(when(g.t))}${late ? " (late: is the server on?)" : ""}</span><b>Attacks (24 h)</b><span>${esc(g.attacks24h)}</span><b>Blocked now</b><span>${esc(g.blockedNow)}</span><b>Server logins (24 h)</b><span>${esc(g.logins24h)}</span><b>Risk (last report)</b><span>${esc(g.risk || "first report at 9:00")}</span><b>AI analyst</b><span>${g.ai ? "On" : "Off (optional: save an Anthropic API key in /etc/raazdar/ai.key)"}</span>`;
  $("#snbans").innerHTML = (g.bans || []).slice(0, 12).map((b) => `<li><code>${esc(b.ip)}</code> <span class="tiny muted">until ${esc(when(b.until))} · ${esc(b.reason)}</span></li>`).join("") || `<li class="tiny muted">Nobody right now</li>`;
  $("#snevents").innerHTML = (g.events || []).slice(0, 10).map((e) => `<li><span class="pill tiny ${sev[e.sev] || ""}">${esc(e.sev)}</span> <b>${esc(e.title)}</b> <span class="tiny muted">${esc(when(e.t))}</span><div class="tiny">${esc(e.detail)}</div></li>`).join("") || `<li class="tiny muted">None</li>`;
  $("#snvulns").innerHTML = (g.vulns || []).map((x) => `<li><span class="pill tiny ${sev[x.sev] || ""}">${esc(x.sev)}</span> ${esc(x.what)}<div class="tiny muted">Fix: ${esc(x.fix)}</div></li>`).join("") || `<li class="tiny muted">${g.risk ? "None found" : "Checked with the first daily report"}</li>`;
  $("#snreport").textContent = g.report || "The first report arrives at 9:00 India time.";
}
async function loadAlerts(action) { try { drawAlerts(await api("alerts", action ? { action } : {})); } catch (e) { handle(e); } }
$("#alon").onclick = () => loadAlerts("create");
$("#altest").onclick = async () => { await loadAlerts("test"); toast("Test alert sent. It should arrive in a few seconds", "ok"); };
$("#alcopy").onclick = () => navigator.clipboard.writeText($("#alurl").textContent).then(() => toast("Copied", "ok"));
$("#aloff").onclick = async () => { if (await confirmBox("Turn off phone alerts?", "The private address stops working. Turning alerts on again makes a new one.", "Turn off")) loadAlerts("remove"); };

// ---------- settings ----------
function settings(s) {
  if (!settings.pk) { settings.pk = 1; loadPasskeys(); }
  $("#tspill").className = "pill " + (s.twoStep ? "ok" : "warn"); $("#tspill").textContent = s.twoStep ? "On" : "Off";
  $("#ts-on").classList.toggle("hidden", !s.twoStep); $("#ts-off").classList.toggle("hidden", s.twoStep || !$("#ts-setup").classList.contains("hidden"));
  const kv = (k, v) => `<b>${esc(k)}</b><span>${esc(v)}</span>`;
  $("#srvinfo").innerHTML = kv("Version", s.version) + kv("Up for", dur(s.uptime)) + kv("Node.js", s.node || "") + kv("Storage", s.persistent ? "Disk (survives restarts)" : "Memory only (wiped on restart)")
    + kv("Memory", `${s.ramMB} MB used by Raazdar · ${s.freeMB} MB free`) + kv("Disk", s.disk ? `${s.disk.freeGB} GB free of ${s.disk.totalGB} GB` : "n/a")
    + kv("Limits", `${nf(s.caps.users)} IDs · ${nf(s.caps.sockets)} connections · ${s.caps.queueMB} MB messages · ${s.caps.filesMB} MB files`);
}
let tsSecret = "";
$("#tsstart").onclick = async () => {
  try {
    const j = await api("totp_setup"); tsSecret = j.secret;
    $("#tsqr").innerHTML = self.QR ? self.QR(j.uri, "#111") : ""; $("#tssecret").textContent = j.secret.replace(/(.{4})/g, "$1 ").trim(); remask($("#tssecret")); remask($("#tsqr"));
    $("#ts-off").classList.add("hidden"); $("#ts-setup").classList.remove("hidden"); $("#tscode").focus();
  } catch (e) { handle(e); }
};
$("#tsenable").onclick = async () => {
  try { await api("totp_enable", { secret: tsSecret, code: $("#tscode").value.trim() }); tsSecret = ""; $("#ts-setup").classList.add("hidden"); $("#tscode").value = ""; toast("Two-step sign-in is on. You'll need the app's code next time", "ok"); refresh(); }
  catch (e) { handle(e); }
};
$("#tsdisable").onclick = async () => {
  if (!(await confirmBox("Turn off two-step sign-in?", "Anyone with the admin key alone could then open this panel.", "Turn off"))) return;
  try { await api("totp_disable", { code: $("#tsoffcode").value.trim() }); $("#tsoffcode").value = ""; toast("Two-step sign-in is off", "ok"); refresh(); } catch (e) { handle(e); }
};
$("#rotate").onclick = async () => {
  if (!(await confirmBox("Change the admin key?", "You'll get a new key once. Every other open panel is signed out, and the old key stops working at once.", "Change key"))) return;
  try { const j = await api("rotatekey"); $("#newkeyval").textContent = j.key; remask($("#newkeyval")); $("#newkey").classList.remove("hidden"); toast("New admin key made. Save it now", "ok"); loadActivity(); } catch (e) { handle(e); }
};
$("#copykey").onclick = () => navigator.clipboard.writeText($("#newkeyval").textContent).then(() => toast("Key copied", "ok"));
$("#backup").onclick = async () => { try { download(await api("backup"), "raazdar-server-backup-" + new Date().toISOString().slice(0, 10) + ".json"); toast("Backup downloaded. Keep it private", "ok"); } catch (e) { handle(e); } };

// ---------- charts ----------
const inr = (n) => (n < 0 ? "−₹" : "₹") + Math.abs(Math.round(n)).toLocaleString("en-IN");
const PLAN_NAME = { "plus-1": "Plus · 1 month", "plus-12": "Plus · 12 months", "work-1": "Work · 1 month", "work-12": "Work · 12 months" };
const dayKey = (t) => new Date(t + 5.5 * 3600e3).toISOString().slice(0, 10);
function last30() { const out = []; for (let i = 29; i >= 0; i--) out.push(dayKey(Date.now() - i * 864e5)); return out; }
let CHART_N = 0;
function bars(days, vals, fmt = nf) {
  const gid = "bg" + ++CHART_N, w = 600, h = 150, pad = 18, max = Math.max(1, ...vals.map(Math.abs)), bw = (w - 10) / days.length, mid = vals.some((v) => v < 0) ? (h - pad) / 2 : h - pad;
  let g = `<svg class="chart" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f3dc9b"/><stop offset="1" stop-color="#a7843c"/></linearGradient></defs><line x1="0" x2="${w}" y1="${mid}" y2="${mid}"/>`;
  vals.forEach((v, i) => { const bh = Math.max(v ? 2 : 0, (Math.abs(v) / max) * (mid - 6)); g += `<rect class="b${v < 0 ? " neg" : ""}" fill="${v < 0 ? "#e5484d" : `url(#${gid})`}" x="${5 + i * bw + 1.5}" y="${v < 0 ? mid : mid - bh}" width="${Math.max(2, bw - 3)}" height="${bh}" rx="2"><title>${days[i]}: ${fmt(v)}</title></rect>`; });
  [0, 14, 29].forEach((i) => (g += `<text x="${5 + i * bw}" y="${h - 4}">${days[i].slice(5)}</text>`));
  const total = vals.reduce((a, b) => a + b, 0);
  return g + `</svg><div class="chart-foot"><span>30-day total: <b>${fmt(total)}</b></span><span>Best day: ${fmt(Math.max(...vals))}</span></div>`;
}

// ---------- money ----------
let MONEY = null;
async function loadMoney() {
  try {
    MONEY = await api("money"); const L = MONEY.ledger || [], now = Date.now(), d30 = last30(), td = dayKey(now), mon = td.slice(0, 7);
    const net = (f) => L.filter(f).reduce((a, e) => a + e.amt, 0);
    const monthNet = net((e) => dayKey(e.t).startsWith(mon)), todayNet = net((e) => dayKey(e.t) === td), all = net(() => true), refundsM = -net((e) => e.k === "refund" && dayKey(e.t).startsWith(mon));
    const salesM = L.filter((e) => e.k !== "refund" && dayKey(e.t).startsWith(mon)).length;
    $("#mkpis").innerHTML = [["This month (net)", inr(monthNet), salesM + " sales"], ["Today", inr(todayNet), new Date().toLocaleDateString("en-IN", { day: "numeric", month: "short" })], ["All time (net)", inr(all), L.length + " ledger entries"], ["Refunds this month", inr(refundsM), MONEY.payments ? "Razorpay connected" : "Razorpay not connected"]]
      .map(([l, v, sub]) => `<div class="kpi"><div class="lbl">${esc(l)}</div><div class="val">${esc(v)}</div><div class="sub">${esc(sub)}</div></div>`).join("");
    $("#mchart").innerHTML = bars(d30, d30.map((d) => net((e) => dayKey(e.t) === d)), inr);
    const pl = {}; for (const e of L) { const p = (pl[e.plan] = pl[e.plan] || { gross: 0, ref: 0, n: 0 }); if (e.amt < 0) p.ref += -e.amt; else { p.gross += e.amt; p.n += e.n || 1; } }
    $("#mplans").innerHTML = Object.keys(pl).length ? `<table class="tbl"><thead><tr><th>Plan</th><th>Sold</th><th>Gross</th><th>Refunds</th><th>Net</th></tr></thead><tbody>${Object.entries(pl).map(([k, p]) => `<tr><td>${esc(PLAN_NAME[k] || k)}</td><td>${nf(p.n)}</td><td>${inr(p.gross)}</td><td class="${p.ref ? "neg" : ""}">${p.ref ? inr(-p.ref) : "–"}</td><td><b>${inr(p.gross - p.ref)}</b></td></tr>`).join("")}</tbody></table>` : `<p class="muted">No sales recorded yet. Online payments appear here automatically.</p>`;
    $("#ledger").innerHTML = L.slice(-200).reverse().map((e) => `<tr><td>${new Date(e.t).toLocaleString("en-IN", { day: "2-digit", month: "short", year: "2-digit", hour: "2-digit", minute: "2-digit" })}</td><td><span class="tag ${e.k}">${e.k === "online" ? "Razorpay" : e.k === "refund" ? "Refund" : esc(e.via || "manual")}</span></td><td>${esc(PLAN_NAME[e.plan] || e.plan)}</td><td>${nf(e.n || 1)}${e.seats > 1 ? " · " + e.seats + " seats" : ""}</td><td class="${e.amt < 0 ? "neg" : ""}">${inr(e.amt)}</td><td>${esc(e.inv || "")}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">Nothing yet.</td></tr>`;
    if (!$("#ramt").value) suggestAmt();
  } catch (e) { handle(e); }
}
function suggestAmt() { const p = MONEY && MONEY.prices[$("#rplan").value]; if (p) $("#ramt").value = p * Math.max(1, +$("#rn").value || 1); }
$("#rplan").onchange = $("#rn").oninput = suggestAmt;
$("#rinv").onchange = () => $("#invf").classList.toggle("hidden", !$("#rinv").checked);
$("#igst").onchange = () => $("#isgw").classList.toggle("hidden", !$("#igst").checked);
try { $("#isgst").value = localStorage.getItem("rz-gstin") || ""; } catch {}
$("#fmanual").onchange = () => $("#fman").classList.toggle("hidden", !$("#fmanual").checked);
$("#record").onclick = async () => {
  const plan = $("#rplan").value, n = +$("#rn").value, amt = +$("#ramt").value, inv = $("#rinv").checked;
  if (inv && !$("#ibuyer").value.trim()) return toast("Enter who the invoice is for", "bad");
  try {
    const r = await api("record", { plan, n, amt, via: $("#rvia").value, invoice: inv });
    toast(inv ? "Recorded · invoice " + r.inv : "Sale recorded", "ok");
    if (inv) { try { localStorage.setItem("rz-gstin", $("#isgst").value.trim()); } catch {} printInvoice(r.inv, plan, n, amt); }
    $("#ramt").value = ""; loadMoney();
  } catch (e) { handle(e); }
};
$("#refund").onclick = async () => {
  const manual = $("#fmanual").checked;
  if (!(await confirmBox("Refund this payment?", manual ? "This records a refund you already paid outside Razorpay." : "Raazdar cancels what the payment bought, then asks Razorpay to return the money. This can't be undone.", "Refund"))) return;
  try {
    const r = await api("refund", { pid: $("#fpid").value.trim(), code: $("#fcode").value.trim(), force: $("#fforce").checked, manual, plan: $("#fplan").value, amt: +$("#famt").value, via: "manual" });
    $("#fres").innerHTML = `<div class="result ok"><b>Refunded ${inr(r.amt)}</b> · ${esc(PLAN_NAME[r.plan] || r.plan)}${r.note ? " · " + esc(r.note) : ""}</div>`; toast("Refund done", "ok");
    $("#fpid").value = $("#fcode").value = ""; $("#fforce").checked = false; loadMoney();
  } catch (e) { $("#fres").innerHTML = `<div class="result bad">${esc(e.message)}</div>`; if (e.status === 401) handle(e); }
};
$("#ledcsv").onclick = () => {
  if (!MONEY) return;
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [["date", "type", "paid_by", "plan", "qty", "seats", "amount_inr", "invoice"].join(",")].concat((MONEY.ledger || []).map((e) => [new Date(e.t + 5.5 * 3600e3).toISOString().replace("T", " ").slice(0, 16), e.k, e.k === "online" ? "razorpay" : e.via || "", e.plan, e.n || 1, e.seats || "", e.amt, e.inv || ""].map(q).join(",")));
  download(new Blob([rows.join("\n")], { type: "text/csv" }), "raazdar-ledger-" + dayKey(Date.now()) + ".csv");
};
function words(n) { // Indian numbering, for "amount in words" on invoices
  const a = ["", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten", "Eleven", "Twelve", "Thirteen", "Fourteen", "Fifteen", "Sixteen", "Seventeen", "Eighteen", "Nineteen"], b = ["", "", "Twenty", "Thirty", "Forty", "Fifty", "Sixty", "Seventy", "Eighty", "Ninety"];
  const two = (x) => x < 20 ? a[x] : b[Math.floor(x / 10)] + (x % 10 ? " " + a[x % 10] : ""), three = (x) => (x >= 100 ? a[Math.floor(x / 100)] + " Hundred" + (x % 100 ? " " : "") : "") + (x % 100 ? two(x % 100) : "");
  n = Math.round(n); if (!n) return "Zero"; let out = "";
  for (const [v, l] of [[1e7, "Crore"], [1e5, "Lakh"], [1e3, "Thousand"]]) if (n >= v) { out += three(Math.floor(n / v)) + " " + l + " "; n %= v; }
  return (out + three(n)).trim();
}
function printInvoice(no, plan, n, amt) {
  const S = (MONEY && MONEY.seller) || {}, gst = $("#igst").checked, same = /punjab/i.test($("#istate").value), sg = $("#isgst").value.trim().toUpperCase();
  const tax = gst ? Math.round(amt * 0.18 * 100) / 100 : 0, total = amt + tax, [tier, m] = plan.split("-");
  const item = `Raazdar ${tier === "work" ? "Work" : "Plus"} subscription · ${m} month${m === "1" ? "" : "s"}${tier === "work" ? " · " + n + " seat" + (n > 1 ? "s" : "") : n > 1 ? " · " + n + " codes" : ""}`;
  const money = (v) => "₹" + v.toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  $("#invoice").className = "invoice";
  $("#invoice").innerHTML = `<div class="hdr"><div><h1>${gst ? "Tax Invoice" : "Invoice"}</h1><div class="muted">No. ${esc(no)} · ${new Date().toLocaleDateString("en-IN", { day: "2-digit", month: "long", year: "numeric" })}</div></div>
    <div class="r"><b>${esc(S.name || "Hyperviz Labs")}</b><br>${esc(S.address || "")}<br>${esc(S.email || "")}${gst && sg ? "<br>GSTIN: " + esc(sg) : ""}</div></div>
    <div class="two"><div><div class="muted">Bill to</div><b>${esc($("#ibuyer").value)}</b><br>${esc($("#iaddr").value)}<br>State: ${esc($("#istate").value)}${$("#ibgst").value.trim() ? "<br>GSTIN: " + esc($("#ibgst").value.trim().toUpperCase()) : ""}</div><div class="r"><div class="muted">Paid by</div>${esc($("#rvia").selectedOptions[0].textContent)}</div></div>
    <table><thead><tr><th>Description</th><th></th><th class="r">Amount</th></tr></thead><tbody>
    <tr><td>${esc(item)}</td><td></td><td class="r">${money(amt)}</td></tr>
    ${gst ? (same ? `<tr><td>CGST @ 9%</td><td></td><td class="r">${money(tax / 2)}</td></tr><tr><td>SGST @ 9%</td><td></td><td class="r">${money(tax / 2)}</td></tr>` : `<tr><td>IGST @ 18%</td><td></td><td class="r">${money(tax)}</td></tr>`) : ""}
    <tr class="tot"><td colspan="2">Total</td><td class="r">${money(total)}</td></tr></tbody></table>
    <p><b>Amount in words:</b> Rupees ${words(Math.floor(total))}${Math.round((total % 1) * 100) ? " and " + words(Math.round((total % 1) * 100)) + " Paise" : ""} only.</p>
    ${gst ? "" : `<p class="muted">The supplier is not registered under GST, so no GST is charged.</p>`}
    <p class="muted">Thank you for choosing Raazdar. Questions: ${esc(S.email || "")}</p>`;
  setTimeout(() => window.print(), 200);
}

// ---------- analytics ----------
async function loadAnalytics() {
  try {
    const a = await api("analytics"), d = a.daily || {}, days = last30(), col = (k) => days.map((x) => (d[x] || {})[k] || 0);
    const ids = col("ids"), peak = col("peak"), env = col("env"), calls = col("calls");
    $("#aminis").innerHTML = mini("New IDs, 30 days", nf(ids.reduce((x, y) => x + y, 0))) + mini("Highest online", nf(Math.max(...peak))) + mini("Work offices active today", nf(a.orgs)) + mini("Work seats in use", nf(a.seats));
    $("#ch-ids").innerHTML = bars(days, ids); $("#ch-peak").innerHTML = bars(days, peak); $("#ch-env").innerHTML = bars(days, env); $("#ch-calls").innerHTML = bars(days, calls);
  } catch (e) { handle(e); }
}

// ---------- eye buttons & screenshot mode ----------
// Secrets (admin key, voucher codes, two-step key, alert address) start hidden behind an eye button.
// "Hide private details" blurs everything about people (IDs, contacts, report text, buyers) for screenshots.
const EYE = '<svg viewBox="0 0 24 24"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF = '<svg viewBox="0 0 24 24"><path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6C3.9 8.3 2 12 2 12s3.6 7 10 7c1.8 0 3.3-.5 4.7-1.3M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
function secret(el, label = "") {
  if (!el || el.dataset.sec) return; el.dataset.sec = "1"; el.classList.add("masked");
  const b = document.createElement("button"); b.type = "button"; b.className = "eye";
  const set = () => { const m = el.classList.contains("masked"); b.innerHTML = (m ? EYE : EYE_OFF) + "<span>" + (m ? "Show" : "Hide") + (label ? " " + label : "") + "</span>"; b.setAttribute("aria-label", (m ? "Show " : "Hide ") + (label || "secret")); };
  b.onclick = () => { el.classList.toggle("masked"); set(); };
  el.addEventListener("click", () => { if (el.classList.contains("masked")) { el.classList.remove("masked"); set(); } });
  el._eye = set; set(); el.insertAdjacentElement("afterend", b);
}
function remask(el) { if (el) { el.classList.add("masked"); if (el._eye) el._eye(); } }
secret($("#newkeyval"), "key"); secret($("#codelist"), "codes"); secret($("#tssecret"), "key"); secret($("#tsqr"), "QR"); secret($("#alurl"), "address"); secret($("#alqr"), "QR");
// password-style fields get an eye too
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
hardenAll();
$$("input[data-eye]").forEach((i) => {
  const b = document.createElement("button"); b.type = "button"; b.className = "eye in"; b.innerHTML = EYE; b.setAttribute("aria-label", "Show or hide");
  b.onclick = () => { toggleSecret(i); b.innerHTML = secretShown(i) ? EYE_OFF : EYE; i.focus(); };
  i.parentElement.classList.add("eyewrap"); i.insertAdjacentElement("afterend", b);
});
function setPriv(on) {
  document.body.classList.toggle("privacy", on); try { localStorage.setItem("rz-priv", on ? "1" : ""); } catch {}
  $("#privbtn").innerHTML = (on ? EYE_OFF : EYE) + `<span>${on ? "Private details hidden" : "Hide private details"}</span>`; $("#privbtn").classList.toggle("on", on);
}
$("#privbtn").onclick = () => { setPriv(!document.body.classList.contains("privacy")); toast(document.body.classList.contains("privacy") ? "Private details are blurred. Safe for screenshots" : "Private details are visible", "ok"); };
let PRIV0 = false; try { PRIV0 = !!localStorage.getItem("rz-priv"); } catch {}
setPriv(PRIV0);

// ---------- start ----------
if (SESSION) enter().then(() => { const v = location.hash.slice(1); if (VIEWS[v]) show(v); }); else pkPrepare();
