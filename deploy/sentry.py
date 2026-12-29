#!/usr/bin/env python3
"""Raazdar Sentry: the server's security operations agent (SOC). Runs every minute (systemd timer), as root.

What it does, round the clock:
  DETECT   attack signals from Raazdar (scanner probes, injection probes, wrong owner-panel keys), SSH break-in
           tries, floods and error spikes, new listening ports, new SSH keys or admin users, changed system
           settings (firewall, SSH), tampered Raazdar files, malware in temp folders, crypto-miners.
  RESPOND  blocks attacking addresses in the firewall (1 h, then 24 h, 7 days, 30 days for repeat offenders),
           turns the firewall back on, kills and quarantines malware, restores tampered Raazdar files from the
           last verified release and restarts it.
  REPORT   instant phone alerts (the owner's private ntfy address), a daily SOC report, a weekly CISO summary,
           and a status card in the owner panel (Security & server -> Sentry).
  ADVISE   daily vulnerability check: pending security updates, restart needed, Node/Caddy versions, SSH and
           firewall settings, two-step sign-in, open known-vulnerable packages.
  AI       optional: if an Anthropic API key is saved in /etc/raazdar/ai.key, the daily report is also read by
           Claude, which adds a short analyst's view and recommended actions. Only the report is sent: attacker
           addresses, counts and server settings. Never users, messages or user addresses (the server doesn't
           record those).

Privacy: Sentry only ever sees addresses of requests that were attacks (Raazdar records nothing else) and of
server logins. Never messages, never users.

Commands:  raazdar-sentry               run the checks (the timer does this every minute)
           raazdar-sentry status        what Sentry sees now
           raazdar-sentry investigate   the last 7 days: who tried what, from where
           raazdar-sentry report        send today's SOC report now     (weekly: report --weekly)
           raazdar-sentry unban IP      unblock an address              (ban IP [hours] blocks one by hand)
           raazdar-sentry trust IP      never block this address (your home/office); untrust IP undoes it
           raazdar-sentry accept        accept the current SSH keys, users, ports and settings as normal
           raazdar-sentry baseline-app  record the installed Raazdar files as the verified release (update.sh)
"""
import calendar, hashlib, ipaddress, json, os, re, shutil, subprocess, sys, time, urllib.request
from collections import Counter, defaultdict

E = os.environ.get
STATE = E("RZ_STATE") or next((d for d in ("/var/lib/raazdar", "/var/lib/private/raazdar") if os.path.isdir(d)), "/var/lib/raazdar")
SEC = os.path.join(STATE, "security")
HOME = E("RZ_SENTRY_DIR", "/var/lib/raazdar-sentry")
APP = E("RZ_APP", "/opt/ghostchat")
ROOT = E("RZ_ROOT", "")               # prefix for /etc files (tests)
NFT = E("RZ_NFT", "nft")              # "none" = decide but don't touch the firewall (tests)
NOW = float(E("RZ_NOW") or time.time())
TMP_DIRS = (E("RZ_TMPDIRS") or "/tmp:/var/tmp:/dev/shm").split(":")
MINER = re.compile(r"(xmrig|kinsing|kdevtmpfsi|minerd|cpuminer|xmr-stak|nbminer|t-rex|lolminer|phoenixminer|ethminer|cryptonight|kworkerds|sysupdate|networkservice|dbused)", re.I)
POOL_PORTS = {3333, 4444, 5555, 6666, 7777, 9999, 14444, 14433, 45700, 45560}
LEVELS = [3600, 86400, 7 * 86400, 30 * 86400]   # repeat offenders are blocked for longer
RULES = {  # signal -> (how many, within seconds) before an address is blocked
    "probe": (3, 600), "severe": (1, 600), "admin": (6, 1800), "ssh": (5, 3600), "method": (5, 600)}
os.makedirs(HOME, mode=0o700, exist_ok=True); os.makedirs(os.path.join(HOME, "quarantine"), mode=0o700, exist_ok=True)


def jload(p, d):
    try:
        with open(p) as f: return json.load(f)
    except Exception: return d


def jsave(p, v, mode=0o600):
    t = p + ".tmp"
    with open(t, "w") as f: json.dump(v, f, indent=1)
    os.chmod(t, mode); os.replace(t, p)


def sh(cmd, timeout=20):
    try: return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout).stdout
    except Exception: return ""


def ts(t=None): return time.strftime("%d %b %H:%M", time.localtime(NOW if t is None else t))


S = jload(os.path.join(HOME, "state.json"), {})
S.setdefault("bans", {}); S.setdefault("hits", {}); S.setdefault("offsets", {}); S.setdefault("alerted", {})
S.setdefault("events", []); S.setdefault("trusted", {}); S.setdefault("since", NOW); S.setdefault("day", {})
EVENTS = []   # this run's incidents: (severity, title, detail)


def event(sev, title, detail, key=None, every=3600):
    """Record an incident; phone-alert it (high/critical always, medium once an hour per key)."""
    S["events"].insert(0, {"t": NOW, "sev": sev, "title": title, "detail": detail[:400]})
    S["events"] = S["events"][:300]
    day = S["day"].setdefault(time.strftime("%Y-%m-%d", time.gmtime(NOW)), {})
    day[sev] = day.get(sev, 0) + 1
    k = key or title
    if sev in ("high", "critical") or NOW - S["alerted"].get(k, 0) > every:
        if sev != "info": S["alerted"][k] = NOW; notify(("🚨 " if sev == "critical" else "⚠️ " if sev == "high" else "🛡️ ") + title, detail, 5 if sev == "critical" else 4 if sev == "high" else 3)
    EVENTS.append((sev, title, detail))


def notify(title, msg, prio=3):
    if E("RZ_ALERT_LOG"):   # tests
        with open(E("RZ_ALERT_LOG"), "a") as f: f.write(json.dumps({"title": title, "msg": msg, "prio": prio}) + "\n")
        return
    c = jload(os.path.join(STATE, "alerts.json"), {})
    for topic in (c.get("topic"), c.get("backup")):
        if not topic or not re.fullmatch(r"[A-Za-z0-9_-]{20,64}", topic): continue
        try:
            r = urllib.request.Request("https://ntfy.sh/" + topic, data=msg[:3900].encode(), method="POST",
                                       headers={"Title": title.encode("ascii", "ignore").decode()[:120] or "Raazdar Sentry", "Priority": str(prio), "Tags": "shield"})
            urllib.request.urlopen(r, timeout=10).read()
        except Exception: pass


# ---------------------------------------------------------------- addresses that must never be blocked
def own_ips():
    out = set(re.findall(r"inet6? ([0-9a-f.:]+)", sh("ip -o addr show 2>/dev/null")))
    return out


def protected(ip):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return True
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified: return True
    if ip in OWN: return True
    t = S["trusted"].get(ip)
    return bool(t and (t.get("until", 0) == 0 or t["until"] > NOW))


# ---------------------------------------------------------------- firewall (nftables set with timeouts)
def fw(cmd):
    if NFT == "none": return True
    r = subprocess.run([NFT] + cmd, capture_output=True, text=True)
    return r.returncode == 0


def fw_ready():
    if NFT == "none": return True
    if fw(["list", "table", "inet", "raazdar_sentry"]): return True
    ok = subprocess.run([NFT, "-f", "-"], input="""table inet raazdar_sentry {
  set ban4 { type ipv4_addr; flags timeout; }
  set ban6 { type ipv6_addr; flags timeout; }
  chain input { type filter hook input priority -5; policy accept;
    ip saddr @ban4 counter drop
    ip6 saddr @ban6 counter drop
  }
}
""", capture_output=True, text=True).returncode == 0
    if ok:   # after a reboot the firewall table is empty: put the still-running blocks back
        for ip, b in S["bans"].items():
            if b["until"] > NOW: fw_add(ip, int(b["until"] - NOW))
    return ok


def fw_add(ip, secs):
    s = "ban6" if ":" in ip else "ban4"
    fw(["delete", "element", "inet", "raazdar_sentry", s, "{", ip, "}"])
    ok = fw(["add", "element", "inet", "raazdar_sentry", s, "{", ip, "timeout", f"{max(60, secs)}s", "}"])
    if NFT != "none" and shutil.which("conntrack"): sh(["conntrack", "-D", "-s", ip])   # cut its open connections too
    return ok


def fw_del(ip):
    fw(["delete", "element", "inet", "raazdar_sentry", "ban6" if ":" in ip else "ban4", "{", ip, "}"])


def ssh_passwords_on():
    cfg = rdx(E("RZ_SSHT")) if E("RZ_SSHT") else sh("sshd -T 2>/dev/null")
    return not cfg or bool(re.search(r"^passwordauthentication yes", cfg, re.M))   # unknown counts as on (be careful)


HANDLED = ("Blocked an attacker", "Expired web-console key removed", "Web-console key did not expire", "Web console opened")


def ban(ip, reason, hours=None):
    if protected(ip): return False
    b = S["bans"].get(ip, {"level": -1, "count": 0, "first": NOW})
    if b.get("until", 0) > NOW: return False     # already blocked
    lvl = min(b["level"] + 1, len(LEVELS) - 1)
    secs = int(hours * 3600) if hours else LEVELS[lvl]
    b.update(level=lvl, until=NOW + secs, reason=reason, last=NOW, count=b["count"] + 1)
    S["bans"][ip] = b
    fw_add(ip, secs)
    human = f"{secs // 86400} days" if secs >= 86400 else f"{secs // 3600} hour" + ("s" if secs >= 7200 else "")
    ssh_bot = reason.startswith("trying to break into the server (SSH)") and not ssh_passwords_on()
    sev = "medium" if lvl == 0 or ssh_bot else "high"
    # SSH password-guessing bots can't get in (password login is off): block them quietly, at most one phone note every 6 hours
    event(sev, "Blocked an attacker", f"{ip} blocked for {human}: {reason}. Repeat offence #{b['count']}." +
          ("" if lvl else " If this was you: raazdar-sentry unban " + ip), key="banssh" if ssh_bot else "ban",
          every=6 * 3600 if ssh_bot else 1800 if lvl == 0 else 0)
    return True


# ---------------------------------------------------------------- signals
def read_new(name):
    """New lines of a security log since the last run (follows the file across rotation)."""
    p = os.path.join(SEC, name)
    try: st = os.stat(p)
    except OSError: return []
    o = S["offsets"].get(name, {"ino": 0, "pos": 0})
    pos = o["pos"] if o["ino"] == st.st_ino and o["pos"] <= st.st_size else 0
    with open(p, "rb") as f:
        f.seek(pos); data = f.read(4 << 20); pos = f.tell()
    S["offsets"][name] = {"ino": st.st_ino, "pos": pos}
    return data.decode("utf8", "replace").splitlines()


def hit(ip, kind, what):
    h = S["hits"].setdefault(ip, [])
    h.append([NOW, kind, what[:60]])
    S["hits"][ip] = [x for x in h if NOW - x[0] < 3600][-60:]
    n, win = RULES[kind]
    recent = [x for x in S["hits"][ip] if x[1] == kind and NOW - x[0] < win]
    if len(recent) >= n:
        label = {"probe": "scanning for weak spots", "severe": "attack attempt", "admin": "guessing the owner-panel key",
                 "ssh": "trying to break into the server (SSH)", "method": "sending unusual requests"}[kind]
        ban(ip, f"{label} ({len(recent)}× in {win // 60} min, e.g. {what[:50]})")


def raazdar_signals():
    for line in read_new("trusted.log"):
        p = line.split(" ", 2)
        if len(p) >= 2: S["trusted"][p[1]] = {"until": NOW + 7 * 86400, "why": "signed in to the owner panel"}
    for line in read_new("threats.log"):
        p = line.split(" ", 2)
        if len(p) < 3: continue
        ip, what = p[1], p[2]
        kind = "admin" if "owner panel" in what else "method" if "method" in what else \
            "severe" if re.search(r"injection|traversal|passwd|jndi", what) else "probe"
        stats("threat:" + {"admin": "owner panel", "method": "unusual requests", "severe": "injection/traversal", "probe": "scanner"}[kind])
        hit(ip, kind, what)


def ssh_signals():
    since = S.get("ssh_since", NOW - 120)
    cmd = E("RZ_JOURNAL") or f"journalctl -u ssh -u sshd --since @{int(since)} --no-pager -o short-unix -q"
    out = sh(cmd); S["ssh_since"] = NOW
    for line in out.splitlines():
        m = re.search(r"(Failed password|Failed publickey|Invalid user|authentication failure|Connection closed by authenticating user|Connection closed by invalid user|Disconnected from invalid user|Disconnected from authenticating user|maximum authentication attempts|banner exchange: Connection from|kex_exchange_identification|Unable to negotiate with|Received disconnect from)\D*?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7})", line)
        if m and (m.group(1) != "Received disconnect from" or "[preauth]" in line):   # a normal logout also says "Received disconnect"
            # the address is the one just before "port N" (the LAST one): a bot can choose a username that looks like
            # someone else's IP ("Invalid user 45.155.205.10 from <real IP> port ..."), and must not get that address blocked
            src = re.findall(r"((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}) port \d+", line)
            ip = src[-1] if src else (m.group(2) if not re.search(r"(user|for) \S*\d+\.\d+", line) else None)
            if ip: stats("threat:ssh"); hit(ip, "ssh", "SSH: " + m.group(1))
            continue
        m = re.search(r"Accepted (\w+) for (\S+) from (\S+)", line)
        if m:
            stats("login"); S["trusted"][m.group(3)] = {"until": NOW + 7 * 86400, "why": "logged in to the server"}   # never block whoever can log in
            via = " via the DigitalOcean web console (probably you)" if re.match(r"(162\.243\.|198\.211\.(9[6-9]|1[01]\d|12[0-7])\.)", m.group(3)) else ""
            event("high" if m.group(1) == "password" else "medium", "Server login",
                  f"{m.group(2)} logged in to the server from {m.group(3)}{via} ({m.group(1)}). If this wasn't you: change the root password and check ~/.ssh/authorized_keys now.",
                  key="login" + m.group(3), every=3600)


def stats(k, n=1):
    d = S["day"].setdefault(time.strftime("%Y-%m-%d", time.gmtime(NOW)), {})
    d[k] = d.get(k, 0) + n


def flood_signals():
    m = jload(os.path.join(SEC, "metrics.json"), None)
    if not m or NOW - m.get("t", 0) / 1000 > 180: return
    if m.get("t") == S.get("metrics_t"): return
    S["metrics_t"] = m["t"]
    for k in ("req", "e5", "r429", "reg"): stats("m:" + k, m.get(k, 0))
    if m.get("e5", 0) >= 30: event("high", "Raazdar is returning errors", f"{m['e5']} server errors in the last minute. Guardian will restart it if it stops answering; check: journalctl -u ghostchat -n 50", key="e5")
    if m.get("r429", 0) >= 600: event("medium", "Flood being held back", f"{m['r429']} requests were refused by rate limits in one minute: someone is flooding the server. The limits are holding.", key="flood")
    if m.get("reg", 0) >= 300: event("medium", "Unusual sign-up wave", f"{m['reg']} new IDs in one minute. Could be a bot. Proof-of-work is slowing it down.", key="reg")
    if m.get("threats", 0) >= 150: event("medium", "Scan wave", f"{m['threats']} attack probes in one minute. Sentry is blocking the senders.", key="scanwave")
    if m.get("rss", 0) >= 700: event("medium", "Raazdar using a lot of memory", f"{m['rss']} MB. If it keeps growing, restart at a quiet time: systemctl restart ghostchat", key="rss")


# ---------------------------------------------------------------- the server itself
def rd(p):
    try:
        with open(ROOT + p, errors="replace") as f: return f.read()
    except Exception: return ""


def rdx(p): # a test file given by full path (RZ_UFW, RZ_SSHT, RZ_SS, RZ_CONNS)
    try:
        with open(p, errors="replace") as f: return f.read()
    except Exception: return ""


CONSOLE = []   # DigitalOcean web-console keys seen in this run


def console_key(line):
    """A temporary key that DigitalOcean's web console (droplet-agent, "DOTTY") adds while you use the console:
    '<type> <key> {"os_user":..,"actor_email":..,"expire_at":"RFC3339"}-dotty_ssh'. Only accepted when its expiry is
    within 2 days (console keys live minutes); anything else counts as a normal key, so a fake label buys nothing."""
    m = re.match(r'^\s*\S+\s+(\S+)\s+(\{.*\})-dotty_ssh\s*$', line)
    if not m: return None
    try:
        info = json.loads(m.group(2)); exp = info["expire_at"]
        t = calendar.timegm(time.strptime(exp[:19], "%Y-%m-%dT%H:%M:%S"))
        tz = re.search(r"([+-])(\d\d):(\d\d)$", exp)
        if tz: t -= (1 if tz.group(1) == "+" else -1) * (int(tz.group(2)) * 3600 + int(tz.group(3)) * 60)
    except Exception: return None
    if t - NOW > 2 * 86400: return None
    return {"fp": m.group(1)[-16:], "who": str(info.get("actor_email") or "?")[:80], "exp": t}


def drop_key_line(home, line):
    """Remove one exact line (and the DigitalOcean comment right above it) from an authorized_keys file, keeping owner and mode."""
    p = ROOT + home + "/.ssh/authorized_keys"
    try:
        st = os.stat(p); lines = open(p).read().split("\n"); out = []
        for l in lines:
            if l == line:
                if out and out[-1].startswith("# Added and Managed by DigitalOcean"): out.pop()
                continue
            out.append(l)
        if len(out) == len(lines): return False
        tmp = p + ".sentry"
        with open(tmp, "w") as f: f.write("\n".join(out))
        os.chmod(tmp, st.st_mode & 0o777)
        try: os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError: pass
        os.replace(tmp, p); return True
    except Exception: return False


def snapshot():
    keys = {}
    for line in rd("/etc/passwd").splitlines():
        f = line.split(":")
        if len(f) < 7: continue
        ak = rd(f[5] + "/.ssh/authorized_keys")
        mine = []
        for l in ak.splitlines():
            if not l.strip() or l.lstrip().startswith("#"): continue
            c = console_key(l)
            if c: CONSOLE.append(dict(c, user=f[0], home=f[5], line=l)); continue
            mine.append(" ".join(l.split()[:2])[-40:])
        if mine: keys[f[0]] = sorted(mine)
    users = sorted(l.split(":")[0] for l in rd("/etc/passwd").splitlines() if l.count(":") >= 6 and not re.search(r"(nologin|false|sync|halt|shutdown)$", l))
    uid0 = sorted(l.split(":")[0] for l in rd("/etc/passwd").splitlines() if l.count(":") >= 6 and l.split(":")[2] == "0")
    sudo = sorted(rd("/etc/group").split("\nsudo:")[-1].split("\n")[0].split(":")[-1].split(",")) if "\nsudo:" in rd("/etc/group") else []
    ports = set()
    for line in (E("RZ_SS") and rdx(E("RZ_SS")) or sh("ss -H -tulpn 2>/dev/null")).splitlines():
        f = line.split()
        if len(f) < 5: continue
        proto, local = f[0], f[4]; prog = (re.search(r'"([^"]+)"', line) or [None, "?"])[1]
        port = local.rsplit(":", 1)[-1]
        if prog in ("turnserver",) and port.isdigit() and int(port) >= 49152: continue   # call relays open these on demand
        if proto == "udp" and prog in ("tor", "chronyd", "systemd-resolve"): continue
        ports.add(f"{proto}/{port}/{prog}")
    cron = sorted(os.listdir(ROOT + "/etc/cron.d")) if os.path.isdir(ROOT + "/etc/cron.d") else []
    units = sorted(x for x in (os.listdir(ROOT + "/etc/systemd/system") if os.path.isdir(ROOT + "/etc/systemd/system") else []) if x.endswith((".service", ".timer")))
    return {"keys": keys, "users": users, "uid0": uid0, "sudo": sudo, "ports": sorted(ports), "cron": cron,
            "units": units, "rootcron": hashlib.sha256(rd("/var/spool/cron/crontabs/root").encode()).hexdigest()[:16],
            "preload": rd("/etc/ld.so.preload").strip()}


def system_checks():
    CONSOLE.clear(); snap = snapshot(); base = S.get("baseline")
    seen = S.setdefault("console", {})
    for c in CONSOLE:   # DigitalOcean web console: note who opened it, once per key; warn if a key outlives its expiry
        if c["fp"] not in seen:
            seen[c["fp"]] = NOW
            event("info", "Web console opened", f"DigitalOcean web console login as {c['user']} by {c['who']} (temporary key, expires by itself).", key="console" + c["fp"])
        if NOW > c["exp"] + 600:   # DigitalOcean's agent forgets keys it added before it restarted: remove the leftover ourselves
            ok = drop_key_line(c["home"], c["line"])
            if c["fp"] not in S.setdefault("consolegone", {}):
                S["consolegone"][c["fp"]] = NOW
                event("medium", "Expired web-console key removed" if ok else "Expired web-console key: please remove",
                      f"A DigitalOcean web-console key for {c['user']} ({c['who']}) was left behind after it expired. "
                      + ("Sentry removed it; the console still works (it adds a fresh key each time)." if ok else f"Sentry couldn't remove it: delete the line ending in dotty_ssh from {c['home']}/.ssh/authorized_keys."),
                      key="consolex" + c["fp"], every=86400)
    S["consolegone"] = {k: v for k, v in S.get("consolegone", {}).items() if NOW - v < 7 * 86400}
    S["console"] = {k: v for k, v in seen.items() if NOW - v < 7 * 86400}
    if not base: S["baseline"] = snap; return
    labels = {"keys": "SSH keys that can log in", "users": "accounts that can log in", "uid0": "accounts with full (root) power",
              "sudo": "admin (sudo) accounts", "ports": "services listening on the network", "cron": "scheduled jobs (cron.d)",
              "units": "system services", "rootcron": "root's scheduled jobs", "preload": "/etc/ld.so.preload (a rootkit trick)"}
    sev = {"keys": "critical", "uid0": "critical", "preload": "critical", "sudo": "high", "users": "high", "rootcron": "high", "cron": "medium", "units": "medium", "ports": "high"}
    for k, label in labels.items():
        a, b = base.get(k), snap.get(k)
        if a == b: continue
        if isinstance(a, list) and isinstance(b, list):
            new, gone = [x for x in b if x not in a], [x for x in a if x not in b]
            if k == "ports": gone = []   # a service stopping (e.g. Raazdar restarting for an update) isn't an attack
            if not new and not gone: S.setdefault("chgsig", {}).pop(k, None); continue
            d = ("New: " + ", ".join(map(str, new))[:200] if new else "") + (" Removed: " + ", ".join(map(str, gone))[:120] if gone else "")
        elif isinstance(a, dict):
            d = "Changed for: " + ", ".join(sorted(u for u in set(a) | set(b) if a.get(u) != b.get(u)))
        else: d = "Changed."
        sig = S.setdefault("chgsig", {}); last = sig.get(k)
        if last and last[0] == d and NOW - last[1] < 6 * 3600: continue   # same change already reported: no alert every minute
        sig[k] = [d, NOW]
        event(sev[k], f"Server change: {label}", d + " If you did this, run: raazdar-sentry accept", key="chg" + k + hashlib.sha256(d.encode()).hexdigest()[:8], every=6 * 3600)
    # firewall must be on
    if E("RZ_UFW") or shutil.which("ufw"):
        st = rdx(E("RZ_UFW")) if E("RZ_UFW") else sh("ufw status")
        if "inactive" in st:
            ok = E("RZ_UFW") or sh("ufw --force enable")
            event("high", "Firewall was off: switched back on", "The server firewall (ufw) had been turned off. Sentry turned it back on.", key="ufw")
    # SSH must stay key-only
    cfg = rdx(E("RZ_SSHT")) if E("RZ_SSHT") else sh("sshd -T 2>/dev/null")
    if cfg:
        if re.search(r"^passwordauthentication yes", cfg, re.M): event("high", "SSH accepts passwords again", "Password logins to the server are switched on, so bots can guess. Fix: set PasswordAuthentication no in /etc/ssh/sshd_config.d/ and run systemctl reload ssh", key="sshpw", every=86400)
        if re.search(r"^permitemptypasswords yes", cfg, re.M): event("critical", "SSH allows empty passwords", "Fix /etc/ssh/sshd_config now.", key="sshempty", every=86400)


def malware_checks():
    q = os.path.join(HOME, "quarantine")
    proc = E("RZ_PROC", "/proc")
    for pid in [p for p in os.listdir(proc) if p.isdigit()] if os.path.isdir(proc) else []:
        try:
            exe = os.readlink(f"{proc}/{pid}/exe")
            cmd = open(f"{proc}/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace")[:200]
        except Exception: continue
        bad = None
        if any(exe.startswith(d.rstrip("/") + "/") for d in TMP_DIRS): bad = "running from a temporary folder"
        elif exe.endswith(" (deleted)") and not re.search(r"/(usr|lib|opt|snap)/", exe): bad = "its program file was deleted after starting"
        elif MINER.search(exe.rsplit("/", 1)[-1]) or MINER.search(cmd.split(" ")[0]): bad = "looks like a crypto-miner"
        if not bad: continue
        try: os.kill(int(pid), 9)
        except Exception: pass
        src = exe.replace(" (deleted)", "")
        if os.path.isfile(src): quarantine(src, q)
        event("critical", "Malware stopped", f"Killed process {pid} ({src}): {bad}. Its file was moved to {q}. Someone may have got in: check 'raazdar-sentry investigate' and change passwords.", key="mal" + src)
    for d in TMP_DIRS:
        for root, _, files in os.walk(d):
            if root.count("/") - d.count("/") > 2: continue
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    st = os.lstat(p)
                    if not os.path.isfile(p) or os.path.islink(p) or st.st_size < 1024 or NOW - st.st_mtime > 3 * 86400: continue
                    with open(p, "rb") as f: head = f.read(4)
                except Exception: continue
                if head == b"\x7fELF" or (st.st_mode & 0o4000):
                    quarantine(p, q)
                    event("high", "Suspicious program removed", f"A program file appeared in {d} ({p}); attackers drop tools there. Moved to {q}.", key="drop" + p)
    for line in (E("RZ_CONNS") and rdx(E("RZ_CONNS")) or sh("ss -H -tnp state established 2>/dev/null")).splitlines():
        f = line.split()
        if len(f) < 4: continue
        port = f[3].rsplit(":", 1)[-1] if len(f) > 3 else ""
        if port.isdigit() and int(port) in POOL_PORTS:
            m = re.search(r"pid=(\d+)", line); prog = (re.search(r'"([^"]+)"', line) or [None, "?"])[1]
            if prog in ("node", "caddy", "turnserver", "tor", "sshd"): continue
            if m:
                try: os.kill(int(m.group(1)), 9)
                except Exception: pass
            event("critical", "Mining connection stopped", f"{prog} was connected to {f[3]} (a crypto-mining port) and was stopped.", key="pool" + prog)


def quarantine(p, q):
    try:
        dst = os.path.join(q, f"{int(NOW)}-{os.path.basename(p)}")
        shutil.move(p, dst); os.chmod(dst, 0)
    except Exception:
        try: os.chmod(p, 0)
        except Exception: pass


# ---------------------------------------------------------------- Raazdar's own files
APP_PARTS = ("server.js", "package.json", "lib", "public", "admin")


def app_files(base):
    for part in APP_PARTS:
        p = os.path.join(base, part)
        if os.path.isfile(p): yield part
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d != "ota"]   # signed app updates are replaced on their own
                for fn in files: yield os.path.relpath(os.path.join(root, fn), base)


def digest(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""): h.update(b)
    return h.hexdigest()


def baseline_app():
    rel = os.path.join(HOME, "release")
    shutil.rmtree(rel, ignore_errors=True); os.makedirs(rel, mode=0o700)
    man = {}
    for f in app_files(APP):
        man[f] = digest(os.path.join(APP, f))
        dst = os.path.join(rel, f); os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.copy2(os.path.join(APP, f), dst)
    jsave(os.path.join(HOME, "release.json"), {"t": NOW, "files": man})
    print(f"✅ Sentry recorded the verified release ({len(man)} files)")


def app_integrity():
    man = jload(os.path.join(HOME, "release.json"), None)
    if not man: return
    if NOW - S.get("app_checked", 0) < int(E("RZ_APP_EVERY", "600")): return
    S["app_checked"] = NOW
    files = man["files"]; changed, extra = [], []
    for f, h in files.items():
        p = os.path.join(APP, f)
        try:
            if digest(p) != h: changed.append(f)
        except OSError: changed.append(f)
    for f in app_files(APP):
        if f not in files and not f.startswith("public/ota"): extra.append(f)
    if not changed and not extra: return
    rel = os.path.join(HOME, "release")
    for f in changed:
        src = os.path.join(rel, f)
        if os.path.isfile(src): os.makedirs(os.path.dirname(os.path.join(APP, f)), exist_ok=True); shutil.copy2(src, os.path.join(APP, f))
    for f in extra:
        quarantine(os.path.join(APP, f), os.path.join(HOME, "quarantine"))
    if not E("RZ_NORESTART") and any(f in ("server.js", "package.json") or f.startswith("lib/") for f in changed + extra): sh("systemctl restart ghostchat")
    event("critical", "Raazdar files were tampered with: restored",
          f"{len(changed)} changed and {len(extra)} unexpected files (e.g. {', '.join((changed + extra)[:4])}). Sentry put back the verified release"
          + (" and restarted Raazdar" if not E("RZ_NORESTART") else "") + ". Someone had write access to the server: run raazdar-sentry investigate, change the root password and check SSH keys.", key="tamper")


# ---------------------------------------------------------------- vulnerability check (daily)
NODE_EOL = {18: "2025-04-30", 20: "2026-04-30", 22: "2027-04-30", 24: "2028-04-30", 26: "2029-04-30"}


def vuln_check():
    f = []   # (severity, finding, how to fix)
    sec = sh("apt-get -s upgrade 2>/dev/null | grep -c '^Inst.*-security'", 60).strip() or "0"
    if sec.isdigit() and int(sec) > 0: f.append(("medium", f"{sec} security updates not yet installed", "They usually install overnight by themselves. Now: apt-get update && apt-get -y upgrade"))
    if os.path.exists(ROOT + "/var/run/reboot-required"): f.append(("medium", "A restart is needed to finish security updates", "Restart at a quiet time: reboot"))
    nv = sh("node -v").strip().lstrip("v").split(".")[0]
    if nv.isdigit() and int(nv) in NODE_EOL:
        left = (time.mktime(time.strptime(NODE_EOL[int(nv)], "%Y-%m-%d")) - NOW) / 86400
        if left < 120: f.append(("high" if left < 0 else "medium", f"Node.js {nv} stops getting security fixes on {NODE_EOL[int(nv)]}", "Move to the next even-numbered Node.js version before then"))
    cv = re.search(r"v?(\d+)\.(\d+)", sh("caddy version"))
    if cv and (int(cv[1]), int(cv[2])) < (2, 10): f.append(("low", f"Caddy {cv[1]}.{cv[2]} is old (no post-quantum HTTPS)", "apt-get update && apt-get install -y caddy && systemctl restart caddy"))
    if os.path.isdir(APP) and shutil.which("npm"):
        a = sh(f"cd {APP} && npm audit --omit=dev --json 2>/dev/null", 90)
        try:
            v = json.loads(a).get("metadata", {}).get("vulnerabilities", {})
            n = v.get("high", 0) + v.get("critical", 0)
            if n: f.append(("high", f"{n} known high/critical issues in Raazdar's packages", "Tell your developer; usually fixed by the next Raazdar update"))
        except Exception: pass
    if not os.path.exists(os.path.join(STATE, "admin.totp")): f.append(("medium", "Two-step sign-in is off for the owner panel", "Owner panel -> Security & server -> Two-step sign-in"))
    if not os.path.exists(os.path.join(STATE, "alerts.json")): f.append(("medium", "Phone alerts are off, so Sentry can't reach you", "Owner panel -> Security & server -> Phone alerts"))
    st = sh("ufw status")
    if st and "active" in st:
        allowed = set(re.findall(r"^(\d+)(?:/\w+)?\s+ALLOW", st, re.M))
        odd = sorted(allowed - {"22", "80", "443", "3478", "5349", "49152:65535"})
        if odd: f.append(("medium", "Firewall allows unexpected ports: " + ", ".join(odd), "If you don't need them: ufw delete allow PORT"))
    if "zip" in sh("tail -c 300 /usr/local/bin/ghostchat-update 2>/dev/null") and "sha256" not in rd("/usr/local/bin/ghostchat-update"):
        f.append(("low", "Updates are downloaded from GitHub without a signature check", "Keep the GitHub account protected with two-factor login; signed server updates are planned"))
    S["vulns"] = {"t": NOW, "findings": f}
    return f


# ---------------------------------------------------------------- reports
def summary(days=1):
    keys = [time.strftime("%Y-%m-%d", time.gmtime(NOW - i * 86400)) for i in range(days)]
    tot = Counter()
    for k in keys: tot.update(S["day"].get(k, {}))
    return tot


def report(weekly=False):
    days = 7 if weekly else 1
    tot = summary(days); since = NOW - days * 86400
    evs = [e for e in S["events"] if e["t"] >= since]
    bans = {ip: b for ip, b in S["bans"].items() if b.get("last", 0) >= since}
    active = sum(1 for b in S["bans"].values() if b["until"] > NOW)
    vulns = vuln_check() if not E("RZ_NOVULN") else S.get("vulns", {}).get("findings", [])
    attacks = sum(v for k, v in tot.items() if k.startswith("threat:"))
    need = [e for e in evs if e["title"] not in HANDLED]   # blocked attackers etc. were handled automatically: they don't raise the risk
    crit = sum(1 for e in need if e["sev"] == "critical"); high = sum(1 for e in need if e["sev"] == "high")
    risk = "RED" if crit else "AMBER" if high or any(v[0] == "high" for v in vulns) else "GREEN"
    L = [f"{'Weekly CISO summary' if weekly else 'Daily SOC report'} · {ts()} · Risk: {risk}", ""]
    L.append(f"Attack attempts: {attacks} · addresses blocked: {len(bans)} (now blocked: {active}) · server logins: {tot.get('login', 0)}")
    L.append(f"Protection: SSH password login {'ON (fix this)' if ssh_passwords_on() else 'off (key-only, so password guessing cannot work)'} · attackers are blocked automatically")
    L.append(f"Traffic: {tot.get('m:req', 0)} requests · {tot.get('m:reg', 0)} new IDs · {tot.get('m:e5', 0)} server errors · {tot.get('m:r429', 0)} rate-limited")
    kinds = Counter({k[7:]: v for k, v in tot.items() if k.startswith("threat:")})
    if kinds: L.append("What attackers tried: " + ", ".join(f"{k} ×{v}" for k, v in kinds.most_common(6)))
    if bans:
        top = sorted(bans.items(), key=lambda x: -x[1]["count"])[:6]
        L.append("Blocked: " + "; ".join(f"{ip} ({b['reason'].split(' (')[0]}, {b['count']}×)" for ip, b in top))
    imp = [e for e in need if e["sev"] in ("critical", "high")][:6]
    L.append(""); L.append("Incidents needing you: " + ("none" if not imp else ""))
    for e in imp: L.append(f"  [{e['sev'].upper()}] {ts(e['t'])} {e['title']}: {e['detail'][:160]}")
    L.append(""); L.append("Vulnerabilities: " + ("none found" if not vulns else ""))
    for sev, what, fix in vulns: L.append(f"  [{sev.upper()}] {what}. Fix: {fix}")
    if weekly:
        L.append(""); L.append("Recommendations:")
        recs = [f"Fix: {w}" for s, w, _ in vulns if s in ("high", "critical")][:2]
        if kinds.get("owner panel", 0): recs.append("Owner panel is being targeted: keep two-step sign-in on and the key secret")
        if tot.get("threat:ssh", 0) > 50: recs.append("Many SSH guesses: they can't work (password login is off), but you could move SSH to a non-standard port")
        recs.append("Book the independent security audit before the Play Store launch")
        for r in recs[:4]: L.append("  - " + r)
    text = "\n".join(L)
    ai = ai_review(text) if not E("RZ_NOAI") else ""
    if ai: text += "\n\nAI analyst:\n" + ai
    try:
        os.makedirs(SEC, exist_ok=True)
        with open(os.path.join(SEC, f"sentry-{'week' if weekly else 'day'}-{time.strftime('%Y-%m-%d', time.gmtime(NOW))}.txt"), "w") as f: f.write(text + "\n")
    except Exception: pass
    S["last_report"] = {"t": NOW, "risk": risk, "text": text, "weekly": weekly}
    notify(("🗓️ Raazdar weekly security" if weekly else "🛡️ Raazdar security today") + f" · {risk}", text, 4 if risk == "RED" else 3 if risk == "AMBER" else 2)
    return text


def ai_review(text):
    key = rd("/etc/raazdar/ai.key").strip()
    if not key.startswith("sk-ant-"): return ""
    body = {"model": E("RZ_AI_MODEL", "claude-sonnet-5-5"), "max_tokens": 600,
            "system": "You are the security operations analyst for Raazdar, an end-to-end encrypted messenger run by a one-person company on one small Ubuntu server. You read the daily security report and write, in plain English for a non-technical owner: 1) what actually matters today (or 'nothing needs you today'), 2) up to 3 concrete actions with exact commands if needed, 3) anything that looks like a targeted attack rather than background internet noise. Be calm and specific. Blocked attackers were already handled automatically; the risk level counts only what needs the owner. Under 150 words. Never invent facts not in the report, and don't ask the owner to check things the report already states.",
            "messages": [{"role": "user", "content": text}]}
    try:
        r = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps(body).encode(), method="POST",
                                   headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
        d = json.loads(urllib.request.urlopen(r, timeout=60).read())
        return "".join(b.get("text", "") for b in d.get("content", []))[:1500]
    except Exception: return ""


def write_status():
    active = {ip: b for ip, b in S["bans"].items() if b["until"] > NOW}
    day = summary(1)
    st = {"t": NOW * 1000, "since": S["since"] * 1000, "ok": not any(e["sev"] in ("critical", "high") and NOW - e["t"] < 86400 for e in S["events"]),
          "blockedNow": len(active), "attacks24h": sum(v for k, v in day.items() if k.startswith("threat:")), "logins24h": day.get("login", 0),
          "bans": sorted(({"ip": ip, "until": b["until"] * 1000, "reason": b["reason"], "count": b["count"]} for ip, b in active.items()), key=lambda x: -x["until"])[:30],
          "events": [{"t": e["t"] * 1000, "sev": e["sev"], "title": e["title"], "detail": e["detail"]} for e in S["events"][:25]],
          "vulns": [{"sev": s, "what": w, "fix": x} for s, w, x in S.get("vulns", {}).get("findings", [])],
          "risk": S.get("last_report", {}).get("risk"), "report": S.get("last_report", {}).get("text", ""),
          "trusted": len([t for t in S["trusted"].values() if t.get("until", 0) == 0 or t["until"] > NOW]), "ai": os.path.exists(ROOT + "/etc/raazdar/ai.key")}
    try:
        p = os.path.join(STATE, "sentry.json"); jsave(p, st)
        try: shutil.chown(p, os.stat(STATE).st_uid, os.stat(STATE).st_gid)
        except Exception: pass
    except Exception: pass


def tidy():
    S["bans"] = {ip: b for ip, b in S["bans"].items() if b["until"] > NOW or NOW - b.get("last", 0) < 90 * 86400}   # offence history: 90 days
    S["hits"] = {ip: h for ip, h in S["hits"].items() if h and NOW - h[-1][0] < 3600}
    S["trusted"] = {ip: t for ip, t in S["trusted"].items() if t.get("until", 0) == 0 or t["until"] > NOW}
    cut = time.strftime("%Y-%m-%d", time.gmtime(NOW - 35 * 86400)); S["day"] = {k: v for k, v in S["day"].items() if k >= cut}
    S["alerted"] = {k: v for k, v in S["alerted"].items() if NOW - v < 7 * 86400}
    p = os.path.join(SEC, "threats.log")   # keep 30 days of attack records
    try:
        if os.path.getsize(p) > 20 << 20 or NOW - S.get("tidied", 0) > 86400:
            keep = [l for l in open(p, errors="replace") if l[:10] >= time.strftime("%Y-%m-%d", time.gmtime(NOW - 30 * 86400))][-200000:]
            with open(p + ".tmp", "w") as f: f.writelines(keep)
            os.chmod(p + ".tmp", 0o600); os.replace(p + ".tmp", p); S["offsets"].pop("threats.log", None); S["tidied"] = NOW
            S["offsets"]["threats.log"] = {"ino": os.stat(p).st_ino, "pos": os.path.getsize(p)}
    except Exception: pass


def save(): jsave(os.path.join(HOME, "state.json"), S)


def investigate():
    print("Raazdar Sentry: the last 7 days\n")
    since = time.strftime("%Y-%m-%d", time.gmtime(NOW - 7 * 86400))
    adm = [l.strip() for l in rd(os.path.join(SEC, "admin.log")).splitlines() if l[:10] >= since and re.search(r"wrong|signed in|locked", l)]
    print("Owner panel sign-ins and wrong keys (newest last):")
    for l in adm[-25:]: print("  " + l[:150])
    if not adm: print("  none")
    ips = Counter(re.findall(r"from ([0-9a-f.:]+)", "\n".join(l for l in adm if "wrong" in l)))
    if ips: print("  wrong keys by address: " + ", ".join(f"{ip} ×{n}" for ip, n in ips.most_common(8)))
    print("\nAttack probes recorded by Raazdar:")
    th = [l for l in rd(os.path.join(SEC, "threats.log")).splitlines() if l[:10] >= since]
    c = Counter(l.split(" ")[1] for l in th if l.count(" ") >= 2); k = Counter(" ".join(l.split(" ")[2:4]) for l in th if l.count(" ") >= 2)
    print(f"  {len(th)} probes from {len(c)} addresses" + ("; top: " + ", ".join(f"{ip} ×{n}" for ip, n in c.most_common(6)) if c else ""))
    if k: print("  kinds: " + ", ".join(f"{x} ×{n}" for x, n in k.most_common(6)))
    print("\nServer logins (SSH):")
    out = sh(f"journalctl -u ssh -u sshd --since '{since}' --no-pager -q -o short-iso 2>/dev/null | grep -E 'Accepted' | tail -15")
    print("  " + (out.strip().replace("\n", "\n  ") or "none recorded"))
    bad = sh(f"journalctl -u ssh -u sshd --since '{since}' --no-pager -q 2>/dev/null | grep -cE 'Failed|Invalid user'").strip()
    print(f"  failed SSH tries: {bad or 0} (password login is off, so these can't succeed)")
    print("\nBlocked now:")
    act = [(ip, b) for ip, b in S["bans"].items() if b["until"] > NOW]
    for ip, b in act[:20]: print(f"  {ip} until {ts(b['until'])}: {b['reason']}")
    if not act: print("  none")
    print("\nRecent incidents:")
    for e in S["events"][:15]: print(f"  [{e['sev']}] {ts(e['t'])} {e['title']}: {e['detail'][:120]}")
    if not S["events"]: print("  none")


def main():
    global OWN
    a = sys.argv[1:]; OWN = own_ips()
    cmd = a[0] if a else "run"
    if cmd == "baseline-app": baseline_app(); return
    if cmd in ("unban", "ban", "trust", "untrust") and len(a) < 2: print("Give an address, e.g. raazdar-sentry " + cmd + " 203.0.113.7"); return
    if cmd == "unban":
        S["bans"].pop(a[1], None); fw_ready(); fw_del(a[1]); save(); write_status(); print(f"✅ {a[1]} unblocked"); return
    if cmd == "ban":
        fw_ready(); ok = ban(a[1], "blocked by hand", float(a[2]) if len(a) > 2 else 24); save(); write_status()
        print(f"✅ {a[1]} blocked" if ok else "Not blocked (already blocked, trusted, private or this server's own address)"); return
    if cmd == "trust":
        S["trusted"][a[1]] = {"until": 0, "why": "trusted by hand"}; S["bans"].pop(a[1], None); fw_ready(); fw_del(a[1]); save(); write_status(); print(f"✅ {a[1]} will never be blocked"); return
    if cmd == "untrust": S["trusted"].pop(a[1], None); save(); print(f"✅ {a[1]} no longer trusted"); return
    if cmd == "accept": CONSOLE.clear(); S["baseline"] = snapshot(); S["chgsig"] = {}; save(); print("✅ Current SSH keys, accounts, services and scheduled jobs accepted as normal"); return
    if cmd == "investigate": investigate(); return
    if cmd == "status":
        write_status(); st = jload(os.path.join(STATE, "sentry.json"), {}); print(json.dumps({k: st.get(k) for k in ("ok", "blockedNow", "attacks24h", "logins24h", "risk")}, indent=1))
        for e in st.get("events", [])[:8]: print(f"[{e['sev']}] {ts(e['t'] / 1000)} {e['title']}")
        return
    if cmd == "report": fw_ready(); print(report(weekly="--weekly" in a)); save(); write_status(); return
    # the every-minute run
    fw_ready()
    for name, fn in (("signals", raazdar_signals), ("ssh", ssh_signals), ("floods", flood_signals), ("system", system_checks), ("malware", malware_checks), ("files", app_integrity)):
        try: fn()
        except Exception as e: S.setdefault("errors", {})[name] = f"{ts()} {type(e).__name__}: {e}"[:200]
    tidy(); save(); write_status()


if __name__ == "__main__":
    main()
