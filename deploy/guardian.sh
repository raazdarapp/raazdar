#!/usr/bin/env bash
# Raazdar Guardian: the server's self-repair agent. Runs every 5 minutes (systemd timer), with nobody logged in.
# It keeps a Raazdar server healthy even when the person who set it up is unavailable:
#   - Raazdar not answering        -> restarts it (and tells you if that didn't help)
#   - web, calls or Tor service down -> restarts it
#   - disk nearly full             -> clears old system logs, package caches and old downloads
#   - HTTPS certificate expiring   -> asks Caddy to renew; warns 7 days before it runs out
#   - automatic security updates   -> makes sure they stay switched on
#   - daily                        -> keeps 14 days of copies of the business file (plans.json; no users, no messages)
# It never reads messages (they are end-to-end encrypted and the server can't read them anyway),
# never sends anything anywhere except alerts to the owner's private ntfy address, and never
# installs Raazdar updates by itself.
# Status goes to /var/lib/raazdar/guardian.json, shown in the owner panel (Security & server -> Guardian).
set -u
STATE=${RZ_STATE:-/var/lib/raazdar}; OUT="$STATE/guardian.json"; PORT=${PORT:-3000}
# paths can be pointed elsewhere only for testing (security/feature_guardian.sh)
CADDYFILE=${RZ_CADDYFILE:-/etc/caddy/Caddyfile}; MEMINFO=${RZ_MEMINFO:-/proc/meminfo}; REBOOT_FLAG=${RZ_REBOOT_FLAG:-/var/run/reboot-required}; DEMO_PORT=${RZ_DEMO_PORT:-3100}
mkdir -p "$STATE/backups"; chmod 700 "$STATE" "$STATE/backups" 2>/dev/null
NOW=$(date +%s); ACT=(); PROB=(); CHECKS=()

notify() { # title, message, priority (1-5)
  local t; t=$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("topic",""),d.get("backup",""))' "$STATE/alerts.json" 2>/dev/null) || return 0
  for topic in $t; do
    [[ "$topic" =~ ^[A-Za-z0-9_-]{20,64}$ ]] || continue
    curl -s -m 10 -H "Title: $1" -H "Priority: ${3:-3}" -H "Tags: shield" -d "$2" "https://ntfy.sh/$topic" >/dev/null 2>&1 || true
  done
}
once_a_day() { # only alert about the same thing once a day
  local f="$STATE/.guardian-$1"; [ -f "$f" ] && [ $((NOW - $(stat -c %Y "$f"))) -lt 86400 ] && return 1; touch "$f"; return 0
}
healthy() { curl -fsS -m 5 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; }

# 1. Raazdar itself
if healthy; then CHECKS+=("app:ok")
else
  sleep ${RZ_SLEEP:-15}
  if healthy; then CHECKS+=("app:ok")
  else
    systemctl restart ghostchat; sleep ${RZ_SLEEP:-8}
    if healthy; then ACT+=("Raazdar wasn't answering, so it was restarted"); CHECKS+=("app:restarted"); notify "Raazdar restarted" "Raazdar stopped answering and the Guardian restarted it. It's working again." 3
    else PROB+=("Raazdar won't start"); CHECKS+=("app:down"); once_a_day app && notify "Raazdar is down" "Raazdar stopped and won't restart. Run: journalctl -u ghostchat -n 30" 5; fi
  fi
fi

# 1b. A private demo / family server on the same machine (deploy/add-private-demo.sh), if there is one
if systemctl is-enabled --quiet raazdar-demo 2>/dev/null; then
  if curl -fsS -m 5 "http://127.0.0.1:$DEMO_PORT/healthz" >/dev/null 2>&1; then CHECKS+=("private-server:ok")
  else systemctl restart raazdar-demo; sleep ${RZ_SLEEP:-6}
    if curl -fsS -m 5 "http://127.0.0.1:$DEMO_PORT/healthz" >/dev/null 2>&1; then ACT+=("The private server wasn't answering, so it was restarted"); CHECKS+=("private-server:restarted")
    else PROB+=("Private server won't start"); CHECKS+=("private-server:down"); once_a_day demo && notify "Private server is down" "The private Raazdar server won't restart. Run: journalctl -u raazdar-demo -n 30" 4; fi
  fi
fi

# 2. The other services, if this server uses them
for svc in caddy coturn tor; do
  systemctl is-enabled --quiet "$svc" 2>/dev/null || continue
  if systemctl is-active --quiet "$svc"; then CHECKS+=("$svc:ok")
  else
    systemctl restart "$svc"; sleep ${RZ_SLEEP:-3}
    if systemctl is-active --quiet "$svc"; then ACT+=("$svc was stopped and has been restarted"); CHECKS+=("$svc:restarted"); notify "Guardian restarted $svc" "$svc had stopped. The Guardian restarted it." 3
    else PROB+=("$svc won't start"); CHECKS+=("$svc:down"); once_a_day "$svc" && notify "$svc is down" "$svc stopped and won't restart. Calls or the website may not work." 4; fi
  fi
done

# 3. Disk space
USE=$(df --output=pcent / | tail -1 | tr -dc 0-9)
if [ "${USE:-0}" -ge 88 ]; then
  journalctl --vacuum-size=150M >/dev/null 2>&1; apt-get clean >/dev/null 2>&1
  rm -f /root/ghostchat.zip; find /tmp -maxdepth 1 -type f -mtime +2 -delete 2>/dev/null
  USE2=$(df --output=pcent / | tail -1 | tr -dc 0-9)
  ACT+=("Disk was ${USE}% full; cleared old logs and caches (now ${USE2}%)")
  if [ "$USE2" -ge 92 ]; then PROB+=("Disk ${USE2}% full"); once_a_day disk && notify "Server disk almost full" "Disk is ${USE2}% full even after cleaning. The server needs a bigger disk soon." 4; fi
  USE=$USE2
fi
CHECKS+=("disk:${USE}%")

# 4. Memory (report only)
MEM=$(awk '/MemAvailable/ {print int($2/1024)}' "$MEMINFO")
CHECKS+=("memory:${MEM}MB free")
[ "${MEM:-999}" -lt 60 ] && { PROB+=("Only ${MEM} MB memory free"); once_a_day mem && notify "Server memory low" "Only ${MEM} MB of memory is free. Restart the server at a quiet time, or move to a bigger one." 4; }

# 5. HTTPS certificate
if [ -f "$CADDYFILE" ]; then
  DOM=$(grep -oE '^[a-z0-9.-]+\.[a-z]{2,}' "$CADDYFILE" | head -1)
  if [ -n "$DOM" ]; then
    END=$(echo | timeout 10 openssl s_client -servername "$DOM" -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
    if [ -n "$END" ]; then
      DAYS=$(( ($(date -d "$END" +%s) - NOW) / 86400 )); CHECKS+=("certificate:${DAYS} days")
      if [ "$DAYS" -lt 20 ]; then systemctl restart caddy >/dev/null 2>&1; ACT+=("HTTPS certificate had $DAYS days left; asked Caddy to renew it"); fi
      [ "$DAYS" -lt 7 ] && { PROB+=("HTTPS certificate ends in $DAYS days"); once_a_day cert && notify "HTTPS certificate ending" "The certificate for $DOM ends in $DAYS days and hasn't renewed. Check: journalctl -u caddy -n 30" 4; }
    fi
  fi
fi

# 6. Automatic security updates must stay on
if dpkg -s unattended-upgrades >/dev/null 2>&1; then CHECKS+=("security-updates:on")
elif once_a_day upgrades; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq unattended-upgrades >/dev/null 2>&1 && dpkg-reconfigure -f noninteractive unattended-upgrades >/dev/null 2>&1 \
    && { ACT+=("Automatic security updates were off; switched them back on"); CHECKS+=("security-updates:fixed"); } || PROB+=("Couldn't switch on automatic security updates")
fi
[ -f "$REBOOT_FLAG" ] && { CHECKS+=("restart-needed:yes"); once_a_day reboot && notify "Server restart recommended" "Security updates were installed that need a restart. Restart at a quiet time (it takes about a minute): reboot" 2; }

# 6b. Standby server copies (deploy/standby.sh), if set up
if [ -f "$STATE/standby.json" ]; then
  SB=$(python3 -c 'import json,sys,time;d=json.load(open(sys.argv[1]));print(int((time.time()*1000-d.get("t",0))/3600000))' "$STATE/standby.json" 2>/dev/null || echo 999)
  if [ "$SB" -le 30 ]; then CHECKS+=("standby:copied ${SB}h ago")
  else CHECKS+=("standby:last copy ${SB}h ago"); PROB+=("Standby server hasn't received a copy for ${SB} hours"); once_a_day standby && notify "Standby copy failing" "The standby server hasn't received a copy for ${SB} hours. Run: bash /root/ghostchat/deploy/standby.sh status" 3; fi
fi

# 7. Daily copy of the business file (used codes, removed IDs, invoices, invites; no users, no messages)
if [ -f "$STATE/plans.json" ]; then
  DAYF="$STATE/backups/plans-$(date +%Y%m%d).json"
  [ -f "$DAYF" ] || { cp "$STATE/plans.json" "$DAYF" && chmod 600 "$DAYF"; }
  ls -1t "$STATE"/backups/plans-*.json 2>/dev/null | tail -n +15 | xargs -r rm -f
  CHECKS+=("backups:$(ls -1 "$STATE"/backups/plans-*.json 2>/dev/null | wc -l)")
fi

# Status for the owner panel
python3 - "$OUT" "$NOW" <<PY
import json, sys
out, now = sys.argv[1], int(sys.argv[2])
def arr(s): return [x for x in s.split("\n") if x]
try: old = json.load(open(out))
except Exception: old = {}
acts = arr("""$(printf '%s\n' "${ACT[@]+"${ACT[@]}"}")""")
hist = ([{"t": now * 1000, "a": a} for a in acts] + old.get("history", []))[:30]
json.dump({"t": now * 1000, "ok": not arr("""$(printf '%s\n' "${PROB[@]+"${PROB[@]}"}")"""), "problems": arr("""$(printf '%s\n' "${PROB[@]+"${PROB[@]}"}")"""),
           "checks": arr("""$(printf '%s\n' "${CHECKS[@]}")"""), "history": hist, "since": old.get("since", now * 1000)}, open(out + ".tmp", "w"))
import os; os.chmod(out + ".tmp", 0o600); os.replace(out + ".tmp", out)
PY
# Raazdar runs as its own locked-down user: hand the status file to the owner of its data folder so the
# owner panel and the app's "Server health" can read it (it stays unreadable to everyone else).
chown --reference="$STATE" "$OUT" 2>/dev/null || true
# a private demo/family server on the same machine gets the same status for its own panel
DEMO_STATE=${RZ_DEMO_STATE:-/var/lib/raazdar-demo}
if systemctl is-enabled --quiet raazdar-demo 2>/dev/null && [ -d "$DEMO_STATE" ]; then
  cp "$OUT" "$DEMO_STATE/guardian.json" && chmod 600 "$DEMO_STATE/guardian.json" && chown --reference="$DEMO_STATE" "$DEMO_STATE/guardian.json" 2>/dev/null || true
fi
exit 0
