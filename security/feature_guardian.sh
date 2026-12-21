#!/usr/bin/env bash
# Tests deploy/guardian.sh by simulating each failure with stand-in system tools (no real services are touched).
# Run: bash security/feature_guardian.sh
set -u
G="$(cd "$(dirname "$0")/.." && pwd)/deploy/guardian.sh"
T=$(mktemp -d); SH="$T/bin"; ST="$T/state"; mkdir -p "$SH" "$ST"; PASS=0; FAIL=0
ok() { if eval "$2"; then PASS=$((PASS+1)); echo "PASS $1"; else FAIL=$((FAIL+1)); echo "FAIL $1"; fi; }
# --- stand-ins. World state lives in files under $T/w ---
W="$T/w"; mkdir -p "$W"
cat > "$SH/systemctl" <<S
#!/bin/bash
echo "\$*" >> $W/systemctl.log
case "\$1" in
  is-enabled) [ -f $W/enabled-\$3 ] || [ -f $W/enabled-\$2 ];;
  is-active) [ ! -f $W/down-\$3 ] && [ ! -f $W/down-\$2 ];;
  restart|reload) [ -f $W/broken-\$2 ] || rm -f $W/down-\$2; [ "\$2" = ghostchat ] && { [ -f $W/broken-ghostchat ] || rm -f $W/app-down; }; [ "\$2" = raazdar-demo ] && { [ -f $W/broken-raazdar-demo ] || rm -f $W/demo-down; }; true;;
  *) true;;
esac
S
cat > "$SH/curl" <<S
#!/bin/bash
for a in "\$@"; do case "\$a" in
  *:3000/healthz) [ ! -f $W/app-down ]; exit;;
  *:3100/healthz) [ ! -f $W/demo-down ]; exit;;
  https://ntfy.sh/*) echo "\${a#https://ntfy.sh/} | \$(printf '%s ' "\$@" | grep -o 'Title: [^-]*')" >> $W/alerts.log; exit 0;;
esac; done; exit 0
S
cat > "$SH/df" <<S
#!/bin/bash
echo "Use%"; if [ -f $W/disk-full ]; then [ -f $W/cleaned ] && echo " 95%" || { echo " 96%"; }; else echo " 40%"; fi
S
cat > "$SH/journalctl" <<S
#!/bin/bash
touch $W/cleaned; true
S
printf '#!/bin/bash\ntrue\n' > "$SH/apt-get"
cat > "$SH/dpkg" <<S
#!/bin/bash
[ ! -f $W/no-upgrades ]
S
printf '#!/bin/bash\ntouch %s/upgrades-installed; rm -f %s/no-upgrades\n' "$W" "$W" > "$SH/dpkg-reconfigure"
cat > "$SH/openssl" <<S
#!/bin/bash
if [ "\$1" = x509 ]; then echo "notAfter=\$(date -d "+\$(cat $W/cert-days 2>/dev/null || echo 60) days" '+%b %d %H:%M:%S %Y GMT')"; else cat >/dev/null; echo CERT; fi
S
printf '#!/bin/bash\nshift; "$@"\n' > "$SH/timeout"
chmod +x "$SH"/*
printf 'raazdar.app {\n\treverse_proxy 127.0.0.1:3000\n}\n' > "$T/Caddyfile"
printf 'MemTotal: 1000000 kB\nMemAvailable: 400000 kB\n' > "$T/meminfo"
echo '{"topic":"raazdar-ownerphoneaaaaaaaaaaaa","backup":"raazdar-itpersonbbbbbbbbbbbb"}' > "$ST/alerts.json"
echo '{"v":1}' > "$ST/plans.json"
run() { PATH="$SH:$PATH" RZ_DEMO_STATE="${RZ_DEMO_STATE:-$T/nodemo}" RZ_STATE="$ST" RZ_CADDYFILE="$T/Caddyfile" RZ_MEMINFO="$T/meminfo" RZ_REBOOT_FLAG="$W/reboot-required" RZ_SLEEP=0 bash "$G"; }
j() { python3 -c "import json,sys;d=json.load(open('$ST/guardian.json'));print($1)"; }
reset() { rm -f "$W"/*.log "$W"/down-* "$W"/broken-* "$W"/app-down "$W"/demo-down "$W"/disk-full "$W"/cleaned "$W"/no-upgrades "$W"/reboot-required "$W"/cert-days "$ST"/.guardian-*; }

echo "== 1. Everything healthy"
touch "$W/enabled-caddy" "$W/enabled-coturn"; reset; run
ok "Exits cleanly and writes valid status" "j 'd[\"ok\"]' | grep -q True"
ok "Checks the app, website, calls, disk, memory, certificate, updates, backups" "j '\",\".join(c.split(\":\")[0] for c in d[\"checks\"])' | grep -q 'app,caddy,coturn,disk,memory,certificate,security-updates,backups'"
ok "Sends no alerts when all is well" "[ ! -s $W/alerts.log ]"
ok "Status file is private (600)" "[ \$(stat -c %a $ST/guardian.json) = 600 ]"

echo "== 2. Raazdar stops answering, restart fixes it"
reset; touch "$W/app-down"; run
ok "Restarted Raazdar" "grep -q 'restart ghostchat' $W/systemctl.log"
ok "Recorded the repair" "j 'd[\"history\"][0][\"a\"]' | grep -q 'restarted'"
ok "Alert sent to owner AND backup person" "grep -c 'Raazdar restarted' $W/alerts.log | grep -q 2"
ok "Status still all good after the repair" "j 'd[\"ok\"]' | grep -q True"

echo "== 3. Raazdar is down and won't restart"
reset; touch "$W/app-down" "$W/broken-ghostchat"; run
ok "Reports the problem" "j 'd[\"problems\"]' | grep -q \"won't start\""
ok "Urgent alert sent" "grep -q 'Raazdar is down' $W/alerts.log"
: > "$W/alerts.log"; run
ok "Doesn't repeat the same alert every 5 minutes" "! grep -q 'Raazdar is down' $W/alerts.log"

echo "== 4. Website (Caddy) stopped"
reset; touch "$W/down-caddy"; run
ok "Restarted Caddy" "grep -q 'restart caddy' $W/systemctl.log && j 'd[\"checks\"]' | grep -q 'caddy:restarted'"
ok "Calls service (coturn) untouched" "! grep -q 'restart coturn' $W/systemctl.log"
ok "Services not used on this server are skipped (tor)" "! j 'd[\"checks\"]' | grep -q tor"

echo "== 5. Disk 96% full"
reset; touch "$W/disk-full"; run
ok "Cleared old logs" "[ -f $W/cleaned ]"
ok "Still 95% after cleaning, so it alerts" "grep -q 'disk almost full' $W/alerts.log && j 'd[\"problems\"]' | grep -q 'Disk'"

echo "== 6. Low memory"
reset; printf 'MemAvailable: 40000 kB\n' > "$T/meminfo"; run; printf 'MemAvailable: 400000 kB\n' > "$T/meminfo"
ok "Reports low memory and alerts" "j 'd[\"problems\"]' | grep -q 'memory' && grep -q 'memory low' $W/alerts.log"

echo "== 7. HTTPS certificate"
reset; echo 15 > "$W/cert-days"; run
ok "15 days left: asks Caddy to renew, no alarm yet" "grep -q 'restart caddy' $W/systemctl.log && ! grep -q 'certificate ending' $W/alerts.log"
reset; echo 5 > "$W/cert-days"; run
ok "5 days left: alerts" "grep -q 'HTTPS certificate ending' $W/alerts.log"

echo "== 8. Security updates switched off"
reset; touch "$W/no-upgrades"; run
ok "Switched automatic security updates back on" "[ -f $W/upgrades-installed ] && j 'd[\"history\"][0][\"a\"]' | grep -q 'security updates'"

echo "== 9. Restart needed after updates"
reset; touch "$W/reboot-required"; run
ok "Recommends a restart (doesn't reboot by itself)" "grep -q 'restart recommended' $W/alerts.log && ! grep -q '^reboot' $W/systemctl.log"

echo "== 10. Private demo/family server on the same machine"
reset; touch "$W/enabled-raazdar-demo" "$W/demo-down"; run
ok "Restarted the private server" "grep -q 'restart raazdar-demo' $W/systemctl.log && j 'd[\"checks\"]' | grep -q 'private-server:restarted'"
reset; touch "$W/demo-down" "$W/broken-raazdar-demo"; run
ok "Alerts if the private server won't start" "grep -q 'Private server is down' $W/alerts.log"
rm -f "$W/enabled-raazdar-demo"

echo "== 11. Standby copies"
reset; echo "{\"host\":\"1.2.3.4\",\"t\":$(( ($(date +%s) - 3*3600) * 1000 )),\"ok\":true}" > "$ST/standby.json"; run
ok "Recent copy: fine" "j 'd[\"checks\"]' | grep -q 'standby:copied 3h ago'"
reset; echo "{\"host\":\"1.2.3.4\",\"t\":$(( ($(date +%s) - 40*3600) * 1000 )),\"ok\":false}" > "$ST/standby.json"; run
ok "40 hours without a copy: alerts" "grep -q 'Standby copy failing' $W/alerts.log"
rm -f "$ST/standby.json"

echo "== 12. Daily backups"
reset; for i in $(seq 1 20); do d=$(date -d "-$i day" +%Y%m%d); echo '{}' > "$ST/backups/plans-$d.json"; touch -d "-$i day" "$ST/backups/plans-$d.json"; done; run
ok "Keeps 14 copies, deletes older ones" "[ \$(ls $ST/backups | wc -l) = 14 ]"
ok "Today's copy made" "[ -f $ST/backups/plans-\$(date +%Y%m%d).json ]"
ok "Backups are private (600)" "[ \$(stat -c %a $ST/backups/plans-\$(date +%Y%m%d).json) = 600 ]"

echo "== 13. Alerts are never sent to a malformed address"
reset; echo '{"topic":"bad topic; rm -rf /"}' > "$ST/alerts.json"; touch "$W/app-down"; run
ok "Bad alert address ignored, repair still done" "[ ! -s $W/alerts.log ] && grep -q 'restart ghostchat' $W/systemctl.log"

echo "== 14. File ownership (Raazdar runs as its own user and must be able to read the status)"
reset; chown 65534:65534 "$ST" 2>/dev/null && run && ok "Status file handed to the owner of Raazdar's data folder" "[ \$(stat -c %u $ST/guardian.json) = 65534 ] && [ \$(stat -c %a $ST/guardian.json) = 600 ]"; chown 0:0 "$ST" 2>/dev/null
mkdir -p "$T/demo"; chown 65533:65533 "$T/demo" 2>/dev/null; touch "$W/enabled-raazdar-demo"; reset; RZ_DEMO_STATE="$T/demo" run
ok "Demo/family server gets its own readable copy" "[ -f $T/demo/guardian.json ] && [ \$(stat -c %u $T/demo/guardian.json) = 65533 ]"; rm -f "$W/enabled-raazdar-demo"

echo "== 15. History"
ok "Keeps at most 30 repairs in history" "j 'len(d[\"history\"])<=30' | grep -q True"
echo; echo "$PASS / $((PASS+FAIL))"; rm -rf "$T"; [ "$FAIL" = 0 ]
