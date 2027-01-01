#!/usr/bin/env bash
# Raazdar standby server: a second server (ideally in another country) that receives a copy of the main
# server's business file every 6 hours, ready to take over if the main server is lost.
#
# What is copied: plans.json (invites, member fingerprints, staff list, family directory and rules, legacy
# letters, invoices, removed IDs), the owner-panel key and two-step setting, and the phone-alert addresses.
# Never messages: they live only on people's phones. People's apps register again by themselves after a switch.
#
# Setup (about 10 minutes):
#   1. Install Raazdar on the standby server exactly like the main one (same domain in setup-domain.sh;
#      the HTTPS certificate is fetched when the domain is switched to it).
#   2. On the STANDBY:  bash standby.sh receive            -> prints a line to paste into the main server
#   3. On the MAIN:     bash standby.sh send <standby-ip> "<line printed by step 2>"
#                       -> sends a first copy now and then every 6 hours; the owner panel shows when
# If the main server is lost:
#   4. On the STANDBY:  bash standby.sh takeover           -> loads the latest copy and starts Raazdar
#   5. In your domain's DNS, point the A record to the standby's IP. Apps reconnect within minutes.
# Check:   bash standby.sh status   (on either server)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
LIVE=$(readlink -f /var/lib/raazdar 2>/dev/null || echo /var/lib/raazdar)
INBOX=/var/lib/raazdar-standby; KEY=/root/.ssh/raazdar_standby
FILES="plans.json admin.key admin.totp admin.passkeys.json admin.passkeys.json.user alerts.json"

case "${1:-}" in
receive)
  mkdir -p "$INBOX" /root/.ssh; chmod 700 "$INBOX" /root/.ssh
  cat > /usr/local/sbin/raazdar-standby-receive <<'RCV'
#!/usr/bin/env bash
# Only thing the main server's key may run here: unpack one copy into the standby inbox.
set -euo pipefail
D=/var/lib/raazdar-standby; T=$(mktemp -d "$D/.in.XXXX")
head -c 50000000 | tar -xzf - -C "$T" --no-same-owner --no-overwrite-dir plans.json admin.key admin.totp admin.passkeys.json admin.passkeys.json.user alerts.json 2>/dev/null || true
[ -s "$T/plans.json" ] || { rm -rf "$T"; echo "empty copy"; exit 1; }
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$T/plans.json" 2>/dev/null || { rm -rf "$T"; echo "damaged copy"; exit 1; }
chmod 600 "$T"/*; rm -rf "$D/latest"; mv "$T" "$D/latest"; date +%s > "$D/latest/.received"; echo "ok"
RCV
  chmod 700 /usr/local/sbin/raazdar-standby-receive
  echo; echo "✅ Standby is ready to receive. On the MAIN server, run:"
  echo; echo "   bash /root/ghostchat/deploy/standby.sh send $(curl -4 -s https://api.ipify.org || echo THIS-SERVER-IP) \"ACCEPT\""
  echo; echo "   It will print a key. Paste that key back here with:  bash standby.sh trust \"<key>\""
  ;;
trust)
  K="${2:-}"; [[ "$K" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+ ]] || { echo "Paste the whole key line that starts with ssh-ed25519"; exit 1; }
  touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
  grep -qF "$K" /root/.ssh/authorized_keys || echo "restrict,command=\"/usr/local/sbin/raazdar-standby-receive\" $K raazdar-standby" >> /root/.ssh/authorized_keys
  echo "✅ The main server can now send copies here (and can do nothing else)."
  ;;
send)
  IP="${2:-}"; [ -n "$IP" ] || { echo 'Usage: bash standby.sh send <standby-ip> ACCEPT'; exit 1; }
  mkdir -p /root/.ssh; [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -C raazdar-standby -f "$KEY"
  cat > /usr/local/sbin/raazdar-standby-push <<PUSH
#!/usr/bin/env bash
# Sends the business file to the standby server (runs every 6 hours).
S=\$(readlink -f /var/lib/raazdar); OUT=\$S/standby.json; cd "\$S" || exit 1
if tar -czf - \$(for f in $FILES; do [ -f "\$f" ] && echo "\$f"; done) | ssh -i $KEY -o BatchMode=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=accept-new root@$IP 2>/dev/null | grep -q ok; then
  echo "{\"host\":\"$IP\",\"t\":\$(date +%s)000,\"ok\":true}" > "\$OUT"
else
  P=\$(cat "\$OUT" 2>/dev/null | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d.get("t",0))' 2>/dev/null || echo 0)
  echo "{\"host\":\"$IP\",\"t\":\$P,\"ok\":false,\"failed\":\$(date +%s)000}" > "\$OUT"
fi
chmod 600 "\$OUT"
PUSH
  chmod 700 /usr/local/sbin/raazdar-standby-push
  cat > /etc/systemd/system/raazdar-standby.service <<'SV'
[Unit]
Description=Send a copy of Raazdar's business file to the standby server
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/raazdar-standby-push
SV
  cat > /etc/systemd/system/raazdar-standby.timer <<'TM'
[Unit]
Description=Copy to the Raazdar standby server every 6 hours
[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
Persistent=true
[Install]
WantedBy=timers.target
TM
  systemctl daemon-reload
  if ! ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new "root@$IP" </dev/null 2>/dev/null | grep -q "copy"; then
    echo; echo "1) On the STANDBY server, run this (one line):"; echo
    echo "   bash /root/ghostchat/deploy/standby.sh trust \"$(cat "$KEY.pub")\""
    echo; echo "2) Then run this command here again:  bash standby.sh send $IP ACCEPT"; exit 0
  fi
  systemctl enable --now raazdar-standby.timer >/dev/null 2>&1; /usr/local/sbin/raazdar-standby-push
  if python3 -c 'import json,sys;sys.exit(0 if json.load(open(sys.argv[1]))["ok"] else 1)' "$LIVE/standby.json"; then echo "✅ First copy sent to $IP. A new copy goes every 6 hours; the owner panel shows the last one."
  else echo "❌ Couldn't send to $IP. Check the standby is on and 'trust' was run there."; fi
  ;;
takeover)
  [ -s "$INBOX/latest/plans.json" ] || { echo "No copy has been received here yet."; exit 1; }
  AGE=$(( $(date +%s) - $(cat "$INBOX/latest/.received" 2>/dev/null || echo 0) ))
  echo "The latest copy is $((AGE / 3600)) hours old."; read -r -p "Make THIS server the family's Raazdar now? Type YES: " A; [ "$A" = "YES" ] || exit 1
  systemctl stop ghostchat || true
  mkdir -p "$LIVE"; for f in $FILES; do [ -f "$INBOX/latest/$f" ] && cp "$INBOX/latest/$f" "$LIVE/$f"; done
  chown -R --reference="$LIVE" "$LIVE" 2>/dev/null || true; chmod 600 "$LIVE"/*.json "$LIVE"/admin.* 2>/dev/null || true
  systemctl start ghostchat; sleep 3
  if systemctl is-active --quiet ghostchat; then
    echo "✅ This server is now running the family's Raazdar."
    echo "   NOW: in your domain's DNS, point the A record to $(curl -4 -s https://api.ipify.org || echo 'this server')."
    echo "   Everyone's app reconnects and registers again by itself once the domain points here. Their chats are on their phones."
  else echo "❌ Raazdar didn't start: journalctl -u ghostchat -n 30"; fi
  ;;
status)
  if [ -f "$LIVE/standby.json" ]; then echo "This is a MAIN server. Last copy to standby:"; cat "$LIVE/standby.json"; echo; fi
  if [ -f "$INBOX/latest/.received" ]; then echo "This is a STANDBY. Last copy received $(( ($(date +%s) - $(cat "$INBOX/latest/.received")) / 3600 )) hours ago."; fi
  [ -f "$LIVE/standby.json" ] || [ -f "$INBOX/latest/.received" ] || echo "No standby set up on this server."
  ;;
*) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
