#!/usr/bin/env bash
# Applies the downloaded Raazdar release (in /root/ghostchat) to the running server.
# Run automatically by `ghostchat-update`.
set -e
SRC=/root/ghostchat; APP=/opt/ghostchat
[ -d "$SRC/public" ] || { echo "Download missing: run ghostchat-update"; exit 1; }
cp -r "$SRC/public" "$APP/"
[ -d "$SRC/admin" ] && rm -rf "$APP/admin" && cp -r "$SRC/admin" "$APP/"
[ -d "$SRC/lib" ] && rm -rf "$APP/lib" && cp -r "$SRC/lib" "$APP/"
cp "$SRC/server.js" "$SRC/package.json" "$APP/"
[ -f "$SRC/package-lock.json" ] && cp "$SRC/package-lock.json" "$APP/"
(cd "$APP" && (npm ci --omit=dev --no-audit --no-fund --silent >/dev/null 2>&1 || npm install --omit=dev --no-audit --no-fund --silent >/dev/null 2>&1) || true)

# Waiting messages survive updates/restarts by being handed over in /run/ghostchat (RAM, never disk).
mkdir -p /etc/systemd/system/ghostchat.service.d
cat > /etc/systemd/system/ghostchat.service.d/runtime.conf <<UNIT
[Service]
RuntimeDirectory=ghostchat
RuntimeDirectoryPreserve=yes
RuntimeDirectoryMode=0700
# Plus/Work: the licence signing key, used voucher serials and the owner-panel key (no user data)
StateDirectory=raazdar
StateDirectoryMode=0700
TimeoutStopSec=20
UNIT

# keep this updater itself current
cat > /usr/local/bin/ghostchat-update <<'UPD'
#!/usr/bin/env bash
set -e
cd /root && rm -rf ghostchat ghostchat.zip
wget -q https://github.com/raazdarapp/raazdar/raw/main/ghostchat.zip && unzip -oq ghostchat.zip
bash /root/ghostchat/deploy/update.sh
UPD
chmod +x /usr/local/bin/ghostchat-update

bash "$SRC/deploy/security-logs.sh" || true

# Guardian: the self-repair agent (checks every 5 minutes; see deploy/guardian.sh)
install -m 700 "$SRC/deploy/guardian.sh" /usr/local/sbin/raazdar-guardian
cat > /etc/systemd/system/raazdar-guardian.service <<'GSV'
[Unit]
Description=Raazdar Guardian (self-repair checks)
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/raazdar-guardian
Nice=10
GSV
cat > /etc/systemd/system/raazdar-guardian.timer <<'GTM'
[Unit]
Description=Run the Raazdar Guardian every 5 minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
Persistent=true
[Install]
WantedBy=timers.target
GTM
systemctl daemon-reload; systemctl enable --now raazdar-guardian.timer >/dev/null 2>&1 && echo "✅ Guardian on (checks and repairs the server every 5 minutes)"

# Sentry: the security operations agent (every minute; see deploy/sentry.py). Blocks attacking addresses in its own
# nftables table (ufw keeps working), watches for tampering and malware, restores Raazdar's files, reports daily.
command -v nft >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null 2>&1 || true
command -v conntrack >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -qq conntrack >/dev/null 2>&1 || true
# (the nftables *service* stays off: its config would wipe ufw's rules on start; Sentry adds its own table itself)
install -m 700 "$SRC/deploy/sentry.py" /usr/local/sbin/raazdar-sentry
/usr/local/sbin/raazdar-sentry baseline-app >/dev/null 2>&1 || true   # these just-installed files are the verified release
for u in sentry:"Raazdar Sentry (security checks)":"" sentry-report:"Raazdar Sentry daily report":" report" sentry-weekly:"Raazdar Sentry weekly summary":" report --weekly"; do
  IFS=: read -r name desc arg <<< "$u"
  printf '[Unit]\nDescription=%s\nAfter=network-online.target\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/raazdar-sentry%s\nNice=5\nTimeoutStartSec=300\n' "$desc" "$arg" > /etc/systemd/system/raazdar-$name.service
done
printf '[Unit]\nDescription=Run Raazdar Sentry every minute\n[Timer]\nOnBootSec=1min\nOnUnitActiveSec=1min\nAccuracySec=5s\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/raazdar-sentry.timer
printf '[Unit]\nDescription=Raazdar Sentry daily report (09:00 India time)\n[Timer]\nOnCalendar=*-*-* 03:30:00 UTC\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/raazdar-sentry-report.timer
printf '[Unit]\nDescription=Raazdar Sentry weekly summary (Monday 09:30 India time)\n[Timer]\nOnCalendar=Mon *-*-* 04:00:00 UTC\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/raazdar-sentry-weekly.timer
# Mail Desk: privacy@ email -> tickets, acknowledgements, Claude drafts the owner approves (see deploy/maildesk.py).
# It only runs once set up with:  raazdar-maildesk setup
install -m 700 "$SRC/deploy/admin.sh" /usr/local/sbin/raazdar-admin   # owner-panel safety switches (passkey reset, private mode)
install -m 700 "$SRC/deploy/maildesk.py" /usr/local/sbin/raazdar-maildesk
printf '[Unit]\nDescription=Raazdar Mail Desk (privacy mailbox)\nAfter=network-online.target ghostchat.service\nConditionPathExists=/etc/raazdar/mail.conf\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/raazdar-maildesk run\nNice=5\nTimeoutStartSec=900\n' > /etc/systemd/system/raazdar-maildesk.service
printf '[Unit]\nDescription=Check the privacy mailbox every 2 minutes\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=2min\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/raazdar-maildesk.timer
systemctl daemon-reload; systemctl enable --now raazdar-maildesk.timer >/dev/null 2>&1 || true
if [ -f /etc/raazdar/mail.conf ]; then echo "✅ Mail Desk on (privacy@ email → tickets; replies you approve in Reports)"; else echo "📬 Mail Desk ready: connect privacy@ with  raazdar-maildesk setup"; fi
systemctl daemon-reload; systemctl enable --now raazdar-sentry.timer raazdar-sentry-report.timer raazdar-sentry-weekly.timer >/dev/null 2>&1 \
  && echo "✅ Sentry on (blocks attackers, watches for tampering, reports daily at 9:00 · raazdar-sentry status / investigate)"

systemctl daemon-reload
systemctl restart ghostchat
systemctl is-enabled --quiet raazdar-demo 2>/dev/null && systemctl restart raazdar-demo || true # the private demo server, if installed
sleep 2
# Tor gets its own local port (3001), so onion visitors can't pass themselves off as coming through Caddy (Dec 2026 fix)
if [ -f /etc/tor/torrc ] && grep -q "^HiddenServicePort 80 127.0.0.1:3000" /etc/tor/torrc && curl -fsS -m 5 -o /dev/null http://127.0.0.1:3001/api/status; then
  cp -a /etc/tor/torrc /etc/tor/torrc.before-onion-port
  sed -i 's#^HiddenServicePort 80 127.0.0.1:3000#HiddenServicePort 80 127.0.0.1:3001#' /etc/tor/torrc
  if tor --verify-config -f /etc/tor/torrc >/dev/null 2>&1 && (systemctl reload tor 2>/dev/null || systemctl restart tor); then echo "✅ Onion service moved to its own local port"
  else cp -a /etc/tor/torrc.before-onion-port /etc/tor/torrc; echo "⚠️  Couldn't move the onion service to port 3001; left it as it was"; fi
fi
# Post-quantum HTTPS: Caddy 2.10 and newer offer the hybrid X25519MLKEM768 key exchange to browsers by default.
if command -v caddy >/dev/null; then
  CV=$(caddy version 2>/dev/null | grep -oE '^v?[0-9]+\.[0-9]+' | tr -d v)
  if [ -n "$CV" ] && [ "$(printf '%s\n' 2.10 "$CV" | sort -V | head -1)" = "2.10" ]; then echo "✅ Post-quantum HTTPS on (Caddy $CV)"
  else echo "⚠️  Caddy ${CV:-?} is older than 2.10, so HTTPS isn't post-quantum yet. Fix: apt-get update && apt-get install -y caddy && systemctl restart caddy"; fi
fi

# Sentry address rule for Caddy (see deploy/caddy-sentry.py): attack requests and owner-panel requests carry the
# sender's address; everyone else's stays removed. Checked by Caddy itself before use; the old setup comes back if not valid.
if [ -f /etc/caddy/Caddyfile ] && ! grep -q "rzsentry" /etc/caddy/Caddyfile; then
  cp -a /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-sentry
  python3 "$SRC/deploy/caddy-sentry.py" /etc/caddy/Caddyfile >/dev/null
  if ! grep -q "rzsentry" /etc/caddy/Caddyfile; then echo "ℹ️  Caddy setup is custom, so the Sentry address rule wasn't added (SSH and server protection still work)"
  # (our Caddy runs with "admin off", which makes "reload" impossible, so it is restarted: a second's pause)
  elif caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1 && systemctl restart caddy && sleep 2 && systemctl is-active --quiet caddy; then
    echo "✅ Sentry can now see who attacks the website (only attackers' and owner-panel addresses; users' stay hidden)"
  else
    cp -a /etc/caddy/Caddyfile.before-sentry /etc/caddy/Caddyfile; systemctl restart caddy 2>/dev/null || true
    echo "⚠️  Couldn't add the Sentry address rule to Caddy (old setup kept, site unaffected). Send this screen to your developer."
  fi
fi
if systemctl is-active --quiet ghostchat; then
  echo "✅ Raazdar updated: v$(grep -oE 'APP_VER = "Raazdar [0-9.]+' $APP/public/app.js | grep -oE '[0-9.]+$')"
  sleep 1
  [ -f /var/lib/raazdar/private.on ] || APP="$APP" bash "$SRC/deploy/indexnow.sh" || true
  if [ -f /var/lib/raazdar/admin.key ]; then
    # the key is no longer printed here (it ended up in screenshots); show it only when asked
    echo "🔑 Owner panel: https://$( (grep -qE '^raazdar\.app' /etc/caddy/Caddyfile 2>/dev/null && echo raazdar.app) || grep -oE '^[a-z0-9.-]+\.[a-z]{2,}' /etc/caddy/Caddyfile 2>/dev/null | head -1 || echo raazdar.app)/admin  ·  admin key: cat /var/lib/raazdar/admin.key  ·  turn on two-step sign-in in Security & server"
    echo "   (keep it secret; to change it: rm /var/lib/raazdar/admin.key && systemctl restart ghostchat)"
  fi
else
  echo "❌ Raazdar didn't start. Send a screenshot of: journalctl -u ghostchat -n 20"
fi
