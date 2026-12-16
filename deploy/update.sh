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

systemctl daemon-reload
systemctl restart ghostchat
systemctl is-enabled --quiet raazdar-demo 2>/dev/null && systemctl restart raazdar-demo || true # the private demo server, if installed
sleep 2
# Post-quantum HTTPS: Caddy 2.10 and newer offer the hybrid X25519MLKEM768 key exchange to browsers by default.
if command -v caddy >/dev/null; then
  CV=$(caddy version 2>/dev/null | grep -oE '^v?[0-9]+\.[0-9]+' | tr -d v)
  if [ -n "$CV" ] && [ "$(printf '%s\n' 2.10 "$CV" | sort -V | head -1)" = "2.10" ]; then echo "✅ Post-quantum HTTPS on (Caddy $CV)"
  else echo "⚠️  Caddy ${CV:-?} is older than 2.10, so HTTPS isn't post-quantum yet. Fix: apt-get update && apt-get install -y caddy && systemctl restart caddy"; fi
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
