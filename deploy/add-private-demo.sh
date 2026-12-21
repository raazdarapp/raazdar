#!/usr/bin/env bash
# Runs a second, separate Raazdar on this server as an invite-only "family" server, on its own web address.
# Use it to try Raazdar Private (Family console, invites, staff, payment approvals, legacy letters) or to
# demonstrate it to a family. It shares the program files with the main Raazdar (so updates apply to both)
# but has its own data, its own owner-panel key and its own users. The main raazdar.app is not affected.
#
#   Usage:   bash add-private-demo.sh demo.raazdar.app "Demo Family"
#   Remove:  bash add-private-demo.sh --remove demo.raazdar.app
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
PORT=3100; UNIT=raazdar-demo

if [ "${1:-}" = "--remove" ]; then
  DOM="${2:-}"; systemctl disable --now $UNIT >/dev/null 2>&1 || true
  rm -rf /etc/systemd/system/$UNIT.service /etc/systemd/system/$UNIT.service.d
  [ -n "$DOM" ] && python3 - "$DOM" <<'PY'
import re, sys
p = "/etc/caddy/Caddyfile"; s = open(p).read()
s = re.sub(r"\n# raazdar-demo\n" + re.escape(sys.argv[1]) + r" \{.*?\n\}\n", "\n", s, flags=re.S)
open(p, "w").write(s)
PY
  systemctl daemon-reload; systemctl restart caddy || true  # "admin off" in our Caddy setup: reload is impossible
  echo "✅ Demo removed. Its data is still in /var/lib/$UNIT (delete it with: rm -rf /var/lib/$UNIT /var/lib/private/$UNIT)"; exit 0
fi

DOM="${1:-}"; NAME="${2:-Demo Family}"
[ -n "$DOM" ] || { echo 'Usage: bash add-private-demo.sh demo.raazdar.app "Demo Family"'; exit 1; }
[ -f /etc/systemd/system/ghostchat.service ] || { echo "The main Raazdar isn't installed here."; exit 1; }
command -v caddy >/dev/null || { echo "Caddy isn't installed. Run setup-domain.sh first."; exit 1; }

echo "==> Checking that $DOM points to this server…"
MYIP=$(curl -4 -s https://api.ipify.org || true)
DNSIP=$(getent ahostsv4 "$DOM" | awk 'NR==1{print $1}' || true)
if [ -z "$DNSIP" ] || [ "$DNSIP" != "$MYIP" ]; then
  echo "!! $DOM points to '${DNSIP:-nothing}', but this server is $MYIP."
  echo "   In your domain's DNS add:  A  $(echo "$DOM" | cut -d. -f1)  ->  $MYIP   then wait 10 minutes and run this again."
  exit 1
fi

# Same program and sandbox as the main service, different port, data and name
sed -e "s/^Description=.*/Description=Raazdar private demo ($NAME)/" /etc/systemd/system/ghostchat.service > /etc/systemd/system/$UNIT.service
mkdir -p /etc/systemd/system/$UNIT.service.d
cat > /etc/systemd/system/$UNIT.service.d/demo.conf <<UNITCONF
[Service]
Environment=PORT=$PORT
Environment="PRIVATE_NAME=$NAME"
RuntimeDirectory=$UNIT
RuntimeDirectoryPreserve=yes
RuntimeDirectoryMode=0700
StateDirectory=$UNIT
StateDirectoryMode=0700
TimeoutStopSec=20
UNITCONF
# calls use the same relay (coturn); payment keys are deliberately NOT copied
if [ -f /etc/systemd/system/ghostchat.service.d/calls.conf ]; then cp /etc/systemd/system/ghostchat.service.d/calls.conf /etc/systemd/system/$UNIT.service.d/calls.conf; chmod 600 /etc/systemd/system/$UNIT.service.d/calls.conf; fi

if ! grep -q "^# raazdar-demo$" /etc/caddy/Caddyfile; then
  cat >> /etc/caddy/Caddyfile <<CADDY

# raazdar-demo
$DOM {
	encode gzip
	header {
		Strict-Transport-Security "max-age=31536000"
		X-Robots-Tag "noindex, nofollow"
		-Server
	}
	reverse_proxy 127.0.0.1:$PORT {
		header_up -X-Forwarded-For
		header_up -X-Real-IP
	}
}
CADDY
fi
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
systemctl daemon-reload
systemctl enable --now $UNIT >/dev/null 2>&1
systemctl restart caddy
sleep 8
if systemctl is-active --quiet $UNIT; then
  KEYF=$(ls /var/lib/$UNIT/admin.key /var/lib/private/$UNIT/admin.key 2>/dev/null | head -1)
  echo "✅ Private demo server is running: https://$DOM  (invite-only, \"$NAME\")"
  echo "   Family console:  https://$DOM/admin"
  echo "   Its own admin key:  cat ${KEYF:-/var/lib/$UNIT/admin.key}"
  echo "   Updates: ghostchat-update updates both servers."
else
  echo "❌ The demo didn't start. Send a screenshot of: journalctl -u $UNIT -n 20"
fi
