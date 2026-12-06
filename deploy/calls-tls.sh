#!/usr/bin/env bash
# Calls on strict networks (7.14): adds an encrypted TLS entrance to the call relay, for office,
# hotel and campus Wi-Fi that blocks normal call traffic. Uses the same HTTPS certificate Caddy
# already has for your domain. Calls stay end-to-end encrypted; this only changes how they get out.
#   bash calls-tls.sh raazdar.app            → TLS entrance on port 5349 (the standard one)
#   bash calls-tls.sh raazdar.app 443 1.2.3.4  → on port 443 of a SECOND public IP (e.g. a DigitalOcean
#                                               Reserved IP), for networks that allow only web traffic.
#                                               Caddy keeps 443 on the main IP.
set -euo pipefail
DOMAIN="${1:-}"; PORT="${2:-5349}"; IP2="${3:-}"
[ -n "$DOMAIN" ] || { echo "Usage: bash calls-tls.sh your-domain [port] [second-ip]"; exit 1; }
[ -f /etc/turnserver.conf ] || { echo "❌ Calls aren't set up yet. Run setup-calls.sh first."; exit 1; }
if [ "$PORT" = 443 ] && [ -z "$IP2" ]; then echo "❌ Port 443 needs a second public IP (Caddy uses 443 on the main one)."; exit 1; fi
CERTDIR=$(find /var/lib/caddy -type d -path "*certificates*/$DOMAIN" 2>/dev/null | head -1)
[ -n "$CERTDIR" ] || { echo "❌ Couldn't find Caddy's certificate for $DOMAIN. Open https://$DOMAIN once, then run this again."; exit 1; }
install -d -m 750 -o root -g turnserver /etc/coturn/tls 2>/dev/null || install -d -m 755 /etc/coturn/tls
cat > /usr/local/sbin/raazdar-turn-cert <<SH
#!/bin/sh
# copies Caddy's renewed certificate to the call relay, and restarts the relay only if it changed
D="$CERTDIR"; T=/etc/coturn/tls
if ! cmp -s "\$D/$DOMAIN.crt" "\$T/cert.pem"; then
  install -m 644 "\$D/$DOMAIN.crt" "\$T/cert.pem"; install -m 640 -g turnserver "\$D/$DOMAIN.key" "\$T/key.pem" 2>/dev/null || install -m 600 "\$D/$DOMAIN.key" "\$T/key.pem"
  systemctl restart coturn
fi
SH
chmod 755 /usr/local/sbin/raazdar-turn-cert
grep -q '^simple-log' /etc/turnserver.conf || echo simple-log >> /etc/turnserver.conf  # log-file=/dev/null as-is, not /dev/null_<date>.log
sed -i '/^tls-listening-port=/d; /^cert=/d; /^pkey=/d; /^no-dtls/d; /^cipher-list=/d; /^# TLS entrance/d' /etc/turnserver.conf
[ -n "$IP2" ] && { grep -q "^listening-ip=$IP2" /etc/turnserver.conf || echo "listening-ip=$IP2" >> /etc/turnserver.conf; }
cat >> /etc/turnserver.conf <<CONF
# TLS entrance (calls-tls.sh)
tls-listening-port=$PORT
cert=/etc/coturn/tls/cert.pem
pkey=/etc/coturn/tls/key.pem
no-dtls
cipher-list=ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
CONF
rm -f /etc/coturn/tls/cert.pem; /usr/local/sbin/raazdar-turn-cert || systemctl restart coturn
# Caddy renews about every 60 days: check daily
echo "17 4 * * * root /usr/local/sbin/raazdar-turn-cert" > /etc/cron.d/raazdar-turn-cert
if command -v ufw >/dev/null; then ufw allow "$PORT"/tcp >/dev/null; fi
mkdir -p /etc/systemd/system/ghostchat.service.d
printf '[Service]\nEnvironment=TURN_TLS_PORT=%s\n' "$PORT" > /etc/systemd/system/ghostchat.service.d/calls-tls.conf
systemctl daemon-reload && systemctl restart ghostchat
sleep 2
if systemctl is-active --quiet coturn && timeout 5 openssl s_client -connect "${IP2:-$(grep -m1 '^listening-ip=' /etc/turnserver.conf | cut -d= -f2 || echo 127.0.0.1)}:$PORT" -servername "$DOMAIN" </dev/null 2>/dev/null | grep -q "BEGIN CERTIFICATE\|Verify return code: 0"; then
  echo "✅ Calls now also work through strict Wi-Fi (TLS on port $PORT)."
else echo "⚠️  Set up, but the TLS check didn't answer. Send me: systemctl status coturn --no-pager | tail -20"; fi
echo "   If DigitalOcean's cloud firewall is on, also allow TCP $PORT."
