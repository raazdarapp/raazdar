#!/bin/bash
# raazdar-admin: the owner panel's safety switches, run on the server.
#   raazdar-admin status            what protects the panel right now
#   raazdar-admin key               show the admin key (to sign in before you add a passkey)
#   raazdar-admin reset-passkeys    lost every device? removes all passkeys so the admin key works again
#   raazdar-admin private on        hide the panel from the internet: only your own devices (Tailscale) can open it
#   raazdar-admin private off       show the panel at raazdar.app/admin again
set -u
STATE=$(ls -d /var/lib/raazdar /var/lib/private/raazdar 2>/dev/null | head -1); STATE=${STATE:-/var/lib/raazdar}
ADMIN_PORT=${ADMIN_PORT:-3002}; TS_PORT=8443
PK="$STATE/admin.passkeys.json"; FLAG="$STATE/admin.private"
say() { printf '%s\n' "$*"; }
pk_count() { [ -s "$PK" ] && python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$PK" 2>/dev/null || echo 0; }
ts_name() { tailscale status --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))' 2>/dev/null; }

case "${1:-status}" in
  status)
    n=$(pk_count)
    say "Passkeys: $n $( [ "$n" -gt 0 ] && echo '(the admin key alone no longer opens the panel)' || echo '(none: the admin key opens the panel)')"
    [ -s "$STATE/admin.totp" ] && say "6-digit codes: on" || say "6-digit codes: off"
    if [ -e "$FLAG" ]; then say "Private mode: ON. The panel is at https://$(ts_name):$TS_PORT/admin (only on your Tailscale devices)"
    else say "Private mode: off. The panel is at https://raazdar.app/admin"; fi ;;
  key) cat "$STATE/admin.key" ;;
  reset-passkeys)
    [ -s "$PK" ] || { say "There are no passkeys."; exit 0; }
    read -r -p "Remove ALL $(pk_count) passkeys? The admin key will open the panel again. Type yes: " a
    [ "$a" = "yes" ] || { say "Nothing changed."; exit 1; }
    mv "$PK" "$PK.removed-$(date +%Y%m%d-%H%M%S)"
    say "Done. Sign in with the admin key (raazdar-admin key), then add a new passkey in Security & server." ;;
  private)
    case "${2:-}" in
      on)
        code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$ADMIN_PORT/admin")
        [ "$code" = "200" ] || { say "The private door isn't answering. Run ghostchat-update first."; exit 1; }
        if ! command -v tailscale >/dev/null; then
          say "Installing Tailscale (free private network for your own devices)..."
          curl -fsSL https://tailscale.com/install.sh | sh || { say "Tailscale didn't install. Nothing changed."; exit 1; }
        fi
        if ! tailscale status >/dev/null 2>&1; then
          say ""; say "Step 1: open the link below on your phone and sign in to Tailscale (create a free account if asked)."
          tailscale up --ssh=false || { say "Tailscale didn't connect. Nothing changed."; exit 1; }
        fi
        say ""; say "Step 2: connecting the owner panel to your private network..."
        if ! tailscale serve --bg --https=$TS_PORT "http://127.0.0.1:$ADMIN_PORT"; then
          say "Tailscale asked for HTTPS to be allowed. Open the link it printed, tap Enable, then run: raazdar-admin private on"; exit 1
        fi
        name=$(ts_name); url="https://$name:$TS_PORT/admin"
        say ""; say "Step 3: on your phone, install the Tailscale app, sign in with the same account and switch it on."
        say "        Then open: $url"
        read -r -p "Does the owner panel's sign-in page open there? (yes/no): " a
        if [ "$a" != "yes" ]; then say "Private mode NOT turned on; the panel stays at raazdar.app/admin. Try again when it opens."; exit 1; fi
        touch "$FLAG"; chmod 644 "$FLAG"
        say ""; say "Private mode is ON. raazdar.app/admin now says 'Not found' to everyone."
        say "Sign in at $url with the admin key (raazdar-admin key), then add a passkey there (Security & server)."
        say "A passkey belongs to one address, so the new address needs its own. Then run: raazdar-sentry accept"
        say "To undo: raazdar-admin private off" ;;
      off)
        rm -f "$FLAG"; tailscale serve --https=$TS_PORT off >/dev/null 2>&1 || true
        say "Private mode is off. The panel is at https://raazdar.app/admin again (your passkeys made there still work)." ;;
      *) say "Use: raazdar-admin private on | off"; exit 1 ;;
    esac ;;
  *) sed -n '2,7p' "$0"; exit 1 ;;
esac
