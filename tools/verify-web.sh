#!/usr/bin/env bash
# Checks that a Raazdar server serves exactly the published open-source code for the web app.
# Anyone can run it: it downloads the app's files from the server and compares them, byte for byte,
# with this copy of the code from GitHub (check out the tag that matches the server's version first).
#   bash tools/verify-web.sh                  -> checks https://raazdar.app
#   bash tools/verify-web.sh https://other.server
set -uo pipefail
SITE="${1:-https://raazdar.app}"; cd "$(dirname "$0")/../public" || exit 1
ok=0; bad=0
for f in index.html app.js pq.js pq2.js callshield.js qr.js rzvoprf.js sw.js style.css manifest.webmanifest; do
  [ -f "$f" ] || continue
  want=$(sha256sum "$f" | cut -d' ' -f1)
  got=$(curl -fsS --max-time 20 "$SITE/$f" | sha256sum | cut -d' ' -f1)
  if [ "$want" = "$got" ]; then echo "✅ $f"; ok=$((ok+1)); else echo "❌ $f differs from the published code"; bad=$((bad+1)); fi
done
ver=$(grep -o 'APP_VER = "Raazdar [0-9.]*' app.js | cut -d' ' -f4)
echo; if [ $bad -eq 0 ]; then echo "All $ok files match Raazdar $ver as published on GitHub."; else echo "$bad file(s) don't match. Check you have the right version (git checkout v$ver), then report it: $SITE/bug-bounty"; exit 1; fi
