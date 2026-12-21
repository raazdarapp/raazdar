#!/usr/bin/env bash
# The Sentry address rule for Caddy (deploy/caddy-sentry.py), tested with the real Caddy program:
# normal requests reach Raazdar with NO address; attack and owner-panel requests carry the sender's real address;
# a client can't fake it; the patched setup is valid; patching twice changes nothing.
set -u; cd "$(dirname "$0")/.."; T=$(mktemp -d); PASS=0; FAIL=0
ok() { if eval "$2"; then PASS=$((PASS+1)); echo "PASS $1"; else FAIL=$((FAIL+1)); echo "FAIL $1"; fi; }
CADDY=$(command -v caddy || true)
if [ -z "$CADDY" ]; then curl -sL -o $T/c.tgz https://github.com/caddyserver/caddy/releases/download/v2.11.1/caddy_2.11.1_linux_amd64.tar.gz && tar xzf $T/c.tgz -C $T caddy && CADDY=$T/caddy; fi
sed -n '/^{$/,/^EOF$/p' deploy/setup-domain.sh | sed '$d' | sed 's/\$DOMAIN/raazdar.app/g' > $T/Live
python3 deploy/caddy-sentry.py $T/Live >/dev/null
ok "patched setup is valid for Caddy" "$CADDY validate --config $T/Live --adapter caddyfile >/dev/null 2>&1"
cp $T/Live $T/Live2; python3 deploy/caddy-sentry.py $T/Live2 >/dev/null
ok "patching again changes nothing" "cmp -s $T/Live $T/Live2"
python3 - "$T" <<'PY'
import re, sys; T = sys.argv[1]; s = open(T + "/Live").read()
blk = s[s.index("\t# Raazdar Sentry"):s.index("\t}\n}", s.index("route {")) + 3].replace("127.0.0.1:3000", "127.0.0.1:4199")
open(T + "/Test", "w").write("{\n\tadmin off\n\tauto_https off\n}\n:8199 {\n" + blk + "}\n")
open(T + "/echo.py", "w").write('''import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        open("%s/seen", "a").write(json.dumps([self.path, self.headers.get("X-Rz-Sentry-IP"), self.headers.get("X-Forwarded-For")]) + chr(10)); self.send_response(200); self.end_headers()
    do_POST = do_GET
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("127.0.0.1", 4199), H).serve_forever()''' % T)
PY
python3 $T/echo.py & E=$!; $CADDY run --config $T/Test --adapter caddyfile >/dev/null 2>&1 & C=$!; sleep 2
for p in /app / /api/server /api/keys/x "/search?q=union+jack" /blog/php-tips /.env /wp-login.php /x.php "/a?q=1%20union%20select%201" "/a?x=%3Cscript%3E" /api/admin/stats; do curl -s -o /dev/null "http://127.0.0.1:8199$p" -H "X-Forwarded-For: 6.6.6.6" -H "X-Rz-Sentry-IP: 9.9.9.9"; done
kill $E $C 2>/dev/null
R=$(python3 - "$T/seen" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
normal = [r for r in rows if r[0] in ("/app", "/", "/api/server", "/api/keys/x", "/search?q=union+jack", "/blog/php-tips")]
attack = [r for r in rows if r not in normal]
print("ok" if len(normal) == 6 and all(r[1] is None and r[2] is None for r in normal) else "bad-normal",
      "ok" if len(attack) == 6 and all(r[1] == "127.0.0.1" and r[2] is None for r in attack) else "bad-attack")
PY
)
ok "normal requests carry no address (and faked headers are removed)" '[ "${R% *}" = ok ]'
ok "attack and owner-panel requests carry the real address (fake one overwritten)" '[ "${R#* }" = ok ]'
rm -rf $T; echo "$PASS / $((PASS+FAIL))"; [ $FAIL = 0 ]
