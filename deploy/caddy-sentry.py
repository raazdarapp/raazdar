#!/usr/bin/env python3
"""Adds the Raazdar Sentry rule to the Caddy setup (run by update.sh; safe to run again).

Our Caddy setup removes every visitor's address before passing requests to Raazdar (privacy). With this rule,
requests that are attacks by their very address (scanner paths like /.env or /wp-login.php, injection attempts in
the query) and owner-panel requests carry the sender's address in X-Rz-Sentry-IP, so Sentry can block attackers.
Every other request still reaches Raazdar with no address at all, and a client can't fake the header.
Usage: caddy-sentry.py /etc/caddy/Caddyfile   (prints what it did; exit 0 also when nothing needed changing)
"""
import re, sys
BLOCK = '\t# Raazdar Sentry: only requests that ARE attacks (scanner paths, injection attempts) and owner-panel requests\n\t# carry the sender\'s address to Raazdar, so Sentry can block attackers. Everyone else\'s address is still removed.\n\t@rzsentry path_regexp rzs `(?i)((^|/)(\\.env|\\.git|\\.svn|\\.hg|\\.aws|\\.ssh|\\.htaccess|\\.htpasswd|\\.DS_Store|wp-(admin|login|content|includes|config)|xmlrpc\\.php|phpmyadmin|phpinfo|adminer|cgi-bin|server-status|actuator|vendor/phpunit|boaform|HNAP1|owa/|autodiscover|solr|jenkins|manager/html|\\.vscode|id_rsa|setup\\.cgi)|\\.(php[0-9]?|asp|aspx|jsp|cgi|sql|bak|old|swp|tgz|7z|rar)$|\\.\\./|/etc/passwd|^/api/admin/)`\n\t@rzsentryq expression `{query}.matches("(?i)(union(%20|[+]|%09)+(all(%20|[+])+)?select|%3cscript|<script|jndi|etc(%2f|/)passwd|%2e%2e(%2f|/)|[.][.](%2f|/)|sleep(%28|[(])[0-9]|benchmark(%28|[(])|base64_decode|eval(%28|[(]))")`\n\troute {\n\t\treverse_proxy @rzsentry RZUP {\n\t\t\theader_up -X-Forwarded-For\n\t\t\theader_up -X-Real-IP\n\t\t\theader_up X-Rz-Sentry-IP {remote_host}\n\t\t}\n\t\treverse_proxy @rzsentryq RZUP {\n\t\t\theader_up -X-Forwarded-For\n\t\t\theader_up -X-Real-IP\n\t\t\theader_up X-Rz-Sentry-IP {remote_host}\n\t\t}\n\t\treverse_proxy RZUP {\n\t\t\theader_up -X-Forwarded-For\n\t\t\theader_up -X-Real-IP\n\t\t\theader_up -X-Rz-Sentry-IP\n\t\t}\n\t}\n'
p = sys.argv[1]; s = open(p).read()
pat = re.compile(r"\treverse_proxy (127\.0\.0\.1:\d+) \{\n\t\theader_up -X-Forwarded-For\n\t\theader_up -X-Real-IP\n\t\}\n")
n = 0
def sub(m):
    global n; n += 1
    return BLOCK.replace("RZUP", m.group(1))
s2 = pat.sub(sub, s)
if n: open(p, "w").write(s2)
print(f"patched {n} site(s)" if n else "already set (or no matching site)")
