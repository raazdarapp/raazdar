#!/usr/bin/env bash
# Rebuilds public/pq2.js: ML-KEM-1024, ML-DSA-87 and Argon2id from the audited @noble libraries (MIT, Paul Miller).
set -e; cd "$(dirname "$0")/.."
T=$(mktemp -d); cp tools/pq2-entry.js "$T/entry.js"
(cd "$T" && npm init -y >/dev/null && npm i --no-audit --no-fund @noble/post-quantum@0.7.1 @noble/hashes@2.4.0 esbuild@0.24.0 >/dev/null)
(cd "$T" && npx esbuild entry.js --bundle --minify --format=iife --platform=browser --target=es2020 --outfile=pq2.js \
  --banner:js="/*! Raazdar crypto bundle 2 — ML-KEM-1024, ML-DSA-87 (@noble/post-quantum 0.7.1) and Argon2id (@noble/hashes 2.4.0), MIT, audited. Exposes self.PQ2 */")
cp "$T/pq2.js" public/pq2.js; rm -rf "$T"
