# Raazdar independent audit: scope (draft for vendors)

Raazdar is an end-to-end encrypted messenger (web/PWA, Android, iPhone, desktop) with a RAM-only
relay server. Source: https://github.com/raazdarapp/raazdar (AGPL-3.0). Version at audit start: 7.14.x.

## Goals
1. Can anyone other than the two ends read messages, files, calls or backups?
2. Can the server (or someone controlling it) learn who talks to whom, impersonate a user, or
   downgrade the cryptography?
3. Does the implementation match the whitepaper (raazdar.app/whitepaper) and key inventory
   (raazdar.app/security#inventory)?

## In scope, by priority
| # | Area | Files | Suggested days |
|---|---|---|---|
| 1 | Session start: hybrid P-384 ECDH + ML-KEM-1024 (768 for old apps), prekeys, ML-DSA-87 co-signatures, downgrade pins | `public/app.js` (seal, unseal, x3dhSK, fetchVerifiedKeys, refreshKeys), `public/pq.js`, `public/pq2.js` | 4 |
| 2 | Double Ratchet + post-quantum ratchet refresh, skipped keys, session healing, replay handling | `public/app.js` (ratchet, heal, pqNoteHeader) | 3 |
| 3 | Sealed sender, envelopes, group fan-out, linked devices and the signed device list | `public/app.js`, `server.js` (drop, devs) | 3 |
| 4 | Call shield: per-frame AES-256-GCM over WebRTC, key transport, worker isolation; TURN credentials | `public/callshield.js`, `public/app.js`, `server.js` (turn) | 2 |
| 5 | Device vault and "stay unlocked": Argon2id, non-extractable keys, panic wipe | `public/app.js` | 2 |
| 6 | Server: auth, WebSocket ML-KEM tunnel, queues, rate limits, push inner layer, passes (HMAC-SHA-384) and blind codes (VOPRF) | `server.js`, `public/rzvoprf.js` | 3 |
| 7 | Update integrity: OTA signatures (ECDSA + ML-DSA-87), Android signing, service worker | `tools/ota-sign*.mjs`, `public/sw.js`, `android/` | 1 |
| 8 | Android native shell (WebView bridge, mesh, notifications) | `android/` | 2 |

Total suggested: **about 20 person-days**, plus a retest of fixes (2 days).

## Out of scope
Hosting provider, Caddy/Tor/coturn upstream code, denial-of-service by volume, social engineering,
the marketing website (separately covered by the bug bounty).

## What we provide
Source at a fixed commit; a running test server; test accounts; the whitepaper; the internal
assessment (`security/INTERNAL-ASSESSMENT-2026-11.md`); attack suites; the ProVerif model
(`security/proverif/`); fuzzing (`security/fuzz_server.py`); a direct line to the developer.

## Deliverables
Full report we may publish unedited (with fixes noted), severity per finding, retest letter.
