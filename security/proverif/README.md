# Formal model of Raazdar's session start (ProVerif)

These files model how two Raazdar apps start an end-to-end encrypted conversation (7.13+): the hybrid
handshake in `public/app.js` (`seal` / `unseal` / `x3dhSK`), with the server and network fully under
the attacker's control.

| File | Attacker | Result (ProVerif 2.00) |
|---|---|---|
| `raazdar-handshake.pv` | Controls server and network; later steals both identity keys | Message secret ✔ (forward secrecy) · Authentication ✔ |
| `raazdar-quantum.pv` | Future quantum computer: every P-384 key and ECDSA key is known | Message secret ✔ (ML-KEM-1024) · Authentication ✔ (ML-DSA-87) |
| `raazdar-no-pq-sign.pv` | Same, but without ML-DSA-87 (apps before 7.13) | **Attack found** on both, as expected: shows the model catches real weaknesses |

Run:
```
proverif -lib common raazdar-handshake.pv
proverif -lib common raazdar-quantum.pv
proverif -lib common raazdar-no-pq-sign.pv
```

## What is and isn't modelled
- Modelled: prekey bundle signed by ECDSA P-384 **and** ML-DSA-87; P-384 ephemeral and identity DH;
  ML-KEM-1024 encapsulation; HKDF combining all three; session start co-signed with ML-DSA-87;
  AES-256-GCM with the route as associated data.
- Assumed: each side already has the other's genuine identity keys pinned (Raazdar IDs are a hash of
  the identity key, and the ML-DSA key is pinned on first contact). Against a quantum attacker that is
  present at *first* contact, the safety-number check is what protects you.
- Not modelled: the Double Ratchet after the first message, the post-quantum ratchet refresh, group
  fan-out, sealed sender, linked devices, and replay of the first envelope (handled in code by
  session state and message IDs). An independent audit should cover these (see `../AUDIT-SCOPE.md`).
- Symbolic model: it proves the protocol's logic, not the strength of the algorithms themselves or
  the code's implementation of them.
