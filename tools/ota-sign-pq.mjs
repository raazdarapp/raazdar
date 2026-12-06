// Post-quantum co-signature for signed app updates (ML-DSA-87, NIST FIPS 204 / NSA CNSA 2.0).
// Reads the 32-byte seed from OTA_MLDSA_SEED (base64, a GitHub secret only), signs public/ota/<platform>.json
// into <platform>.sig2, checks each signature, and pins the public key in public/app.js the first time.
// Run from the repo root after tools/ota-sign.py, with @noble/post-quantum installed (see .github/workflows/ota.yml).
import fs from "node:fs";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
const seed = Buffer.from(String(process.env.OTA_MLDSA_SEED || "").trim(), "base64");
if (seed.length !== 32) { console.error("OTA_MLDSA_SEED must be 32 bytes, base64"); process.exit(1); }
const { publicKey, secretKey } = ml_dsa87.keygen(new Uint8Array(seed));
const pub = Buffer.from(publicKey).toString("base64");
const app = fs.readFileSync("public/app.js", "utf8"), m = app.match(/const OTA_DSA_PUB = "([A-Za-z0-9+/=]*)";/);
if (!m) { console.error("public/app.js has no OTA_DSA_PUB line"); process.exit(1); }
if (m[1] && m[1] !== pub) { console.error("OTA_MLDSA_SEED doesn't match the key pinned in public/app.js"); process.exit(1); }
if (!m[1]) { fs.writeFileSync("public/app.js", app.replace(m[0], `const OTA_DSA_PUB = "${pub}";`)); console.log("PINNED"); }
for (const plat of ["android", "ios"]) {
  const msg = fs.readFileSync(`public/ota/${plat}.json`);
  const sig = ml_dsa87.sign(new Uint8Array(msg), secretKey);
  if (!ml_dsa87.verify(sig, new Uint8Array(msg), publicKey)) { console.error("self-check failed"); process.exit(1); }
  fs.writeFileSync(`public/ota/${plat}.sig2`, Buffer.from(sig).toString("base64") + "\n");
  console.log(`${plat}: ML-DSA-87 co-signature written`);
}
secretKey.fill(0);
