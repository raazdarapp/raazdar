# Signing the apps (switch on when ready)

Every build already works without these. Each signing step turns itself on the moment its GitHub
secrets exist (repo → Settings → Secrets and variables → Actions → New repository secret).
Never paste these values into a chat, email or file.

## Windows: stop the "Windows protected your PC" warning

Microsoft's own Azure Artifact Signing is only open to organisations in the US, Canada, EU and UK,
so for Hyperviz Labs (India) use a cloud code-signing certificate instead:

1. Buy an **OV code signing certificate with eSigner (cloud signing)** from SSL.com, in the
   company's name. They verify the business (Udyam / GST papers) before issuing it.
2. In SSL.com, enrol the certificate in eSigner and note the **TOTP secret** (the automation code,
   not the 6-digit code) and the **credential ID**.
3. Add secrets: `ES_USERNAME`, `ES_PASSWORD`, `ES_CREDENTIAL_ID`, `ES_TOTP_SECRET`.
4. Run "Build desktop apps". The installer and the portable app come out signed.

SmartScreen still learns a new certificate's reputation over the first weeks of downloads.

(If the company is later registered in the US/EU/UK, the Azure route is also wired in:
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_SIGN_ENDPOINT`,
`AZURE_SIGN_ACCOUNT`, `AZURE_SIGN_PROFILE`, `AZURE_SIGN_PUBLISHER`. It is used instead of eSigner.)

## Mac: stop "Apple could not verify Raazdar"

Needs the Apple Developer account (the same one as the iPhone app).

1. In Xcode or developer.apple.com, create a **Developer ID Application** certificate. Export it
   from Keychain as a `.p12` with a strong password.
2. Add secrets: `MAC_CERT_P12` (the .p12 file as base64: `base64 -i cert.p12 | pbcopy`) and
   `MAC_CERT_PASS`.
3. Notarisation reuses the App Store Connect key the iPhone build uses (`ASC_KEY_ID`,
   `ASC_ISSUER_ID`, `ASC_KEY_P8`). If those exist, the Mac app is signed **and** notarised.

## Android: Google Play upload

1. Create the app in Play Console (package `app.raazdar`) and upload the first
   `Raazdar-playstore.aab` from a GitHub release **by hand** (Google requires this once).
   Choose "Use Google-generated key" for Play App Signing; our key becomes the upload key.
2. Google Cloud → service account → JSON key. In Play Console → Users and permissions, invite the
   service account's email with "Release to testing tracks".
3. Add secret `PLAY_SERVICE_ACCOUNT_JSON` (the whole JSON file's text).
4. From then on every Android build uploads to **Internal testing as a draft**. Review and promote it
   in Play Console.

The APK on GitHub keeps being signed with Raazdar's own key (`GC_KEYSTORE_PASS`), unchanged.

## Android key (security report, 17 Dec 2026)

Until 17 Dec 2026 the Android signing keystore (`android/gc-release.p12`) was in the public
repository, protected only by its password (PBKDF2-SHA256, 10,000 rounds). It has been removed; the
build now reads it from the `GC_KEYSTORE_B64` secret. Anyone who copied the old file still needs the
password, so the risk depends entirely on that password being long and random.

- If `GC_KEYSTORE_PASS` was generated randomly (20+ characters), guessing it is not feasible.
- If it was ever something memorable, rotate the key (below) before the Play Store launch.

**Key rotation (planned with the Play Store launch):** create a new key, sign a rotation proof with
the old one (`apksigner rotate`, APK Signature Scheme v3.1), and publish releases with the lineage,
so installed apps accept the new key on Android 9+. Then retire the old key. In Play Console, use
Play App Signing with the new key as the upload key.
