# Google Play: everything to paste

Every official build now also produces **Raazdar-playstore.aab** (same app, same permanent signing key)
in the Android release on GitHub. That is the file you upload to Play.

## Before you start (one-time)
1. Create a Google Play developer account: https://play.google.com/console (US$25 once).
   - **Register as an organisation (Hyperviz Labs), not as a person.** Organisation accounts need a free
     D-U-N-S number for the company, but they skip Google's rule that new *personal* accounts must run a
     closed test with at least 12 testers for 14 days before they can publish.
2. When Play asks about app signing, accept **Play App Signing** (Google holds the key that signs what
   users download) and upload **Raazdar-playstore.aab**. Our permanent key then acts as the *upload key*.
   Play copies and GitHub copies will have different signatures, so someone switching between them must
   uninstall first (after saving a backup). Keep publishing the GitHub APK for people who avoid Google.

## Store listing
- **App name:** Raazdar – Private Messenger
- **Short description (80):** Private messenger with no phone number. End-to-end encrypted chats and calls.
- **Category:** Communication
- **Contact email:** privacy@raazdar.app · **Website:** https://raazdar.app
- **Privacy policy URL:** https://raazdar.app/privacy

**Full description** (3,000 of 4,000 characters allowed)
```
Raazdar is a private messenger for people and offices that handle sensitive conversations: lawyers,
chartered accountants, doctors, business owners, and families. It never asks for your phone number,
email or contacts.

PRIVATE BY DESIGN
• No phone number. Your phone creates a random ID; share it as a QR code or link.
• End-to-end encrypted chats, voice notes, photos, videos and files, using post-quantum encryption.
  Our server only relays sealed envelopes it cannot open, and deletes them once delivered.
• Sealed sender: the server can't see who is writing to whom.
• Safety numbers and call codes let you prove no one is listening in the middle.

CALLS
• Encrypted voice and video calls, relayed so neither person learns the other's IP address.
• Group voice and video calls with Raazdar Plus.

SAFETY FROM SCAMS
• "Is this safe?": long-press any message to check it for common Indian scams (fake KYC, parcel,
  digital-arrest, lottery and job scams). The check runs on your phone; nothing is sent anywhere.
• Safe Media blocks APK files disguised as photos, PDFs or wedding cards.

CONTROL
• Disappearing messages and view-once photos. Photos are cleaned of location data.
• Passcode lock, fingerprint unlock, screenshot blocking and a decoy account.
• Panic wipe: erase everything on this phone in one action.
• Block and report anyone, at any time. Delete your account from inside the app.

FOR OFFICES: RAAZDAR WORK
• A colleague directory, office rules (no forwarding, no saving, timers), an "External" label that
  warns about fake-boss messages, and erasing the office's chats from a lost phone.

No ads. No trackers. No selling of data. Built for India's Digital Personal Data Protection Act, 2023.
Made by Hyperviz Labs, Ludhiana, India. Our code is public: github.com/raazdarapp/raazdar
```
- **Graphics (ready in `docs/store/play/`):** `play-feature-graphic.png` (1024×500) and
  `play-screenshot-1.png` to `-5.png` (1080×1920). Icon: `public/icon-512.png`.
- **Tags:** Communication · Messaging · Privacy · Security

## Content rating (IARC questionnaire)
- Category: *Communication / social*. Users can interact and exchange messages, photos and calls: **Yes**.
- Shares user location: **No**. Digital purchases: **No** (in the store build). Unrestricted internet: **No** (it only talks to our server).
- Expected result: rated for teens/12+ with "Users Interact".

## Target audience
- **18 and over only.** (Our terms say adults only, and the sign-up asks users to confirm they are 18+.)

## Data safety form
Answer from what the app actually does (this is what's in our privacy notice):
- **Does your app collect or share any of the required user data types?** Yes (be conservative).
- **Is all user data encrypted in transit?** Yes.
- **Do you provide a way for users to request that their data is deleted?** Yes (in the app: You → Privacy & your data → Withdraw consent & erase account).
- Data types to declare, each as *Collected · Not shared · Required · Purpose: App functionality*:
  - **Messages → Other in-app messages** (end-to-end encrypted; we can't read them; deleted on delivery or after 7 days).
  - **Device or other IDs** (the random Raazdar ID; not linked to a person).
  - **Photos and videos / Files and docs** (only large files, end-to-end encrypted, deleted after 7 days).
  - **Audio → Voice or sound recordings** (voice notes, end-to-end encrypted).
  - **App info and performance → Diagnostics** (*Optional*; only when the person sends "Report a problem"
    and leaves "Include technical details" ticked: app version, device type and the last errors).
  - **Messages → Other in-app messages / User content** also covers abuse and problem reports the person
    chooses to send.
- Do **not** declare: name, email, phone, contacts, location, financial info, app activity, analytics, ads.
- Google's guidance treats some end-to-end encrypted data differently; if their help page says you may
  leave E2E-encrypted data out, you can, but declaring it is never penalised.

## Policy points reviewers check (all done)
- Block and report users in chats and groups.
- In-app account deletion.
- Privacy policy reachable in the app and on the website.
- Permissions are explained when requested (microphone, camera, Bluetooth).

## Child safety standards (Play Console → App content)
Google requires social and messaging apps to declare published child-safety standards. Answer:
- Published standards: **https://raazdar.app/child-safety**
- In-app reporting: **Yes** (Report in every chat and group; "Child safety (urgent)" category).
- Contact for child-safety matters: **privacy@raazdar.app** (the Grievance Officer).
- Compliance with child-safety laws: **Yes** (reports to NCMEC / cybercrime.gov.in as the page explains).

## Instant updates (JavaScript, signed)
Play allows code that runs inside a WebView to change without a store update, as long as the app doesn't
update its own native code. Raazdar's instant updates only replace the web app inside the WebView and
must be signed (ECDSA + ML-DSA-87). Use them for fixes; ship new native features through Play.

## Play build differences (done)
- The store build (`Raazdar-playstore.aab`) leaves out the "delete apps" permission Play restricts. Its panic
  button erases all Raazdar data but doesn't open Android's uninstall prompt.
- It hides the "Buy" links. People can still redeem a Raazdar code they bought on the website.
- It targets Android 16 (API 36), which Play requires for new apps from 31 August 2026.

## Payments: check before submitting
Play's payments policy covers features unlocked inside apps. The store build never links to outside
payment and only accepts codes. Before the first submission, re-read Play's current "Payments" policy for
India; if the reviewer objects, the fix is adding Google Play Billing for Plus (Work stays sold to offices).

## App access (for the reviewer)
"No login needed. Open the app, choose a passcode, tap Create. To test chatting, open
raazdar.app/app in a browser as a second user and add each other's ID."
