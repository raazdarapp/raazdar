# Apple App Store: the plan

**The iPhone app is built.** `ios/` holds a native iPhone app (Capacitor) with Raazdar's code bundled
inside, so the code is never downloaded from the server. GitHub builds it on Apple's Mac machines on every
change (workflow "Build iPhone app"), so you never need a Mac.

What the iPhone app does today: everything the web app does (chats, files, voice and video calls, groups,
scam checker, Plus and Work codes), plus: the app's code is fixed inside the app, the screen is covered in the
app switcher, panic wipe erases everything on the phone, and there are no outside "Buy" links.

Still to add before the App Store release (needs the Apple account):
1. **Notifications when the app is closed** (Apple Push Notification service, plus a small change on our server).
2. **Ringing for calls when the app is closed** (Apple's CallKit and PushKit).
3. **Buying Plus inside the app with Apple In-App Purchase.** Apple only lets an app accept codes bought
   elsewhere if the same thing can also be bought in the app. Work stays sold directly to offices.

## What you need to do first
1. **Apple Developer Program, as an organisation** (Hyperviz Labs): https://developer.apple.com/programs/
   US$99/year. Needs a free D-U-N-S number for the company and a website with your company name
   (raazdar.app/about has it).
2. In App Store Connect create the app: bundle ID `app.raazdar`, name "Raazdar – Private Messenger".
3. Create an **App Store Connect API key** (Users and Access → Integrations → Keys, role *App Manager*)
   and add four repository secrets on GitHub: `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_P8` (the file's text)
   and `APPLE_TEAM_ID` (Membership page). With those, every build signs itself and uploads to TestFlight.

Then tell Claude "Apple account ready" to add notifications, call ringing and In-App Purchase.

## Review risks to avoid
- **Wording.** Apple rejects apps for "anonymous or prank" messaging (guideline 1.2 area). Describe
  Raazdar as a *private messenger* with "no phone number needed"; avoid "anonymous", "dark web",
  "untraceable" in the listing.
- **User-generated content (1.2):** needs block, report and a way to act on reports. Done (block,
  report to privacy@raazdar.app). Answer every report within 24 hours.
- **Account deletion (5.1.1):** done, in the app.
- **Encryption export question:** answer *Yes, it uses encryption*, and that it uses standard algorithms
  (AES, ECDH, ML-KEM) published by recognised standards bodies. Apple may ask for an export
  self-classification; Apple's help page walks through it.
- **Panic "uninstall" and Bluetooth mesh:** iOS doesn't allow an app to uninstall itself; the iPhone app
  only offers the in-app wipe. The Bluetooth mesh menu is hidden on iPhone.
- **Encryption:** the app declares that it uses encryption (`ITSAppUsesNonExemptEncryption`), so App Store
  Connect asks the export questions for each build. Raazdar uses standard algorithms only.

- **Minimum functionality (4.2):** Apple rejects apps that are "just a website". In the review notes, list
  what is native: push notifications, CallKit-style ringing, Face ID unlock, encrypted local vault, Tor link.
- **Downloaded code (2.5.2):** instant updates replace only the web app running in WebKit and are signed;
  Apple allows interpreted code that doesn't change the app's purpose. Use them for fixes; ship new features
  through App Store review.
- **Payments (3.1.1):** the iPhone app neither sells nor redeems Plus codes. Adding Apple In-App Purchase later
  costs 15% under the Small Business Program; price Plus in the app accordingly (e.g. ₹99 a month).
- **Child safety:** link raazdar.app/child-safety in the review notes; reports go to privacy@raazdar.app.

## Store text
Reuse the Play listing (PLAY-STORE.md) with these changes: subtitle (30 chars) "No phone number. Encrypted.",
age rating 17+, privacy "nutrition label": *Data not linked to you*: Identifiers (random ID), User content
(messages, photos, audio; end-to-end encrypted). *Data used to track you*: none.
