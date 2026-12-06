// Used by CI only: switches on code signing in package.json when the signing secrets exist.
// Without secrets the apps build unsigned, exactly as before.
const fs = require("fs"), p = require("path").join(__dirname, "package.json");
const pkg = JSON.parse(fs.readFileSync(p, "utf8")), b = pkg.build, e = process.env;
if (process.platform === "darwin" && e.CSC_LINK) {
  delete b.mac.identity;                 // let electron-builder use the Developer ID certificate from CSC_LINK
  b.mac.hardenedRuntime = true;
  b.mac.entitlements = b.mac.entitlementsInherit = "build/entitlements.mac.plist";
  b.mac.notarize = !!(e.APPLE_API_KEY && e.APPLE_API_KEY_ID && e.APPLE_API_ISSUER);
  console.log("mac: signing on, notarize =", b.mac.notarize);
}
if (process.platform === "win32" && e.AZURE_CLIENT_SECRET && e.AZURE_SIGN_ENDPOINT) {
  b.win.azureSignOptions = { publisherName: e.AZURE_SIGN_PUBLISHER, endpoint: e.AZURE_SIGN_ENDPOINT, certificateProfileName: e.AZURE_SIGN_PROFILE, codeSigningAccountName: e.AZURE_SIGN_ACCOUNT };
  console.log("windows: Azure Artifact Signing on");
}
fs.writeFileSync(p, JSON.stringify(pkg, null, 2));
