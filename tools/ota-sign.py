#!/usr/bin/env python3
"""Signed instant updates: build and sign the update manifests for the Android and iPhone apps.

Runs on GitHub (workflow "Sign app update") with the private key from the OTA_SIGNING_KEY secret.
The key never touches the Raazdar server, so a hacked server can't make phones run altered code:
the apps only accept files whose SHA-256 is listed in a manifest signed with this key.

Writes (served by the Raazdar server like any other page):
  public/ota/android.json + android.sig   manifest for the Android app
  public/ota/ios.json + ios.sig           manifest for the iPhone app
  public/ota/ios/index.html               index.html with the iPhone bridge added (same as ios/add-shim.js)
  public/ota/ios/native-ios.js            the iPhone bridge

Usage (from the repo root):  python3 tools/ota-sign.py <private-key.pem>
"""
import base64, hashlib, json, os, re, subprocess, sys

# Everything the app itself loads (index.html and what it references). The website pages are not part of it.
FILES = ["index.html", "app.js", "pq.js", "qr.js", "callshield.js", "pq2.js", "style.css", "icon.svg", "icon-180.png", "icon-192.png",
         "icon-512.png", "manifest.webmanifest", "pq.LICENSE.txt"]
MIN_NATIVE = 1  # raise when the web code starts needing something new from the Android/iPhone shells


def sha(b):
    return hashlib.sha256(b).hexdigest()


def ios_index(html):
    # identical to ios/add-shim.js
    if "native-ios.js" in html:
        return html
    return html.replace('<script src="/pq.js"></script>', '<script src="/native-ios.js"></script>\n  <script src="/pq.js"></script>', 1)


def main():
    key = sys.argv[1]
    seq = int(subprocess.check_output(["git", "log", "-1", "--format=%ct"]).decode().strip())
    app = open("public/app.js", encoding="utf-8").read()
    ver = (re.search(r'APP_VER = "Raazdar ([0-9.]+)"', app) or [None, ""])[1]
    os.makedirs("public/ota/ios", exist_ok=True)
    idx = open("public/index.html", encoding="utf-8").read()
    if '<script src="/pq.js"></script>' not in idx:
        sys.exit("index.html no longer loads /pq.js the expected way; update ios_index() and ios/add-shim.js together")
    open("public/ota/ios/index.html", "w", encoding="utf-8").write(ios_index(idx))
    open("public/ota/ios/native-ios.js", "wb").write(open("ios/native-ios.js", "rb").read())
    for plat in ("android", "ios"):
        files = {}
        for f in FILES:
            src, url = "public/" + f, "/" + f
            if plat == "ios" and f == "index.html":
                src, url = "public/ota/ios/index.html", "/ota/ios/index.html"
            b = open(src, "rb").read()
            files[f] = {"url": url, "sha256": sha(b), "size": len(b)}
        if plat == "ios":
            b = open("public/ota/ios/native-ios.js", "rb").read()
            files["native-ios.js"] = {"url": "/ota/ios/native-ios.js", "sha256": sha(b), "size": len(b)}
        m = {"v": 1, "platform": plat, "seq": seq, "version": ver, "min_native": MIN_NATIVE, "files": files}
        if plat == "android":  # when the APK's own parts last changed: older APKs show "a new version is ready"
            n = subprocess.check_output(["git", "log", "-1", "--format=%ct", "--", "android"]).decode().strip()
            m["native"] = int(n or 0)
        text = json.dumps(m, sort_keys=True, separators=(",", ":"))
        path = f"public/ota/{plat}.json"
        open(path, "w", encoding="utf-8").write(text)
        sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", key, path])
        # check the signature before publishing it
        open("/tmp/ota.pub", "wb").write(subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout"]))
        open("/tmp/ota.sig", "wb").write(sig)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", "/tmp/ota.pub", "-signature", "/tmp/ota.sig", path], check=True, stdout=subprocess.DEVNULL)
        open(f"public/ota/{plat}.sig", "w").write(base64.b64encode(sig).decode() + "\n")
        print(f"{plat}: {ver} seq {seq}, {len(files)} files")


if __name__ == "__main__":
    main()
