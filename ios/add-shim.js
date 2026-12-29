// Puts the iPhone bridge in front of app.js in the bundled index.html.
const fs = require("fs"), f = __dirname + "/www/index.html";
let h = fs.readFileSync(f, "utf8");
if (!h.includes("native-ios.js")) h = h.replace('<script src="/pq.js"></script>', '<script src="/native-ios.js"></script>\n  <script src="/pq.js"></script>');
// The web server sends a Content-Security-Policy header; the iPhone bundle is loaded from disk, so it needs the same
// rule as a meta tag: only the app's own script files may run (no inline handlers), so injected markup stays inert.
if (!h.includes("Content-Security-Policy")) h = h.replace("<head>", `<head>\n  <meta http-equiv="Content-Security-Policy" content="script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'">`);
fs.writeFileSync(f, h);
