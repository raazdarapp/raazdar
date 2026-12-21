// Test only (node -r ./security/clock-shift.js server.js): moves the server's clock forward by the number of
// milliseconds written in the file $RZ_CLOCK_FILE, so tests can check what happens days or months later.
const fs = require("fs"), f = process.env.RZ_CLOCK_FILE, real = Date.now; let off = 0, at = 0;
Date.now = () => { const t = real(); if (t - at > 100) { at = t; try { off = +fs.readFileSync(f, "utf8") || 0; } catch { off = 0; } } return t + off; };
