// TEST ONLY: fakes api.razorpay.com so the blind-code payment flow can be tested offline.
const https = require("https"), { EventEmitter } = require("events"), { PassThrough } = require("stream");
const real = https.request, links = new Map();
https.request = function (opts, cb) {
  if (opts && opts.host === "ntfy.sh") { // TEST ONLY: capture phone alerts instead of sending them
    const req = new EventEmitter(); let body = ""; req.destroy = () => {};
    req.end = (d) => { if (d) body += d; require("fs").appendFileSync("/tmp/ntfy.log", JSON.stringify({ topic: opts.path, title: opts.headers.Title, prio: opts.headers.Priority, body }) + "\n"); };
    return req;
  }
  if (!opts || opts.host !== "api.razorpay.com") return real.apply(this, arguments);
  const req = new EventEmitter(); let body = "";
  req.write = (d) => { body += d; }; req.destroy = () => {};
  req.end = (d) => { if (d) body += d; setImmediate(() => {
    let out;
    if (!opts.auth || !/^rzp_[^:]+:.{6,}$/.test(opts.auth)) { const res = new PassThrough(); res.statusCode = 401; cb(res); return res.end(JSON.stringify({ error: { description: "Authentication failed" } })); } // like the real API
    if (opts.method === "POST") { const b = JSON.parse(body || "{}"); const id = "plink_" + Math.random().toString(36).slice(2, 12); links.set(id, b); out = { id, short_url: `https://rzp.io/i/${id}?ref=${b.reference_id}`, notes: b.notes }; }
    else { const id = opts.path.split("/").pop(); out = { id, notes: (links.get(id) || {}).notes || {} }; }
    const res = new PassThrough(); res.statusCode = 200; cb(res); res.end(JSON.stringify(out));
  }); };
  return req;
};
