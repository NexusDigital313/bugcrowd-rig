// capture-listener.js — full-request capture for proving what an app actually sends.
// Unlike listener.js (headers only, 1x1 gif), this logs METHOD, PATH, ALL HEADERS, and the
// FULL RAW BODY of every request, so we can see whether e.g. an activation package is really
// POSTed. Binds 0.0.0.0 so an AVD/device can reach it (app -> http://<host-ip>:<PORT>/).
//
// Usage:
//   node capture-listener.js                 # port 8080, respond 503 (neutral, like the old run)
//   LPORT=8080 MODE=ok node capture-listener.js   # respond 200 + tiny JSON (push the flow further)
// Log: rig/verify/capture-<ts>.log  (also echoed to stdout)
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.LPORT || 8080;
const MODE = process.env.MODE || 'err';           // 'err' => 503, 'ok' => 200
const ts   = new Date().toISOString().replace(/[:.]/g, '').slice(0, 15);
const LOG  = path.join(__dirname, `capture-${ts}.log`);

http.createServer((req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const rec = {
      time: new Date().toISOString(),
      method: req.method,
      path: req.url,
      ip: req.socket.remoteAddress,
      headers: req.headers,
      body_len: body.length,
      body_b64: body.toString('base64'),       // exact bytes, nothing lost
      body_utf8: body.toString('utf8')         // human-readable view
    };
    const line = JSON.stringify(rec);
    fs.appendFileSync(LOG, line + '\n');
    console.log('=== HIT', rec.method, rec.path, 'body_len=' + rec.body_len, '===');
    if (rec.body_len) console.log(rec.body_utf8);
    if (MODE === 'ok') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"status":"ok"}');
    } else {
      res.writeHead(503, { 'Content-Type': 'text/plain' });
      res.end('unavailable');
    }
  });
}).listen(PORT, '0.0.0.0', () =>
  console.log(`capture listener on 0.0.0.0:${PORT}  mode=${MODE}  log=${LOG}`));
