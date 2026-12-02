// listener.js — local out-of-band callback listener for blind/OOB XSS PRACTICE (localhost).
// For real engagements you use YOUR external listener (Burp Collaborator / xss-hunter / interactsh);
// this is the offline equivalent so blind payloads can be proven against the practice lab.
// Logs every hit (path, headers, cookie, referer) to stdout + rig/verify/listener.log, returns a 1x1.
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.LPORT || 9999;
const LOG = path.join(__dirname, 'listener.log');

http.createServer((req, res) => {
  const rec = {
    time: new Date().toISOString(),
    method: req.method,
    path: req.url,
    ip: req.socket.remoteAddress,
    ua: req.headers['user-agent'] || '',
    referer: req.headers['referer'] || '',
    cookie: req.headers['cookie'] || ''
  };
  const line = JSON.stringify(rec);
  fs.appendFileSync(LOG, line + '\n');
  console.log('CALLBACK', line);
  res.writeHead(200, { 'Content-Type': 'image/gif', 'Access-Control-Allow-Origin': '*' });
  res.end(Buffer.from('R0lGODlhAQABAAAAACwAAAAAAQABAAA=', 'base64'));
}).listen(PORT, '127.0.0.1', () => console.log(`OOB listener on http://127.0.0.1:${PORT}  (log: ${LOG})`));
