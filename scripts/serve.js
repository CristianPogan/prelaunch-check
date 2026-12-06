// Local preview only (not part of the npm package): serves dist/prelaunch-check.html with the same CSP header the site
// will send. Run: node scripts/build-web.js && node scripts/serve.js   → http://localhost:4317/
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';

const html = readFileSync(new URL('../dist/prelaunch-check.html', import.meta.url));
const csp = readFileSync(new URL('../dist/csp-header.txt', import.meta.url), 'utf8').trim();
createServer((req, res) => {
  if (req.url !== '/' && req.url !== '/prelaunch-check') { res.writeHead(404); return res.end(); }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': csp, 'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Cache-Control': 'no-store' });
  res.end(html);
}).listen(4317, () => console.log('http://localhost:4317/'));
