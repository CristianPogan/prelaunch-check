// Browser page: the zip reader gives the same findings as reading from disk, and the built page keeps its promise
// (strict Content-Security-Policy with correct hashes, no network or storage code).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readZip } from '../src/zip.js';
import { isScannable, stripCommonRoot } from '../src/filter.js';
import { check } from '../src/rules.js';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const SERVICE = `${b64({ alg: 'HS256' })}.${b64({ iss: 'supabase', role: 'service_role' })}.${'s'.repeat(43)}`;

function makeZip(files) { // minimal zip writer: deflate for most entries, store for one, CRC left at 0 (the reader ignores it)
  const locals = []; const centrals = []; let offset = 0; let i = 0;
  for (const [name, text] of Object.entries(files)) {
    const raw = Buffer.from(text); const store = i++ === 0; const data = store ? raw : deflateRawSync(raw);
    const nameB = Buffer.from(name);
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(store ? 0 : 8, 8);
    lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(nameB.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(store ? 0 : 8, 10);
    ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(nameB.length, 28); ch.writeUInt32LE(offset, 42);
    locals.push(lh, nameB, data); centrals.push(ch, nameB); offset += 30 + nameB.length + data.length;
  }
  const cen = Buffer.concat(centrals); const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(centrals.length / 2, 8); eocd.writeUInt16LE(centrals.length / 2, 10);
  eocd.writeUInt32LE(cen.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cen, eocd]);
}

test('zip in the browser path: same findings, top folder removed, node_modules never read', async () => {
  const zip = makeZip({
    'my-app-main/.gitignore': 'node_modules\n',
    'my-app-main/src/integrations/supabase/client.ts': `const KEY = "${SERVICE}";\n`,
    'my-app-main/supabase/migrations/1.sql': 'create table todos (id int);\n',
    'my-app-main/node_modules/x/index.js': `const k = "${SERVICE}";\n`,
    'my-app-main/public/logo.png': '\u0000\u0001binary',
  });
  const seen = [];
  const entries = await readZip(zip, { want: (n, s) => { seen.push(n); return isScannable(n, s); } });
  const dec = new TextDecoder();
  const files = stripCommonRoot(entries.map((e) => ({ path: e.path, text: dec.decode(e.data) })));
  assert.deepEqual(files.map((f) => f.path).sort(), ['.gitignore', 'src/integrations/supabase/client.ts', 'supabase/migrations/1.sql']);
  const r = check(files);
  assert.deepEqual(r.findings.map((f) => f.id).sort(), ['SB001', 'SB003']);
});

test('readZip rejects files that are not zips', async () => {
  await assert.rejects(readZip(Buffer.from('hello, not a zip')), /not a zip/);
});

test('built page: strict CSP in the HTML, hashes match, no network or storage code', () => {
  execFileSync('node', [new URL('../scripts/build-web.js', import.meta.url).pathname]);
  const html = readFileSync(new URL('../dist/prelaunch-check.html', import.meta.url), 'utf8');
  const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  for (const d of ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "base-uri 'none'", 'img-src data:']) assert.ok(csp.includes(d), `CSP lacks ${d}`);
  assert.ok(!/unsafe-inline|unsafe-eval|https?:/.test(csp), 'CSP must not allow inline/eval or any host');
  const script = html.match(/<script>([\s\S]*)<\/script>/)[1];
  const style = html.match(/<style>([\s\S]*?)<\/style>/)[1];
  const h = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;
  assert.ok(csp.includes(`script-src ${h(script)}`), 'script hash mismatch');
  assert.ok(csp.includes(`style-src ${h(style)}`), 'style hash mismatch');
  for (const bad of ['fetch(', 'XMLHttpRequest', 'WebSocket', 'sendBeacon', 'EventSource', 'RTCPeerConnection', 'window.open', 'location.href', 'location.assign',
    'location.replace', 'location =', 'import(', 'localStorage', 'sessionStorage', 'indexedDB', 'document.cookie', 'eval(', 'new Function', 'innerHTML']) {
    assert.ok(!script.includes(bad), `page script contains ${bad}`);
  }
  assert.equal((html.match(/<script/g) || []).length, 1, 'exactly one script, inline');
  assert.ok(!/<(link|img|iframe)[^>]+(href|src)="https?:/i.test(html.replace(/<a [^>]+>/g, '')), 'no external resources');
  const header = readFileSync(new URL('../dist/csp-header.txt', import.meta.url), 'utf8');
  assert.ok(header.includes("frame-ancestors 'none'"));
});
