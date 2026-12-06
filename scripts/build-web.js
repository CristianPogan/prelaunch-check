// Builds web/ into one self-contained file: dist/prelaunch-check.html. Scripts and styles are inline and allowed by
// their SHA-256 hash in the Content-Security-Policy, so the saved/offline copy enforces the same "no requests" rule.
// Run: node scripts/build-web.js
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { RULES } from '../src/rules.js';

const root = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, root), 'utf8');
const pkg = JSON.parse(read('package.json'));
export const REPO = 'https://github.com/CristianPogan/prelaunch-check'; // owner decision pending (SPEC §13)

const strip = (src) => src.replace(/^import .*?;\s*$/gm, '').replace(/^export\s+/gm, '');
const script = '\n"use strict";\n(() => {\n' + ['src/filter.js', 'src/pq.js', 'src/rules.js', 'src/zip.js', 'web/app.js'].map((p) => `// ---- ${p}\n` + strip(read(p))).join('\n') + '\n})();\n';
const style = read('web/style.css');
const hash = (s) => `'sha256-${createHash('sha256').update(s, 'utf8').digest('base64')}'`;

export const CSP_META = [
  "default-src 'none'", `script-src ${hash(script)}`, `style-src ${hash(style)}`, 'img-src data:', "connect-src 'none'",
  "form-action 'none'", "base-uri 'none'", "object-src 'none'", "media-src 'none'", "frame-src 'none'", "worker-src 'none'", "manifest-src 'none'",
].join('; ');
export const CSP_HEADER = CSP_META + "; frame-ancestors 'none'";

const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const rows = Object.entries(RULES).map(([id, r]) => `<tr><td>${id}</td><td>${esc(r.title)}</td><td>${r.severity}</td></tr>`).join('');

const html = read('web/template.html')
  .replace('%%CSP%%', CSP_META).replace('%%STYLE%%', () => style).replace('%%SCRIPT%%', () => script)
  .replaceAll('%%VERSION%%', pkg.version).replace('%%RULE_ROWS%%', rows)
  .replace('%%REPO%%', REPO).replace('%%REPO_LABEL%%', REPO.replace('https://', ''));

mkdirSync(new URL('dist/', root), { recursive: true });
writeFileSync(new URL('dist/prelaunch-check.html', root), html);
writeFileSync(new URL('dist/csp-header.txt', root), CSP_HEADER + '\n');
if (process.argv[1] && process.argv[1].endsWith('build-web.js')) console.log(`dist/prelaunch-check.html ${(html.length / 1024).toFixed(1)} KB`);
