// Post-quantum readiness rules: each planted setting is found once, and modern settings are left alone.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { check } from '../src/rules.js';
import { isScannable } from '../src/filter.js';

const OLD = [
  { path: 'package.json', text: JSON.stringify({ name: 'app', engines: { node: '>=18' }, dependencies: { 'node-forge': '^1.3.1', react: '^19' } }, null, 2) },
  { path: '.nvmrc', text: 'v20.11.0\n' },
  { path: 'Dockerfile', text: 'FROM node:20-alpine\nRUN npm ci\n' },
  { path: 'netlify.toml', text: '[build.environment]\n  NODE_VERSION = "18"\n' },
  { path: 'src/auth.ts', text: "const token = await new SignJWT(p).setProtectedHeader({ alg: 'RS256' }).sign(key);\njwt.verify(t, k, { algorithms: ['ES256'] });\n" },
  { path: 'src/keys.ts', text: "await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);\n" },
  { path: 'server/tls.js', text: "https.createServer({ ecdhCurve: 'X25519:P-256', maxVersion: 'TLSv1.2' }, app);\n" },
  { path: 'deploy/nginx.conf', text: 'ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519:prime256v1;\n' },
  { path: 'infra/main.tf', text: 'resource "aws_lb_listener" "https" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n' },
  { path: 'ops/sshd_config', text: 'KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n' },
];
const NEW = [
  { path: 'package.json', text: JSON.stringify({ name: 'app', engines: { node: '24.x' }, dependencies: { jose: '^6' } }, null, 2) },
  { path: '.nvmrc', text: '24\n' },
  { path: 'Dockerfile', text: 'FROM node:24-slim\n' },
  { path: 'src/auth.ts', text: "const token = await new SignJWT(p).setProtectedHeader({ alg: 'ML-DSA-65' }).sign(key);\n" },
  { path: 'server/tls.js', text: "https.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' }, app);\n" },
  { path: 'deploy/nginx.conf', text: 'ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n' },
  { path: 'infra/main.tf', text: '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"\n' },
  { path: 'ops/sshd_config', text: 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256\n# KexAlgorithms curve25519-sha256\nKexAlgorithms +diffie-hellman-group14-sha256\n' },
];

const pq = (r) => r.findings.filter((f) => f.id.startsWith('PQ')).map((f) => `${f.id}:${f.path}:${f.detail}`).sort();

test('old settings: every post-quantum blocker is found', () => {
  const got = pq(check(OLD));
  assert.deepEqual(got, [
    'PQ001:.nvmrc:v20.11.0', 'PQ001:Dockerfile:FROM node:20-alpine', 'PQ001:netlify.toml:NODE_VERSION 18', 'PQ001:package.json:engines.node ">=18"',
    'PQ002:src/auth.ts:ES256', 'PQ002:src/auth.ts:RS256',
    'PQ003:package.json:node-forge',
    "PQ004:deploy/nginx.conf:ssl_ecdh_curve X25519:prime256v1", 'PQ004:deploy/nginx.conf:ssl_protocols TLSv1.2',
    "PQ004:server/tls.js:ecdhCurve \"X25519:P-256\"", "PQ004:server/tls.js:maxVersion 'TLSv1.2'",
    'PQ005:infra/main.tf:ELBSecurityPolicy-TLS13-1-2-2021-06',
    'PQ006:ops/sshd_config:curve25519-sha256,diffie-hellman-group14-sha256',
    'PQ007:src/keys.ts:P-256',
  ].sort());
  assert.equal(check(OLD).counts.critical, 0, 'readiness rules never raise a critical');
});

test('modern settings: no post-quantum findings', () => {
  assert.deepEqual(pq(check(NEW)), []);
});

test('the file filter reads the new config files', () => {
  for (const p of ['.nvmrc', '.node-version', 'Dockerfile', 'infra/main.tf', 'ops/sshd_config', 'deploy/nginx.conf']) assert.ok(isScannable(p, 10), p);
});

test('test files are not read as settings', () => {
  assert.deepEqual(pq(check([{ path: 'test/tls.test.js', text: "x({ ecdhCurve: 'X25519' })\n" }, { path: 'src/__tests__/a.ts', text: "alg: 'RS256'\n" }])), []);
});
