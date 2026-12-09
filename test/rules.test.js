// Fixture projects are generated here at test time, so the repository never contains anything that looks like a real key.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { execFileSync } from 'node:child_process';
import { check, jwtRole } from '../src/rules.js';
import { readProject } from '../src/files.js';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role, iat: 1700000000, exp: 2000000000 })}.${'s'.repeat(43)}`;
const SERVICE = jwt('service_role'); const ANON = jwt('anon');
const STRIPE = 'sk_' + 'live_' + 'A1b2C3d4E5f6G7h8I9j0K1l2';
const OPENAI = 'sk-' + 'proj-' + 'x'.repeat(40);

function project(files) {
  const root = mkdtempSync(join(tmpdir(), 'plc-'));
  for (const [p, t] of Object.entries(files)) { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), t); }
  return root;
}

const LEAKY = {
  '.gitignore': 'node_modules\n',
  '.env': `VITE_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co\nVITE_SUPABASE_SERVICE_ROLE_KEY=${SERVICE}\nVITE_OPENAI_API_KEY=${OPENAI}\nSTRIPE_SECRET_KEY=${STRIPE}\n`,
  'src/integrations/supabase/client.ts': `import { createClient } from '@supabase/supabase-js';\nconst SUPABASE_KEY = "${SERVICE}";\nexport const supabase = createClient(URL, SUPABASE_KEY);\n`,
  'src/lib/public.ts': `export const anon = "${ANON}";\n`,
  'src/pay.ts': `const stripeKey = "${STRIPE}";\n`,
  'src/__tests__/client.test.ts': `const k = "${SERVICE}";\n`,
  'supabase/functions/pay/index.ts': `const key = "${STRIPE}";\n`,
  'supabase/config.toml': '[functions.webhook]\nverify_jwt = false\n',
  'supabase/migrations/20260101_init.sql': `
create table public.profiles (id uuid primary key, user_id uuid references auth.users, email text);
alter table public.profiles enable row level security;
create policy "signed in read all" on public.profiles for select to authenticated using (true);
create table todos (id serial primary key, title text);
create table public.messages (id serial, body text);
alter table messages enable row level security;
create policy "anyone writes" on messages for insert with check (true);
create table posts (id serial, body text);
alter table posts enable row level security;
create policy "public read" on public.posts for select using (true);
create function public.admin_stats() returns int language sql security definer as $$ select 1 $$;
create or replace function public.safe_fn() returns int language sql security definer set search_path = '' as $$ select 1 $$;
insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
-- create table commented_out (x int);
create table internal_jobs (x int); -- prelaunch-check-ignore SB003
`,
};

const CLEAN = {
  '.gitignore': 'node_modules\n.env.local\n',
  '.env': `VITE_SUPABASE_URL=https://abcdefghijklmnopqrst.supabase.co\nVITE_SUPABASE_ANON_KEY=${ANON}\n`,
  '.env.example': 'STRIPE_SECRET_KEY=\n',
  'src/integrations/supabase/client.ts': `const key = import.meta.env.VITE_SUPABASE_ANON_KEY ?? "${ANON}";\nconst pub = "sb_publishable_abc123";\n`,
  'supabase/functions/admin/index.ts': `const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');\n`,
  'supabase/migrations/20260101_init.sql': `
create table public.notes (id uuid primary key, user_id uuid references auth.users not null, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create table public.products (id serial, name text);
alter table public.products enable row level security;
create policy "catalog is public" on public.products for select to anon, authenticated using (true); -- prelaunch-check-ignore SB004
`,
  'node_modules/pkg/index.js': `const k = "${SERVICE}";\n`,
};

const ids = (r) => r.findings.map((f) => `${f.id}:${f.path}`).sort();

test('jwtRole reads the role claim', () => {
  assert.equal(jwtRole(SERVICE), 'service_role');
  assert.equal(jwtRole(ANON), 'anon');
  assert.equal(jwtRole('not.a.jwt'), null);
});

test('leaky project: every planted mistake is found, nothing else', () => {
  const r = check(readProject(project(LEAKY)));
  const got = ids(r);
  const want = [
    'SB001:src/integrations/supabase/client.ts',
    'SB002:.env',
    'SB003:supabase/migrations/20260101_init.sql',
    'SB004:supabase/migrations/20260101_init.sql',
    'SB004:supabase/migrations/20260101_init.sql',
    'SB005:supabase/migrations/20260101_init.sql',
    'SB006:supabase/migrations/20260101_init.sql',
    'SB007:supabase/migrations/20260101_init.sql',
    'SB008:supabase/config.toml',
    'SEC001:src/pay.ts',
    'SEC001:supabase/functions/pay/index.ts',
    'SEC002:.env',
    'SEC003:.env',
  ].sort();
  assert.deepEqual(got, want);
  const sev = (id, path) => r.findings.find((f) => f.id === id && f.path === path).severity;
  assert.equal(sev('SEC001', 'src/pay.ts'), 'critical');
  assert.equal(sev('SEC001', 'supabase/functions/pay/index.ts'), 'high');
  const sb004 = r.findings.filter((f) => f.id === 'SB004').map((f) => f.severity).sort();
  assert.deepEqual(sb004, ['high', 'medium']);
  assert.ok(r.findings.find((f) => f.id === 'SB003').detail.includes('todos'));
  assert.equal(r.notes.anonKey, true);
});

test('secrets are never printed in full', () => {
  const out = JSON.stringify(check(readProject(project(LEAKY))));
  for (const s of [SERVICE, STRIPE, OPENAI]) assert.ok(!out.includes(s), 'full secret leaked into output');
});

test('clean project: zero findings', () => {
  const r = check(readProject(project(CLEAN)));
  assert.deepEqual(ids(r), []);
});

test('CLI: exit code 1 on critical, 0 on clean, JSON parses', () => {
  const bin = new URL('../bin/prelaunch-check.js', import.meta.url).pathname;
  let code = 0;
  try { execFileSync('node', [bin, project(LEAKY), '--no-color'], { stdio: 'pipe' }); } catch (e) { code = e.status; }
  assert.equal(code, 1);
  const out = execFileSync('node', [bin, project(CLEAN), '--json']).toString();
  assert.equal(JSON.parse(out).findings.length, 0);
});

test('no network code anywhere in the package', () => {
  const root = new URL('..', import.meta.url).pathname;
  const files = [...readdirSync(join(root, 'src')).map((f) => join(root, 'src', f)), join(root, 'bin', 'prelaunch-check.js'), join(root, 'web', 'app.js')];
  for (const f of files) {
    const s = readFileSync(f, 'utf8');
    for (const bad of ['fetch(', 'node:http', 'node:https', 'node:net', 'XMLHttpRequest', 'WebSocket', 'node:dgram']) assert.ok(!s.includes(bad), `${f} contains ${bad}`);
  }
});

// False positives found on 9 Dec 2026 by running the check on a real open-source monorepo (Plane).
test('nested .gitignore files cover the .env files in their own folders', () => {
  const r = check(readProject(project({
    'plane/.gitignore': 'node_modules\n.env\n',
    'plane/.env': 'DB_PASSWORD=supersecretvalue\n',
    'plane/apps/api/.env': 'SECRET_KEY=anothersecretvalue\n',
    'other/.env': 'DB_PASSWORD=supersecretvalue\n',
  })));
  assert.deepEqual(ids(r).filter((x) => x.startsWith('SEC002')), ['SEC002:other/.env']);
});

test('a key shown as an input placeholder is not reported', () => {
  const r = check(readProject(project({
    'src/Form.tsx': `<input name="key" placeholder="${'sk-' + 'q'.repeat(40)}" />\nconst cfg = { placeholder: "${'sk-' + 'r'.repeat(40)}" };\n`,
  })));
  assert.deepEqual(ids(r), []);
});

test("AWS's documented example key is not reported", () => {
  const r = check(readProject(project({ 'api/views.py': `doc = {"AWSAccessKeyId": "${'AKIA' + 'IOSFODNN7EXAMPLE'}"}\n` })));
  assert.deepEqual(ids(r), []);
});

test('gitignore globs: **/, anchored paths and folder patterns', () => {
  const r = check(readProject(project({
    '.gitignore': '**/.env.local\n/config/.env\nsecrets/\n',
    'apps/web/.env.local': 'DB_PASSWORD=supersecretvalue\n',
    'config/.env': 'DB_PASSWORD=supersecretvalue\n',
    'secrets/.env': 'DB_PASSWORD=supersecretvalue\n',
    'apps/config/.env': 'DB_PASSWORD=supersecretvalue\n',
  })));
  assert.deepEqual(ids(r).filter((x) => x.startsWith('SEC002')), ['SEC002:apps/config/.env']);
});

test('plain Postgres or SQLite schemas (no Supabase) get no row level security findings', () => {
  const sql = 'create table users (id serial primary key, email text);\ncreate table posts (id serial primary key, user_id int);\n';
  const plain = check(readProject(project({ 'package.json': '{"dependencies":{"pg":"^8.11.3"}}', 'db/schema.sql': sql })));
  assert.deepEqual(ids(plain), []);
  const viaPackage = check(readProject(project({ 'package.json': '{"dependencies":{"@supabase/supabase-js":"^2"}}', 'db/schema.sql': sql })));
  assert.deepEqual(ids(viaPackage), ['SB003:db/schema.sql', 'SB003:db/schema.sql']);
  const viaFolder = check(readProject(project({ 'supabase/migrations/1.sql': sql })));
  assert.equal(viaFolder.findings.filter((f) => f.id === 'SB003').length, 2);
});
