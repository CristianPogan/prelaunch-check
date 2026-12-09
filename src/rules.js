// prelaunch-check rule engine. Pure functions over [{path, text}]: shared by the CLI (files from disk) and the
// browser page (files from a zip). No network code anywhere in this package.

import { PQ_RULES, checkPq } from './pq.js';

const SITE = 'https://www.pogan-cristian.com';

export const SEVERITIES = ['critical', 'high', 'medium', 'info'];

export const RULES = {
  SB001: {
    severity: 'critical', title: 'Supabase service role key in browser code',
    why: 'The service role key bypasses every row level security rule. Anyone who opens your app can read it and use it to read, change or delete all your data.',
    fix: 'Remove it from front-end code, rotate it in Supabase (Project Settings > API Keys), and use it only in server code such as Edge Functions.',
    guide: `${SITE}/supabase-service-role-key`,
  },
  SB002: {
    severity: 'critical', title: 'Supabase service role key behind a public environment variable',
    why: 'Variables starting with VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_, REACT_APP_ or PUBLIC_ are copied into the code every visitor downloads.',
    fix: 'Rename the variable without the public prefix, read it only on the server, and rotate the key.',
    guide: `${SITE}/supabase-service-role-key`,
  },
  SB003: {
    severity: 'high', title: 'Table without row level security',
    why: 'Without row level security, anyone holding your public anon key (every visitor has it) can read and often change this table.',
    fix: 'Add "alter table <name> enable row level security;" in a migration, then add policies for who may read and write which rows.',
    guide: `${SITE}/supabase-row-level-security`,
  },
  SB004: {
    severity: 'high', title: 'Policy that lets everyone in',
    why: 'A policy with "using (true)" or "with check (true)" for public or anon applies to every visitor, signed in or not.',
    fix: 'Limit the policy to the rows a user owns, for example "using (auth.uid() = user_id)", or restrict it to the authenticated role.',
    guide: `${SITE}/supabase-row-level-security`,
  },
  SB005: {
    severity: 'medium', title: 'Any signed-in user can read every row',
    why: 'This table holds per-user data, but the policy lets any signed-in user read all of it. Anyone can sign up and become "signed in".',
    fix: 'Compare the row owner with the user: "using (auth.uid() = user_id)".',
    guide: `${SITE}/supabase-row-level-security`,
  },
  SB006: {
    severity: 'medium', title: 'SECURITY DEFINER function without a fixed search_path',
    why: 'The function runs with its owner\'s rights. Without a fixed search_path, a caller may be able to make it use objects they control.',
    fix: 'Add "set search_path = \'\'" (and schema-qualify names) to the function, or use SECURITY INVOKER.',
    guide: `${SITE}/supabase-row-level-security`,
  },
  SB007: {
    severity: 'info', title: 'Public storage bucket',
    why: 'Every file in a public bucket can be downloaded by anyone who has or guesses its URL.',
    fix: 'Keep it public only for files meant for everyone (logos, product images). Use a private bucket with signed URLs for user uploads.',
    guide: `${SITE}/lovable-supabase-data-exposure`,
  },
  SB008: {
    severity: 'info', title: 'Edge Function with JWT verification turned off',
    why: 'Anyone on the internet can call this function without signing in.',
    fix: 'Turn verify_jwt back on unless the function is a webhook that checks its own signature.',
    guide: `${SITE}/vibe-coded-app-security`,
  },
  SEC001: {
    severity: 'high', title: 'Live secret key in the code',
    why: 'A secret key in the repository can be copied by anyone with access to the code; in browser code, by every visitor.',
    fix: 'Move the key to a server-side secret store (Supabase secrets, your host\'s environment variables), rotate it, and remove it from git history.',
    guide: `${SITE}/vibe-coded-app-security`,
  },
  SEC002: {
    severity: 'high', title: '.env file with secrets is not ignored by git',
    why: 'This file holds secret values and is not in .gitignore, so it will be (or already is) committed with the code.',
    fix: 'Add it to .gitignore, rotate the secrets in it, and keep only a .env.example with empty values in the repository.',
    guide: `${SITE}/vibe-coded-app-security`,
  },
  SEC003: {
    severity: 'high', title: 'Secret behind a public environment variable',
    why: 'Variables starting with VITE_, NEXT_PUBLIC_, EXPO_PUBLIC_, REACT_APP_ or PUBLIC_ are copied into the code every visitor downloads.',
    fix: 'Move the call that needs this secret to the server (an Edge Function or API route) and rotate the key.',
    guide: `${SITE}/vibe-coded-app-security`,
  },
  ...PQ_RULES,
};

// ------------------------------------------------------------------ helpers
const PUBLIC_PREFIX = /^(VITE|NEXT_PUBLIC|EXPO_PUBLIC|REACT_APP|PUBLIC)_/;
const SERVER_DIR = /(^|\/)(supabase\/functions|server|api|backend|scripts|functions|netlify\/functions|\.github)\//i;
const TEST_PATH = /(^|\/)(__tests__|tests?|spec|fixtures?|__mocks__)\/|\.(test|spec)\.[cm]?[jt]sx?$/i;
const ENV_FILE = /(^|\/)\.env(\.[\w.-]+)?$/;
const ENV_EXAMPLE = /\.(example|sample|template|dist)$/i;
const JWT = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const SB_SECRET = /\bsb_secret_[A-Za-z0-9_-]{16,}/g;
const SECRET_PATTERNS = [
  ['Stripe live secret key', /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
  ['OpenAI API key', /\bsk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{32,}/g],
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['GitHub token', /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b/g],
  ['Resend API key', /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}/g],
  ['Twilio API key', /\bSK[0-9a-f]{32}\b/g],
];
const SECRET_NAME = /(SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD)/i;

// Documentation keys (AWS publishes AKIAIOSFODNN7EXAMPLE) and keys shown as an input's placeholder text are samples.
function isSampleKey(key, text, pos) {
  if (/EXAMPLE/i.test(key)) return true;
  const lineText = text.slice(text.lastIndexOf('\n', pos) + 1, (text.indexOf('\n', pos) + 1 || text.length + 1) - 1);
  return /placeholder\s*[=:]/i.test(lineText);
}

export const mask = (s) => (s.length <= 12 ? s.slice(0, 3) + '…' : s.slice(0, 6) + '…' + s.slice(-4));

function b64urlJson(part) {
  try {
    let s = part.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return JSON.parse(atob(s));
  } catch { return null; }
}
export function jwtRole(token) {
  const p = b64urlJson(token.split('.')[1] || '');
  return p && typeof p.role === 'string' ? p.role : null;
}

function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (pos) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (starts[m] <= pos) lo = m; else hi = m - 1; } return lo + 1; };
}

const base = (p) => p.split('/').pop();
const isServerPath = (p) => SERVER_DIR.test(p);
const isClientCode = (p) => /\.(m?[jt]sx?|vue|svelte|astro|html)$/i.test(p) && !isServerPath(p) && !TEST_PATH.test(p);

// replace SQL comments with spaces, keeping offsets (and so line numbers) intact
function stripSqlComments(sql) {
  return sql.replace(/--[^\n]*/g, (m) => ' '.repeat(m.length)).replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
}
const ident = (s) => s.replace(/"/g, '').toLowerCase();
function splitName(qualified) {
  const parts = ident(qualified).split('.');
  return parts.length === 2 ? { schema: parts[0], name: parts[1] } : { schema: 'public', name: parts[0] };
}

// ------------------------------------------------------------------ .gitignore (enough of it for env files)
// Every .gitignore in the tree counts, for the paths under its own folder, as git does. A pattern without a slash
// matches a file or folder name at any depth; one with a slash is anchored to the .gitignore's folder.
function gitignoreMatcher(files) {
  const rules = [];
  for (const gi of files.filter((f) => base(f.path) === '.gitignore')) {
    const dir = gi.path.slice(0, -'.gitignore'.length); // '' or 'plane/'
    for (const raw of gi.text.split(/\r?\n/)) {
      const l = raw.trim();
      if (!l || l.startsWith('#') || l.startsWith('!')) continue;
      const p = l.replace(/\/$/, '');
      const anchored = p.includes('/');
      const body = p.replace(/^\//, '').replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*\//g, '\u0001').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\u0001/g, '(?:.*/)?');
      rules.push({ dir, re: new RegExp(anchored ? `^${body}(?:/.*)?$` : `(?:^|/)${body}(?:/.*)?$`) });
    }
  }
  return (path) => rules.some(({ dir, re }) => path.startsWith(dir) && re.test(path.slice(dir.length)));
}

// ------------------------------------------------------------------ ignore comments and .prelaunchcheckignore
function ignoreFilter(files) {
  const f = files.find((x) => x.path === '.prelaunchcheckignore');
  const entries = (f ? f.text.split(/\r?\n/) : []).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map((l) => {
    const [a, b] = l.split(/\s+/);
    return /^[A-Z]{2,3}\d{3}$/.test(a) ? { id: a } : { path: a, id: b };
  });
  const byPath = new Map(files.map((x) => [x.path, x.text.split(/\r?\n/)]));
  return (finding) => {
    if (entries.some((e) => (!e.path || finding.path === e.path || finding.path.startsWith(e.path.replace(/\/?$/, '/'))) && (!e.id || e.id === finding.id))) return false;
    const lines = byPath.get(finding.path) || [];
    for (const l of [lines[finding.line - 1], lines[finding.line - 2]]) {
      const m = l && l.match(/prelaunch-check-ignore\b(.*)/);
      if (m && (!m[1].trim() || m[1].includes(finding.id))) return false;
    }
    return true;
  };
}

// ------------------------------------------------------------------ the checks
function checkKeysInCode(file, out, notes) {
  const { path, text } = file;
  if (ENV_FILE.test(path)) return;
  const line = lineIndex(text);
  const client = isClientCode(path);
  for (const m of text.matchAll(JWT)) {
    const role = jwtRole(m[0]);
    if (role === 'anon') notes.anonKey = true;
    if (role === 'service_role' && client && !TEST_PATH.test(path)) out.push({ id: 'SB001', path, line: line(m.index), detail: `service_role JWT ${mask(m[0])}` });
  }
  for (const m of text.matchAll(SB_SECRET)) if (client) out.push({ id: 'SB001', path, line: line(m.index), detail: `secret key ${mask(m[0])}` });
  if (/\bsb_publishable_/.test(text) || /SUPABASE_(ANON|PUBLISHABLE)_KEY/.test(text)) notes.anonKey = true;
  if (TEST_PATH.test(path)) return;
  for (const [label, re] of SECRET_PATTERNS) {
    for (const m of text.matchAll(re)) if (!isSampleKey(m[0], text, m.index)) out.push({ id: 'SEC001', path, line: line(m.index), detail: `${label} ${mask(m[0])}`, severity: client ? 'critical' : 'high' });
  }
  // public env variables named like a service role key, read from code
  for (const m of text.matchAll(/\b((?:VITE|NEXT_PUBLIC|EXPO_PUBLIC|REACT_APP|PUBLIC)_[A-Z0-9_]*SERVICE_ROLE[A-Z0-9_]*)\b/g)) {
    out.push({ id: 'SB002', path, line: line(m.index), detail: m[1] });
  }
}

function secretValue(name, value) {
  if (!value) return null;
  for (const m of value.matchAll(JWT)) if (jwtRole(m[0]) === 'service_role') return 'service_role JWT';
  if (/^sb_secret_/.test(value)) return 'Supabase secret key';
  for (const [label, re] of SECRET_PATTERNS) if (new RegExp(re.source).test(value)) return label; // no shared lastIndex
  if (SECRET_NAME.test(name) && value.length >= 8) return 'secret-looking value';
  return null;
}

function checkEnvFile(file, out, ignored) {
  const { path, text } = file;
  if (!ENV_FILE.test(path) || ENV_EXAMPLE.test(path)) return;
  const lines = text.split(/\r?\n/);
  let firstSecretLine = 0;
  lines.forEach((l, i) => {
    const m = l.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'#\s]*)/);
    if (!m) return;
    const [, name, value] = m;
    const kind = secretValue(name, value);
    if (kind && !firstSecretLine) firstSecretLine = i + 1;
    if (PUBLIC_PREFIX.test(name)) {
      if (/SERVICE_ROLE/i.test(name) || kind === 'service_role JWT' || kind === 'Supabase secret key') out.push({ id: 'SB002', path, line: i + 1, detail: name });
      else if (kind) out.push({ id: 'SEC003', path, line: i + 1, detail: `${name} (${kind})` });
    }
  });
  if (firstSecretLine && !ignored(path)) out.push({ id: 'SEC002', path, line: firstSecretLine, detail: base(path) });
}

function checkSql(files, out) {
  const sqlFiles = files.filter((f) => /\.sql$/i.test(f.path));
  const tables = []; const rlsOn = new Set(); const userTables = new Set();
  const policies = [];
  for (const f of sqlFiles) {
    const sql = stripSqlComments(f.text); const line = lineIndex(f.text);
    for (const m of sql.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?((?:"?[\w]+"?\.)?"?[\w]+"?)\s*\(([\s\S]*?)\)\s*;/gi)) {
      const { schema, name } = splitName(m[1]);
      if (schema !== 'public') continue;
      tables.push({ name, path: f.path, line: line(m.index) });
      if (/\b(user_id|owner_id|profile_id|author_id|created_by|account_id)\b|references\s+auth\.users/i.test(m[2])) userTables.add(name);
    }
    for (const m of sql.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"?[\w]+"?\.)?"?[\w]+"?)\s+(?:enable|force)\s+row\s+level\s+security/gi)) rlsOn.add(splitName(m[1]).name);
    for (const m of sql.matchAll(/create\s+policy\s+("[^"]*"|[\w]+)\s+on\s+((?:"?[\w]+"?\.)?"?[\w]+"?)([\s\S]*?);/gi)) {
      const body = m[3].toLowerCase();
      const cmd = (body.match(/\bfor\s+(select|insert|update|delete|all)\b/) || [, 'all'])[1];
      const toM = body.match(/\bto\s+([\w\s,"]+?)(?=\s+using\b|\s+with\b|$)/);
      const roles = toM ? toM[1].split(',').map((r) => r.replace(/"/g, '').trim()) : ['public'];
      const usingTrue = /using\s*\(\s*true\s*\)/.test(body); const checkTrue = /with\s+check\s*\(\s*true\s*\)/.test(body);
      policies.push({ policy: m[1].replace(/"/g, ''), table: splitName(m[2]).name, cmd, roles, usingTrue, checkTrue, path: f.path, line: line(m.index) });
    }
    // SECURITY DEFINER functions: look from each "create function" to the next "create"
    const starts = [...sql.matchAll(/create\s+(?:or\s+replace\s+)?function\s+((?:"?[\w]+"?\.)?"?[\w]+"?)/gi)];
    starts.forEach((m, i) => {
      const end = i + 1 < starts.length ? starts[i + 1].index : sql.length;
      const chunk = sql.slice(m.index, end);
      const { schema, name } = splitName(m[1]);
      if (schema === 'public' && /security\s+definer/i.test(chunk) && !/set\s+search_path/i.test(chunk)) out.push({ id: 'SB006', path: f.path, line: line(m.index), detail: `${name}()` });
    });
    for (const m of sql.matchAll(/(insert\s+into\s+storage\.buckets[\s\S]*?;|update\s+storage\.buckets[\s\S]*?;)/gi)) {
      if (/\bpublic\b/i.test(m[1]) && /\btrue\b/i.test(m[1])) out.push({ id: 'SB007', path: f.path, line: line(m.index), detail: (m[1].match(/'([^']+)'/) || [, 'bucket'])[1] });
    }
  }
  for (const t of tables) if (!rlsOn.has(t.name)) out.push({ id: 'SB003', path: t.path, line: t.line, detail: `public.${t.name}` });
  for (const p of policies) {
    const open = p.roles.some((r) => r === 'public' || r === 'anon');
    const writes = p.cmd !== 'select';
    if (open && (p.usingTrue || p.checkTrue)) {
      out.push({ id: 'SB004', path: p.path, line: p.line, detail: `"${p.policy}" on ${p.table} (${p.cmd}, ${p.roles.join(', ')})`, severity: writes ? 'high' : 'medium' });
    } else if (!open && p.roles.includes('authenticated') && p.usingTrue && (p.cmd === 'select' || p.cmd === 'all') && userTables.has(p.table)) {
      out.push({ id: 'SB005', path: p.path, line: p.line, detail: `"${p.policy}" on ${p.table}` });
    }
  }
}

function checkSupabaseConfig(files, out) {
  const f = files.find((x) => /(^|\/)supabase\/config\.toml$/.test(x.path));
  if (!f) return;
  let fn = null;
  f.text.split(/\r?\n/).forEach((l, i) => {
    const h = l.match(/^\s*\[functions\.([^\]]+)\]/); if (h) fn = h[1];
    if (/^\s*verify_jwt\s*=\s*false/.test(l)) out.push({ id: 'SB008', path: f.path, line: i + 1, detail: fn || 'function' });
  });
}

// ------------------------------------------------------------------ entry point
export function check(files) {
  const out = []; const notes = { anonKey: false, files: files.length, sqlFiles: 0 };
  const ignoredByGit = gitignoreMatcher(files);
  for (const f of files) {
    checkKeysInCode(f, out, notes);
    checkEnvFile(f, out, ignoredByGit);
  }
  notes.sqlFiles = files.filter((f) => /\.sql$/i.test(f.path)).length;
  // The SQL rules are about Supabase's exposed API: on plain Postgres or SQLite, row level security is not the protection.
  notes.supabase = files.some((f) => /(^|\/)supabase\//.test(f.path) || (base(f.path) === 'package.json' && /"@supabase\//.test(f.text)) ||
    (/\.sql$/i.test(f.path) && /\bauth\.(uid|users|jwt|role)\b|\bto\s+(anon|authenticated)\b/i.test(f.text)));
  if (notes.supabase) checkSql(files, out);
  checkSupabaseConfig(files, out);
  checkPq(files, out);
  const keep = ignoreFilter(files);
  const seen = new Set();
  const findings = out.filter(keep).filter((x) => { const k = `${x.id}|${x.path}|${x.line}|${x.detail}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .map((x) => ({ ...x, severity: x.severity || RULES[x.id].severity, title: RULES[x.id].title }))
    .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.path.localeCompare(b.path) || a.line - b.line);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((x) => x.severity === s).length]));
  return { findings, counts, notes };
}
