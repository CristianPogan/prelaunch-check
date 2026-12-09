// Terminal report. Secrets are already masked by the rules.
import { RULES, SEVERITIES } from './rules.js';

const C = { critical: '\x1b[1;31m', high: '\x1b[31m', medium: '\x1b[33m', info: '\x1b[36m', dim: '\x1b[2m', bold: '\x1b[1m', green: '\x1b[32m', reset: '\x1b[0m' };

export function formatText(result, { color = true } = {}) {
  const c = (k, s) => (color ? C[k] + s + C.reset : s);
  const { findings, counts, notes } = result;
  const lines = [];
  lines.push(c('bold', 'prelaunch-check') + c('dim', ` · ${notes.files} file${notes.files === 1 ? '' : 's'} read locally, ${notes.sqlFiles} SQL file${notes.sqlFiles === 1 ? '' : 's'} · nothing was sent anywhere`));
  lines.push('');
  if (!findings.length) {
    lines.push(c('green', '✓ No known launch-blocking mistakes found.'));
    lines.push(c('dim', '  This checks the code only. Test the live app signed out too: open it in a private window and see what the Network tab returns.'));
  }
  for (const sev of SEVERITIES) {
    const group = findings.filter((f) => f.severity === sev);
    if (!group.length) continue;
    lines.push(c(sev, `${sev.toUpperCase()} (${group.length})`));
    let lastId = null;
    for (const f of group) {
      const r = RULES[f.id];
      if (f.id !== lastId) {
        lines.push(`  ${c('bold', f.id)} ${r.title}`);
        lines.push(c('dim', `    Why: ${r.why}`));
        lines.push(c('dim', `    Fix: ${r.fix}`));
        lines.push(c('dim', `    More: ${r.guide}`));
        lastId = f.id;
      }
      lines.push(`    → ${f.path}:${f.line}  ${f.detail}`);
    }
    lines.push('');
  }
  if (notes.sqlFiles && !notes.supabase) lines.push(c('dim', 'Note: No Supabase project found (no supabase/ folder, @supabase package or auth.* in SQL), so the row level security checks were skipped.'));
  if (notes.anonKey) lines.push(c('dim', 'Note: your Supabase anon (publishable) key is in the front end. That is expected: it is public by design, and row level security is what protects the data.'));
  lines.push(`${c('bold', 'Summary:')} ${SEVERITIES.map((s) => `${counts[s]} ${s}`).join(', ')}`);
  lines.push(c('dim', 'Silence a finding: add "prelaunch-check-ignore SB003" in a comment on that line, or list it in .prelaunchcheckignore.'));
  lines.push(c('dim', 'Want a person to review the whole app before launch? https://www.pogan-cristian.com/vibe-coded-app-security'));
  return lines.join('\n');
}

export function exitCode(result, failOn = 'critical') {
  if (failOn === 'none') return 0;
  const limit = SEVERITIES.indexOf(failOn);
  return result.findings.some((f) => SEVERITIES.indexOf(f.severity) <= limit) ? 1 : 0;
}
