// Reads a project folder into [{path, text}] for the rule engine. Local disk only.
import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

export const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.nuxt', '.output', '.svelte-kit', '.vercel',
  '.netlify', 'coverage', '.turbo', '.cache', 'vendor', '.venv', 'venv', '__pycache__', '.idea', '.vscode']);
export const SKIP_FILES = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|.*\.min\.js|.*\.map)$/;
export const TEXT_EXT = /\.(m?[jt]sx?|cjs|json|sql|toml|ya?ml|vue|svelte|astro|html?|css|md|txt|py|rb|go|php|sh|conf|ini)$|(^|\/)\.(env[\w.-]*|gitignore|prelaunchcheckignore)$/i;
export const MAX_BYTES = 2 * 1024 * 1024;

export function isScannable(path, size) {
  return TEXT_EXT.test(path) && !SKIP_FILES.test(path) && size <= MAX_BYTES && !path.split('/').some((p) => SKIP_DIRS.has(p));
}

export function readProject(root) {
  const files = [];
  const walk = (dir) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) walk(full); continue; }
      if (!e.isFile()) continue;
      const path = relative(root, full).split(sep).join('/');
      let size; try { size = statSync(full).size; } catch { continue; }
      if (!isScannable(path, size)) continue;
      const text = readFileSync(full, 'utf8');
      if (text.slice(0, 1000).includes('\u0000')) continue;
      files.push({ path, text });
    }
  };
  walk(root);
  return files;
}
