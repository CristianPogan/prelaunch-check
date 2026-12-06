// Which files are read. Shared by the CLI and the browser page; no Node or browser APIs here.

export const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '.nuxt', '.output', '.svelte-kit', '.vercel',
  '.netlify', 'coverage', '.turbo', '.cache', 'vendor', '.venv', 'venv', '__pycache__', '.idea', '.vscode']);
export const SKIP_FILES = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|.*\.min\.js|.*\.map)$/;
export const TEXT_EXT = /\.(m?[jt]sx?|cjs|json|sql|toml|ya?ml|vue|svelte|astro|html?|css|md|txt|py|rb|go|php|sh|conf|ini|tf|dockerfile)$|(^|\/)\.(env[\w.-]*|gitignore|prelaunchcheckignore|nvmrc|node-version)$|(^|\/)(Dockerfile[\w.-]*|sshd?_config|ssh_config|config)$/i;
export const MAX_BYTES = 2 * 1024 * 1024;

export function isScannable(path, size) {
  return TEXT_EXT.test(path) && !SKIP_FILES.test(path) && size <= MAX_BYTES && !path.split('/').some((p) => SKIP_DIRS.has(p));
}

// GitHub's "Download ZIP" and folder pickers put everything under one top folder ("my-app-main/"). Remove it,
// so paths read "supabase/migrations/…" as they do in the repository.
export function stripCommonRoot(files) {
  if (!files.length || !files.every((f) => f.path.includes('/'))) return files;
  const first = files[0].path.split('/')[0];
  if (!files.every((f) => f.path.split('/')[0] === first)) return files;
  return files.map((f) => ({ ...f, path: f.path.slice(first.length + 1) }));
}

export const looksBinary = (text) => text.slice(0, 1000).includes('\u0000');
