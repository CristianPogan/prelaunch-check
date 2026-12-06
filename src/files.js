// Reads a project folder into [{path, text}] for the rule engine. Local disk only.
import { readdirSync, statSync, readFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { SKIP_DIRS, isScannable, looksBinary } from './filter.js';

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
      if (looksBinary(text)) continue;
      files.push({ path, text });
    }
  };
  walk(root);
  return files;
}
