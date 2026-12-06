#!/usr/bin/env node
// prelaunch-check: find the Supabase and secret-key mistakes that leak data, in your own project's code, before launch.
import { resolve } from 'node:path';
import { existsSync, statSync, readFileSync } from 'node:fs';
import { check, SEVERITIES } from '../src/rules.js';
import { readProject } from '../src/files.js';
import { formatText, exitCode } from '../src/report.js';

const args = process.argv.slice(2);
const flag = (n) => args.includes(n);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 && args[i + 1] ? args[i + 1] : d; };
const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

if (flag('--help') || flag('-h')) {
  console.log(`prelaunch-check ${pkg.version}
Usage: npx prelaunch-check [folder] [--json] [--fail-on critical|high|medium|info|none] [--no-color]

Reads the project folder (default: current folder) on this machine and reports Supabase and secret-key mistakes
that expose data. Nothing is sent anywhere. Exit code 1 when a finding at or above --fail-on (default: critical) exists.`);
  process.exit(0);
}
if (flag('--version') || flag('-v')) { console.log(pkg.version); process.exit(0); }

const failOn = opt('--fail-on', 'critical');
if (![...SEVERITIES, 'none'].includes(failOn)) { console.error(`--fail-on must be one of: ${[...SEVERITIES, 'none'].join(', ')}`); process.exit(2); }
const valueOpts = new Set(['--fail-on']);
const positional = args.filter((a, i) => !a.startsWith('-') && !valueOpts.has(args[i - 1]));
const root = resolve(positional[0] || '.');
if (!existsSync(root) || !statSync(root).isDirectory()) { console.error(`Not a folder: ${root}`); process.exit(2); }

const result = check(readProject(root));
if (flag('--json')) console.log(JSON.stringify(result, null, 2));
else console.log(formatText(result, { color: !flag('--no-color') && process.stdout.isTTY && !process.env.NO_COLOR }));
process.exit(exitCode(result, failOn));
