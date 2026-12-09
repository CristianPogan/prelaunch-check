// Browser page logic. Bundled with src/filter.js, src/rules.js and src/zip.js into one HTML file by scripts/build-web.js.
// Everything happens in this tab. No network calls; the page's Content-Security-Policy blocks them anyway.

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

function setStatus(text, kind = '') { const s = $('status'); s.textContent = text; s.className = 'status ' + kind; }

async function fromZip(file) {
  const entries = await readZip(await file.arrayBuffer(), { want: isScannable });
  const dec = new TextDecoder();
  return entries.map((e) => ({ path: e.path, text: dec.decode(e.data) }));
}

async function fromFileList(list) { // [{path, file}]
  const out = [];
  for (const { path, file } of list) if (isScannable(path, file.size)) out.push({ path, text: await file.text() });
  return out;
}

async function walkEntry(entry, prefix) {
  if (entry.isFile) return [await new Promise((res, rej) => entry.file((f) => res({ path: prefix + entry.name, file: f }), rej))];
  if (!entry.isDirectory || SKIP_DIRS.has(entry.name)) return [];
  const reader = entry.createReader(); let all = [];
  for (;;) { const batch = await new Promise((res, rej) => reader.readEntries(res, rej)); if (!batch.length) break; all = all.concat(batch); }
  const out = [];
  for (const e of all) out.push(...(await walkEntry(e, prefix + entry.name + '/')));
  return out;
}

async function run(getFiles) {
  const t0 = performance.now();
  $('results').replaceChildren();
  setStatus('Reading your files in this tab…');
  try {
    let files = stripCommonRoot(await getFiles()).filter((f) => !looksBinary(f.text));
    if (!files.length) { setStatus('No code files found. Choose the project folder, or the zip you downloaded from GitHub or Lovable.', 'warn'); return; }
    const result = check(files);
    render(result);
    const secs = ((performance.now() - t0) / 1000).toFixed(1);
    setStatus(`Read ${files.length} files (${result.notes.sqlFiles} SQL) in ${secs} s, inside this tab. Nothing was sent anywhere.`, 'ok');
    $('clear').hidden = false;
  } catch (e) {
    setStatus(e.message || String(e), 'warn');
  }
}

function render(result) {
  const box = $('results');
  const { findings, counts, notes } = result;
  const sum = el('div', 'summary');
  for (const s of SEVERITIES) { const b = el('span', 'pill ' + s, `${counts[s]} ${s}`); sum.append(b); }
  box.append(sum);
  if (!findings.length) {
    const ok = el('div', 'card clean');
    ok.append(el('h3', '', 'No known launch-blocking mistakes found.'));
    ok.append(el('p', '', 'This checks the code only. Also open your live app signed out, in a private window, and look at what the Network tab returns.'));
    box.append(ok);
  }
  const byRule = new Map();
  for (const f of findings) { if (!byRule.has(f.id + f.severity)) byRule.set(f.id + f.severity, []); byRule.get(f.id + f.severity).push(f); }
  for (const group of byRule.values()) {
    const f0 = group[0]; const r = RULES[f0.id];
    const card = el('article', 'card ' + f0.severity);
    const head = el('div', 'card__head');
    head.append(el('span', 'pill ' + f0.severity, f0.severity), el('span', 'rule', f0.id), el('h3', '', r.title));
    card.append(head);
    card.append(el('p', '', r.why));
    const fix = el('p', 'fix'); fix.append(el('strong', '', 'Fix: '), document.createTextNode(r.fix)); card.append(fix);
    const ul = el('ul', 'where');
    for (const f of group) { const li = el('li'); li.append(el('code', '', `${f.path}:${f.line}`), document.createTextNode('  ' + f.detail)); ul.append(li); }
    card.append(ul);
    const a = el('a', 'more', 'How to fix it, step by step →'); a.href = r.guide; a.target = '_blank'; a.rel = 'noopener noreferrer';
    card.append(a);
    box.append(card);
  }
  if (notes.sqlFiles && !notes.supabase) box.append(el('p', 'note', 'No Supabase project found (no supabase/ folder, @supabase package or auth.* in SQL), so the row level security checks were skipped.'));
  if (notes.anonKey) box.append(el('p', 'note', 'Your Supabase anon (publishable) key is in the front end. That is expected: it is public by design, and row level security is what protects the data.'));
}

function clearAll() {
  $('results').replaceChildren(); $('zip').value = ''; $('folder').value = '';
  setStatus('Cleared. Nothing was kept.'); $('clear').hidden = true;
}

$('zip').addEventListener('change', (e) => { const f = e.target.files[0]; if (f) run(() => fromZip(f)); });
$('folder').addEventListener('change', (e) => {
  const list = [...e.target.files].map((f) => ({ path: f.webkitRelativePath || f.name, file: f }));
  run(() => fromFileList(list));
});
$('clear').addEventListener('click', clearAll);
const drop = $('drop');
['dragenter', 'dragover'].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach((t) => drop.addEventListener(t, () => drop.classList.remove('over')));
drop.addEventListener('drop', (e) => {
  e.preventDefault();
  const items = [...(e.dataTransfer.items || [])];
  const entries = items.map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
  const files = [...e.dataTransfer.files];
  if (files.length === 1 && /\.zip$/i.test(files[0].name)) return run(() => fromZip(files[0]));
  if (entries.length) return run(async () => { const all = []; for (const en of entries) all.push(...(await walkEntry(en, ''))); return fromFileList(all); });
  run(() => fromFileList(files.map((f) => ({ path: f.name, file: f }))));
});
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('drop', (e) => e.preventDefault()); // a missed drop must not open the file in the tab
