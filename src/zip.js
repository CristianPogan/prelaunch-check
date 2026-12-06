// Minimal zip reader for the browser page (also runs in Node 18+ for tests). Uses the built-in DecompressionStream:
// no library, no network. Reads only the entries `want(name, size)` accepts, so node_modules is never inflated.

const EOCD = 0x06054b50, CEN = 0x02014b50, LOC = 0x04034b50;

async function inflateRaw(bytes) {
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const chunks = []; let total = 0;
  for (;;) { const { done, value } = await reader.read(); if (done) break; chunks.push(value); total += value.length; }
  const out = new Uint8Array(total); let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

export async function readZip(buffer, { want = () => true } = {}) {
  const u8 = new Uint8Array(buffer); const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  let eocd = -1;
  for (let i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) if (dv.getUint32(i, true) === EOCD) { eocd = i; break; }
  if (eocd < 0) throw new Error('This is not a zip file.');
  const count = dv.getUint16(eocd + 10, true); let off = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || off === 0xffffffff) throw new Error('This zip is too large (ZIP64). Choose the project folder instead, or zip it without node_modules.');
  const names = new TextDecoder();
  const out = [];
  for (let n = 0; n < count; n++) {
    if (dv.getUint32(off, true) !== CEN) throw new Error('This zip file looks damaged.');
    const flags = dv.getUint16(off + 8, true), method = dv.getUint16(off + 10, true);
    const csize = dv.getUint32(off + 20, true), usize = dv.getUint32(off + 24, true);
    const nlen = dv.getUint16(off + 28, true), xlen = dv.getUint16(off + 30, true), clen = dv.getUint16(off + 32, true);
    const local = dv.getUint32(off + 42, true);
    const name = names.decode(u8.subarray(off + 46, off + 46 + nlen));
    off += 46 + nlen + xlen + clen;
    if (name.endsWith('/') || (flags & 1) || !want(name, usize)) continue; // folders, encrypted entries, unwanted files
    if (dv.getUint32(local, true) !== LOC) continue;
    const start = local + 30 + dv.getUint16(local + 26, true) + dv.getUint16(local + 28, true);
    const raw = u8.subarray(start, start + csize);
    if (method === 0) out.push({ path: name, data: raw });
    else if (method === 8) out.push({ path: name, data: await inflateRaw(raw) });
  }
  return out;
}
