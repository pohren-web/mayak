// The installable app's icons (SPEC M13): the favicon's picture (a white
// diamond on the blue-violet gradient) as PNG, drawn here without a graphics
// library. maskable: the whole square is filled and the diamond stays inside
// the safe circle. `node scripts/app-icons.mjs` rewrites public/icons/*.png.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const c = Buffer.alloc(4); c.writeUInt32BE(crc(td));
  return Buffer.concat([len, td, c]);
}

export function icon(size, { maskable = false } = {}) {
  const S = 4; // samples per side for smooth edges
  const radius = maskable ? 0 : size * 0.25;
  const half = size * (maskable ? 0.26 : 0.32); // the diamond's half-diagonal
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    for (let x = 0; x < size; x++) {
      let bg = 0; let fg = 0;
      for (let sy = 0; sy < S; sy++) for (let sx = 0; sx < S; sx++) {
        const px = x + (sx + 0.5) / S; const py = y + (sy + 0.5) / S;
        const dx = Math.max(radius - px, 0, px - (size - radius)); const dy = Math.max(radius - py, 0, py - (size - radius));
        if (dx * dx + dy * dy > radius * radius && radius > 0 && dx > 0 && dy > 0) continue;
        bg++;
        if (Math.abs(px - size / 2) / half + Math.abs(py - size / 2) / (half * 1.12) <= 1) fg++;
      }
      const tt = (x + y) / (2 * size); // the gradient along the diagonal
      const r = 0x2f + (0xa3 - 0x2f) * tt; const g = 0x81 + (0x71 - 0x81) * tt; const b = 0xf7;
      const a = bg / (S * S); const w = bg ? fg / bg : 0;
      const o = y * (size * 4 + 1) + 1 + x * 4;
      raw[o] = Math.round(r + (255 - r) * w); raw[o + 1] = Math.round(g + (255 - g) * w); raw[o + 2] = Math.round(b + (255 - b) * w);
      raw[o + 3] = Math.round(a * 255);
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })), chunk('IEND', Buffer.alloc(0))]);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dir = path.join(ROOT, 'public', 'icons');
  fs.mkdirSync(dir, { recursive: true });
  for (const [name, size, maskable] of [['icon-192.png', 192, false], ['icon-512.png', 512, false], ['maskable-512.png', 512, true], ['apple-touch-icon.png', 180, true]]) {
    fs.writeFileSync(path.join(dir, name), icon(size, { maskable }));
    console.log('wrote', name);
  }
}
