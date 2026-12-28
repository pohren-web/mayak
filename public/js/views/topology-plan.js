// The plan of the network map (queue 110): a picture of one's own with the
// devices where they stand. The picture is made small enough here, before it
// is sent; the server keeps it and gives it only to who sees the map.
import { t } from '../i18n.js';

const SIDE = 3000; // px of the longer side at most
const ENOUGH = 3 << 20; // bytes: a larger PNG goes as a JPEG
const WIDE = 1200; // of the plan on the map, in its units

// planSize: the plan on the map: always as wide, so that the boxes on it are
// as large in every picture
export const planSize = (p) => ({ w: WIDE, h: Math.round((WIDE * p.height) / p.width) });
export const onPlan = (at, size) => !!at && at.x >= 0 && at.y >= 0 && at.x <= size.w && at.y <= size.h;

// planPlaces: what stands on the plan, and the others in rows under it
export function planPlaces(keys, kept, size, row = 8) {
  const pos = {}; const loose = [];
  for (const k of keys) if (onPlan(kept[k], size)) pos[k] = kept[k]; else loose.push(k);
  loose.forEach((k, i) => { pos[k] = { x: 80 + (i % row) * 144, y: size.h + 90 + Math.floor(i / row) * 104 }; });
  return { pos, loose };
}

// smaller: any picture the browser reads as a PNG or a JPEG of a sane size
export async function smaller(file) {
  let picture;
  try { picture = await createImageBitmap(file); } catch { throw new Error(t('This is not a picture the browser can read: a PNG or a JPEG is needed. Save a drawing or a PDF as a picture first.')); }
  const s = Math.min(1, SIDE / Math.max(picture.width, picture.height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(picture.width * s); canvas.height = Math.round(picture.height * s);
  const c = canvas.getContext('2d');
  c.fillStyle = '#fff'; c.fillRect(0, 0, canvas.width, canvas.height); // black lines on nothing would not be seen
  c.drawImage(picture, 0, 0, canvas.width, canvas.height);
  /** @type {(type: string, q?: number) => Promise<Blob>} */
  const as = (type, q) => new Promise((done) => { canvas.toBlob(done, type, q); });
  const png = await as('image/png');
  return png.size <= ENOUGH ? png : as('image/jpeg', 0.86);
}

// dataUrl: the policy of the page lets pictures in from here and as data: only
export const dataUrl = (blob) => new Promise((done, failed) => { const r = new FileReader(); r.onload = () => done(String(r.result)); r.onerror = () => failed(r.error); r.readAsDataURL(blob); });
