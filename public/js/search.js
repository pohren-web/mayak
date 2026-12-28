// The quick jump (queue 112): what a typed text finds among the pages, the
// sites and the devices. Pure: no DOM, no requests (palette.js draws it).

// A text typed with the Russian or Ukrainian keyboard on, as the same keys
// give it in English: "рй-ып" is "hq-sg".
const KEYS = Object.fromEntries([...'йцукенгшщзхъфывапролджэячсмитьбюёіїє'].map((c, i) => [c, "qwertyuiop[]asdfghjkl;'zxcvbnm,.`s]'"[i]]));
export const asLatin = (s) => s.toLowerCase().replace(/[а-яёіїє]/g, (c) => KEYS[c] ?? c);

// how well one word fits an item: 0 the name begins with it, 1 a word of the
// name does, 2 it is in the name, 3 in something else of it; -1 not at all
function fit(word, item) {
  const name = item.name.toLowerCase();
  if (name.startsWith(word)) return 0;
  const at = name.indexOf(word);
  if (at > 0 && /[^\p{L}\p{N}]/u.test(name[at - 1])) return 1;
  if (at > 0) return 2;
  return (item.more || []).some((m) => m && String(m).toLowerCase().includes(word)) ? 3 : -1;
}

const KIND = { device: 0, site: 1, page: 2 };

// hits: the items every word of the text fits, the best first
export function hits(text, items, most = 12) {
  const typed = text.trim().toLowerCase();
  if (!typed) return [];
  const best = new Map();
  for (const words of new Set([typed, asLatin(typed)])) {
    for (const item of items) {
      let score = 0;
      for (const w of words.split(/\s+/)) {
        const f = fit(w, item);
        if (f < 0) { score = -1; break; }
        score = Math.max(score, f);
      }
      if (score >= 0 && !(best.get(item) <= score)) best.set(item, score);
    }
  }
  return [...best].sort(([a, x], [b, y]) => x - y || KIND[a.kind] - KIND[b.kind] || a.name.localeCompare(b.name, undefined, { numeric: true }))
    .slice(0, most).map(([item]) => item);
}

// lookable: worth asking the network for ("Where is it" takes no less than 3)
export const lookable = (text) => text.trim().length >= 3 && text.trim().length <= 64;
