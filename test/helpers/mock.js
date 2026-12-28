// The simulator's per-device hash (internal/poller/mock.go, fnv1a32 of
// "<id>:<host>"): the stored account is read-only when it divides by 11, the
// device never answers when it divides by 17. Tests pick addresses with it.
export function seedOf(id, host) {
  let h = 2166136261;
  for (const c of `${id}:${host}`) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; }
  return h;
}

// An address in 10.<net>.x.y for which want(seed) holds.
export function hostFor(id, net, want) {
  for (let i = 1; i < 65000; i++) {
    const host = `10.${net}.${i >> 8}.${i & 255}`;
    if (want(seedOf(id, host))) return host;
  }
  throw new Error('no address found');
}

export const answers = (s) => s % 17 !== 0;
export const readOnly = (s) => s % 11 === 0 && s % 17 !== 0;
export const writable = (s) => s % 11 !== 0 && s % 17 !== 0;

// The RouterOS the simulator gives a device (internal/poller/mock.go):
// 7.24.4 stable, 7.24.1 stable, 7.23.5 long-term, 7.23.4 long-term. With the
// simulator's latest (stable 7.24.4, long-term 7.23.5) the 2nd and 4th are behind.
export const MOCK_VERSIONS = [['7.24.4', 'stable'], ['7.24.1', 'stable'], ['7.23.5', 'long-term'], ['7.23.4', 'long-term']];
export const versionOf = (s) => MOCK_VERSIONS[(s >>> 3) % 4];
export const behind = (s) => [1, 3].includes((s >>> 3) % 4);
export const upToDate = (s) => [0, 2].includes((s >>> 3) % 4);
