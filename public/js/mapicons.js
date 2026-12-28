// The drawings of the network map (SPEC M12), our own: one line drawing of
// 24 × 24 for each kind of device and of connected thing.
const NS = 'http://www.w3.org/2000/svg';

export const ICONS = {
  router: 'M12 3v6M12 15v6M3 12h6M15 12h6M9.8 5.2 12 3l2.2 2.2M9.8 18.8 12 21l2.2-2.2M5.2 9.8 3 12l2.2 2.2M18.8 9.8 21 12l-2.2 2.2',
  switch: 'M3 7h18v10H3zM6.5 13.5V11h2.2v2.5M11 13.5V11h2.2v2.5M15.5 13.5V11h2.2v2.5',
  ap: 'M5 17h14M8 17a4 4 0 0 1 8 0M7.6 10.4a6.2 6.2 0 0 1 8.8 0M4.8 7.4a10.2 10.2 0 0 1 14.4 0',
  'router-desk': 'M4 13h16v6H4zM7 16h.1M10 16h.1M7 13V6M17 13V6',
  'router-rack': 'M2.5 8h19v8h-19zM5 12h.1M7.5 12h.1M11 13.5v-3h2.2v3M15 13.5v-3h2.2v3M2.5 5v14M21.5 5v14',
  'switch-sfp': 'M2.5 7h19v10h-19zM5 13.5V11h2v2.5M9 13.5V11h2v2.5M14 10.2h5v3.6h-5zM16.5 10.2v3.6',
  'ap-ceiling': 'M4 6h16M6 6c0 4.5 2.6 7 6 7s6-2.5 6-7M8.6 16.4a5.2 5.2 0 0 0 6.8 0M6.4 19.2a9 9 0 0 0 11.2 0',
  'ap-outdoor': 'M6 3v18M6 6h3v9H6M12.5 7.6a4 4 0 0 1 0 5.8M15.4 5.2a8 8 0 0 1 0 10.6M18.4 3a12 12 0 0 1 0 15',
  lte: 'M4 20v-3M8.5 20v-6M13 20v-9.500M17.500 20V7M3 5h6M6 5v5',
  provider: 'M7 18a4 4 0 0 1-.5-8A5.5 5.5 0 0 1 17 8.6 4.7 4.7 0 0 1 17 18z',
  site: 'M4 20V9l8-5 8 5v11zM9.5 20v-6h5v6',
  pc: 'M3 5h18v11H3zM9 20h6M12 16v4',
  phone: 'M4 9c0-5 16-5 16 0v2h-4V9H8v2H4zM7 13h10l2 7H5z',
  printer: 'M7 8V4h10v4M7 16H4V8h16v8h-3M7 13h10v7H7z',
  server: 'M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5h.1M7.5 16.5h.1',
  mobile: 'M7 3h10v18H7zM11 18h2',
  camera: 'M3 8h12v8H3zM15 11l6-3v8l-6-3',
  tv: 'M3 5h18v12H3zM8 21h8',
  vm: 'M4 8h12v12H4zM8 8V4h12v12h-4',
  other: 'M12 4a8 8 0 1 0 .1 0M12 8v4M12 15.5v.1',
  '': 'M12 4a8 8 0 1 0 .1 0M9.7 9.8a2.4 2.4 0 1 1 3.2 2.3c-.7.3-.9.7-.9 1.4M12 16.4v.1',
};

// deviceIcon: the drawing of a device by its role and model, as MikroTik names
// its models; what is not known keeps the drawing of its role
export function deviceIcon(role, board = '') {
  if (/\b(LTE|5G|Chateau)|LtAP|\bLT\d/i.test(board)) return 'lte';
  if (/\b(cAP|cAPGi)/i.test(board) && !/\bwAP/i.test(board)) return 'ap-ceiling';
  if (/\bwAP|\bSXT|\bLHG|\bDISC|OmniTIK|NetMetal|NetBox|Groove|Metal|BaseBox|mANTBox|QRT|Cube|\bmAP/i.test(board)) return 'ap-outdoor';
  if (role === 'switch') return /^(CRS|CSS).*[+S]/i.test(board) && /\dS/i.test(board) ? 'switch-sfp' : 'switch';
  if (role === 'router' || !role) return /\bCCR|RB1100|RB[34]011|RB5009|\bCHR|x86/i.test(board) ? 'router-rack' : /\bh[AE][PX]|hAP|\bRB\d|L009|\bRB/i.test(board) ? 'router-desk' : role;
  return role;
}

// iconEl: a drawing in a line of text.
export function iconEl(kind) {
  const svg = document.createElementNS(NS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', class: 'map-ic', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
  const p = document.createElementNS(NS, 'path');
  p.setAttribute('d', ICONS[kind] ?? ICONS['']);
  svg.append(p);
  return svg;
}
