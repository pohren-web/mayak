// Which pages the menu shows to whom (queue 144): a page the server refuses to
// a role is not offered. A help, not a guard: the server decides, and a page
// opened by its address says the refusal as before. test/api/menu-roles.test.js
// compares this with what the server answers to each role. No DOM here.
const RANK = { viewer: 0, operator: 1, admin: 2, superadmin: 3 };
const NEEDS = {
  find: 'operator', commands: 'operator', templates: 'operator',
  scan: 'admin', reference: 'admin', activity: 'admin', webhooks: 'admin',
  settings: 'every site', users: 'superadmin', apikeys: 'superadmin',
};

export function mayOpen(id, user) {
  const need = NEEDS[id];
  const rank = RANK[user?.role] ?? -1;
  if (!need) return true;
  if (need === 'every site') return rank === RANK.superadmin || (rank === RANK.admin && !Array.isArray(user.siteScope)); // the settings are the whole installation's
  return rank >= RANK[need];
}
