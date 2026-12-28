// An installation without a device (queue 141): what to do first, in place of a
// page of zeros and an empty table. sites: how many the user sees.
import { t } from '../i18n.js';
import { api } from '../api.js';
import { el } from '../util.js';
import { openDeviceModal } from './devices.js';

export function firstSteps(sites) {
  const user = api.user() || {};
  const card = (...kids) => el('div', { class: 'card', style: 'padding:18px 20px;max-width:760px' }, ...kids);
  if (!['admin', 'superadmin'].includes(user.role)) {
    return card(el('b', {}, t('There is no device you may see yet')),
      el('p', { class: 'muted', style: 'margin-bottom:0' }, t('An admin adds the devices and says which sites an account sees. If you should see some already, ask the admin to look at the sites of your account.')));
  }
  const step = (done, title, text, go, label) => el('li', { style: 'margin-bottom:14px' },
    el('b', {}, title, done ? ' ✓' : ''), el('div', { class: 'muted', style: 'font-size:13px;margin:3px 0 6px' }, text),
    el('div', { class: 'btn-row' }, typeof go === 'string' ? el('a', { class: 'btn ghost sm', href: go }, label) : el('button', { class: 'btn sm', onclick: go }, label)));
  return card(el('h2', { style: 'font-size:16px;margin:0 0 12px' }, t('Where to begin')),
    el('ol', { style: 'margin:0;padding-left:22px' },
      step(sites > 0, t('Make a site'), t('A site is a place: an office, a shop, a warehouse. By site you find devices, and by site you give people access.'), '#/sites', t('Sites')),
      step(false, t('Add the first router'), t('Its address and an account that may only read. The form shows the commands that make such an account on the router.'), () => openDeviceModal(), t('Add Device')),
      step(false, t('Then the rest'), t('Mayak looks for other MikroTik in your network: it knocks and sends no password.'), '#/scan', t('Scan Network'))));
}
