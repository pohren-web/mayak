// Why a device is not online, in words for a person (queue 141): what is wrong
// and what to look at, from the status and the error of the last poll. The
// error itself is what Go or the system says ("connectex: No connection could
// be made…"): the page shows it below, word for word. No DOM here.
import { t, tf } from './i18n.js';

const SERVICE = { ssh: 'ssh', rest: 'www-ssl', snmp: 'snmp' };

// { what, todo: [] }, or null: nothing better to say than the error itself.
// The method, the ports and the address are the device's as the API gives it.
export function whyNot(d, error = d.last_error || '', status = d.status) {
  const says = (re) => re.test(error);
  // the address that was tried: it may be the second one (SPEC M17.8)
  const [, triedHost, triedPort] = /\bdial (?:tcp|udp) (\S+):(\d+):/.exec(error) || [];
  const port = triedPort || { rest: d.api_port, snmp: d.snmp_port }[d.method] || d.ssh_port;
  const host = triedHost || d.host;
  const service = d.method === 'rest' && Number(port) === 80 ? 'www' : SERVICE[d.method] || 'ssh';
  const firewall = tf('On the router, let the address of the Mayak server reach port {port} (firewall, chain input).', { port });
  const otherPort = t('The router uses another port: enter it in Edit.');

  if (status === 'auth-failed') {
    return { what: t('The router answers, but does not let this account in.'), todo: [
      d.ssh_key_id ? tf('On the router, see that the user {user} has the SSH key of Mayak: /user/ssh-keys/print', { user: d.username || '' })
        : t('Check the user name and the password: enter them again in Edit.'),
      tf('On the router, see that the account is on, that its address= allows the Mayak server and that its group has the policy {policy}: /user print detail', { policy: d.method === 'rest' ? 'rest-api' : 'ssh' })] };
  }
  if (status === 'credentials-unreadable') {
    return { what: t('Mayak cannot read the password it stored for this device: the key file of Mayak is another one now.'), todo: [
      t('Mayak was moved or restored: put back the .secrets.json that belongs to this database.'),
      t('That file is lost: enter the password again in Edit.')] };
  }
  if (!['offline', 'not-accessible', 'stale', 'unknown'].includes(status)) return null;
  if (says(/^demo device/)) return { what: t('A demo device: in live mode Mayak never contacts it.'), todo: [t('It can be deleted.')] };
  if (says(/no such host|server misbehaving/)) {
    return { what: tf('The name {host} is not found.', { host: d.host }), todo: [
      t('Check the spelling of the name, or enter the IP address of the router in Edit.')] };
  }
  if (says(/HTTP response to HTTPS|answers with a redirect|does not look like a TLS/)) {
    return { what: tf('Something answers on port {port}, but it is not the REST service of RouterOS over HTTPS.', { port }), todo: [
      t('On the router, see that the service www-ssl is on, has a certificate, and on which port: /ip service print'), otherPort,
      t('Or choose the method SSH in Edit: it needs no certificate.')] };
  }
  if (says(/actively refused|connection refused/)) {
    return { what: tf('There is a device at {host}, but its port {port} is closed.', { host, port }), todo: [
      tf('On the router, see that the service {service} is on, and on which port: /ip service print', { service }), otherPort, firewall] };
  }
  if (d.method === 'snmp' && says(/no SNMP answer/)) {
    return { what: t('The router does not answer over SNMP. It keeps silent about a wrong community, too.'), todo: [
      t('On the router, see that SNMP is on: /snmp print'),
      t('Enter the community again in Edit, as it is in /snmp community print; its addresses= must allow the Mayak server.'), firewall] };
  }
  if (says(/network is unreachable|no route to host|unreachable (?:network|host)|host is down/)) {
    return { what: tf('The computer with Mayak has no way to {host}.', { host }), todo: [
      t('Check the network of this computer and the VPN to that site, if it is reached through one.'), t('Check the address in Edit.')] };
  }
  if (says(/handshake failed|\bEOF\b|connection reset|forcibly closed/)) {
    return { what: tf('Port {port} is open, but the connection breaks off before the sign-in.', { port }), todo: [
      t('After several sign-ins in a row RouterOS refuses new ones for a short time: wait a minute or two.'),
      tf('On the router, see that the service {service} is on, and on which port: /ip service print', { service }), firewall] };
  }
  if (says(/timeout|timed out|properly respond|deadline exceeded|no answer in time/)) {
    return { what: tf('No answer from {host}, port {port}.', { host, port }), todo: [
      t('See whether the router has power and its internet works, and the VPN to that site, if it is reached through one.'),
      t('Check the address in Edit.'), firewall] };
  }
  if (says(/^Mayak failed while reading/)) {
    return { what: t('An error of Mayak itself, not of the router.'), todo: [t('The log of the Mayak server has the details.')] };
  }
  if (status === 'not-accessible') {
    return { what: t('Something answers at this address, but not as a router with RouterOS 7 does.'), todo: [
      t('Check the address in Edit.'), t('On the router, see that the group of the account has the policy read: /user group print')] };
  }
  return null;
}

// The same as one text, for a dialog.
export function whyText(d, error, status) {
  const why = whyNot(d, error, status);
  return why ? `${why.what}\n\n${why.todo.map((x, i) => `${i + 1}. ${x}`).join('\n')}\n\n${tf('Word for word: {err}', { err: error })}` : tf('Failed: {err}', { err: error || status });
}
