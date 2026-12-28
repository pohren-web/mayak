// Passkeys in the browser (SPEC M1.8): the options the server sends carry
// their bytes as base64url, and so does the answer it reads.
const toBytes = (s) => {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};
const b64u = (buf) => {
  let s = '';
  for (const x of new Uint8Array(buf)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const ids = (list) => (list || []).map((c) => ({ ...c, id: toBytes(c.id) }));

// Browsers allow passkeys only in a secure context (HTTPS or localhost) and
// at a host name, never at an IP address.
export function passkeysHere() {
  const h = location.hostname;
  return !!(window.PublicKeyCredential && window.isSecureContext) && !/^\d+(\.\d+){3}$/.test(h) && !h.includes(':') && !h.startsWith('[');
}

export async function createPasskey(options) {
  const o = options.publicKey;
  const c = /** @type {any} */ (await navigator.credentials.create({ publicKey: { ...o, challenge: toBytes(o.challenge), user: { ...o.user, id: toBytes(o.user.id) }, excludeCredentials: ids(o.excludeCredentials) } }));
  return {
    id: c.id, rawId: b64u(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
    response: {
      clientDataJSON: b64u(c.response.clientDataJSON), attestationObject: b64u(c.response.attestationObject),
      transports: c.response.getTransports ? c.response.getTransports() : [],
    },
  };
}

export async function getPasskey(options) {
  const o = options.publicKey;
  const c = /** @type {any} */ (await navigator.credentials.get({ publicKey: { ...o, challenge: toBytes(o.challenge), allowCredentials: ids(o.allowCredentials) } }));
  return {
    id: c.id, rawId: b64u(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
    response: {
      clientDataJSON: b64u(c.response.clientDataJSON), authenticatorData: b64u(c.response.authenticatorData),
      signature: b64u(c.response.signature), userHandle: c.response.userHandle ? b64u(c.response.userHandle) : undefined,
    },
  };
}
