// Wallet vault: the age credential is stored encrypted in this origin's
// localStorage. The key comes from a passkey's PRF output, which the
// authenticator only releases after user verification (Windows Hello,
// Touch ID, Android biometrics, or the device PIN). Passphrase mode is a
// fallback for platforms without PRF support. It only encrypts the vault at
// rest: a passphrase can be handed over with the browser data, so it does not
// bind the credential to this device or its owner, and nobody outside the
// wallet can tell which mode was used.
//
// Honest limit: while a proof is being built, the decrypted credential is in
// this page's memory. See the README's threat model.

const CONFIG_KEY = 'zkage.vault.v1';
const CRED_KEY = 'zkage.credential.v1';
const HISTORY_KEY = 'zkage.history.v1';
const enc = new TextEncoder();
const dec = new TextDecoder();

const b64 = {
  enc(buf) {
    const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let s = ''; for(const b of u8) s += String.fromCharCode(b);
    return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  },
  dec(s) {
    s = s.replaceAll('-', '+').replaceAll('_', '/');
    while(s.length % 4) s += '=';
    return Uint8Array.from(atob(s), c => c.charCodeAt(0));
  }
};
const random = n => crypto.getRandomValues(new Uint8Array(n));

export class VaultError extends Error {
  constructor(code, message) { super(message ?? code); this.code = code; }
}

export const getConfig = () => JSON.parse(localStorage.getItem(CONFIG_KEY) ?? 'null');
export const hasCredential = () => localStorage.getItem(CRED_KEY) !== null;

export function passkeysAvailable() {
  return !!(window.PublicKeyCredential && navigator.credentials?.create);
}

async function aesKeyFrom(secret, salt) {
  const ikm = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('zkage-vault-v1')},
    ikm, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}

async function prfAssertion(config) {
  const cred = await navigator.credentials.get({publicKey: {
    challenge: random(32),
    rpId: location.hostname,
    allowCredentials: [{type: 'public-key', id: b64.dec(config.credentialId)}],
    userVerification: 'required',
    timeout: 120000,
    extensions: {prf: {eval: {first: b64.dec(config.prfSalt)}}}
  }});
  const first = cred?.getClientExtensionResults()?.prf?.results?.first;
  if(!first) throw new VaultError('prf_unsupported', 'This authenticator did not return a PRF secret.');
  return new Uint8Array(first);
}

// Creates the passkey and returns the vault key. Throws prf_unsupported when
// the platform can't do PRF, so the UI can offer the passphrase fallback.
export async function setupPasskey() {
  const prfSalt = random(32);
  const kdfSalt = random(16);
  const cred = await navigator.credentials.create({publicKey: {
    rp: {name: 'ZK Age Wallet', id: location.hostname},
    user: {id: random(16), name: 'zk-age-wallet', displayName: 'ZK Age Wallet'},
    challenge: random(32),
    pubKeyCredParams: [{type: 'public-key', alg: -7}, {type: 'public-key', alg: -257}],
    authenticatorSelection: {residentKey: 'preferred', userVerification: 'required'},
    timeout: 120000,
    extensions: {prf: {eval: {first: prfSalt}}}
  }});
  const ext = cred.getClientExtensionResults()?.prf;
  if(!ext || ext.enabled === false) throw new VaultError('prf_unsupported', 'This passkey provider does not support the PRF extension.');
  const config = {
    mode: 'passkey', credentialId: b64.enc(cred.rawId),
    prfSalt: b64.enc(prfSalt), kdfSalt: b64.enc(kdfSalt), createdAt: new Date().toISOString()
  };
  // Some platforms return the PRF output at creation; others need a get().
  const secret = ext.results?.first ? new Uint8Array(ext.results.first) : await prfAssertion(config);
  localStorage.setItem(CONFIG_KEY, JSON.stringify(config));
  return aesKeyFrom(secret, kdfSalt);
}

export async function setupPassphrase(passphrase) {
  if(!passphrase || passphrase.length < 12) throw new VaultError('weak_passphrase', 'Use at least 12 characters.');
  const config = {mode: 'passphrase', kdfSalt: b64.enc(random(16)), iterations: 600000, createdAt: new Date().toISOString()};
  const key = await passphraseKey(passphrase, config);
  localStorage.setItem(CONFIG_KEY, JSON.stringify(config));
  return key;
}

async function passphraseKey(passphrase, config) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {name: 'PBKDF2', hash: 'SHA-256', salt: b64.dec(config.kdfSalt), iterations: config.iterations},
    base, {name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
}

// Unlocks the vault. In passkey mode this triggers Windows Hello / Touch ID.
export async function unlock({askPassphrase} = {}) {
  const config = getConfig();
  if(!config) throw new VaultError('no_vault', 'This wallet is not set up.');
  if(config.mode === 'passkey') {
    return aesKeyFrom(await prfAssertion(config), b64.dec(config.kdfSalt));
  }
  const pass = await askPassphrase?.();
  if(!pass) throw new VaultError('cancelled', 'Cancelled.');
  return passphraseKey(pass, config);
}

export async function storeCredential(key, credential) {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, enc.encode(JSON.stringify(credential)));
  localStorage.setItem(CRED_KEY, JSON.stringify({iv: b64.enc(iv), ct: b64.enc(ct)}));
}

export async function loadCredential(key) {
  const blob = JSON.parse(localStorage.getItem(CRED_KEY) ?? 'null');
  if(!blob) throw new VaultError('no_credential', 'No credential stored.');
  try {
    const pt = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b64.dec(blob.iv)}, key, b64.dec(blob.ct));
    return JSON.parse(dec.decode(pt));
  } catch {
    throw new VaultError('wrong_key', 'Could not unlock the credential (wrong passphrase or passkey).');
  }
}

// A non-secret summary kept in clear so the UI can show status without unlocking.
export function saveSummary(summary) { localStorage.setItem('zkage.summary.v1', JSON.stringify(summary)); }
export function getSummary() { return JSON.parse(localStorage.getItem('zkage.summary.v1') ?? 'null'); }

export function addHistory(entry) {
  const h = getHistory();
  h.unshift(entry);
  localStorage.setItem(HISTORY_KEY, JSON.stringify(h.slice(0, 50)));
}
export function getHistory() { return JSON.parse(localStorage.getItem(HISTORY_KEY) ?? '[]'); }

export function resetWallet() {
  for(const k of [CONFIG_KEY, CRED_KEY, HISTORY_KEY, 'zkage.summary.v1']) localStorage.removeItem(k);
  sessionStorage.clear();
}
