// Consent popup. A site opens this window via agecheck.js and sends
// {challenge, min_age} by postMessage. The pseudonym context is the
// *verified* origin of the opener (event.origin), never a value the site
// supplies, so one site cannot borrow another site's pseudonym space.
import {holderPresent} from '/zkage-crypto.js';
import * as vault from '/vault.js';

const $ = id => document.getElementById(id);
const show = id => {
  for(const s of ['waiting', 'no-opener', 'no-credential', 'request', 'done']) $(s).hidden = s !== id;
};
const opener = window.opener;
let request = null; // {origin, challenge, minAge}
let finished = false;

function reply(msg) {
  if(!request || finished) return;
  finished = true;
  opener?.postMessage(msg, request.origin);
}

if(!opener) {
  show('no-opener');
} else {
  // Announce readiness until the site's request arrives (it may still be
  // fetching its challenge when this page loads).
  const ping = setInterval(() => opener.postMessage({type: 'zkage_ready'}, '*'), 250);
  opener.postMessage({type: 'zkage_ready'}, '*');

  window.addEventListener('message', e => {
    if(e.source !== opener || request) return;
    const m = e.data ?? {};
    if(m.type !== 'zkage_request' || typeof m.challenge !== 'string') return;
    if(!/^https?:\/\//.test(e.origin)) return;
    clearInterval(ping);
    request = {origin: e.origin, challenge: m.challenge, minAge: Number(m.min_age)};
    if(![16, 18, 21].includes(request.minAge)) {
      reply({type: 'zkage_error', reason: 'unsupported_min_age'});
      window.close();
      return;
    }
    renderRequest();
  });
}

window.addEventListener('beforeunload', () => reply({type: 'zkage_error', reason: 'cancelled'}));

function renderRequest() {
  const summary = vault.getSummary();
  if(!summary || !vault.hasCredential()) {
    show('no-credential');
    return;
  }
  show('request');
  $('req-site').textContent = request.origin;
  $('req-avatar').textContent = new URL(request.origin).hostname.replace(/^www\./, '').charAt(0) || '?';
  $('req-title').textContent = `Confirm you are ${request.minAge} or older`;
  const items = [
    `Over ${request.minAge}: yes`,
    `Credential expiry month (${summary.attrs.expiry})`,
    'Issuer revocation epoch (shared by all holders)',
    'A pseudonym used only on this site'
  ];
  $('share-list').replaceChildren(...items.map(t => Object.assign(document.createElement('li'), {textContent: t})));

  const eligible = summary.attrs[`age_over_${request.minAge}`] === true;
  if(!eligible) {
    // Nothing will be sent, so don't list what "would" be shared.
    $('share').hidden = true;
    $('not-eligible').hidden = false;
    $('not-eligible').textContent = `Your credential does not show that you are ${request.minAge} or older, so there is nothing to send. Deny to tell the site.`;
    $('approve').disabled = true;
    $('unlock-note').hidden = true;
  }
  const mode = vault.getConfig()?.mode;
  $('pass-form').hidden = mode !== 'passphrase' || !eligible;
  $('unlock-note').textContent = mode === 'passkey'
    ? 'Approving asks for Windows Hello, Touch ID or your device PIN.'
    : 'Approving uses your wallet passphrase.';
}

$('deny').addEventListener('click', () => {
  const eligible = vault.getSummary()?.attrs?.[`age_over_${request.minAge}`] === true;
  reply({type: 'zkage_error', reason: eligible ? 'denied' : 'age_requirement_not_met'});
  window.close();
});
$('close-no-cred').addEventListener('click', () => {
  reply({type: 'zkage_error', reason: 'no_credential'});
  window.close();
});
$('pass-form').addEventListener('submit', e => { e.preventDefault(); $('approve').click(); });

$('approve').addEventListener('click', async () => {
  const btn = $('approve');
  btn.disabled = true;
  $('unlock-error').hidden = true;
  btn.textContent = 'Unlocking…';
  try {
    const key = await vault.unlock({askPassphrase: async () => $('pass').value});
    let cred = await vault.loadCredential(key);
    btn.textContent = 'Building proof…';
    const disclose = [`age_over_${request.minAge}`, 'expiry', 'issuer_epoch'];
    const p = await holderPresent({
      publicKey: cred.public_key, signature: cred.signature, header: cred.header, attrs: cred.attrs,
      linkSecret: cred.link_secret, secretProverBlind: cred.secret_prover_blind,
      siteId: request.origin, challenge: request.challenge, disclose
    });
    cred = null; // drop the decrypted credential
    $('pass').value = '';
    vault.addHistory({site: request.origin, at: new Date().toISOString(), shared: [`over ${request.minAge}`, 'expiry', 'epoch', 'site pseudonym']});
    reply({type: 'zkage_response', presentation: {issuer_id: vault.getSummary().issuer_id, ...p}});
    show('done');
    setTimeout(() => window.close(), 900);
  } catch (e) {
    console.error(e);
    btn.disabled = false;
    btn.textContent = 'Approve';
    // Shown inline, above the buttons, so it never covers Approve.
    const err = $('unlock-error');
    err.hidden = false;
    err.textContent = e.name === 'NotAllowedError' ? 'Unlock was cancelled.' : (e.message ?? String(e));
    $('pass').select();
  }
});
