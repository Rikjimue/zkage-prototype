// Forum front end. All the zero-knowledge work happens in the wallet popup;
// this page only asks for a check and forwards the result to its backend.
const minAge = Number(document.body.dataset.minAge);

const REASONS = {
  cancelled: 'You closed the wallet before finishing.',
  denied: 'You declined the request in your wallet.',
  no_credential: 'Your wallet has no age credential yet. Set one up first.',
  age_requirement_not_met: `Your credential doesn't show you're ${minAge} or older.`,
  limit_reached: 'This credential has already opened the maximum number of accounts here.',
  username_taken: 'That username is taken.',
  bad_username: 'Usernames are 3–20 letters, numbers or underscores.',
  credential_expired: 'Your credential has expired. Get a new one in your wallet.',
  credential_revoked: 'Your credential was revoked by the issuer. Get a new one in your wallet.',
  invalid_proof: "The proof didn't verify.",
  challenge_reused: 'That proof was already used. Try again.',
  challenge_expired: 'The request timed out. Try again.',
  untrusted_issuer: "This site doesn't trust your credential's issuer.",
  popup_blocked: 'Your browser blocked the wallet popup. Allow popups for this site.',
  verifier_unavailable: 'The verifier is not responding.'
};

const statusEl = document.getElementById('status');
function show(msg, kind = 'info') {
  statusEl.hidden = false;
  statusEl.className = `status ${kind}`;
  statusEl.textContent = msg;
}

document.getElementById('join-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const btn = document.getElementById('join-btn');
  const username = document.getElementById('username').value.trim();
  btn.disabled = true;
  show('Waiting for your wallet…');
  try {
    const r = await AgeCheck.verify({
      minAge,
      challengeUrl: '/api/age/challenge',
      submitUrl: '/api/signup',
      body: {username}
    });
    if(r.ok) {
      show(`Welcome, @${r.username}! This credential has now opened ${r.accounts_used} of ${r.accounts_max} accounts here.`, 'ok');
      setTimeout(() => location.reload(), 1400);
    } else {
      show(REASONS[r.reason] ?? `Verification failed (${r.reason}).`, 'err');
    }
  } catch (err) {
    show(REASONS[err.reason] ?? err.message, 'err');
  } finally {
    btn.disabled = false;
  }
});

document.getElementById('post-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const text = document.getElementById('post-text').value;
  const r = await fetch('/api/posts', {method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify({text})});
  if(r.ok) location.reload();
  else show('Could not post.', 'err');
});

document.getElementById('logout')?.addEventListener('click', async () => {
  await fetch('/api/logout', {method: 'POST'});
  location.reload();
});
