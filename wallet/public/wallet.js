import config from '/config.js';
import {holderCommit, holderFinalize} from '/zkage-crypto.js';
import * as vault from '/vault.js';

const $ = id => document.getElementById(id);
const MOCK_ID_KEY = 'zkage.pendingMockId';

function toast(msg, kind = 'info') {
  const t = $('toast');
  t.textContent = msg;
  t.className = `toast ${kind}`;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, kind === 'err' ? 7000 : 4000);
}

async function busy(btn, fn, label = 'Working…') {
  const original = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try { return await fn(); }
  catch (e) { toast(e.message ?? String(e), 'err'); console.error(e); }
  finally { btn.disabled = false; btn.textContent = original; }
}

// Holds the unlocked vault key between setup steps only.
let sessionKey = null;

function renderCard(summary, cfg) {
  const card = $('agecard');
  card.dataset.state = summary ? 'ready' : 'empty';
  $('cred-mode').textContent = !cfg ? 'Not set up'
    : cfg.mode === 'passkey' ? 'Passkey' : 'Passphrase';
  $('cred-flags').replaceChildren(...[16, 18, 21].map(n => {
    const el = document.createElement('span');
    const ok = summary?.attrs[`age_over_${n}`];
    el.className = `flag ${!summary ? '' : ok ? 'yes' : 'no'}`;
    el.textContent = `${n}+`;
    el.title = !summary ? '' : `Over ${n}: ${ok ? 'yes' : 'no'}`;
    return el;
  }));
  $('cred-issuer').textContent = summary?.issuer_id ?? '—';
  $('cred-epoch').textContent = summary?.attrs.issuer_epoch ?? '—';
  $('cred-expiry').textContent = summary?.attrs.expiry ?? '—';
}

function render() {
  $('origin').textContent = location.host;
  const summary = vault.getSummary();
  const cfg = vault.getConfig();
  const hasCred = !!summary && vault.hasCredential();
  renderCard(hasCred ? summary : null, cfg);
  $('credential-view').hidden = !hasCred;
  $('setup').hidden = hasCred;

  if(!hasCred) {
    const mock = JSON.parse(sessionStorage.getItem(MOCK_ID_KEY) ?? 'null');
    setStep(1, cfg ? 'done' : 'active');
    setStep(2, !cfg ? 'locked' : mock ? 'done' : 'active');
    setStep(3, cfg && mock ? 'active' : 'locked');
    if(cfg) {
      $('step-1-done').hidden = false;
      $('step-1-done').textContent = cfg.mode === 'passkey'
        ? 'Protected with a passkey. Unlock with Windows Hello, Touch ID or your device PIN.'
        : 'Protected with a passphrase.';
    }
    $('issue-pass').hidden = !(cfg?.mode === 'passphrase' && !sessionKey);
    $('issue-pass').required = !$('issue-pass').hidden;
    if(mock) showIdCard(mock.preview);
    return;
  }

  $('demo-sites').replaceChildren(...config.demoSites.map(s => {
    const a = document.createElement('a');
    a.className = 'site';
    a.href = s.url;
    a.target = '_blank';
    a.rel = 'noopener';
    a.innerHTML = '<span class="site-age"></span><span class="site-text"><strong></strong><span></span></span><span class="site-go" aria-hidden="true">→</span>';
    a.querySelector('.site-age').textContent = `${s.minAge}+`;
    a.querySelector('strong').textContent = s.name;
    a.querySelector('.site-text span').textContent = new URL(s.url).host;
    return a;
  }));

  const h = vault.getHistory();
  $('history').replaceChildren(...(h.length ? h : [null]).map(e => {
    const li = document.createElement('li');
    if(!e) { li.className = 'empty'; li.textContent = 'No proofs yet. Join one of the sites above.'; return li; }
    li.innerHTML = '<span class="h-site"></span><time></time><span class="h-what"></span>';
    li.querySelector('.h-site').textContent = new URL(e.site).host;
    li.querySelector('.h-what').textContent = `Shared ${e.shared.join(', ')}`;
    li.querySelector('time').textContent = new Date(e.at).toLocaleString(undefined, {dateStyle: 'medium', timeStyle: 'short'});
    return li;
  }));
}

function setStep(n, state) {
  const el = $(`step-${n}`);
  el.dataset.state = state;
  for(const c of el.querySelectorAll('button, input')) c.disabled = state === 'locked';
}

function showIdCard(p) {
  const card = $('idcard');
  card.hidden = false;
  card.innerHTML = `
    <div class="idc-top"><span>Mock Government of Testland</span><span>Test ID</span></div>
    <div class="idc-name"></div>
    <div class="idc-grid">
      <div><small>Born</small><b class="idc-born"></b></div>
      <div><small>Document</small><b class="idc-doc"></b></div>
    </div>
    <div class="idc-sig">ECDSA P-256 signature · stays in this browser</div>`;
  card.querySelector('.idc-name').textContent = p.name;
  card.querySelector('.idc-born').textContent = p.birthdate;
  card.querySelector('.idc-doc').textContent = p.doc_number;
}

function progress(title, detail = '') {
  $('issue-progress').hidden = !title;
  $('progress-title').textContent = title ?? '';
  $('progress-detail').textContent = detail;
}

// ---- step 1 ----
$('btn-passkey').addEventListener('click', e => busy(e.target, async () => {
  if(!vault.passkeysAvailable()) {
    $('fallback').open = true;
    throw new Error('This browser has no passkey support. Use a passphrase instead.');
  }
  try {
    sessionKey = await vault.setupPasskey();
  } catch (err) {
    if(err.code === 'prf_unsupported') {
      $('fallback').open = true;
      throw new Error('Your passkey provider does not support the PRF extension (needs Windows 11 24H2/25H2 with the February 2026 update, macOS 15+, iOS 18+ or Android). Use a passphrase instead.');
    }
    if(err.name === 'NotAllowedError') throw new Error('Passkey setup was cancelled.');
    throw err;
  }
  toast('Wallet protected with a passkey.', 'ok');
  render();
}));

$('pass-setup').addEventListener('submit', e => {
  e.preventDefault();
  busy($('btn-passphrase'), async () => {
    if($('passphrase').value !== $('passphrase2').value) throw new Error("The passphrases don't match.");
    sessionKey = await vault.setupPassphrase($('passphrase').value);
    $('passphrase').value = $('passphrase2').value = '';
    toast('Wallet protected with a passphrase.', 'ok');
    render();
  });
});

// ---- step 2 ----
$('mock-form').addEventListener('submit', e => {
  e.preventDefault();
  busy(e.submitter, async () => {
    const r = await fetch(`${config.mockGovUrl}/mock-id`, {
      method: 'POST', headers: {'content-type': 'application/json'},
      body: JSON.stringify({name: $('mock-name').value, birthdate: $('mock-birthdate').value})
    });
    const body = await r.json();
    if(!r.ok) throw new Error(body.error ?? 'Mock government refused the request.');
    sessionStorage.setItem(MOCK_ID_KEY, JSON.stringify(body));
    toast(body.reissued ? 'You already have a test ID; here it is again.' : 'Test ID issued.', 'ok');
    render();
  });
});

// ---- step 3: prove-to-issue ----
$('issue-form').addEventListener('submit', e => {
  e.preventDefault();
  busy($('btn-issue'), async () => {
    const mock = JSON.parse(sessionStorage.getItem(MOCK_ID_KEY) ?? 'null');
    if(!mock?.message) throw new Error('Get a test ID first.');
    try {
      // The vault must be unlocked to store the credential.
      const key = sessionKey ?? await vault.unlock({askPassphrase: async () => $('issue-pass').value});

      progress('Loading the prover', 'About 12 MB, from this wallet only.');
      const zk = await import('/zk/idproof.js');
      await zk.initZk();
      const [circuit, gov] = await Promise.all([
        fetch('/zk/id_age.json').then(r => r.json()),
        fetch(`${config.mockGovUrl}/keys`).then(r => r.json())
      ]);

      const c = await holderCommit();
      const started = Date.now();
      const tick = setInterval(() => progress('Proving your age', `Your ID stays here. ${Math.round((Date.now() - started) / 1000)} s…`), 1000);
      let idProof;
      try {
        progress('Proving your age', 'Your ID stays here. This takes 15–40 seconds.');
        idProof = await zk.proveId({
          circuit, message: mock.message, signature: mock.signature,
          govKey: {x: gov.x, y: gov.y}, today: zk.todayYmd(),
          binding: await zk.bindingFor(c.commitmentWithProof)
        });
      } finally {
        clearInterval(tick);
      }

      progress('Asking the issuer to sign', 'It receives the proof, never the ID.');
      const r = await fetch(`${config.issuerUrl}/issue`, {
        method: 'POST', headers: {'content-type': 'application/json'},
        body: JSON.stringify({id_proof: {proof: idProof.proof, public_inputs: idProof.publicInputs}, commitment_with_proof: c.commitmentWithProof})
      });
      const iss = await r.json();
      if(!r.ok) throw new Error(iss.error ?? 'Issuer refused the request.');

      // Checks the issuer's signature and derives the link secret locally.
      const {linkSecret} = await holderFinalize({
        publicKey: iss.public_key, signature: iss.signature, header: iss.header, attrs: iss.attrs,
        proverNym: c.proverNym, signerNymEntropy: iss.signer_nym_entropy, secretProverBlind: c.secretProverBlind
      });
      await vault.storeCredential(key, {
        version: 2, issuer_id: iss.issuer_id, issuer_url: iss.issuer_url, public_key: iss.public_key,
        header: iss.header, attrs: iss.attrs, signature: iss.signature,
        link_secret: linkSecret, secret_prover_blind: c.secretProverBlind, issued_at: new Date().toISOString()
      });
      vault.saveSummary({issuer_id: iss.issuer_id, attrs: iss.attrs});
      sessionStorage.removeItem(MOCK_ID_KEY); // the wallet keeps no copy of the ID
      sessionKey = null;
      $('issue-pass').value = '';
      toast('Age credential stored. The issuer never saw your ID.', 'ok');
      render();
    } finally {
      progress(null);
    }
  }, 'Working…');
});

$('reset').addEventListener('click', () => {
  if(!confirm('Delete the credential and wallet settings from this browser? The passkey itself stays in your OS; remove it there if you like.')) return;
  vault.resetWallet();
  sessionKey = null;
  render();
});

window.addEventListener('storage', render);
render();
