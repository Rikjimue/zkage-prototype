// End-to-end test against the running demo (./run.sh). Plays the wallet's
// role in Node with the same crypto module the browser uses.
//   npm run e2e          (safe to run while you use the demo)
//   npm run e2e:all      (also bumps the issuer epoch, revoking all credentials)
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {holderCommit, holderFinalize, holderPresent} from '../crypto/index.js';
import {proveId, bindingFor, todayYmd} from '../crypto/idproof.js';

const circuit = JSON.parse(readFileSync(new URL('../circuits/id_age.json', import.meta.url), 'utf8'));

const MOCKGOV = process.env.MOCKGOV_URL ?? 'http://localhost:4003';
const ISSUER = process.env.ISSUER_URL ?? 'http://localhost:4000';
const FORUM = process.env.FORUM_URL ?? 'http://localhost:4002';
const CELLAR = process.env.CELLAR_URL ?? 'http://localhost:4004';
const ADMIN = process.env.ADMIN_TOKEN ?? 'dev-admin-token';
const MAX = Number(process.env.MAX_ACCOUNTS ?? 3);

const post = async (url, body, headers = {}) => {
  const r = await fetch(url, {method: 'POST', headers: {'content-type': 'application/json', ...headers}, body: JSON.stringify(body)});
  return {status: r.status, body: await r.json()};
};
const yearsAgo = (y, extraDays = 0) => {
  const d = new Date(); d.setUTCFullYear(d.getUTCFullYear() - y); d.setUTCDate(d.getUTCDate() - extraDays);
  return d.toISOString().slice(0, 10);
};
const tag = Math.random().toString(36).slice(2, 7);
let passed = 0;
async function check(name, fn) {
  await fn();
  passed++;
  console.log(`  ✓ ${name}`);
}

async function mockId(name, birthdate) {
  const r = await post(`${MOCKGOV}/mock-id`, {name, birthdate});
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body;
}

let govKey;
// v2 issuance: prove over the test ID, send only the proof.
async function idProofFor(mock, commitment) {
  govKey ??= await (await fetch(`${MOCKGOV}/keys`)).json();
  return proveId({circuit, message: mock.message, signature: mock.signature,
    govKey: {x: govKey.x, y: govKey.y}, today: todayYmd(), binding: await bindingFor(commitment)});
}

async function issue(mock, {tamper} = {}) {
  const c = await holderCommit();
  let p = await idProofFor(mock, c.commitmentWithProof);
  let body = {id_proof: {proof: p.proof, public_inputs: p.publicInputs}, commitment_with_proof: c.commitmentWithProof};
  if(tamper) body = tamper(body);
  const r = await post(`${ISSUER}/issue`, body);
  if(r.status !== 200) return {error: r};
  const iss = r.body;
  const {linkSecret} = await holderFinalize({
    publicKey: iss.public_key, signature: iss.signature, header: iss.header, attrs: iss.attrs,
    proverNym: c.proverNym, signerNymEntropy: iss.signer_nym_entropy, secretProverBlind: c.secretProverBlind
  });
  return {...iss, linkSecret, secretProverBlind: c.secretProverBlind};
}

const present = (cred, siteId, challenge, disclose) => holderPresent({
  publicKey: cred.public_key, signature: cred.signature, header: cred.header, attrs: cred.attrs,
  linkSecret: cred.linkSecret, secretProverBlind: cred.secretProverBlind, siteId, challenge, disclose
}).then(p => ({issuer_id: cred.issuer_id, ...p}));

// A site's pseudonym context is its public origin. In server mode the test
// talks to the forums directly (FORUM_URL=http://127.0.0.1:4002) while their
// origins are https://forum.<domain>: set FORUM_ORIGIN / CELLAR_ORIGIN.
const ORIGIN = {[FORUM]: process.env.FORUM_ORIGIN ?? FORUM, [CELLAR]: process.env.CELLAR_ORIGIN ?? CELLAR};

async function signup(site, username, cred, {minAge, proofSite, mutate} = {}) {
  const ch = await (await fetch(`${site}/api/age/challenge`)).json();
  minAge ??= ch.min_age;
  let p = await present(cred, ORIGIN[proofSite ?? site], ch.challenge, [`age_over_${minAge}`, 'expiry', 'issuer_epoch']);
  if(mutate) p = mutate(p);
  const r = await post(`${site}/api/signup`, {username, challenge: ch.challenge, presentation: p});
  return {...r.body, status: r.status, presentation: p, challenge: ch.challenge};
}

console.log('ZK age demo end-to-end test');

// Unique names so the per-document limit doesn't carry over between runs.
const adultId = await mockId(`Alex Adult ${tag}`, yearsAgo(30));
console.log('  (each credential needs a ZK proof over the test ID: ~15 s)');
const adult = await issue(adultId);
const teen = await issue(await mockId(`Taylor Nineteen ${tag}`, yearsAgo(19)));
const teenCommitment = (await holderCommit()).commitmentWithProof;

await check('issuer sets age flags without putting the birthdate in the credential', () => {
  assert.equal(adult.attrs.age_over_21, true);
  assert.equal(teen.attrs.age_over_18, true);
  assert.equal(teen.attrs.age_over_21, false);
  assert.deepEqual(Object.keys(adult.attrs).sort(), ['age_over_16', 'age_over_18', 'age_over_21', 'expiry', 'issuer_epoch']);
});

let forumPseudonym;
await check(`one credential opens ${MAX} forum accounts, then hits the cap`, async () => {
  for(let i = 1; i <= MAX; i++) {
    const r = await signup(FORUM, `alex_${tag}_${i}`, adult);
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.accounts_used, i);
    forumPseudonym = r.presentation.pseudonym;
  }
  const r = await signup(FORUM, `alex_${tag}_x`, adult);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'limit_reached');
});

await check('a second site sees a different, unlinkable pseudonym', async () => {
  const r = await signup(CELLAR, `alex_${tag}`, adult);
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.notEqual(r.presentation.pseudonym, forumPseudonym);
});

await check('each proof is fresh: same site, same pseudonym, different proof bytes', async () => {
  const a = await present(adult, FORUM, 'c1', ['age_over_18']);
  const b = await present(adult, FORUM, 'c2', ['age_over_18']);
  assert.equal(a.pseudonym, b.pseudonym);
  assert.notEqual(a.proof, b.proof);
});

await check('a replayed proof is rejected', async () => {
  const first = await signup(FORUM, `teen_${tag}_1`, teen);
  assert.equal(first.ok, true, JSON.stringify(first));
  const r = await post(`${FORUM}/api/signup`, {username: `teen_${tag}_2`, challenge: first.challenge, presentation: first.presentation});
  assert.equal(r.body.reason, 'challenge_reused');
});

await check("a proof made for another site's context is rejected (relay attack)", async () => {
  const r = await signup(FORUM, `teen_${tag}_3`, teen, {proofSite: CELLAR});
  assert.equal(r.reason, 'invalid_proof');
});

await check('a 19-year-old cannot join the 21+ club', async () => {
  const r = await signup(CELLAR, `teen_${tag}_4`, teen);
  assert.equal(r.reason, 'age_requirement_not_met');
});

await check('flipping a disclosed value breaks the proof', async () => {
  const r = await signup(CELLAR, `teen_${tag}_5`, teen, {mutate: p => ({...p, disclosed: {...p.disclosed, age_over_21: 'true'}})});
  assert.equal(r.reason, 'invalid_proof');
});

await check('a pseudonym from another credential is rejected', async () => {
  const r = await signup(FORUM, `teen_${tag}_6`, teen, {mutate: p => ({...p, pseudonym: forumPseudonym})});
  assert.equal(r.reason, 'invalid_proof');
});

await check('an untrusted issuer is rejected', async () => {
  const r = await signup(FORUM, `teen_${tag}_7`, teen, {mutate: p => ({...p, issuer_id: 'evil-issuer'})});
  assert.equal(r.reason, 'untrusted_issuer');
});

await check('the issuer rejects an ID proof with a flipped age flag', async () => {
  const kid = await mockId(`Kim Fifteen ${tag}`, yearsAgo(15));
  const r = await issue(kid, {tamper: b => {
    const pi = [...b.id_proof.public_inputs];
    pi[67] = '0x' + '1'.padStart(64, '0'); // claim over_18
    return {...b, id_proof: {...b.id_proof, public_inputs: pi}};
  }});
  assert.equal(r.error?.status, 401, JSON.stringify(r.error?.body));
});

await check("an ID proof can't be reused with someone else's commitment", async () => {
  const r = await issue(adultId, {tamper: b => ({...b, commitment_with_proof: teenCommitment})});
  assert.equal(r.error?.status, 400, JSON.stringify(r.error?.body));
});

await check('one ID cannot mint unlimited credentials (fresh pseudonyms)', async () => {
  // adultId has been used once; the default limit is 2 per epoch. Asking the
  // mock government again returns the same document, so the same nullifier.
  const again = await mockId(`Alex Adult ${tag}`, yearsAgo(30));
  assert.equal(again.reissued, true);
  const second = await issue(again);
  assert.ok(!second.error, JSON.stringify(second.error?.body));
  const third = await issue(again);
  assert.equal(third.error?.status, 429);
});

if(!process.argv.includes('--with-revocation')) {
  console.log('  - skipped revocation check (it revokes every credential, including your demo wallet\'s); run `npm run e2e:all`');
} else await check('bumping the issuer epoch revokes old credentials', async () => {
  const r = await post(`${ISSUER}/admin/bump-epoch`, {}, {'x-admin-token': ADMIN});
  assert.equal(r.status, 200);
  await new Promise(res => setTimeout(res, 6000)); // verifier refreshes every 5 s
  const s = await signup(CELLAR, `alex_${tag}_late`, adult);
  assert.equal(s.reason, 'credential_revoked');
  // The per-document limit is per epoch, so a revoked holder can re-issue.
  const fresh = await issue(adultId);
  assert.ok(!fresh.error, JSON.stringify(fresh.error?.body));
});

console.log(`\nAll ${passed} checks passed.`);
