// Thin wrapper over @digitalbazaar/bbs-signatures' blind + pseudonym APIs
// (IETF draft-irtf-cfrg-bbs-signatures, draft-irtf-cfrg-bbs-blind-signatures
// and draft-irtf-cfrg-bbs-per-verifier-linkability, formerly the draft-kalos-*
// drafts). These APIs are implemented in the package but not exported from its
// entry point, so we import them by path.
//
// Note on the link secret: in the per-verifier draft the issuer adds its own
// entropy (nym_secret = prover_nym + signer_nym_entropy), so every credential
// gets a different link secret and a different set of site pseudonyms.
import * as bbs from './vendor/bbs-signatures/lib/index.js';
import {getCiphersuite} from './vendor/bbs-signatures/lib/bbs/ciphersuites.js';
import {
  BlindSignWithNym, BlindVerifyWithNym, NymCommit,
  ProofGenWithPseudonym, ProofVerifyWithPseudonym
} from './vendor/bbs-signatures/lib/bbs/pseudonym/interface.js';
import {generateRandomScalar, os2ip, i2osp} from './vendor/bbs-signatures/lib/bbs/util.js';

const CS = getCiphersuite('BLS12-381-SHA-256');
const enc = new TextEncoder();
export const te = s => enc.encode(s);

// ---- encoding helpers ----
export const toB64 = u8 => {
  let s = ''; for(const b of u8) s += String.fromCharCode(b);
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
};
export const fromB64 = s => {
  s = s.replaceAll('-', '+').replaceAll('_', '/');
  while(s.length % 4) s += '=';
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
};
const scalarToB64 = x => toB64(i2osp(x, CS.octet_scalar_length));
const scalarFromB64 = s => os2ip(fromB64(s));

// Attribute order is part of the credential format (see design doc).
export const ATTRS = ['age_over_16', 'age_over_18', 'age_over_21', 'expiry', 'issuer_epoch'];
export const encodeMessages = attrs => ATTRS.map(k => te(`${k}=${attrs[k]}`));

// ---- issuer ----
export async function issuerKeyGen() {
  const {secretKey, publicKey} = await bbs.generateKeyPair({ciphersuite: CS.name ?? 'BLS12-381-SHA-256'});
  return {secretKey: toB64(secretKey), publicKey: toB64(publicKey)};
}

export async function issuerBlindSign({secretKey, publicKey, commitmentWithProof, header, attrs}) {
  const SK = os2ip(fromB64(secretKey)) % CS.r;
  const signer_nym_entropy = await generateRandomScalar(CS);
  const signature = await BlindSignWithNym({
    SK, PK: fromB64(publicKey), commitment_with_proof: fromB64(commitmentWithProof),
    header: te(header), messages: encodeMessages(attrs), signer_nym_entropy, ciphersuite: CS
  });
  return {signature: toB64(signature), signerNymEntropy: scalarToB64(signer_nym_entropy)};
}

// ---- holder / wallet ----
export async function holderCommit() {
  const prover_nym = await generateRandomScalar(CS);
  const {commitment_with_proof, secret_prover_blind} = await NymCommit({prover_nym, ciphersuite: CS});
  return {
    proverNym: scalarToB64(prover_nym),
    secretProverBlind: scalarToB64(secret_prover_blind),
    commitmentWithProof: toB64(commitment_with_proof)
  };
}

// Checks the issuer's signature and derives the link secret (nym_secret).
export async function holderFinalize({publicKey, signature, header, attrs, proverNym, signerNymEntropy, secretProverBlind}) {
  const {verified, nym_secret} = await BlindVerifyWithNym({
    PK: fromB64(publicKey), signature: fromB64(signature), header: te(header),
    messages: encodeMessages(attrs), committed_messages: [],
    prover_nym: scalarFromB64(proverNym), signer_nym_entropy: scalarFromB64(signerNymEntropy),
    secret_prover_blind: scalarFromB64(secretProverBlind), ciphersuite: CS
  });
  if(!verified) throw new Error('Issuer signature did not verify');
  return {linkSecret: scalarToB64(nym_secret)};
}

// Builds an unlinkable presentation: reveals only `disclose` attributes,
// binds the site's challenge, and derives the per-site pseudonym.
export async function holderPresent({publicKey, signature, header, attrs, linkSecret, secretProverBlind, siteId, challenge, disclose}) {
  const disclosed_indexes = disclose.map(k => {
    const i = ATTRS.indexOf(k); if(i < 0) throw new Error(`Unknown attribute ${k}`); return i;
  }).sort((a, b) => a - b);
  const {proof, pseudonym} = await ProofGenWithPseudonym({
    PK: fromB64(publicKey), signature: fromB64(signature), header: te(header), ph: te(challenge),
    nym_secret: scalarFromB64(linkSecret), context_id: te(siteId),
    messages: encodeMessages(attrs), disclosed_indexes,
    secret_prover_blind: scalarFromB64(secretProverBlind), ciphersuite: CS
  });
  const disclosed = {};
  for(const i of disclosed_indexes) disclosed[ATTRS[i]] = String(attrs[ATTRS[i]]);
  return {proof: toB64(proof), pseudonym: toB64(pseudonym instanceof Uint8Array ? pseudonym : CS.point_to_octets_E1(pseudonym)), disclosed};
}

// ---- verifier ----
export async function verifyPresentation({publicKey, header, proof, pseudonym, siteId, challenge, disclosed}) {
  const keys = Object.keys(disclosed);
  const disclosed_indexes = keys.map(k => ATTRS.indexOf(k));
  if(disclosed_indexes.some(i => i < 0)) return false;
  const order = disclosed_indexes.map((i, n) => [i, keys[n]]).sort((a, b) => a[0] - b[0]);
  try {
    return await ProofVerifyWithPseudonym({
      PK: fromB64(publicKey), proof: fromB64(proof), header: te(header), ph: te(challenge),
      pseudonym: fromB64(pseudonym), context_id: te(siteId), L: ATTRS.length,
      disclosed_messages: order.map(([, k]) => te(`${k}=${disclosed[k]}`)),
      disclosed_committed_messages: [], disclosed_indexes: order.map(([i]) => i),
      disclosed_committed_indexes: [], ciphersuite: CS
    });
  } catch {
    return false;
  }
}
