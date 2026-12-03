// Unit tests for the BBS wrapper. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import * as z from '../crypto/index.js';

const header = 'zkage/v1/test-issuer';
const attrs = {age_over_16: true, age_over_18: true, age_over_21: false, expiry: '2099-12', issuer_epoch: 1};

async function setup() {
  const issuer = await z.issuerKeyGen();
  const c = await z.holderCommit();
  const s = await z.issuerBlindSign({...issuer, commitmentWithProof: c.commitmentWithProof, header, attrs});
  const {linkSecret} = await z.holderFinalize({
    publicKey: issuer.publicKey, signature: s.signature, header, attrs,
    proverNym: c.proverNym, signerNymEntropy: s.signerNymEntropy, secretProverBlind: c.secretProverBlind
  });
  const present = (siteId, challenge, disclose = ['age_over_18', 'expiry', 'issuer_epoch']) => z.holderPresent({
    publicKey: issuer.publicKey, signature: s.signature, header, attrs, linkSecret,
    secretProverBlind: c.secretProverBlind, siteId, challenge, disclose
  });
  const verify = (p, siteId, challenge, over = {}) => z.verifyPresentation({
    publicKey: issuer.publicKey, header, proof: p.proof, pseudonym: p.pseudonym,
    siteId, challenge, disclosed: p.disclosed, ...over
  });
  return {issuer, present, verify};
}

const ctx = await setup();

test('valid presentation verifies and reveals only requested attributes', async () => {
  const p = await ctx.present('https://a.example', 'ch1');
  assert.deepEqual(p.disclosed, {age_over_18: 'true', expiry: '2099-12', issuer_epoch: '1'});
  assert.equal(await ctx.verify(p, 'https://a.example', 'ch1'), true);
});

test('pseudonym is stable per site and different across sites', async () => {
  const a1 = await ctx.present('https://a.example', 'x');
  const a2 = await ctx.present('https://a.example', 'y');
  const b = await ctx.present('https://b.example', 'z');
  assert.equal(a1.pseudonym, a2.pseudonym);
  assert.notEqual(a1.pseudonym, b.pseudonym);
  assert.notEqual(a1.proof, a2.proof);
});

test('proof is bound to its challenge and site', async () => {
  const p = await ctx.present('https://a.example', 'ch1');
  assert.equal(await ctx.verify(p, 'https://a.example', 'other'), false);
  assert.equal(await ctx.verify(p, 'https://b.example', 'ch1'), false);
});

test('changing a disclosed value or the pseudonym fails', async () => {
  const p = await ctx.present('https://a.example', 'ch1', ['age_over_21']);
  assert.equal(await ctx.verify(p, 'https://a.example', 'ch1'), true);
  assert.equal(await ctx.verify(p, 'https://a.example', 'ch1', {disclosed: {age_over_21: 'true'}}), false);
  const q = await ctx.present('https://b.example', 'ch1', ['age_over_21']);
  assert.equal(await ctx.verify(p, 'https://a.example', 'ch1', {pseudonym: q.pseudonym}), false);
});

test("another issuer's key does not verify", async () => {
  const other = await z.issuerKeyGen();
  const p = await ctx.present('https://a.example', 'ch1');
  assert.equal(await ctx.verify(p, 'https://a.example', 'ch1', {publicKey: other.publicKey}), false);
});

test('issuer rejects a malformed commitment', async () => {
  const issuer = await z.issuerKeyGen();
  const c = await z.holderCommit();
  const bad = z.fromB64(c.commitmentWithProof);
  bad[bad.length - 1] ^= 1;
  await assert.rejects(z.issuerBlindSign({...issuer, commitmentWithProof: z.toB64(bad), header, attrs}));
});
