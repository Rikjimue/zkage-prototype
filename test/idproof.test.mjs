// v2 prove-to-issue circuit: real proofs with Barretenberg (about 15 s each).
//   node --test test/idproof.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {readFileSync} from 'node:fs';
import {proveId, verifyIdProof, decodePublicInputs, parseIdMessage, todayYmd, bindingFor, b64u} from '../crypto/idproof.js';

const circuit = JSON.parse(readFileSync(new URL('../circuits/id_age.json', import.meta.url), 'utf8'));
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

// Signs an ID the way mockgov/main.go does: ECDSA P-256 over SHA-256, low-S.
function govKeyPair() {
  const {privateKey, publicKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
  const {x, y} = publicKey.export({format: 'jwk'});
  return {privateKey, pub: {x, y}};
}
function makeId(gov, {birth, doc = 'TL-ABCDEF123', name = 'Alex Adult'}) {
  const msg = Buffer.alloc(52);
  msg.write('ZKID');
  msg.writeUInt32BE(birth, 4);
  msg.write(doc, 8);
  crypto.createHash('sha256').update(name).digest().copy(msg, 20);
  const sig = crypto.sign('sha256', msg, {key: gov.privateKey, dsaEncoding: 'ieee-p1363'});
  let s = BigInt('0x' + sig.subarray(32).toString('hex'));
  if(s > N / 2n) Buffer.from((N - s).toString(16).padStart(64, '0'), 'hex').copy(sig, 32);
  return {message: b64u.enc(msg), signature: b64u.enc(sig)};
}
const yearsBefore = (ymd, years) => ymd - years * 10000;

const gov = govKeyPair();
const today = todayYmd();
const binding = await bindingFor(b64u.enc(crypto.randomBytes(80)));

test('parses the signed ID layout', () => {
  const id = makeId(gov, {birth: 19960402});
  assert.deepEqual(parseIdMessage(b64u.dec(id.message)).birthdate, '1996-04-02');
  assert.equal(parseIdMessage(b64u.dec(id.message)).docNumber, 'TL-ABCDEF123');
});

let adultProof;
test('a 30-year-old proves all three thresholds without revealing the ID', async () => {
  const id = makeId(gov, {birth: yearsBefore(today, 30)});
  adultProof = await proveId({circuit, ...id, govKey: gov.pub, today, binding});
  assert.equal(await verifyIdProof({circuit, ...adultProof}), true);
  const pub = decodePublicInputs(adultProof.publicInputs);
  assert.deepEqual([pub.over16, pub.over18, pub.over21], [true, true, true]);
  assert.equal(pub.govKeyX, gov.pub.x);
  assert.equal(pub.today, today);
  assert.equal(BigInt(pub.binding), BigInt(binding));
  // Nothing from the ID message appears among the public inputs.
  const birthHex = yearsBefore(today, 30).toString(16);
  assert.ok(!adultProof.publicInputs.some(h => BigInt(h).toString(16) === birthHex));
});

test('changing any public input breaks the proof', async () => {
  for(const [i, v] of [[68, 0n], [64, BigInt(today + 1)], [65, 7n], [69, 1n], [0, 1n]]) {
    const pi = [...adultProof.publicInputs];
    pi[i] = '0x' + v.toString(16).padStart(64, '0');
    assert.equal(await verifyIdProof({circuit, proof: adultProof.proof, publicInputs: pi}), false, `public input ${i}`);
  }
});

test('the nullifier is stable per document and differs across documents', async () => {
  const id = makeId(gov, {birth: 19800101, doc: 'TL-000000001'});
  const a = await proveId({circuit, ...id, govKey: gov.pub, today, binding});
  const again = await proveId({circuit, ...id, govKey: gov.pub, today, binding: '0x99'});
  assert.equal(decodePublicInputs(a.publicInputs).nullifier, decodePublicInputs(again.publicInputs).nullifier);
  assert.notEqual(decodePublicInputs(a.publicInputs).nullifier, decodePublicInputs(adultProof.publicInputs).nullifier);
});

test('a 19-year-old is over 18 but not over 21', async () => {
  const id = makeId(gov, {birth: yearsBefore(today, 19)});
  const p = await proveId({circuit, ...id, govKey: gov.pub, today, binding});
  const pub = decodePublicInputs(p.publicInputs);
  assert.deepEqual([pub.over16, pub.over18, pub.over21], [true, true, false]);
});

test('an ID signed by another key, or edited after signing, cannot be proven', async () => {
  const other = govKeyPair();
  const id = makeId(other, {birth: 19900101});
  await assert.rejects(proveId({circuit, ...id, govKey: gov.pub, today, binding}));
  const real = makeId(gov, {birth: yearsBefore(today, 15)});
  const edited = b64u.dec(real.message);
  new DataView(edited.buffer).setUint32(4, 19700101);
  await assert.rejects(proveId({circuit, message: b64u.enc(edited), signature: real.signature, govKey: gov.pub, today, binding}));
});
