// Issuer service (v2, prove-to-issue): blind-signs a BBS age credential after
// checking a zero-knowledge proof that the holder has a government-signed ID
// over the age thresholds. The issuer never receives the ID: no name,
// birthdate or document number reaches this process.
//
// What it does see: the three age flags (they go into the credential), the
// date the proof was made for, and a document nullifier. It stores only a
// keyed hash of the nullifier and a count, so one ID can mint at most
// MAX_ISSUANCES_PER_DOC credentials per epoch.
import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import {readFile} from 'node:fs/promises';
import {config} from '../lib/config.mjs';
import {json, readJson, cors, jsonStore, route} from '../lib/http.mjs';
import {issuerKeyGen, issuerBlindSign, ATTRS, toB64, fromB64} from '../crypto/index.js';
import {verifyIdProof, decodePublicInputs, bindingFor, todayYmd} from '../crypto/idproof.js';

const ISSUER_ID = process.env.ISSUER_ID ?? 'demo-issuer-1';
const HEADER = `zkage/v1/${ISSUER_ID}`;

const store = await jsonStore(path.join(config.dataDir, 'issuer.json'), {});
if(!store.data.publicKey) {
  Object.assign(store.data, await issuerKeyGen(), {epoch: 1, docKey: toB64(crypto.randomBytes(32))});
}
const S = store.data;
// Issuance counts per epoch: {epoch: {nullifierTag: count}}. Replaces the v1
// `issuancesByDoc`, which held an HMAC of the plaintext document number.
S.issuances ??= {};
delete S.issuancesByDoc;
await store.save();

const circuit = JSON.parse(await readFile(config.circuitFile, 'utf8'));

// --- trust in the (mock) government key, fetched like a root certificate ---
let govKey = null;
async function loadGovKey() {
  for(let i = 0; ; i++) {
    try {
      const k = await (await fetch(`${config.mockGovInternalUrl}/keys`)).json();
      if(k.alg !== 'ES256' || !k.x || !k.y) throw new Error('unexpected key format');
      govKey = k;
      console.log(`[issuer] trusting mock government key from ${config.mockGovInternalUrl}`);
      return;
    } catch {
      if(i === 0) console.log(`[issuer] waiting for mock government at ${config.mockGovInternalUrl} ...`);
      await new Promise(r => setTimeout(r, 1000));
    }
  }
}

function monthsFromNow(n, now = new Date()) {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + n, 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

// The proof is made for a date; accept yesterday, today or tomorrow (UTC) so
// time zones and clock skew don't matter.
function acceptableDates(now = Date.now()) {
  return [-1, 0, 1].map(d => todayYmd(new Date(now + d * 86400_000)));
}

function bad(msg, status = 400) {
  return Object.assign(new Error(msg), {status});
}

const nullifierTag = nullifier =>
  crypto.createHmac('sha256', fromB64(S.docKey)).update(nullifier).digest('base64url');

const handlers = {
  'GET /issuer/keys': (req, res) => json(res, 200, {
    issuer_id: ISSUER_ID,
    public_key: S.publicKey,
    header: HEADER,
    epoch: S.epoch,
    attributes: ATTRS,
    ciphersuite: 'BLS12-381-SHA-256',
    issuance: 'v2-prove-to-issue'
  }),

  'POST /issue': async (req, res) => {
    if(!govKey) throw bad('issuer not ready', 503);
    const {id_proof: idProof, commitment_with_proof: commitment} = await readJson(req);
    if(!idProof?.proof || !Array.isArray(idProof.public_inputs) || typeof commitment !== 'string') {
      throw bad('missing id_proof or commitment_with_proof');
    }

    // 1. The statement: our trusted government key, a current date, and this
    //    holder's commitment.
    let pub;
    try { pub = decodePublicInputs(idProof.public_inputs); } catch (e) { throw bad('malformed public inputs'); }
    if(pub.govKeyX !== govKey.x || pub.govKeyY !== govKey.y) throw bad('ID was not signed by a trusted government', 401);
    if(!acceptableDates().includes(pub.today)) throw bad('proof was made for a different date', 400);
    if(BigInt(pub.binding) !== BigInt(await bindingFor(commitment))) throw bad('proof is not bound to this commitment', 400);

    // 2. The proof itself.
    if(!await verifyIdProof({circuit, proof: idProof.proof, publicInputs: idProof.public_inputs})) {
      throw bad('ID proof did not verify', 401);
    }

    // 3. Limit credentials per document in this epoch. Reserve the slot before
    //    any await so parallel requests can't both pass.
    const tag = nullifierTag(pub.nullifier);
    const epochCounts = (S.issuances[S.epoch] ??= {});
    const used = epochCounts[tag] ?? 0;
    if(used >= config.maxIssuancesPerDocument) {
      throw bad('this ID has already been used for the maximum number of credentials', 429);
    }
    epochCounts[tag] = used + 1;

    const attrs = {
      age_over_16: pub.over16,
      age_over_18: pub.over18,
      age_over_21: pub.over21,
      expiry: monthsFromNow(12),
      issuer_epoch: S.epoch
    };

    // 4. Blind-sign. The commitment hides the holder's part of the link
    //    secret; the library checks the holder's proof of knowledge of it.
    let signed;
    try {
      signed = await issuerBlindSign({secretKey: S.secretKey, publicKey: S.publicKey, commitmentWithProof: commitment, header: HEADER, attrs});
    } catch (e) {
      epochCounts[tag] = used; // give the slot back
      throw bad('invalid commitment: ' + e.message);
    }
    await store.save();
    console.log(`[issuer] issued credential (epoch ${S.epoch}) from a ZK proof; no ID data received`);
    json(res, 200, {
      issuer_id: ISSUER_ID, issuer_url: config.issuerUrl, public_key: S.publicKey, header: HEADER,
      attrs, signature: signed.signature, signer_nym_entropy: signed.signerNymEntropy
    });
  },

  // Revokes every older credential by moving to a new epoch. Issuance counts
  // are per epoch, so holders can get a replacement credential.
  'POST /admin/bump-epoch': async (req, res) => {
    if(!config.adminToken || req.headers['x-admin-token'] !== config.adminToken) throw bad('forbidden', 403);
    S.epoch += 1;
    for(const e of Object.keys(S.issuances)) if(Number(e) < S.epoch) delete S.issuances[e];
    await store.save();
    console.log(`[issuer] epoch bumped to ${S.epoch}; older credentials are now revoked`);
    json(res, 200, {epoch: S.epoch});
  }
};

const app = route(handlers);
const server = http.createServer((req, res) => {
  if(cors(req, res, [config.walletOrigin])) return;
  app(req, res);
});
// Clients that prove between requests can block their event loop for 15+ s;
// a longer keep-alive stops them reusing a socket we already closed.
server.keepAliveTimeout = 65_000;
server.listen({port: config.issuerPort, host: config.host}, () => {
  console.log(`[issuer] listening on ${config.issuerUrl}`);
  loadGovKey();
});
