// v2 prove-to-issue: helpers around the Noir circuit in circuits/id_age.
//
// The wallet proves "I hold a government-signed ID and I'm over 16/18/21
// today" and sends only the proof. The issuer checks the proof and never sees
// the ID. Shared by the wallet (browser), the issuer and the tests (Node).
import {Noir} from '@noir-lang/noir_js';
import {UltraHonkBackend, Barretenberg} from '@aztec/bb.js';

export const ID_MSG_LEN = 52;
const MAGIC = [0x5a, 0x4b, 0x49, 0x44]; // "ZKID"

const toHex = u8 => Array.from(u8, b => b.toString(16).padStart(2, '0')).join('');
const fromHex = h => Uint8Array.from(h.replace(/^0x/, '').match(/../g) ?? [], x => parseInt(x, 16));
export const b64u = {
  enc(u8) {
    let s = ''; for(const b of u8) s += String.fromCharCode(b);
    return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  },
  dec(s) {
    s = s.replaceAll('-', '+').replaceAll('_', '/');
    while(s.length % 4) s += '=';
    return Uint8Array.from(atob(s), c => c.charCodeAt(0));
  }
};

// yyyymmdd as a number, in UTC.
export function todayYmd(d = new Date()) {
  return d.getUTCFullYear() * 10000 + (d.getUTCMonth() + 1) * 100 + d.getUTCDate();
}

// Reads the fields the government signed. Used by the wallet to show the ID;
// none of this leaves the device.
export function parseIdMessage(msg) {
  if(msg.length !== ID_MSG_LEN || MAGIC.some((b, i) => msg[i] !== b)) throw new Error('Not a v2 ID message');
  const birth = new DataView(msg.buffer, msg.byteOffset).getUint32(4);
  const y = Math.floor(birth / 10000), m = Math.floor(birth / 100) % 100, d = birth % 100;
  return {
    birthdate: `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`,
    docNumber: new TextDecoder().decode(msg.slice(8, 20)),
    nameDigest: toHex(msg.slice(20, 52))
  };
}

// The proof's `binding` public input: SHA-256 of the holder's BBS commitment,
// cut to 31 bytes so it fits in a BN254 field element.
export async function bindingFor(commitmentWithProofB64) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', b64u.dec(commitmentWithProofB64)));
  return '0x' + toHex(digest.slice(0, 31));
}

let bbPromise = null;
function barretenberg(options) {
  bbPromise ??= Barretenberg.new({threads: 1, ...options});
  return bbPromise;
}

export async function proveId({circuit, message, signature, govKey, today, binding, bbOptions, onStep = () => {}}) {
  onStep('witness');
  const noir = new Noir(circuit);
  const {witness} = await noir.execute({
    id_message: Array.from(b64u.dec(message)),
    signature: Array.from(b64u.dec(signature)),
    gov_key_x: Array.from(b64u.dec(govKey.x)),
    gov_key_y: Array.from(b64u.dec(govKey.y)),
    today,
    binding
  });
  onStep('proof');
  const backend = new UltraHonkBackend(circuit.bytecode, await barretenberg(bbOptions));
  const {proof, publicInputs} = await backend.generateProof(witness);
  return {proof: b64u.enc(proof), publicInputs};
}

export async function verifyIdProof({circuit, proof, publicInputs, bbOptions}) {
  const backend = new UltraHonkBackend(circuit.bytecode, await barretenberg(bbOptions));
  try {
    return await backend.verifyProof({proof: b64u.dec(proof), publicInputs});
  } catch {
    return false;
  }
}

// Public inputs come back in ABI order: gov_key_x (32), gov_key_y (32),
// today, binding, then the four return values.
export const PUBLIC_INPUT_COUNT = 32 + 32 + 1 + 1 + 4;
export function decodePublicInputs(pi) {
  if(!Array.isArray(pi) || pi.length !== PUBLIC_INPUT_COUNT) throw new Error('wrong number of public inputs');
  const big = h => BigInt(h);
  const bytes = arr => Uint8Array.from(arr, h => { const v = big(h); if(v > 255n) throw new Error('bad byte'); return Number(v); });
  const bool = h => { const v = big(h); if(v > 1n) throw new Error('bad bool'); return v === 1n; };
  return {
    govKeyX: b64u.enc(bytes(pi.slice(0, 32))),
    govKeyY: b64u.enc(bytes(pi.slice(32, 64))),
    today: Number(big(pi[64])),
    binding: '0x' + big(pi[65]).toString(16).padStart(62, '0'),
    over16: bool(pi[66]),
    over18: bool(pi[67]),
    over21: bool(pi[68]),
    nullifier: '0x' + big(pi[69]).toString(16).padStart(64, '0')
  };
}

export {fromHex, toHex};
