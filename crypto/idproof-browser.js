// Browser entry for the v2 ID proof. The wallet loads this bundle only while
// issuing a credential: it is large (the prover is ~8 MB of WebAssembly).
import initACVM from '@noir-lang/acvm_js';
import initNoirC from '@noir-lang/noirc_abi';

export * from './idproof.js';

let ready = null;
// Loads the Noir runtime's WebAssembly from the wallet's own origin.
export function initZk(base = '/zk/') {
  ready ??= Promise.all([
    initACVM({module_or_path: fetch(base + 'acvm_js_bg.wasm')}),
    initNoirC({module_or_path: fetch(base + 'noirc_abi_wasm_bg.wasm')})
  ]);
  return ready;
}
