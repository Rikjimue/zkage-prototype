// Builds the wallet's browser assets:
//   wallet/public/zkage-crypto.js   BBS (vendored library + noble curves)
//   wallet/public/zk/               v2 ID prover: Noir runtime, Barretenberg
//                                   prover + its worker, the compiled
//                                   circuit, and the proving key setup (CRS)
// The CRS is served from the wallet's own origin, so issuing a credential
// contacts no third party.
import {build} from 'esbuild';
import {copyFile, mkdir, readFile, stat, writeFile} from 'node:fs/promises';
import {existsSync} from 'node:fs';
import {homedir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const at = (...p) => path.join(root, ...p);
const zkOut = at('wallet', 'public', 'zk');
await mkdir(path.join(zkOut, 'crs'), {recursive: true});

const common = {bundle: true, format: 'esm', platform: 'browser', target: 'es2022', minify: true, legalComments: 'eof', logLevel: 'warning'};

await build({...common, entryPoints: [at('crypto', 'index.js')], outfile: at('wallet', 'public', 'zkage-crypto.js')});

// Point Barretenberg's CRS download at the wallet origin instead of Aztec's CDN.
const localCrs = {
  name: 'local-crs',
  setup(b) {
    b.onLoad({filter: /net_crs\.js$/}, async args => {
      if(path.basename(args.path) !== 'net_crs.js') return undefined;
      let src = await readFile(args.path, 'utf8');
      const host = '`${self.location.origin}/zk/crs`';
      src = src.replace(/'https:\/\/crs\.aztec-cdn\.foundation'/, host).replace(/'https:\/\/crs\.aztec-labs\.com'/, host);
      // bb.js asks for cache: 'force-cache', which would keep a failed response forever.
      src = src.replaceAll("cache: 'force-cache'", "cache: 'default'");
      if(!src.includes('/zk/crs')) throw new Error('could not patch the CRS host in bb.js');
      return {contents: src, loader: 'js'};
    });
  }
};
const bbBrowser = at('node_modules', '@aztec', 'bb.js', 'dest', 'browser');
await build({...common, entryPoints: [at('crypto', 'idproof-browser.js')], outfile: path.join(zkOut, 'idproof.js'), plugins: [localCrs]});
// bb.js starts its prover in a worker at new URL('./main.worker.js', import.meta.url).
await build({...common, entryPoints: [path.join(bbBrowser, 'barretenberg_wasm', 'barretenberg_wasm_main', 'factory', 'browser', 'main.worker.js')],
  outfile: path.join(zkOut, 'main.worker.js'), plugins: [localCrs]});

await copyFile(at('node_modules', '@noir-lang', 'acvm_js', 'web', 'acvm_js_bg.wasm'), path.join(zkOut, 'acvm_js_bg.wasm'));
await copyFile(at('node_modules', '@noir-lang', 'noirc_abi', 'web', 'noirc_abi_wasm_bg.wasm'), path.join(zkOut, 'noirc_abi_wasm_bg.wasm'));
await copyFile(at('circuits', 'id_age.json'), path.join(zkOut, 'id_age.json'));

// CRS: 2^19 compressed BN254 points (16 MiB) covers the circuit, plus 2^16
// Grumpkin points (4 MiB) the prover also loads. Reuse the copies
// bb.js caches for Node in ~/.bb-crs, else download it once.
const G1_BYTES = (1 << 19) * 32;
async function ensure(file, url, size) {
  const dest = path.join(zkOut, 'crs', file);
  if(existsSync(dest) && (await stat(dest)).size >= size) return;
  const cachedName = {'g1_compressed.dat': 'bn254_g1_compressed.dat', 'g2.dat': 'bn254_g2.dat', 'grumpkin_g1_v2.dat': 'grumpkin_g1_v2.flat.dat'}[file];
  const cached = path.join(homedir(), '.bb-crs', cachedName);
  if(existsSync(cached) && (await stat(cached)).size >= size) {
    await copyFile(cached, dest);
    return;
  }
  console.log(`downloading ${url} (${(size / 1048576).toFixed(1)} MiB, once)`);
  const res = await fetch(url, size > 128 ? {headers: {Range: `bytes=0-${size - 1}`}} : {});
  if(!res.ok) throw new Error(`CRS download failed: ${res.status}`);
  await writeFile(dest, new Uint8Array(await res.arrayBuffer()));
}
await ensure('g1_compressed.dat', 'https://crs.aztec-cdn.foundation/g1_compressed.dat', G1_BYTES);
await ensure('g2.dat', 'https://crs.aztec-cdn.foundation/g2.dat', 128);
await ensure('grumpkin_g1_v2.dat', 'https://crs.aztec-cdn.foundation/grumpkin_g1_v2.dat', (1 << 16) * 64);
console.log('wallet assets built');
