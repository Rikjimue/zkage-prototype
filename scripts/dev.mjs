// Starts the whole demo on any OS (`npm start`):
//   4000 issuer · 4001 wallet · 4002 Night Owls Forum (18+)
//   4003 mock government · 4004 Vintage Cellar Club (21+) · 4010 verifier
// Requires Node 20+ and Go 1.22+. Ctrl-C stops everything.
// ZKAGE_PORT_BASE=5000 npm start moves every port by +1000 (5000, 5001, ...),
// for when something else already uses 4000-4010.
import {spawn, spawnSync} from 'node:child_process';
import {mkdirSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
process.chdir(root);
const exe = process.platform === 'win32' ? '.exe' : '';
const bin = name => path.join(root, 'bin', name + exe);

const base = Number(process.env.ZKAGE_PORT_BASE ?? 4000);
const dataDir = process.env.DATA_DIR ?? path.join(root, 'data');
const port = n => String(base + n);
const url = n => `http://localhost:${port(n)}`;
Object.assign(process.env, {
  ISSUER_PORT: port(0), WALLET_PORT: port(1), VERIFIER_PORT: port(10),
  ISSUER_URL: url(0), WALLET_ORIGIN: url(1), MOCKGOV_URL: url(3), VERIFIER_URL: url(10),
  SITES: `${url(2)},${url(4)}`, TRUSTED_ISSUERS: url(0), DATA_DIR: dataDir,
  DEMO_SITES: `Night Owls Forum|18|${url(2)},Vintage Cellar Club|21|${url(4)}`
});

function run(cmd, args) {
  const r = spawnSync(cmd, args, {stdio: 'inherit'});
  if(r.status !== 0) process.exit(r.status ?? 1);
}
// npm is a .cmd script on Windows, which needs a shell.
const b = spawnSync('npm run --silent build', {stdio: 'inherit', shell: true});
if(b.status !== 0) process.exit(b.status ?? 1);
mkdirSync('bin', {recursive: true});
mkdirSync(dataDir, {recursive: true});
run('go', ['build', '-o', bin('mockgov'), './mockgov']);
run('go', ['build', '-o', bin('forum'), './forum']);

const services = [
  ['mockgov', bin('mockgov'), ['-port', port(3), '-data', dataDir, '-allow-origin', url(1)]],
  ['issuer', process.execPath, ['issuer/server.mjs']],
  ['verifier', process.execPath, ['verifier/server.mjs']],
  ['wallet', process.execPath, ['wallet/server.mjs']],
  ['forum-18', bin('forum'), ['-port', port(2), '-data', dataDir, '-wallet', url(1), '-verifier', url(10)]],
  ['forum-21', bin('forum'), ['-port', port(4), '-data', dataDir, '-wallet', url(1), '-verifier', url(10), '-name', 'Vintage Cellar Club',
    '-tagline', 'Rare bottles and the people who open them. 21+ only.', '-min-age', '21', '-theme', 'cellar']]
];
const children = services.map(([name, cmd, args]) => {
  const child = spawn(cmd, args, {stdio: 'inherit'});
  child.on('exit', code => { if(!stopping) console.log(`[dev] ${name} exited (${code})`); });
  return child;
});

let stopping = false;
function stop() {
  stopping = true;
  for(const c of children) c.kill();
  process.exit(0);
}
process.on('SIGINT', stop);
process.on('SIGTERM', stop);

setTimeout(() => console.log(`
  ZK age verification demo is running.
    1. Set up your wallet:   ${url(1)}
    2. Join the 18+ forum:   ${url(2)}
    3. Try the 21+ club:     ${url(4)}
  Press Ctrl-C to stop.
`), 1500);
