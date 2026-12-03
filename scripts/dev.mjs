// Builds and starts the whole demo (`npm start` or ./start.sh):
//   4000 issuer · 4001 wallet · 4002 Night Owls Forum (18+)
//   4003 mock government · 4004 Vintage Cellar Club (21+) · 4010 verifier
// Requires Node 20.19+ and Go 1.22+. Ctrl-C (or SIGTERM) stops everything.
//
// Local mode (default): everything on http://localhost:<port>.
// Server mode: set ZKAGE_DOMAIN=example.com. Services then listen on
// 127.0.0.1 only, and browsers reach them through an HTTPS reverse proxy
// (see deploy/Caddyfile) at:
//   https://wallet.example.com  https://issuer.example.com  https://gov.example.com
//   https://forum.example.com   https://cellar.example.com
// The verifier stays internal. Override any public URL with WALLET_ORIGIN,
// ISSUER_URL, MOCKGOV_URL, FORUM_ORIGIN or CELLAR_ORIGIN.
//
// ZKAGE_PORT_BASE=5000 moves every port by +1000; DATA_DIR moves the state.
import {spawn, spawnSync} from 'node:child_process';
import {mkdirSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
process.chdir(root);
const exe = process.platform === 'win32' ? '.exe' : '';
const bin = name => path.join(root, 'bin', name + exe);
const env = process.env;

const base = Number(env.ZKAGE_PORT_BASE || 4000);
const dataDir = env.DATA_DIR || path.join(root, 'data');
const port = n => String(base + n);
const local = n => `http://127.0.0.1:${port(n)}`;
const domain = (env.ZKAGE_DOMAIN || '').trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');
const host = env.HOST ?? (domain ? '127.0.0.1' : '');

const pub = domain ? {
  issuer: env.ISSUER_URL || `https://issuer.${domain}`,
  wallet: env.WALLET_ORIGIN || `https://wallet.${domain}`,
  mockgov: env.MOCKGOV_URL || `https://gov.${domain}`,
  forum: env.FORUM_ORIGIN || `https://forum.${domain}`,
  cellar: env.CELLAR_ORIGIN || `https://cellar.${domain}`
} : {
  issuer: `http://localhost:${port(0)}`, wallet: `http://localhost:${port(1)}`, mockgov: `http://localhost:${port(3)}`,
  forum: `http://localhost:${port(2)}`, cellar: `http://localhost:${port(4)}`
};

Object.assign(env, {
  HOST: host, DATA_DIR: dataDir,
  ISSUER_PORT: port(0), WALLET_PORT: port(1), VERIFIER_PORT: port(10),
  // Seen by browsers:
  ISSUER_URL: pub.issuer, WALLET_ORIGIN: pub.wallet, MOCKGOV_URL: pub.mockgov,
  SITES: `${pub.forum},${pub.cellar}`,
  DEMO_SITES: `Night Owls Forum|18|${pub.forum},Vintage Cellar Club|21|${pub.cellar}`,
  // Server to server, never through the proxy:
  MOCKGOV_INTERNAL_URL: local(3), VERIFIER_URL: local(10), TRUSTED_ISSUERS: local(0)
});
if(domain && !env.ADMIN_TOKEN) console.log('[dev] ADMIN_TOKEN not set: the issuer\'s revocation endpoint is disabled');

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, {stdio: 'inherit', ...opts});
  if(r.error) { console.error(`[dev] could not run ${cmd}: ${r.error.message}`); process.exit(1); }
  if(r.status !== 0) process.exit(r.status ?? 1);
}
// npm is a .cmd script on Windows, which needs a shell.
run('npm run --silent build', [], {shell: true});
mkdirSync('bin', {recursive: true});
mkdirSync(dataDir, {recursive: true});
run('go', ['build', '-o', bin('mockgov'), './mockgov']);
run('go', ['build', '-o', bin('forum'), './forum']);

const forumArgs = (n, origin) => ['-port', port(n), '-host', host, '-origin', origin, '-data', dataDir, '-wallet', pub.wallet, '-verifier', local(10)];
const services = [
  ['mockgov', bin('mockgov'), ['-port', port(3), '-host', host, '-data', dataDir, '-allow-origin', pub.wallet]],
  ['issuer', process.execPath, ['issuer/server.mjs']],
  ['verifier', process.execPath, ['verifier/server.mjs']],
  ['wallet', process.execPath, ['wallet/server.mjs']],
  ['forum-18', bin('forum'), forumArgs(2, pub.forum)],
  ['forum-21', bin('forum'), [...forumArgs(4, pub.cellar), '-name', 'Vintage Cellar Club',
    '-tagline', 'Rare bottles and the people who open them. 21+ only.', '-min-age', '21', '-theme', 'cellar']]
];

let stopping = false;
const children = services.map(([name, cmd, args]) => {
  const child = spawn(cmd, args, {stdio: 'inherit'});
  child.on('exit', code => {
    if(stopping) return;
    // One service dying leaves a half-working demo; stop everything so a
    // supervisor (systemd) can restart it cleanly.
    console.error(`[dev] ${name} exited (${code}); stopping the demo`);
    stop(1);
  });
  return child;
});

function stop(code = 0) {
  stopping = true;
  for(const c of children) c.kill();
  process.exit(code);
}
process.on('SIGINT', () => stop());
process.on('SIGTERM', () => stop());

setTimeout(() => {
  if(stopping) return;
  console.log(`
  ZK age verification demo is running${domain ? ` for ${domain} (services on ${host}, behind your HTTPS proxy)` : ''}.
    1. Set up your wallet:   ${pub.wallet}
    2. Join the 18+ forum:   ${pub.forum}
    3. Try the 21+ club:     ${pub.cellar}
  Press Ctrl-C to stop.
`);
}, 1500);
