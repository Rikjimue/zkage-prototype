// Serves the wallet on its own origin. Passkeys are bound to one domain, so
// the wallet must live apart from every relying party; sites reach it through
// the popup that agecheck.js opens.
import http from 'node:http';
import {fileURLToPath} from 'node:url';
import {config} from '../lib/config.mjs';
import {serveStatic} from '../lib/http.mjs';

const root = fileURLToPath(new URL('./public', import.meta.url));

const demoSites = (process.env.DEMO_SITES ?? 'Night Owls Forum|18|http://localhost:4002,Vintage Cellar Club|21|http://localhost:4004')
  .split(',').map(s => { const [name, minAge, url] = s.split('|'); return {name, minAge: Number(minAge), url}; });

const configJs = `export default ${JSON.stringify({
  issuerUrl: config.issuerUrl, mockGovUrl: config.mockGovUrl, demoSites
})};\n`;

const csp = [
  "default-src 'self'",
  // data: lets the prover load its inlined WebAssembly.
  `connect-src 'self' data: ${config.issuerUrl} ${config.mockGovUrl}`,
  // wasm-unsafe-eval allows compiling WebAssembly (the v2 ID prover), not eval().
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "frame-ancestors 'none'"
].join('; ');

http.createServer((req, res) => {
  const {pathname} = new URL(req.url, 'http://x');
  if(pathname === '/config.js') {
    res.writeHead(200, {'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store'});
    return res.end(configJs);
  }
  // agecheck.js is loaded cross-origin by relying parties.
  const headers = pathname === '/agecheck.js'
    ? {'access-control-allow-origin': '*'}
    : {'content-security-policy': csp, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer'};
  serveStatic(root, req, res, headers);
}).listen({port: config.walletPort, host: config.host}, () => {
  console.log(`[wallet] listening on ${config.walletOrigin}`);
});
