// Default local layout. Every value can be overridden with an env var.
import {fileURLToPath} from 'node:url';
import {env} from './http.mjs';

export const config = {
  issuerPort: Number(env('ISSUER_PORT', 4000)),
  walletPort: Number(env('WALLET_PORT', 4001)),
  verifierPort: Number(env('VERIFIER_PORT', 4010)),

  issuerUrl: env('ISSUER_URL', 'http://localhost:4000'),
  walletOrigin: env('WALLET_ORIGIN', 'http://localhost:4001'),
  mockGovUrl: env('MOCKGOV_URL', 'http://localhost:4003'),
  verifierUrl: env('VERIFIER_URL', 'http://localhost:4010'),

  // Relying parties the verifier serves. The site id IS the RP's origin; it is
  // the BBS pseudonym context, so it must never come from the browser.
  sites: env('SITES', 'http://localhost:4002,http://localhost:4004').split(',').map(s => s.trim()),

  // Issuers the verifier trusts (like a root-certificate list).
  trustedIssuers: env('TRUSTED_ISSUERS', 'http://localhost:4000').split(',').map(s => s.trim()),

  maxAccountsPerSite: Number(env('MAX_ACCOUNTS', 3)),
  // Credentials one ID document can mint per issuer epoch. Each credential
  // has its own link secret, so this also bounds accounts per person per site
  // to maxAccountsPerSite * maxIssuancesPerDocument.
  maxIssuancesPerDocument: Number(env('MAX_ISSUANCES_PER_DOC', 2)),
  challengeTtlMs: 5 * 60 * 1000,
  adminToken: env('ADMIN_TOKEN', 'dev-admin-token'),
  // fileURLToPath, not URL.pathname: the latter gives /C:/... on Windows.
  dataDir: env('DATA_DIR', fileURLToPath(new URL('../data/', import.meta.url))),
  circuitFile: fileURLToPath(new URL('../circuits/id_age.json', import.meta.url))
};
