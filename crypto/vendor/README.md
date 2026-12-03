Vendored from @digitalbazaar/bbs-signatures 3.1.0 (BSD-3-Clause, see LICENSE).

Why vendored: the package implements the IETF BBS blind-signature and
per-verifier pseudonym drafts, but only exports the core BBS API from its
entry point. We import the blind/pseudonym interfaces directly.

Local change: lib/crypto.js uses globalThis.crypto instead of node:crypto
so the same file works in Node and the browser.
