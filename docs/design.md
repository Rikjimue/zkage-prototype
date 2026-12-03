# ZK Age Verification Prototype — Solution Design

Nov 12, 2026 · @Rankeno · revised Dec 2, 2026 (v2 issuance built; inconsistencies fixed, see [Changes in this revision](#changes-in-this-revision))

## Overview

The prototype lets a person prove to an online platform that they are over a given age, revealing nothing else, while making credential sharing limited, costly and dependent on the device owner.

Existing zero-knowledge age checks (Google Longfellow, the EU age verification app, ZKPassport, Self) already solve "prove over 18 without a birthdate." They largely ignore what happens when an adult lends their credential. This project makes that its focus.

**Pitch:** Can't be mass-shared, costly to lend, and needs the device owner's unlock every time (in passkey mode), while staying private for everyone else.

The design uses BBS signatures for the credential, so presentation proofs are built into the signature scheme and the team writes library calls, not cryptography. One small Noir circuit handles issuance, so the issuer never sees the ID.

## Goals and non-goals

v1 proves one thing end to end: a platform can accept an age proof that reveals only `age_over_18`, and can cap how many accounts one credential opens. v2 adds: the issuer learns nothing from the ID beyond the age flags.

**Goals**

- A website learns only "over 18" (or 16, 21), the expiry month and revocation epoch, plus a site-specific pseudonym. No name, birthdate or document number.
- Proofs from the same person to two different sites cannot be linked.
- One credential can open at most N accounts per site (default N = 3).
- One ID document can mint at most M credentials per issuer epoch (default M = 2).
- Using the credential requires device user verification (Windows Hello, Touch ID or PIN) when the device supports passkey PRF.
- (v2) The issuer never receives the ID: it verifies a ZK proof over the government signature.
- A relying party integrates with one script tag and one backend verify call.

**Non-goals**

- Reading real passports or mobile driver's licences. A mock government signs test IDs with ECDSA P-256, the same primitive.
- Proving the physical person at the keyboard. No system can stop an adult verifying on someone's behalf.
- Mobile apps, offline in-person checks, post-quantum security.

## Threat model and guarantees

The system proves possession of a valid credential; it cannot prove who sits at the keyboard. Every claim below is labelled as proven by cryptography or trusted to hardware or a party.

| Claim | Basis | Notes |
| --- | --- | --- |
| Credential was signed by a trusted issuer | Proven (BBS) | Verifier checks against a list of trusted issuer keys |
| Holder is over the threshold | Proven (Noir + BBS) | Issuance proves it from the government-signed birthdate; presentations reveal the issuer-set flag, not a range proof |
| Site learns nothing else | Proven (BBS) | Selective disclosure; hidden attributes stay hidden |
| Two sites cannot link a user | Proven (BBS) | Each proof is freshly randomized; pseudonyms are per site. Disclosed `expiry` month and issuer narrow the anonymity set slightly |
| Proof is fresh, not replayed | Proven | Proof binds the site's one-time challenge |
| Proof is for this site | Proven | Pseudonym context is the site's verified origin |
| One credential opens ≤ N accounts per site | Proven + server state | Pseudonym is deterministic per credential and site; verifier counts it |
| One ID document mints ≤ M credentials per epoch | Proven + server state | Document nullifier from the ZK proof; issuer counts it. Each credential has its own pseudonyms, so one document opens ≤ N × M accounts per site per epoch |
| Issuer never sees the ID | Proven (v2, Noir) | Issuer receives a proof, three age flags, the proof date and a nullifier |
| Device owner approved the use | Trusted (OS) | Passkey mode only: Windows Hello / Touch ID; PIN fallback always exists. Passphrase mode has no device check |
| Credential stays on this device | Trusted (browser) | Decrypted into browser memory during a presentation; copyable by malware or a skilled user |
| Issuer cannot link issuance to later use | Proven (BBS) | Blind issuance: the issuer never sees the link secret or the pseudonyms |

**Attackers considered**

- **Curious relying party** wants identity or cross-site tracking. Defeated by selective disclosure and unlinkability.
- **Colluding relying parties** compare logs. Defeated by per-site pseudonyms and randomized proofs.
- **Curious issuer** wants to know who it issued to. Defeated in v2: it sees only a proof, the age flags and a nullifier it cannot reverse without the government's cooperation.
- **Mass sharer** posts one credential publicly. Limited by the per-site cap; detected by many pseudonyms hitting the cap.
- **Re-issuer** gets fresh credentials to reset the cap. Limited by the per-document nullifier count.
- **Casual lender** (parent helps a teen). Raised in cost, not prevented: in passkey mode it requires the adult's device unlock each time. In passphrase mode the adult can hand over the browser data and passphrase.
- **Proxy attacker** (adult verifies live for someone). Out of scope; no system defeats this.

## Architecture

Six components sit in three zones: issuers, the user's browser, and the relying party (RP). Only the wallet ever holds the credential or the ID.

```mermaid
flowchart LR
  subgraph Issuers
    G[Mock government<br/>signs test IDs, ECDSA P-256]
    I[Issuer<br/>verifies ZK ID proof<br/>blind-signs BBS credential]
  end
  subgraph Browser["User's browser (on device)"]
    W[Wallet, own origin<br/>passkey + PRF vault<br/>Noir prover, BBS proofs]
    S[RP page + agecheck.js]
  end
  subgraph RP["Relying party"]
    B[RP backend<br/>challenge, signup]
    V[Verifier<br/>challenges, trusted issuers<br/>account cap per pseudonym]
  end
  G -- signed ID --> W
  W -- ZK proof + commitment --> I
  I -- blind signature --> W
  W <-- postMessage --> S
  S -- BBS proof --> B
  B -- verify --> V
```

The wallet runs on its own origin because passkeys are bound to one domain; every site reaches it through a popup, so no RP ever touches the passkey or the credential.

## Credential design

The age credential is one BBS signature over an ordered list of attributes plus a committed link secret. The holder reveals only the age flag, expiry and epoch.

| # | Attribute | Type | Disclosed to sites | Purpose |
| --- | --- | --- | --- | --- |
| 0 | `age_over_16` | bool | When asked | Threshold flag set by issuer |
| 1 | `age_over_18` | bool | When asked | Threshold flag set by issuer |
| 2 | `age_over_21` | bool | When asked | Threshold flag set by issuer |
| 3 | `expiry` | date (month) | Yes | Lets verifier reject stale credentials; month precision limits fingerprinting |
| 4 | `issuer_epoch` | int | Yes | Revocation epoch; bumps when issuer rotates or revokes |
| last | `nym_secret` (link secret) | scalar | Never | Blindly committed; the pseudonym secret. Per the per-verifier draft it is always the last, hidden message |

**Design choices**

- **Boolean thresholds, not a birthdate.** BBS can reveal or hide a value but cannot compare it. Issuer-set flags avoid range proofs, as mobile driver's licences do. The comparison happens once, in the v2 issuance circuit.
- **Link secret is per credential.** In the per-verifier linkability draft, `nym_secret = prover_nym + signer_nym_entropy`: the issuer adds entropy during blind signing so a stolen commitment can't be reused. So every credential has a different link secret and different pseudonyms, even in the same wallet. The AnonCreds-style "one secret across every credential, so lending one lends all" deterrent does **not** hold with this primitive. The re-issuance loophole it opens is closed by the per-document nullifier limit instead.
- **Blind signing.** The wallet sends a commitment to `prover_nym` with a proof of knowledge; the issuer signs without seeing it.
- **Per-site pseudonym.** `pseudonym = f(nym_secret, site_origin)` using the BBS per-verifier linkability extension. Stable for one credential and site, unlinkable across sites. This is the rate-limit key.
- **Curve and scheme.** BBS over BLS12-381 per the IETF CFRG drafts. The Noir circuit is proven with UltraHonk over BN254. Not post-quantum.

## Key flows

Four flows cover the system: issuance, presentation, verification with rate limiting, and revocation.

### Wallet setup

1. User opens the wallet at `wallet.<domain>` and registers a passkey with `userVerification: "required"` and the PRF extension.
2. If the platform can't do PRF, the user may choose a passphrase instead (see [Device binding](#device-binding-and-the-passphrase-fallback)).

### Issuance, v2 (prove-to-issue; built)

1. The mock government signs a 52-byte ID message: `"ZKID"`, birthdate (`yyyymmdd`), document number, SHA-256 of the name. ECDSA P-256 over SHA-256, low-S. It issues one document per person (same name and birthdate return the same document).
2. Wallet generates `prover_nym` and a BBS commitment with proof of knowledge.
3. Wallet proves with Noir (in the browser, 15–40 s) that:
   - the ID message verifies under the public government key
   - the birthdate puts the holder over 16 / 18 / 21 on the public date `today`
   - `nullifier = pedersen(sig.r, domain)`. `r` is fixed for a document and unguessable without the government key, so the issuer can't brute-force it back to a document number.
   - all of the above is bound to `sha256(commitment)` (public input `binding`)
4. Issuer checks the public inputs: the trusted government key, a date within one day of its own, and the binding to the commitment it received. Then it verifies the proof.
5. Issuer checks the nullifier has minted fewer than M credentials this epoch (it stores `HMAC(key, nullifier)` only), then blind-signs the age flags, expiry and epoch and returns the signature and `signer_nym_entropy`.
6. Wallet verifies the signature, derives `nym_secret`, encrypts the credential under the vault key and stores it. The test ID is deleted from the wallet.

v1 issuance, where the issuer received and checked the ID itself, is retired.

### Presentation

1. RP page calls the SDK: `AgeCheck.verify({minAge: 18, challengeUrl, submitUrl})`.
2. SDK opens the wallet popup (inside the click, so it isn't blocked) and fetches a one-time `challenge` from the RP backend. The backend gets it from the verifier for its configured `site_id` (its origin).
3. SDK sends `{challenge, min_age}` to the popup via `postMessage`. **No `site_id` comes from the page:** the wallet uses the verified `event.origin` as the pseudonym context.
4. Wallet shows the request ("http://example.com wants: over 18") and asks for consent. If the credential doesn't meet the threshold it says so and sends nothing.
5. Passkey unlock (Windows Hello / Touch ID / PIN) releases the PRF output, which decrypts the credential in memory. In passphrase mode the user types the passphrase instead.
6. Wallet builds a BBS proof: reveals `age_over_N`, `expiry`, `issuer_epoch`; derives the site pseudonym; binds the challenge as the presentation header.
7. Wallet returns the proof to the SDK and drops the decrypted credential.

### Verification and rate limiting

1. RP backend posts `{site_id, challenge, presentation, min_age, action}` to the verifier.
2. Verifier checks, in order: challenge issued to this site, unused and under 5 minutes old (burned on first use); issuer trusted; `age_over_N` true, not expired, epoch current; then the proof, against the site's own origin as context.
3. For `action: "signup"`, verifier looks up `(site_id, pseudonym)`. If the account count is below N, it records the new account and returns `ok`. Otherwise it returns `limit_reached`.
4. RP creates the session.

### Revocation

The issuer bumps `issuer_epoch` to invalidate all older credentials. The per-document limit is counted per epoch, so holders can get a replacement credential. As a result, each bump also gives every document M fresh pseudonym sets. Abuse is flagged when a pseudonym hits the cap. Targeted revocation of one credential without breaking unlinkability is an open question.

## Device binding and the passphrase fallback

The credential is gated behind the device's own unlock using a WebAuthn passkey and its PRF extension; biometric data never leaves the operating system.

**Passkey vault (Design A, built)**

```js
const a = await navigator.credentials.get({ publicKey: {
  challenge, rpId: "wallet.<domain>",
  userVerification: "required",
  extensions: { prf: { eval: { first: salt } } }
}});
const secret = a.getClientExtensionResults().prf.results.first; // 32 bytes
// HKDF-SHA256 -> AES-256-GCM key -> decrypt the BBS credential from localStorage
```

- Passkeys are scoped to one domain, so the wallet lives on its own origin and RPs reach it through a popup.
- WebAuthn reports only that the user was verified, not how. Windows Hello always allows a PIN fallback.
- PRF support ([Corbado, Aug 2026](https://www.corbado.com/blog/passkeys-prf-webauthn)):
  - Windows Hello returns PRF values from the February 2026 update (KB5077181) on Windows 11 24H2 and 25H2, in Firefox 148+ and Chrome/Edge 147+.
  - iCloud Keychain does PRF on macOS 15+ and iOS 18+.
  - Google Password Manager passkeys do PRF on Android.
  - Older builds need an external security key or the passphrase fallback.
- Weakness: the decrypted credential sits in browser memory during a presentation and can be copied.

**Passphrase fallback**

When PRF is unavailable, the user can protect the vault with a passphrase:

- 12+ characters, typed twice at setup
- PBKDF2-SHA256, 600,000 iterations, 16-byte salt → AES-256-GCM key

It protects the credential at rest only. It is knowledge, not a device, so a lender can share it with the browser data. Anyone holding a copy of the data can also guess passphrases offline. No site or issuer can tell which unlock mode a wallet used, so the "device owner approved" guarantee holds only for wallets that chose a passkey. The UI marks this mode as weaker and offers it only behind a disclosure.

**Stretch: device-bound proof (Design B)**

The issuer includes the passkey public key as a hidden attribute. Each presentation adds a fresh WebAuthn signature over the RP challenge and a ZK proof that this signature verifies under the hidden key. Copying the credential is then useless without the device. This would also remove the passphrase escape hatch. The cost is verifying a P-256 ECDSA signature inside a circuit. The v2 circuit already does that, and proves in the browser in 15–40 s.

**Rejected: biometric hash in the credential**

Hashing a face or fingerprint into the credential fails three ways. Scans are noisy, so the hash changes each time (fuzzy extractors help but give weak keys for faces). A hash shown to sites becomes a permanent tracker. And it proves nothing about liveness.

## API and data formats

Four services expose these HTTP endpoints; all payloads are JSON with base64url-encoded binary fields.

| Service | Endpoint | Request | Response |
| --- | --- | --- | --- |
| Mock government | `GET /keys` | — | `{alg: "ES256", x, y}` |
| Mock government | `POST /mock-id` | `{name, birthdate}` | `{message, signature, preview, reissued}` |
| Issuer | `GET /issuer/keys` | — | `{issuer_id, public_key, header, epoch, attributes, ciphersuite}` |
| Issuer | `POST /issue` | `{id_proof: {proof, public_inputs}, commitment_with_proof}` | `{issuer_id, public_key, header, attrs, signature, signer_nym_entropy}` |
| Issuer | `POST /admin/bump-epoch` | header `x-admin-token` | `{epoch}` |
| Verifier | `POST /challenges` | `{site_id}` | `{challenge, site_id, expires_at}` |
| Verifier | `POST /verify` | `{site_id, challenge, presentation, min_age, action}` | `{ok, reason?, pseudonym, accounts_used, accounts_max}` |
| RP backend (demo) | `GET /api/age/challenge` | — | verifier challenge + `min_age` |
| RP backend (demo) | `POST /api/signup` | `{username, challenge, presentation}` | `{ok, reason?, username, accounts_used, accounts_max}` |

**ID proof public inputs** (70 field elements, in order): government key `x` (32 bytes) and `y` (32 bytes), `today` (`yyyymmdd`), `binding`, then outputs `over_16`, `over_18`, `over_21`, `nullifier`.

**Wallet ↔ SDK messages (postMessage)**

```json
{"type": "zkage_ready"}
{"type": "zkage_request", "challenge": "q8Zp...", "min_age": 18}
{"type": "zkage_response", "presentation": {
  "issuer_id": "demo-issuer-1",
  "disclosed": {"age_over_18": "true", "expiry": "2027-11", "issuer_epoch": "3"},
  "pseudonym": "mT4k...",
  "proof": "AbC9..."
}}
{"type": "zkage_error", "reason": "denied | cancelled | no_credential | age_requirement_not_met"}
```

Both sides check origins: the SDK accepts messages only from the wallet origin and its own popup; the wallet accepts the request only from its opener and replies only to the opener's verified origin.

**Storage**

| Where | What | Notes |
| --- | --- | --- |
| Wallet (`localStorage`) | vault config, encrypted credential, non-secret summary, proof history | Summary (age flags, expiry, issuer) is unencrypted so the UI can show status; it is visible to anyone using that browser |
| Verifier (memory) | `challenge → {site_id, expires_at, used}` | One-time; 5-minute expiry |
| Verifier (`verifier.json`) | per site: `pseudonym → {accounts, first_seen, last_seen, rejected}`, abuse flags | Rate-limit key; no other user data |
| Issuer (`issuer.json`) | keys, epoch, `epoch → {HMAC(nullifier) → count}` | No ID data |
| Mock government | signing key, registry of issued documents | It is the government; it knows the person |

## Tech stack

| Component | Choice | Why |
| --- | --- | --- |
| Issuer and verifier | Node (`node:http`) | Same BBS library as the wallet, which avoids cross-language proof bugs; no Go library has blind signing and pseudonyms |
| Mock government and demo RP | Go (`net/http`, `crypto/ecdsa`) | Team's strongest language; standard library only |
| Wallet | Static site on its own origin, vanilla JS | Owns the passkey; small surface |
| BBS library | `@digitalbazaar/bbs-signatures` 3.1.0, vendored for its blind and pseudonym APIs | Implements the IETF drafts; check it against the latest draft revisions |
| Passkeys | WebAuthn + PRF, Web Crypto (HKDF, PBKDF2, AES-GCM) | Built into browsers; no dependency |
| v2 circuit | Noir 1.0.0, `@noir-lang/noir_js` 1.0.0, `@aztec/bb.js` 5.3.0 (UltraHonk) | ECDSA P-256 and SHA-256 compression are built-in black boxes, so the circuit stays small enough to prove in a browser |
| RP SDK | One JS file (`agecheck.js`) | One script tag to integrate |
| Storage | JSON files in `data/` for the demo | Swap for Postgres in a real deployment |
| Demo RPs | Go forum binary, run twice (18+ and 21+) | Shows the integration, the account cap and unlinkability |

## Security and privacy analysis

Sharing cannot be prevented, so the design limits it in four layers; each layer has a known residual risk.

| Defense | Stops | Residual risk |
| --- | --- | --- |
| Per-site pseudonym cap (N accounts) | One leaked credential opening thousands of accounts | Lender gives up their own slots; N must be tuned per site |
| Per-document nullifier limit (M credentials per epoch) | Re-issuing to get fresh pseudonyms | Effective cap is N × M per site; each epoch bump grants M more |
| Passkey + PRF unlock | Copying the stored credential without the device owner | PIN fallback; extra enrolled fingerprints; decrypted secret in memory; passphrase mode opts out entirely |
| Epoch revocation + abuse flags | Long-lived abuse of a leaked credential | Epoch bump forces every user to re-issue |

**Privacy checks**

- Nothing identifying is stored by any RP or verifier beyond `(site_id, pseudonym, count)`.
- The issuer stores only keyed hashes of nullifiers. The government could link a nullifier to a document, since it knows each signature's `r`, but only if it colludes with the issuer.
- `expiry` is disclosed at month precision and `issuer_epoch` is shared by all users, so neither fingerprints a person on its own.
- Disclosing the trusted issuer reveals which issuer a user used. With one demo issuer this leaks nothing; with many it narrows anonymity sets.
- Device attestation is not requested: it would help prove the key is in hardware but can identify the device model.
- The prover's setup data (CRS) is served from the wallet origin, so issuance contacts no third party. The wallet's CSP allows connections only to itself, the issuer and the mock government.

**Implementation pitfalls (each has a test)**

- Proof not bound to the challenge (replay across sessions) → `e2e: a replayed proof is rejected`.
- `site_id` taken from the page instead of the verified origin → `e2e: relay attack`.
- Popup `postMessage` without strict origin checks on both sides → checked in `agecheck.js` and `present.js`.
- ID proof replayed with another holder's commitment → `e2e: an ID proof can't be reused with someone else's commitment`.
- Tampered ID proof outputs → `e2e: the issuer rejects an ID proof with a flipped age flag`, `test/idproof.test.mjs`.

## Roadmap

Four phases, each ending in a demonstrable gate; v1 is the shippable prototype and everything after it is optional depth.

| Phase | Scope | Exit gate | Status |
| --- | --- | --- | --- |
| Spike | Test BBS libraries; blind signing; PRF on test machines | Library chosen or fallback picked | Done: Digital Bazaar BBS, vendored |
| v1 core | Mock issuer + wallet; BBS proof via popup; per-site account cap | Demo forum rejects the 4th account | Done |
| v2 issuance | Noir circuit over the mock government signature; issuer never sees the ID | Issuer logs hold no ID data | Done |
| Stretch | Device-bound proof (WebAuthn signature in ZK); real mDL or passport | Copied credential fails without the device | Not started |

## Risks and open questions

The biggest risk is library maturity: BBS pseudonyms and blind signing are draft-stage features.

| Risk | Impact | Mitigation |
| --- | --- | --- |
| BBS library trails the drafts (blind -05, per-verifier -05) | Wire-format drift from other implementations | One library on both sides; pin the version; re-check against draft revisions |
| Windows Hello PRF missing on test machines | Vault cannot unlock | Security key, or the passphrase fallback (weaker, documented) |
| Noir / bb.js version mismatch | Proofs fail to generate or verify | Pin Noir 1.0.0, noir_js 1.0.0, bb.js 5.3.0; the compiled circuit is committed |
| In-browser proving too slow or memory-hungry on low-end devices | Issuance fails | Measured 15–40 s on a desktop; single-threaded (cross-origin isolation would break the popup) |

**Open questions**

- [ ] What N (accounts per site) and M (credentials per document) are reasonable? Should the RP set N?
- [ ] How to revoke one credential without breaking unlinkability (accumulator vs. short-lived credentials)?
- [ ] Should pseudonyms rotate yearly to limit long-term linkability within one site?
- [ ] Does the demo need a second issuer to show the trusted-issuer list?
- [ ] Should the wallet refuse passphrase mode when PRF is available, or should RPs be able to require passkey wallets (which needs Design B)?
- [ ] What is the project context and timeline (hackathon, thesis, product)? This sets how far past v2 to go.

## Changes in this revision

- **Presentation flow:** the SDK no longer passes `site_id` to the wallet; the wallet uses the verified origin (the old flow contradicted the doc's own pitfall list).
- **Link secret:** corrected. With per-verifier pseudonyms the issuer adds entropy, so the secret differs per credential and the "all-or-nothing" lending deterrent doesn't apply. Re-issuance is now bounded by a per-document nullifier limit.
- **Account cap:** stated as N per credential and N × M per document, not N per person.
- **Revocation:** issuance limits are per epoch, so revoked holders can re-issue (previously they could be locked out).
- **Attribute table:** the link secret is the last, committed message, not attribute 0.
- **Passphrase fallback:** added to the threat model; "device owner approved" holds only in passkey mode.
- **v2 issuance:** built with ECDSA P-256 rather than EdDSA + Poseidon. P-256 is a built-in black box in Noir 1.0 and proves in the browser in 15–40 s.
- **API, storage and stack tables:** match the code (issuer and verifier in Node, `localStorage` rather than IndexedDB, JSON files rather than Postgres).
- **PRF support:** Windows 11 24H2 also qualifies after the February 2026 update.
- **References:** current CFRG draft names.

## References

- [IETF CFRG BBS Signatures draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/) (-15, Nov 2026)
- [IETF CFRG BBS Blind Signatures draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-blind-signatures/) (-05, Oct 2026)
- [IETF CFRG BBS per-verifier linkability draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-per-verifier-linkability/) (-05, Nov 2026)
- [Noir documentation](https://noir-lang.org/docs/)
- [Hyperledger AnonCreds specification](https://hyperledger.github.io/anoncreds-spec/) (link secret pattern)
- [Corbado: WebAuthn PRF support](https://www.corbado.com/blog/passkeys-prf-webauthn)
- [google/longfellow-zk](https://github.com/google/longfellow-zk)
- [Crescent vs Longfellow comparison](https://eid-privacy.github.io/wp0/2025/11/28/crescent-longfellow-showdown.html)
- [Safe Research: ZK Passport, where are we now?](https://safefoundation.org/blog/safe-research-zk-passport-where-are-we-now)
- [zk-eidas (identity escrow)](https://github.com/Alik-eth/zk-eidas)
- [EU age verification app announcement (Gizmodo)](https://gizmodo.com/eu-is-rolling-out-an-online-age-verification-app-that-could-become-the-global-blueprint-2000746948)
