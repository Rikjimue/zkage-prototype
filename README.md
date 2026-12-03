# ZK Age Verification Prototype

Prove you're over 18 (or 16, or 21) to a website without revealing anything else, while making credential sharing **limited, costly, and dependent on the device owner**.

- Sites receive **"over 18: yes"**, an expiry month, the issuer's revocation epoch, and a **pseudonym that is different on every site**. No name, birthdate or ID number.
- Two sites comparing notes can't link the same person.
- **One credential opens at most 3 accounts per site** (the per-site pseudonym is the rate-limit key).
- **The issuer never sees your ID (v2).** The wallet proves in zero knowledge that it holds a government-signed ID over the age threshold; the issuer checks the proof and signs.
- The credential is stored encrypted and unlocked with a **passkey** (Windows Hello / Touch ID / device PIN) via the WebAuthn PRF extension.

Built on **BBS signatures** (IETF CFRG drafts) with **blind issuance** and **per-verifier pseudonyms**, plus one **Noir** circuit for prove-to-issue.

The full design, with what is proven and what is trusted, is in [docs/design.md](docs/design.md).

## Quick start

Requirements: **Node 20.19+** (with npm) and **Go 1.22+**. No database. Works on Linux, macOS and Windows.

```bash
./start.sh        # Linux / macOS (run.sh does the same)
npm start         # any OS, after npm install
```

`start.sh` checks the toolchain and says what's missing, finds Go in `/usr/local/go/bin`, and reinstalls `node_modules` if it was installed on another OS (for example a folder shared with Windows).

| Port | Service | Language |
| --- | --- | --- |
| 4001 | **Wallet** (start here) | static JS, own origin |
| 4002 | Night Owls Forum, 18+ (demo relying party) | Go |
| 4004 | Vintage Cellar Club, 21+ (same binary, second site) | Go |
| 4000 | Issuer | Node |
| 4003 | Mock government (signs test IDs) | Go |
| 4010 | Verifier | Node |

Ports busy? `ZKAGE_PORT_BASE=5000 ./start.sh` moves them all to 5000–5010. Avoid bases that land on ports browsers block, such as 6000 (X11) or 6665–6669 (IRC). `DATA_DIR` moves the state folder (default `data/`). Settings can also go in a `.env` file next to `start.sh`.

The first `npm start` builds the wallet assets, including ~25 MB of prover setup data (the CRS) copied from `~/.bb-crs` or downloaded once from Aztec's CDN. After that the wallet serves it itself, so issuing a credential contacts no third party.

### Demo walkthrough

1. Open **http://localhost:4001** and click **Set up with a passkey**. Windows Hello / Touch ID appears.
2. Issue a **test ID** (any name; pick a birthdate). Then **Get credential**. The wallet proves your age over the test ID in the browser (15–40 s), and the issuer signs without seeing the ID. The test ID is deleted afterwards.
3. Open **http://localhost:4002**, pick a username, click **Verify age & join**. Approve in the wallet popup.
4. Sign out and join again with new usernames. The **4th** account is rejected: *limit reached*.
5. Open **http://localhost:4004** (21+). Use a birthdate between 18 and 21 to see the wallet refuse. Use an older one and compare pseudonyms on each site's **What we know** page; they differ.

### Running on a Linux server (Ubuntu)

Browsers only allow passkeys and Web Crypto on HTTPS (or `localhost`), so a server needs HTTPS in front of the demo. Each part also needs its own hostname, because the wallet must be a different origin from every site. Server mode does this: set `ZKAGE_DOMAIN` and the services listen on `127.0.0.1` only, behind a reverse proxy at:

| Public URL | Service | Internal port |
| --- | --- | --- |
| `https://wallet.<domain>` | Wallet | 4001 |
| `https://issuer.<domain>` | Issuer | 4000 |
| `https://gov.<domain>` | Mock government | 4003 |
| `https://forum.<domain>` | Night Owls Forum | 4002 |
| `https://cellar.<domain>` | Vintage Cellar Club | 4004 |
| — | Verifier (only the forums call it) | 4010 |

1. **DNS:** point the five hostnames (or a wildcard `*.<domain>`) at the server. Open ports 80 and 443.
2. **Toolchain:** Ubuntu's own `nodejs` and `golang-go` packages are too old.
   - **Node.js:** install 22 LTS from [NodeSource](https://github.com/nodesource/distributions) or [nodejs.org](https://nodejs.org).
   - **Go:** install 1.22+ from [go.dev/dl](https://go.dev/dl/) into `/usr/local/go`.
3. **Code:** clone the repository to `/opt/zkage`.
4. **Settings:** copy `deploy/zkage.env.example` to `/opt/zkage/.env`.
   - Set `ZKAGE_DOMAIN`.
   - Optionally set `ADMIN_TOKEN` (`openssl rand -hex 32`). Without it the issuer's revocation endpoint is disabled.
5. **Try it in the foreground:** run `./start.sh` and look for `demo is running for <domain>`.
6. **HTTPS:** install [Caddy](https://caddyserver.com/docs/install#debian-ubuntu-raspbian) and use [`deploy/Caddyfile`](deploy/Caddyfile). Caddy gets and renews the certificates itself.
7. **Run as a service:** use [`deploy/zkage.service`](deploy/zkage.service). Its header lists the commands, and logs go to `journalctl -u zkage -f`. If any service crashes, the whole demo stops and systemd restarts it.

Any public URL can be overridden (`WALLET_ORIGIN`, `ISSUER_URL`, `MOCKGOV_URL`, `FORUM_ORIGIN`, `CELLAR_ORIGIN`) if you use other hostnames. To run the end-to-end test against a server, see [Tests](#tests).

### Passkey support (PRF extension)

The vault needs a passkey provider that supports WebAuthn **PRF**:

- **Windows:** Windows Hello on Windows 11 24H2 or 25H2 with the February 2026 update (KB5077181), in Chrome/Edge 147+ or Firefox 148+. Older builds work with a hardware security key.
- **macOS / iOS:** iCloud Keychain on macOS 15+ (Safari 18+, Chrome 132+) and iOS 18+.
- **Android:** Google Password Manager passkeys in Chrome.

If PRF isn't available, the wallet offers a **passphrase** fallback (below).

### What the wallet passphrase is for

The passphrase is only a fallback **lock for the stored credential**, used when the device can't do passkey PRF. It is never sent anywhere and plays no part in the zero-knowledge proofs.

- **Setup:** PBKDF2-SHA256 (600,000 iterations, random 16-byte salt) turns the passphrase into an AES-256-GCM key. The credential (signature, attributes, link secret) is encrypted under it in the wallet origin's `localStorage`.
- **Each use:** the consent popup asks for the passphrase, re-derives the key and decrypts. A wrong passphrase fails the AES-GCM check.
- **What it does not do:** tie the credential to a device or a person. Someone given the browser data and the passphrase can use the credential, and no site or issuer can tell which unlock mode a wallet uses. Prefer a passkey. The passphrase needs 12+ characters and is typed twice at setup.

## How it works

```
 Mock gov ──signed test ID──► Wallet (own origin) ◄──postMessage──► Site page + agecheck.js
                               │  ▲                                    │
      commitment + ZK ID proof │  │ blind BBS signature                │ BBS proof
                               ▼  │                                    ▼
                             Issuer                      Site backend ──► Verifier
```

**Issuance (v2, prove-to-issue).** The mock government signs a 52-byte ID message with **ECDSA P-256 over SHA-256**, like passports and mobile driver's licences. The wallet:

- makes a random secret and a BBS *commitment* to it
- runs the Noir circuit in [`circuits/id_age`](circuits/id_age/src/main.nr), which proves:
  - the ID verifies under the government key
  - the birthdate puts the holder over 16 / 18 / 21 on today's date
  - a **document nullifier**, derived from the government signature
  - all of it bound to the commitment
- sends only the proof and the commitment

The issuer:

- checks the government key, the date and the binding, then verifies the proof
- allows at most 2 credentials per nullifier per epoch
- **blind-signs** the age flags, `expiry` (12 months) and `issuer_epoch`

It adds its own randomness to the link secret, so the final secret is known only to the wallet. It never receives a name, birthdate or document number.

**Presentation.** The site's backend gets a one-time challenge from the verifier, and `agecheck.js` opens the wallet popup and passes it in. The wallet uses the site's **verified origin** (`event.origin`) as the pseudonym context, never a value the site supplies. After consent and unlock, it builds a BBS proof that:

- reveals `age_over_N`, `expiry` and `issuer_epoch`
- hides every other attribute and the link secret
- is bound to the challenge
- outputs `pseudonym = f(link_secret, site origin)`

**Verification.** The verifier checks these in order:

1. the challenge was issued to this site, is unused and is under 5 minutes old
2. the issuer is on the trusted list
3. `age_over_N == true`, the credential hasn't expired, and the epoch is current
4. the proof itself is valid

For signups it then counts accounts per `(site, pseudonym)` and rejects past the cap.

### What's proven vs. trusted

| Claim | Basis |
| --- | --- |
| Credential signed by a trusted issuer | Proven (BBS) |
| Holder is over the threshold | Proven twice: ZK proof over the government signature at issuance, then the issuer-set flag in BBS |
| Site learns nothing else; sites can't link users | Proven (selective disclosure, randomized proofs, per-site pseudonyms) |
| Proof is fresh, for this site | Proven (challenge and origin bound into the proof) |
| ≤ 3 accounts per credential per site | Proven pseudonym + verifier state |
| ≤ 2 credentials per ID document per epoch | Proven nullifier + issuer state. So ≤ 6 accounts per document per site per epoch. |
| Issuer never sees the ID | **Proven (v2)**: it receives a ZK proof, the age flags and a nullifier |
| Device owner approved | Trusted to the OS (passkey user verification; PIN fallback exists). **Not in passphrase mode.** |
| Credential stays on the device | Trusted to the browser. The decrypted credential is in page memory while a proof is built. |

No system can stop an adult from verifying *on someone's behalf* (a proxy). This design makes mass sharing impossible and lending costly; it doesn't claim more.

## Tests

```bash
npm test          # BBS wrapper + Noir circuit, real proofs (~1 min, no services needed)
./start.sh        # (or npm start) in another terminal, then:
npm run e2e       # 13 end-to-end checks over HTTP
npm run e2e:all   # + revocation (bumps the issuer epoch: revokes ALL credentials)
pip install playwright && python test/browser_test.py   # real pages in Chrome or Edge
```

The e2e suite covers:

- the account cap
- cross-site unlinkability
- replay
- cross-site relay
- under-age refusal
- forged disclosed values
- forged pseudonyms
- untrusted issuers
- tampered ID proofs
- ID proofs replayed with another commitment
- the per-ID issuance limit
- epoch revocation, then re-issuance

The browser test uses a virtual authenticator with PRF for the passkey vault, proves in the browser, and drives the full popup flow.

Set `ZKAGE_PORT_BASE` for both if the demo runs on other ports. The e2e test also reads `MOCKGOV_URL`, `ISSUER_URL`, `FORUM_URL` and `CELLAR_URL`.

On a server in server mode, run the e2e test on the server itself against the internal ports, and give it the public site origins (they are the pseudonym context):

```bash
FORUM_URL=http://127.0.0.1:4002 CELLAR_URL=http://127.0.0.1:4004 ISSUER_URL=http://127.0.0.1:4000 MOCKGOV_URL=http://127.0.0.1:4003 FORUM_ORIGIN=https://forum.example.com CELLAR_ORIGIN=https://cellar.example.com npm run e2e
```

To start over, stop the demo, delete `data/`, and click **Delete this wallet** in the wallet.

## Changing the circuit

`circuits/id_age.json` is the compiled circuit and is committed, so you don't need Noir to run the demo. To change the circuit, install [nargo](https://noir-lang.org/docs/getting_started/quick_start) 1.0.0 and run `npm run build:circuit`. That compiles it, runs its tests and updates the JSON. On Windows, run it in WSL: nargo has no Windows build. The circuit and the JS prover must use matching versions: Noir 1.0.0 with `@noir-lang/noir_js` 1.0.0 and `@aztec/bb.js` 5.3.0.

## Project layout

```
circuits/id_age/       Noir circuit: ECDSA P-256 ID check, age thresholds, nullifier
circuits/id_age.json   compiled circuit (committed)
crypto/index.js        BBS wrapper: commit, blind sign, finalize, present, verify (Node + browser)
crypto/idproof.js      v2 ID proof: prove, verify, decode public inputs (Node + browser)
crypto/vendor/         @digitalbazaar/bbs-signatures 3.1.0 (BSD-3), vendored for its blind/pseudonym APIs
issuer/server.mjs      POST /issue (ZK proof in, blind signature out), GET /issuer/keys, POST /admin/bump-epoch
verifier/server.mjs    POST /challenges, POST /verify, GET /sites (demo transparency)
wallet/public/         wallet UI, consent popup, vault (passkey PRF / passphrase), agecheck.js SDK
mockgov/main.go        POST /mock-id, GET /keys (ECDSA P-256), one document per person
forum/main.go          demo relying party (templates/, static/)
scripts/               launcher (start.sh / npm start), wallet asset build
deploy/                Caddyfile, systemd unit, .env example for server mode
start.sh               Linux/macOS entry point: toolchain checks, then scripts/dev.mjs
test/                  unit, circuit, e2e and browser tests
docs/design.md         solution design
```

## Integrating a site (relying party)

```html
<script src="http://localhost:4001/agecheck.js"></script>
<script>
  // inside a click handler
  const r = await AgeCheck.verify({minAge: 18, challengeUrl: '/api/age/challenge',
                                   submitUrl: '/api/signup', body: {username}});
</script>
```

Your backend needs two routes:

- **Challenge route:** calls `POST verifier/challenges {site_id: <your origin>}`.
- **Submit route:** calls `POST verifier/verify {site_id, challenge, presentation, min_age, action: "signup"}` and acts on `{ok, reason, pseudonym}`.

See `forum/main.go` for a full example in Go.

## Not production-ready

- The verifier doesn't authenticate relying parties (use API keys).
- Everything runs over plain HTTP on localhost.
- The BBS blind/pseudonym specs are still drafts, and the vendored library may trail the latest draft revisions.
- The mock government will issue a document for any name; a real one issues one per person.
- Nothing has been audited.

## Next (from the roadmap)

- **Stretch, device-bound proofs:** put the passkey public key in the credential and prove a fresh WebAuthn signature in ZK, so a copied credential is useless without the device.
- **Real documents:** replace the mock government with passport (ICAO 9303) or mDL (ISO 18013-5) signatures.
- **Targeted revocation** without breaking unlinkability; tunable caps per site.
