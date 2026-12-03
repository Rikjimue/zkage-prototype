// Verifier service: one-time challenges, BBS proof checks against a trusted
// issuer list, and the per-site account cap keyed on the site pseudonym.
//
// It stores only: open challenges (in memory, 5-minute TTL) and, per site,
// pseudonym -> account count. No names, birthdates or document numbers.
import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import {config} from '../lib/config.mjs';
import {json, readJson, jsonStore, route} from '../lib/http.mjs';
import {verifyPresentation} from '../crypto/index.js';

const store = await jsonStore(path.join(config.dataDir, 'verifier.json'), {sites: {}, flags: []});
const D = store.data;
const challenges = new Map(); // challenge -> {siteId, expiresAt, used}
const issuers = new Map(); // issuer_id -> {public_key, header, epoch, url}

// --- trusted issuer list (refreshed so epoch bumps take effect) ---
async function refreshIssuers() {
  for(const url of config.trustedIssuers) {
    try {
      const k = await (await fetch(`${url}/issuer/keys`)).json();
      const prev = issuers.get(k.issuer_id);
      issuers.set(k.issuer_id, {...k, url});
      if(!prev) console.log(`[verifier] trusting issuer ${k.issuer_id} (${url}), epoch ${k.epoch}`);
      else if(prev.epoch !== k.epoch) console.log(`[verifier] issuer ${k.issuer_id} moved to epoch ${k.epoch}`);
    } catch {
      // issuer may not be up yet; try again next round
    }
  }
}
await refreshIssuers();
setInterval(refreshIssuers, 5000).unref();
setInterval(() => {
  const now = Date.now();
  for(const [c, v] of challenges) if(v.expiresAt < now) challenges.delete(c);
}, 60_000).unref();

const thisMonth = () => new Date().toISOString().slice(0, 7);

function fail(res, reason, extra = {}) {
  return json(res, 200, {ok: false, reason, ...extra});
}

const handlers = {
  'POST /challenges': async (req, res) => {
    const {site_id: siteId} = await readJson(req);
    if(!config.sites.includes(siteId)) return json(res, 400, {error: 'unknown_site'});
    const challenge = crypto.randomBytes(32).toString('base64url');
    const expiresAt = Date.now() + config.challengeTtlMs;
    challenges.set(challenge, {siteId, expiresAt, used: false});
    json(res, 200, {challenge, site_id: siteId, expires_at: new Date(expiresAt).toISOString()});
  },

  'POST /verify': async (req, res) => {
    const body = await readJson(req);
    const {site_id: siteId, challenge, presentation: p, min_age: minAge = 18, action = 'check'} = body;
    if(!config.sites.includes(siteId)) return fail(res, 'unknown_site');

    // 1. Fresh, one-time challenge issued to this site.
    const c = challenges.get(challenge);
    if(!c || c.siteId !== siteId) return fail(res, 'unknown_challenge');
    if(c.used) return fail(res, 'challenge_reused');
    c.used = true; // burn it before any other check
    if(c.expiresAt < Date.now()) return fail(res, 'challenge_expired');

    // 2. Trusted issuer.
    if(!p || typeof p !== 'object') return fail(res, 'missing_presentation');
    const issuer = issuers.get(p.issuer_id);
    if(!issuer) return fail(res, 'untrusted_issuer');

    // 3. Policy on disclosed attributes.
    if(![16, 18, 21].includes(minAge)) return fail(res, 'unsupported_min_age');
    const d = p.disclosed ?? {};
    if(d[`age_over_${minAge}`] !== 'true') return fail(res, 'age_requirement_not_met');
    if(!d.expiry || d.expiry < thisMonth()) return fail(res, 'credential_expired');
    if(String(d.issuer_epoch) !== String(issuer.epoch)) return fail(res, 'credential_revoked');

    // 4. The proof itself: issuer signature, disclosed values, this site's
    //    pseudonym context and this challenge.
    const valid = await verifyPresentation({
      publicKey: issuer.public_key, header: issuer.header,
      proof: p.proof, pseudonym: p.pseudonym, siteId, challenge, disclosed: d
    });
    if(!valid) return fail(res, 'invalid_proof');

    // 5. Per-site account cap on the pseudonym.
    const site = (D.sites[siteId] ??= {});
    const entry = (site[p.pseudonym] ??= {accounts: 0, first_seen: new Date().toISOString()});
    entry.last_seen = new Date().toISOString();
    if(action === 'signup') {
      if(entry.accounts >= config.maxAccountsPerSite) {
        entry.rejected = (entry.rejected ?? 0) + 1;
        D.flags.push({site_id: siteId, pseudonym: p.pseudonym, at: entry.last_seen, reason: 'limit_reached'});
        await store.save();
        console.log(`[verifier] ${siteId}: pseudonym ${p.pseudonym.slice(0, 10)}... hit the cap (${config.maxAccountsPerSite})`);
        return fail(res, 'limit_reached', {accounts_used: entry.accounts, accounts_max: config.maxAccountsPerSite});
      }
      entry.accounts += 1;
    }
    await store.save();
    json(res, 200, {
      ok: true, pseudonym: p.pseudonym, disclosed: d,
      accounts_used: entry.accounts, accounts_max: config.maxAccountsPerSite
    });
  },

  // Demo transparency: everything the verifier holds for one site.
  'GET /sites': (req, res, url) => {
    const siteId = url.searchParams.get('site_id');
    if(!config.sites.includes(siteId)) return json(res, 400, {error: 'unknown_site'});
    json(res, 200, {
      site_id: siteId,
      pseudonyms: D.sites[siteId] ?? {},
      flags: D.flags.filter(f => f.site_id === siteId)
    });
  }
};

const server = http.createServer(route(handlers));
// Clients that prove between requests can block their event loop for 15+ s;
// a longer keep-alive stops them reusing a socket we already closed.
server.keepAliveTimeout = 65_000;
server.listen({port: config.verifierPort, host: config.host}, () => {
  console.log(`[verifier] listening on ${config.verifierUrl} for sites: ${config.sites.join(', ')}`);
});
