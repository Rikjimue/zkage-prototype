/*
 * agecheck.js — relying-party SDK for the ZK Age Wallet.
 *
 *   <script src="http://localhost:4001/agecheck.js"></script>
 *   const result = await AgeCheck.verify({
 *     minAge: 18,
 *     challengeUrl: '/api/age/challenge',  // your backend: returns {challenge}
 *     submitUrl: '/api/signup',            // your backend: forwards to the verifier
 *     body: {username}                     // extra fields for your backend
 *   });
 *
 * Call it from a click handler so the browser allows the popup.
 * Errors are thrown as Error objects with a `reason` property.
 */
(function () {
  const WALLET = new URL(document.currentScript.src).origin;

  function fail(reason) {
    return Object.assign(new Error(reason), {reason});
  }

  function requestProof(popup, req) {
    return new Promise((resolve, reject) => {
      let sent = false;
      const onMessage = e => {
        if(e.origin !== WALLET || e.source !== popup) return;
        const m = e.data || {};
        if(m.type === 'zkage_ready' && !sent) {
          sent = true;
          popup.postMessage({type: 'zkage_request', challenge: req.challenge, min_age: req.minAge}, WALLET);
        } else if(m.type === 'zkage_response') {
          done();
          resolve(m.presentation);
        } else if(m.type === 'zkage_error') {
          done();
          reject(fail(m.reason || 'cancelled'));
        }
      };
      const timer = setInterval(() => {
        if(popup.closed) { done(); reject(fail('cancelled')); }
      }, 400);
      function done() {
        window.removeEventListener('message', onMessage);
        clearInterval(timer);
      }
      window.addEventListener('message', onMessage);
    });
  }

  async function verify({minAge = 18, challengeUrl, submitUrl, body = {}}) {
    // Open first, synchronously inside the user's click, or it gets blocked.
    const popup = window.open(WALLET + '/present.html', 'zkage-' + Date.now(), 'popup,width=460,height=720');
    if(!popup) throw fail('popup_blocked');
    try {
      const chRes = await fetch(challengeUrl, {credentials: 'same-origin'});
      const ch = await chRes.json();
      if(!chRes.ok || !ch.challenge) throw fail('verifier_unavailable');
      const presentation = await requestProof(popup, {challenge: ch.challenge, minAge});
      const res = await fetch(submitUrl, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify(Object.assign({}, body, {challenge: ch.challenge, presentation}))
      });
      return await res.json();
    } catch (e) {
      try { popup.close(); } catch (_) { /* ignore */ }
      throw e;
    }
  }

  window.AgeCheck = {verify, walletOrigin: WALLET};
})();
