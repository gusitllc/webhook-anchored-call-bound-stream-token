/**
 * webhook-anchor.js — clean-room reference (ILLUSTRATIVE, NOT PRODUCTION)
 * ────────────────────────────────────────────────────────────────
 * The ROOT of the trust chain: the provider "answer" webhook.
 *
 * A telephony provider (Twilio-style) posts an unauthenticated HTTP request to
 * our answer webhook when a call connects. The only thing proving the request
 * really came from the provider is a per-request HMAC signature header computed
 * over (URL + sorted form params) with the account auth token. We:
 *
 *   1. Verify that signature FAIL-CLOSED. If the verifier module cannot even be
 *      loaded, or the signature is absent/wrong, we answer with a <Reject/>
 *      control document -- we never fall through to minting a token.
 *   2. ONLY on a verified webhook do we mint a call-bound stream token and embed
 *      it in the returned <Stream url="...?t=<token>"> media directive.
 *
 * This file is provider-agnostic: the signing algorithm here mirrors the
 * publicly documented Twilio request-validation scheme (HMAC-SHA1 over the URL
 * with each param appended key+value in byte-sorted order) but uses no SDK.
 *
 * Dependency-free. ESM. No network, no credentials.
 */

'use strict';

import crypto from 'node:crypto';
import { mintStreamToken } from './stream-token.js';

/**
 * Compute a provider-style request signature (HMAC-SHA1, base64).
 * @param {string} authToken
 * @param {string} url absolute request URL exactly as the provider signed it
 * @param {Record<string,string|string[]>} params posted form params
 * @returns {string}
 */
export function computeWebhookSignature(authToken, url, params = {}) {
  let data = url;
  // Byte / code-unit order — the canonical order the provider uses. A locale
  // sort reorders mixed-case prefixed keys and breaks the HMAC.
  const keys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const key of keys) {
    const v = params[key];
    if (Array.isArray(v)) { for (const item of v) { data += key + (item == null ? '' : String(item)); } }
    else { data += key + (v == null ? '' : String(v)); }
  }
  return crypto.createHmac('sha1', authToken).update(Buffer.from(data, 'utf8')).digest('base64');
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) { return false; }
  return crypto.timingSafeEqual(bufA, bufB);
}

const REJECT_DOC = '<?xml version="1.0" encoding="UTF-8"?><Response><Reject/></Response>';

/**
 * Build a fail-closed webhook signature guard.
 *
 * The `loadVerifier` thunk models the production reality that the signature
 * verifier lives in a separately-loaded module (dual-path import / config
 * overlay). If it throws, we REJECT — we do not proceed unverified. This models
 * the "module-load failure rejects with <Reject/>" invariant.
 *
 * @param {object} deps
 * @param {() => ({ authToken: string })} deps.loadVerifier resolves signing config; may throw
 * @returns {(req) => { ok: boolean, reject?: string }}
 */
export function makeWebhookGuard(deps) {
  return function guardWebhook(req) {
    let cfg;
    try {
      cfg = deps.loadVerifier(); // may throw -> fail closed
    } catch {
      return { ok: false, reject: REJECT_DOC }; // verifier unavailable -> reject
    }
    const authToken = cfg && cfg.authToken;
    if (!authToken) { return { ok: false, reject: REJECT_DOC }; }
    const signature = req.headers && req.headers['x-webhook-signature'];
    if (!signature) { return { ok: false, reject: REJECT_DOC }; }
    const expected = computeWebhookSignature(authToken, req.url, req.params || {});
    if (!timingSafeEqualStr(signature, expected)) { return { ok: false, reject: REJECT_DOC }; }
    return { ok: true };
  };
}

/**
 * The answer handler: verify the webhook, then (only on success) mint a
 * call-bound token and return the media-stream control document carrying it.
 *
 * @param {object} deps
 * @param {(req) => {ok:boolean,reject?:string}} deps.guard the webhook guard
 * @param {() => string} deps.getSecret token secret resolver
 * @param {string} deps.wsHost host to embed in the wss:// stream URL
 * @param {number} [deps.ttlSec]
 * @param {() => number} [deps.now]
 * @param {boolean} [deps.enabled] surface flag (dark by default)
 * @returns {(req) => { status: number, contentType: string, body: string }}
 */
export function makeAnswerHandler(deps) {
  return function answer(req) {
    if (deps.enabled === false) {
      // Surface dark: hang up politely, never mint.
      return { status: 200, contentType: 'text/xml',
        body: '<?xml version="1.0" encoding="UTF-8"?><Response><Say>Unavailable.</Say><Hangup/></Response>' };
    }
    const verdict = deps.guard(req);
    if (!verdict.ok) {
      return { status: 403, contentType: 'text/xml', body: verdict.reject || REJECT_DOC };
    }
    const callId = (req.params && (req.params.CallSid || req.params.callSid)) || '';
    const token = mintStreamToken(callId, {
      getSecret: deps.getSecret, ttlSec: deps.ttlSec, now: deps.now,
    });
    const wsUrl = `wss://${deps.wsHost}/api/voice/stream?t=${encodeURIComponent(token)}`;
    const body =
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<Response><Connect>' +
      `<Stream url="${wsUrl}"><Parameter name="callSid" value="${callId}" /></Stream>` +
      '</Connect></Response>';
    return { status: 200, contentType: 'text/xml', body };
  };
}

export { REJECT_DOC };
