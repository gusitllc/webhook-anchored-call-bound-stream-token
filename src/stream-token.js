/**
 * stream-token.js — clean-room reference (ILLUSTRATIVE, NOT PRODUCTION)
 * ───────────────────────────────────────────────────────────
 * Short-lived, HMAC-signed, CALL-BOUND token for authorizing a telephony
 * media-stream WebSocket upgrade.
 *
 * The token is NOT a user-identity credential. It proves exactly one fact:
 * "the bearer of this URL is the media stream for a call THIS process just
 * answered, and the answer webhook that minted it was itself authenticated."
 *
 * Wire format:  <payloadB64url>.<sigB64url>
 *   payload = { sid: <CallId>, exp: <unix-seconds> }
 *   sig     = HMAC-SHA256( payloadB64url, secret )   -- base64url, no padding
 *
 * Design invariants demonstrated here (see DEFENSIVE-PUBLICATION.md):
 *   1. The payload carries the CALL identifier (sid) so the credential can be
 *      re-bound to in-band protocol state after the socket opens.
 *   2. Verification is CONSTANT-TIME on the signature bytes.
 *   3. Secret resolution FAILS CLOSED: an unconfigured environment falls back
 *      to a per-process random secret (tokens verify only within one process)
 *      instead of trusting a hardcoded, guessable constant.
 *
 * Dependency-free. Node.js >= 18, ESM. No providers, no credentials, no I/O.
 */

'use strict';

import crypto from 'node:crypto';

// Illustrative default. The production window is empirically tuned to the
// observed answer->upgrade latency distribution: [WITHHELD — trade secret].
const DEFAULT_TTL_SEC = 120;

/**
 * Build a secret resolver that fails closed.
 *
 * Precedence: explicit configured secret -> shared internal secret -> a
 * per-process random secret generated once at module init. The random
 * fallback guarantees that an operator who forgets to configure a secret does
 * NOT silently ship a known/guessable signing key; tokens minted under the
 * fallback verify only inside the same process, so the surface fails closed.
 *
 * @param {() => (string|undefined)} [readConfigured] injectable config reader
 * @param {() => (string|undefined)} [readShared]     injectable shared-secret reader
 * @returns {() => string}
 */
export function makeSecretResolver(readConfigured = () => undefined, readShared = () => undefined) {
  const processSecret = crypto.randomBytes(32).toString('hex');
  return function getSecret() {
    const configured = readConfigured();
    if (configured) { return String(configured); }
    const shared = readShared();
    if (shared) { return String(shared); }
    return processSecret; // fail-closed: never a hardcoded constant
  };
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64')
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll(/=+$/g, '');
}

function b64urlToBuf(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  return Buffer.from(str.replaceAll('-', '+').replaceAll('_', '/') + pad, 'base64');
}

function sign(payloadB64, secret) {
  return b64url(crypto.createHmac('sha256', secret).update(payloadB64).digest());
}

/**
 * Mint a call-bound stream token.
 * @param {string} callId the telephony call identifier (e.g. provider CallSid)
 * @param {object} opts
 * @param {() => string} opts.getSecret secret resolver (see makeSecretResolver)
 * @param {number} [opts.ttlSec]
 * @param {() => number} [opts.now] injectable clock (ms since epoch)
 * @returns {string} token `<payloadB64>.<sigB64>`
 */
export function mintStreamToken(callId, opts) {
  const getSecret = opts.getSecret;
  const ttl = opts.ttlSec || DEFAULT_TTL_SEC;
  const nowMs = (opts.now ? opts.now() : Date.now());
  const payload = { sid: String(callId || ''), exp: Math.floor(nowMs / 1000) + ttl };
  const payloadB64 = b64url(JSON.stringify(payload));
  return `${payloadB64}.${sign(payloadB64, getSecret())}`;
}

/**
 * Verify a call-bound stream token. Returns the decoded payload on success,
 * null on ANY failure (fail-closed). Signature comparison is constant-time.
 *
 * @param {string} token
 * @param {object} opts
 * @param {() => string} opts.getSecret
 * @param {string} [opts.expectedCallId] when set, token.sid MUST equal it
 * @param {() => number} [opts.now]
 * @returns {{ sid: string, exp: number } | null}
 */
export function verifyStreamToken(token, opts) {
  try {
    const getSecret = opts.getSecret;
    if (!token || typeof token !== 'string') { return null; }
    const dot = token.indexOf('.');
    if (dot <= 0) { return null; }
    const payloadB64 = token.slice(0, dot);
    const sig = token.slice(dot + 1);
    const expected = sign(payloadB64, getSecret());
    const sigBuf = b64urlToBuf(sig);
    const expBuf = b64urlToBuf(expected);
    // Constant-time: length-guard first (timingSafeEqual throws on length
    // mismatch), then compare the full digest.
    if (sigBuf.length !== expBuf.length) { return null; }
    if (!crypto.timingSafeEqual(sigBuf, expBuf)) { return null; }
    const payload = JSON.parse(b64urlToBuf(payloadB64).toString('utf8'));
    if (!payload || typeof payload !== 'object') { return null; }
    const nowSec = Math.floor((opts.now ? opts.now() : Date.now()) / 1000);
    if (!payload.exp || payload.exp < nowSec) { return null; }               // expired
    if (opts.expectedCallId && String(payload.sid) !== String(opts.expectedCallId)) { return null; }
    return payload;
  } catch {
    return null; // any parse/format error -> reject
  }
}
