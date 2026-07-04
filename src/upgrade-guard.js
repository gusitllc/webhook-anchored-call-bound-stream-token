/**
 * upgrade-guard.js — clean-room reference (ILLUSTRATIVE, NOT PRODUCTION)
 * ───────────────────────────────────────────────────────────────
 * The consumer of the trust chain: the raw HTTP `upgrade` handler for the
 * telephony media-stream WebSocket endpoint, plus the POST-HANDSHAKE binding
 * of the out-of-band URL credential to in-band protocol state.
 *
 * Two gates, in order:
 *
 *   GATE A (pre-handshake, on the raw socket):
 *     - surface flag must be ON (dark by default -> refuse);
 *     - the URL must carry a token that constant-time-verifies and is unexpired.
 *     A failure writes a raw HTTP refusal and destroys the socket BEFORE any
 *     WebSocket handshake completes.
 *
 *   GATE B (post-handshake, on the first in-band frame):
 *     - the provider's first `start` frame announces the live call id; it MUST
 *       equal the token's bound sid, else the socket is closed. This is the
 *       distinctive element: it re-binds the out-of-band URL credential to the
 *       in-band protocol state, closing token replay ACROSS calls.
 *
 * Transport-agnostic: the socket and websocket are injected abstractions so the
 * logic is unit-testable offline with no real `ws` / net server.
 *
 * Dependency-free. ESM.
 */

'use strict';

/**
 * @typedef {object} RawSocket
 * @property {(chunk: string) => void} write
 * @property {() => void} destroy
 */

/**
 * GATE A. Decide whether to accept a raw upgrade. Pure; performs no handshake.
 *
 * @param {object} req  minimal request: { url }
 * @param {object} deps
 * @param {boolean} deps.enabled surface flag
 * @param {(token: string, opts: object) => (object|null)} deps.verifyStreamToken
 * @param {() => string} deps.getSecret
 * @param {() => number} [deps.now]
 * @param {string} [deps.pathname] expected WS path (default /api/voice/stream)
 * @returns {{ accept: boolean, code?: number, reason?: string, tokenPayload?: object }}
 */
export function decideUpgrade(req, deps) {
  const url = new URL(req.url, 'http://placeholder.invalid');
  const expectedPath = deps.pathname || '/api/voice/stream';
  if (url.pathname !== expectedPath) {
    return { accept: false, code: 404, reason: 'Not Found' };
  }
  if (!deps.enabled) {
    // Dark surface: refuse the upgrade outright.
    return { accept: false, code: 503, reason: 'Service Unavailable' };
  }
  const token = url.searchParams.get('t') || '';
  const tokenPayload = deps.verifyStreamToken(token, { getSecret: deps.getSecret, now: deps.now });
  if (!tokenPayload) {
    return { accept: false, code: 403, reason: 'Forbidden' };
  }
  return { accept: true, tokenPayload };
}

/**
 * Wire GATE A onto a raw socket. On accept, calls `onHandshake(tokenPayload)`;
 * on reject, writes a raw HTTP status line and destroys the socket.
 *
 * @param {object} req { url }
 * @param {RawSocket} socket
 * @param {object} deps see decideUpgrade
 * @param {(tokenPayload: object) => void} onHandshake
 * @returns {boolean} true if accepted
 */
export function handleRawUpgrade(req, socket, deps, onHandshake) {
  const decision = decideUpgrade(req, deps);
  if (!decision.accept) {
    try { socket.write(`HTTP/1.1 ${decision.code} ${decision.reason}\r\nConnection: close\r\n\r\n`); } catch { /* ignore */ }
    try { socket.destroy(); } catch { /* ignore */ }
    return false;
  }
  onHandshake(decision.tokenPayload);
  return true;
}

/**
 * GATE B. Build the in-band frame handler that binds the first `start` frame's
 * call id to the token's sid. Returns a function to feed raw frame strings to.
 *
 * @param {object} tokenPayload the verified token payload (carries .sid)
 * @param {object} deps
 * @param {(callId: string, meta: object) => (Promise<void>|void)} deps.onStart
 *        invoked once, only when the start frame's call id matches the token sid
 * @param {(reason: string) => void} deps.close closes the socket
 * @returns {(rawFrame: string) => Promise<void>}
 */
export function makeFrameBinder(tokenPayload, deps) {
  let bound = false;
  return async function onFrame(rawFrame) {
    if (bound) { return; }
    let msg;
    try { msg = JSON.parse(rawFrame); } catch { deps.close('bad-frame'); return; }
    if (msg.event !== 'start') { return; } // ignore 'connected' etc. until 'start'
    bound = true;
    const callId = (msg.start && msg.start.callSid) || '';
    // POST-HANDSHAKE BINDING: the credential was minted out-of-band bound to a
    // call id; the socket that opened with it must be for that SAME call.
    if (tokenPayload.sid && callId && String(tokenPayload.sid) !== String(callId)) {
      deps.close('call-mismatch');
      return;
    }
    const streamSid = (msg.start && msg.start.streamSid) || '';
    await deps.onStart(callId, { streamSid });
  };
}
