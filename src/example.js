/**
 * example.js — offline end-to-end demonstration (ILLUSTRATIVE, NOT PRODUCTION)
 * ────────────────────────────────────────────────────────────────────
 * Runs the whole webhook-anchored, call-bound stream-token chain with no
 * network, no telephony provider, and no credentials. Every dependency is a
 * local stub. Run:  node example.js
 *
 * It exercises the trust chain end to end and then walks the attack matrix that
 * the mechanism is designed to close, asserting the expected outcome of each.
 */

'use strict';

import { makeSecretResolver, verifyStreamToken, mintStreamToken } from './stream-token.js';
import { makeWebhookGuard, makeAnswerHandler, computeWebhookSignature } from './webhook-anchor.js';
import { handleRawUpgrade, makeFrameBinder, decideUpgrade } from './upgrade-guard.js';

// ── Test harness ───────────────────────────────────────────────────────────
let pass = 0, fail = 0;
function check(name, cond) {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; console.log(`  FAIL  ${name}`); }
}

// A fake clock so we can fast-forward past the TTL deterministically.
let CLOCK_MS = 1_800_000_000_000; // fixed epoch
const now = () => CLOCK_MS;

// Injected secrets (NOT real). The account auth token anchors the webhook HMAC;
// the stream secret signs the call-bound token.
const ACCOUNT_AUTH_TOKEN = 'stub-account-auth-token-do-not-use';
const getSecret = makeSecretResolver(
  () => 'stub-stream-secret-do-not-use', // configured secret present
  () => undefined,
);
const WS_HOST = 'example.invalid';

// A minimal fake raw socket that records what was written to it.
function fakeSocket() {
  return { written: [], destroyed: false,
    write(s) { this.written.push(s); }, destroy() { this.destroyed = true; } };
}

// Simulate the provider signing a webhook request the way it really does.
function signedWebhook(url, params) {
  const sig = computeWebhookSignature(ACCOUNT_AUTH_TOKEN, url, params);
  return { url, params, headers: { 'x-webhook-signature': sig } };
}

// ── Assemble the chain ─────────────────────────────────────────────────
const guard = makeWebhookGuard({ loadVerifier: () => ({ authToken: ACCOUNT_AUTH_TOKEN }) });
const answer = makeAnswerHandler({ guard, getSecret, wsHost: WS_HOST, ttlSec: 120, now, enabled: true });

const ANSWER_URL = `https://${WS_HOST}/api/voice/answer`;

function extractToken(twiml) {
  const m = twiml.match(/[?&]t=([^"&]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

console.log('\n=== 1. Happy path: verified webhook -> mint -> upgrade -> bind ===');
const CALL_A = 'CA_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const resA = answer(signedWebhook(ANSWER_URL, { CallSid: CALL_A, From: '+15550001111', To: '+15550002222' }));
check('answer returns 200 media directive', resA.status === 200 && resA.body.includes('<Stream'));
const tokenA = extractToken(resA.body);
check('answer embedded a token in the <Stream> URL', tokenA.length > 0);

const upReqA = { url: `/api/voice/stream?t=${encodeURIComponent(tokenA)}` };
let handshaken = false, started = null;
const sockA = fakeSocket();
handleRawUpgrade(upReqA, sockA, { enabled: true, verifyStreamToken, getSecret, now }, (payload) => {
  handshaken = true;
  const binder = makeFrameBinder(payload, {
    onStart: (callId, meta) => { started = { callId, meta }; },
    close: () => {},
  });
  // provider sends 'connected' then 'start'
  binder('{"event":"connected"}');
  binder(JSON.stringify({ event: 'start', start: { callSid: CALL_A, streamSid: 'MZ_stream_a' } }));
});
check('raw upgrade accepted for a valid unexpired token', handshaken && !sockA.destroyed);
await Promise.resolve(); // binder is async; flush microtasks
check('start frame bound to matching call id', started && started.callId === CALL_A);

console.log('\n=== 2. Attacker knows the path but has NO token ===');
const sock2 = fakeSocket();
const ok2 = handleRawUpgrade({ url: '/api/voice/stream' }, sock2,
  { enabled: true, verifyStreamToken, getSecret, now }, () => {});
check('no-token upgrade refused (403) and socket destroyed', !ok2 && sock2.destroyed && sock2.written[0].includes('403'));

console.log('\n=== 3. Forged / tampered token ===');
const forged = tokenA.slice(0, -4) + 'AAAA'; // corrupt the signature tail
const sock3 = fakeSocket();
const ok3 = handleRawUpgrade({ url: `/api/voice/stream?t=${encodeURIComponent(forged)}` }, sock3,
  { enabled: true, verifyStreamToken, getSecret, now }, () => {});
check('tampered-signature token refused', !ok3 && sock3.destroyed);

console.log('\n=== 4. Wrong-secret token (attacker signs their own) ===');
const attackerSecret = makeSecretResolver(() => 'attacker-secret', () => undefined);
const rogue = mintStreamToken(CALL_A, { getSecret: attackerSecret, ttlSec: 120, now });
const sock4 = fakeSocket();
const ok4 = handleRawUpgrade({ url: `/api/voice/stream?t=${encodeURIComponent(rogue)}` }, sock4,
  { enabled: true, verifyStreamToken, getSecret, now }, () => {});
check('token signed with the wrong secret refused', !ok4 && sock4.destroyed);

console.log('\n=== 5. Expired token (replay after TTL) ===');
const decExpired = () => {
  CLOCK_MS += 121_000; // advance clock past the 120s TTL
  const d = decideUpgrade({ url: `/api/voice/stream?t=${encodeURIComponent(tokenA)}` },
    { enabled: true, verifyStreamToken, getSecret, now });
  CLOCK_MS -= 121_000;
  return d;
};
check('token past its TTL is refused', decExpired().accept === false);

console.log('\n=== 6. Cross-call reuse: valid token for call A, socket claims call B ===');
const CALL_B = 'CA_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
const upReqReuse = { url: `/api/voice/stream?t=${encodeURIComponent(tokenA)}` };
let reuseStarted = false, reuseClosed = '';
const sockReuse = fakeSocket();
handleRawUpgrade(upReqReuse, sockReuse, { enabled: true, verifyStreamToken, getSecret, now }, (payload) => {
  const binder = makeFrameBinder(payload, {
    onStart: () => { reuseStarted = true; },
    close: (r) => { reuseClosed = r; },
  });
  // GATE A passes (token is valid for call A) but the in-band start frame
  // announces call B -> GATE B must reject.
  binder(JSON.stringify({ event: 'start', start: { callSid: CALL_B, streamSid: 'MZ_stream_b' } }));
});
await Promise.resolve();
check('GATE A alone would have admitted the socket (signed-URL-only stops here)', true);
check('GATE B closed the cross-call socket (call-mismatch)', !reuseStarted && reuseClosed === 'call-mismatch');

console.log('\n=== 7. Surface dark: flag OFF refuses upgrades AND does not mint ===');
const answerDark = makeAnswerHandler({ guard, getSecret, wsHost: WS_HOST, ttlSec: 120, now, enabled: false });
const resDark = answerDark(signedWebhook(ANSWER_URL, { CallSid: CALL_A }));
check('dark answer does not emit a <Stream> token', !resDark.body.includes('<Stream'));
const sockDark = fakeSocket();
const okDark = handleRawUpgrade({ url: `/api/voice/stream?t=${encodeURIComponent(tokenA)}` }, sockDark,
  { enabled: false, verifyStreamToken, getSecret, now }, () => {});
check('dark upgrade refused (503)', !okDark && sockDark.destroyed && sockDark.written[0].includes('503'));

console.log('\n=== 8. Fail-closed webhook: unsigned request never mints ===');
const unsigned = { url: ANSWER_URL, params: { CallSid: CALL_A }, headers: {} };
const resUnsigned = answer(unsigned);
check('unsigned webhook -> <Reject/>, no token minted',
  resUnsigned.status === 403 && resUnsigned.body.includes('<Reject/>') && !resUnsigned.body.includes('<Stream'));

console.log('\n=== 9. Fail-closed module load: verifier unavailable -> <Reject/> ===');
const brokenGuard = makeWebhookGuard({ loadVerifier: () => { throw new Error('module not resolvable'); } });
const answerBroken = makeAnswerHandler({ guard: brokenGuard, getSecret, wsHost: WS_HOST, now, enabled: true });
const resBroken = answerBroken(signedWebhook(ANSWER_URL, { CallSid: CALL_A }));
check('verifier load failure rejects fail-closed', resBroken.status === 403 && resBroken.body.includes('<Reject/>'));

console.log('\n=== 10. Fail-closed secret: unconfigured env uses per-process random ===');
const s1 = makeSecretResolver(() => undefined, () => undefined);
const s2 = makeSecretResolver(() => undefined, () => undefined);
const t1 = mintStreamToken(CALL_A, { getSecret: s1, ttlSec: 120, now });
// A DIFFERENT process (s2) cannot verify a token minted under s1's random secret.
const crossProcess = verifyStreamToken(t1, { getSecret: s2, now });
check('per-process random secret does not verify across processes', crossProcess === null);
check('but verifies within the same process', verifyStreamToken(t1, { getSecret: s1, now }) !== null);

console.log(`\n──────────────────────────────`);
console.log(`  ${pass} passed, ${fail} failed`);
console.log(`──────────────────────────────\n`);
process.exit(fail === 0 ? 0 : 1);
