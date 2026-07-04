# Reference Implementation — Illustrative, Clean-Room

**This code is an ILLUSTRATIVE, clean-room reference accompanying a defensive publication. It is NOT production code.** It exists to make the disclosed mechanism *enabling* — a person skilled in the art can read it and reproduce the technique. It contains no proprietary code, no provider SDKs, and no credentials; every external dependency (secrets, clock, sockets, provider signing) is an injected stub.

## Run it

```bash
node example.js      # Node >= 18, ESM. => "16 passed, 0 failed"
```

No install step, no network, no environment variables. The harness constructs stub secrets and a fake clock, then drives the full trust chain and the attack matrix it is designed to defeat.

## Files

| File | Responsibility | Key exports |
|---|---|---|
| `stream-token.js` | Mint and verify the short-TTL, call-bound HMAC-SHA256 token; fail-closed secret resolution; constant-time signature comparison | `makeSecretResolver`, `mintStreamToken`, `verifyStreamToken` |
| `webhook-anchor.js` | GATE 0: fail-closed provider-webhook signature guard (module-load failure ⇒ `<Reject/>`) and the answer handler that mints only on a verified webhook | `computeWebhookSignature`, `makeWebhookGuard`, `makeAnswerHandler` |
| `upgrade-guard.js` | GATE 1: raw-upgrade accept/refuse decision (flag, constant-time verify, expiry); GATE 2: post-handshake binder cross-checking the first `start` frame's `callSid` against the token `sid` | `decideUpgrade`, `handleRawUpgrade`, `makeFrameBinder` |
| `example.js` | Offline end-to-end harness: ten scenarios asserting the expected outcome of each | — |

## What each gate demonstrates

- **GATE 0 (webhook-anchor.js).** Trust is *derived* from the provider HMAC. An unsigned request, or an unresolvable verifier module, yields `<Reject/>` and never mints a token.
- **GATE 1 (upgrade-guard.js `decideUpgrade`).** The raw TCP socket is refused (503 dark / 403 invalid) before any WebSocket handshake completes.
- **GATE 2 (upgrade-guard.js `makeFrameBinder`).** The distinctive step: a valid token for call A cannot carry a stream that announces call B. This is the only gate that stops the **cross-call reuse** scenario.
- **Fail-closed secret (stream-token.js `makeSecretResolver`).** With nothing configured, minting uses a per-process random key; tokens then verify only within one process — a safe failure, not an open door.

## Boundaries

Injectable seams (`getSecret`, `now`, the socket/ws abstractions, `loadVerifier`) exist precisely so the logic is testable offline and so **no real provider, server, or secret is required**. A production adaptation wires these seams to a real secret store, clock, HTTP/WebSocket server, and provider-signature verifier — see [`../docs/OPEN-SOURCE-APP.md`](../docs/OPEN-SOURCE-APP.md). Do not deploy this reference unmodified. Production constants (e.g. token TTL) are withheld as trade secrets and shown here as illustrative defaults.

Dual-licensed **AGPL-3.0-or-later + commercial** (Gus IT LLC). Contact gus@gusit.de.
