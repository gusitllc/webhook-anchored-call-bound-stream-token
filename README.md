# Webhook-Anchored Call-Bound HMAC Token Chain for Telephony Media-Stream WebSocket Upgrades

**A defensive publication (public prior art) with a clean-room, offline-runnable reference implementation.**

> Author: **Gustavo Assuncao, PhD** · Publisher: **Gus IT LLC (Florida, USA)** · Date: **2026-07-03** · Version **1.0**
> License: **AGPL-3.0-or-later + commercial** (dual) · Contact: **gus@gusit.de**

---

## What this is

Every popular "connect a phone call to a realtime LLM" sample — Twilio Media Streams bridged into OpenAI Realtime, and its many forks — exposes a WebSocket "media stream" endpoint that accepts **any** upgrade request that knows the path. The telephony provider connects to that socket **out-of-band, unauthenticated**. Anyone who learns the path can open the same socket and drive a **paid** realtime-inference session on the victim's account. That is toll-fraud, and it is present in the base pattern of essentially every public sample.

This repository **discloses, as dated public prior art, a fail-closed trust chain that closes the hole** — and ships a verified reference implementation of it.

The mechanism, in one breath:

1. **Anchor** trust in the provider's per-request **webhook HMAC** (the one credential the platform already trusts). The answer webhook is verified **fail-closed** — if the verifier module cannot even load, the request is answered with `<Reject/>`.
2. **Mint**, only on a verified webhook, a **short-TTL, HMAC-SHA256 token bound to the call identifier**, embedded in the returned `<Stream url="…?t=…">`.
3. **Refuse** the raw WebSocket upgrade unless the token **constant-time-verifies** and is **unexpired**; refuse **all** upgrades while the surface flag is **dark by default**.
4. **Re-bind after the handshake** — the distinctive step — by cross-checking the first in-band `start` frame's `callSid` against the token's bound `sid`, closing the socket on mismatch. This closes credential replay **across calls**, which a signed URL alone does not.
5. **Fail closed on secrets** — an unconfigured deployment falls back to a per-process random key, never a guessable constant.

## Why publish it (the prior-art-establishing purpose)

Signed and expiring URLs are ubiquitous (prior-art density here is **moderate-high**). We are **not** claiming to have invented signed URLs. We are establishing public prior art over a **narrow, combinational** contribution: **webhook-anchored minting + raw-upgrade refusal + post-handshake re-binding of the out-of-band URL credential to the media protocol's own in-band call identity**, for the telephony media-stream upgrade. Publishing it dated and enabling **bars others from patenting that combination** and keeps the fix free for the community to adopt. See [`DEFENSIVE-PUBLICATION.md`](./DEFENSIVE-PUBLICATION.md) for the full disclosure, [`docs/PRIOR-ART.md`](./docs/PRIOR-ART.md) for the honest novelty nub, and [`docs/FIGURES.md`](./docs/FIGURES.md) for the diagrams.

## The novelty in one picture

A captured-but-still-valid signed URL for call **A** passes the token check at the socket — a signed-URL-only design admits it. Then the media channel announces call **B** in its first frame. The **post-handshake binding** catches `A ≠ B` and closes the socket before a single cent of inference is spent. That re-binding is the element we are publishing.

## Run the reference (offline, no credentials, no network)

```bash
cd src
node example.js
# => 16 passed, 0 failed
```

The harness walks the full attack matrix: happy path, no-token, tampered token, wrong-secret token, expired replay, **cross-call reuse**, dark surface, unsigned webhook, verifier-unavailable, and unconfigured-secret. Every dependency is an injected stub; there are **no** provider SDKs, **no** network calls, and **no** credentials.

## Repository layout

| Path | What |
|---|---|
| [`DEFENSIVE-PUBLICATION.md`](./DEFENSIVE-PUBLICATION.md) | The ~5,000-word disclosure: mechanism, data model, worked example, prior-art delta, defensive claims, appendices |
| [`docs/FIGURES.md`](./docs/FIGURES.md) | Mermaid diagrams (channels, fail-closed decision tree, socket lifecycle, the cross-call attack, secret precedence) |
| [`docs/PRIOR-ART.md`](./docs/PRIOR-ART.md) | Real references + delta table + the honest novelty nub |
| [`docs/OPEN-SOURCE-APP.md`](./docs/OPEN-SOURCE-APP.md) | How the reference maps to a deployable app + an AKS/K8s sketch |
| [`src/`](./src/) | Clean-room, dependency-free, offline-runnable Node.js (ESM) reference |
| [`src/README.md`](./src/README.md) | Illustrative-code notice + files table |

## Security note

This is an **illustrative** reference for a **defensive publication**, not a hardened product. Adopt the *mechanism*; do not paste the reference into production unmodified. Empirically-tuned production constants (notably the token TTL) are withheld as trade secrets and replaced with illustrative defaults. No secret literal — key, password, or token — appears anywhere in this repository; the disclosure describes mechanisms, never credentials.

## License

Dual-licensed:

- **AGPL-3.0-or-later** — free use, including over a network, under the AGPL's network-copyleft. Deliberately chosen for a network-served security component.
- **Commercial license** — removes the copyleft obligation; available from **Gus IT LLC**.

Copyright © 2026 Gus IT LLC (Florida, USA). Contact **gus@gusit.de** for commercial licensing.
