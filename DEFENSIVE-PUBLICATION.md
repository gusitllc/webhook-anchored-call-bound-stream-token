# Webhook-Anchored Call-Bound HMAC Token Chain for Telephony Media-Stream WebSocket Upgrades

### A fail-closed trust chain that binds an out-of-band signed-URL credential to in-band telephony protocol state

| Field | Value |
|---|---|
| **Document type** | Technical Defensive Publication (public prior art) |
| **Title** | Webhook-Anchored Call-Bound HMAC Token Chain for Telephony Media-Stream WebSocket Upgrades |
| **Author** | Gustavo Assuncao, PhD |
| **Publisher** | Gus IT LLC (Florida, USA) |
| **Publication date** | 2026-07-03 |
| **Version** | 1.0 |
| **Classification** | Public |
| **License** | AGPL-3.0-or-later + commercial (dual) |
| **Deposit channel** | Public Git repository + defensive-publication mirror (TDCommons / IP.com class) |
| **Field** | builtin-external / voice transport security; telephony media-stream authentication |

---

## Abstract

Every widely-copied "connect a phone call to a realtime LLM" sample — Twilio Media Streams bridged into OpenAI Realtime, and the many forks of it — ships an application WebSocket endpoint (commonly `/media-stream` or `/api/voice/stream`) that accepts **any** upgrade request that knows the path. The telephony provider connects to that socket out-of-band, over the public internet, carrying no bearer credential. An attacker who learns or guesses the path can open the same socket and drive a paid realtime-inference session on the victim's account: classic toll-fraud and premium-resource abuse.

This publication discloses a **fail-closed trust chain** that closes the hole without introducing a stateful session store or a second identity provider. Trust is **anchored** at the provider's per-request webhook HMAC signature — the one cryptographic fact the platform already possesses. The verified *answer* webhook **mints** a short-TTL, HMAC-SHA256 token bound to the specific **call identifier**, and embeds it as a query parameter in the `<Stream>` URL it returns to the provider. The raw HTTP `upgrade` handler **refuses** the socket unless that token constant-time-verifies and is unexpired, and refuses **all** upgrades while a feature flag holds the surface dark. The distinctive, non-obvious element is **post-handshake binding**: once the socket is open, the **first in-band protocol frame** ("start") announces the live call identifier, which is cross-checked against the token's bound identifier; a mismatch closes the socket. This re-binds the out-of-band URL credential to in-band protocol state, closing credential replay **across calls** — an attack that a signed URL alone does not stop. Secret resolution **fails closed** to a per-process random key when unconfigured, so a mis-provisioned deployment never signs with a known constant.

A clean-room, dependency-free, offline-runnable Node.js (ESM) reference implementation accompanies this disclosure and exercises the full attack matrix.

---

## 1. Executive Summary

### 1.1 Thesis

The security-relevant asymmetry in telephony-to-LLM bridges is that the **control channel** (the provider's HTTP webhooks to the answer handler) is authenticated by a per-request HMAC signature, while the **media channel** (the provider's WebSocket back to the application) is, in the public art, authenticated by **nothing**. The two channels are connected only by an application-generated URL that the sample emits verbatim. This disclosure's thesis is that the authenticated control channel can be used to **mint a credential that the unauthenticated media channel must present**, and — critically — that credential can then be **re-verified against the media channel's own first protocol frame**, so that possession of a leaked URL is insufficient to sustain a session that does not correspond to a real, matching, in-progress call.

### 1.2 Contributions

This publication contributes, as dated public prior art, the following combination:

1. **Webhook-anchored minting.** A short-TTL, call-bound HMAC token is minted **only** by a webhook handler that has itself passed provider-signature verification. The token derives its trust from the provider's HMAC, not from a new secret store.
2. **Fail-closed at every hinge.** (a) The signature verifier is loaded fail-closed: if the verifier module cannot even be resolved, the handler answers with a `<Reject/>` control document rather than proceeding unverified. (b) The token secret resolves fail-closed to a per-process random key when unconfigured. (c) The upgrade surface is **dark by default** behind a feature flag; a dark surface refuses upgrades and does not mint.
3. **Raw-socket refusal before handshake.** The token is verified on the **raw HTTP upgrade**, before the WebSocket handshake completes, so an unauthorized peer never reaches application frame handling.
4. **Post-handshake in-band binding (the novelty nub).** After the socket opens, the first in-band `start` frame's call identifier is cross-checked against the token's bound identifier; a mismatch closes the socket. This binds the out-of-band URL credential to in-band protocol state and closes cross-call replay.
5. **Constant-time verification** of the token signature, and a **stateless** design (no server-side session table), so the mechanism adds no shared-state dependency and no horizontal-scaling coordination.

### 1.3 What is deliberately *not* claimed as novel

Signed and expiring URLs are ubiquitous (AWS S3 pre-signed URLs, JWT-in-query, capability URLs). HMAC request signing is standard (the provider's own webhook scheme). The novelty asserted here is **narrow and combinational**: the *chaining* of provider-webhook-HMAC → call-bound minted token → raw-upgrade refusal → **post-handshake re-binding to the media protocol's own call identifier**, applied to the telephony media-stream upgrade. Section 6 sets out the delta precisely.

---

## 2. Problem & Prior-Art Inadequacy

### 2.1 The canonical vulnerable pattern

The canonical public sample does three things:

1. Exposes `POST /answer` (or `/incoming-call`) that returns TwiML (or an equivalent provider control document) containing `<Connect><Stream url="wss://host/media-stream"/></Connect>`.
2. Exposes a WebSocket server at `/media-stream`.
3. On the first application frame, opens an outbound session to a paid realtime-inference provider and relays audio bidirectionally.

Two independent authentication failures exist in this pattern:

- **F1 — Unauthenticated answer webhook.** Many samples do not verify the provider's request signature on `/answer`. Anyone can POST a forged answer and receive the media-stream URL (information disclosure), or drive downstream behavior.
- **F2 — Unauthenticated media socket.** The `/media-stream` upgrade accepts any peer. Even where F1 is fixed, the socket URL is stable and, once observed (logs, TLS SNI + path guessing, a shared sample repo, an intercepted TwiML), can be reconnected at will. Each accepted socket spins up a **billable** realtime-inference session. This is the toll-fraud hole.

### 2.2 Why the obvious fixes are individually insufficient

- **"Just verify the webhook signature."** Fixes F1, not F2. The media socket is a *different* connection from a *different* origin (the provider's media infrastructure), and it carries **no** provider signature. There is nothing on the media upgrade to verify against the account auth token.
- **"Put a random token in the URL."** A bare unsigned random token is a bearer secret: it must be stored server-side to be validated (adds state), and once it leaks it is valid until evicted. Worse, in the public samples the token, if present at all, is not bound to the *call* — so a leaked URL is replayable for **any** call, or for a **fabricated** one.
- **"Sign the URL (expiring signed URL)."** This is the closest common practice and defeats casual replay after expiry. But within the (necessarily non-trivial) validity window, a captured URL is fully replayable, and — decisively — **a signed URL is not bound to the media channel's in-band state.** An attacker who captures a still-valid signed URL for call *A* can open a socket and begin *any* session; nothing forces the socket that presents call-*A*'s credential to actually be call *A*'s media. The signed URL authenticates the *bearer of a string*, not *a media stream that corresponds to a live, matching call*.
- **"Use mutual TLS / IP allowlist the provider."** Provider media egress IP ranges are broad, shared, and change; mTLS to the provider media edge is generally not offered. These are brittle and do not bind to the specific call.

### 2.3 The gap this disclosure fills

The gap is a mechanism that (i) reuses the **already-present** provider webhook HMAC as the root of trust (no new key custodian), (ii) issues a credential **bound to the call**, (iii) refuses the raw socket fail-closed, and (iv) **re-verifies the credential against the media channel's own announced call identity after the handshake**, so that a leaked or replayed URL cannot sustain a session that does not match a real, corresponding call. No public sample or, to the author's knowledge, prior disclosure combines the post-handshake in-band re-binding step with webhook-anchored minting for the telephony media-stream upgrade.

---

## 3. The Mechanism in Detail

### 3.1 Actors and channels

- **Caller** — a person or system that dials a number.
- **Telephony provider** — routes the PSTN call; POSTs signed HTTP webhooks to the platform's control endpoints; connects an outbound WebSocket "media stream" to the platform's media endpoint.
- **Platform** — this system. It runs (a) an *answer* webhook handler and (b) a *media-stream* WebSocket upgrade handler, both on the same public host.
- **Realtime-inference provider** — the paid downstream (e.g. a realtime speech model). Protecting access to it is the whole point.

Two channels connect provider and platform: the **control channel** (provider → platform HTTP webhooks, authenticated by per-request HMAC) and the **media channel** (provider → platform WebSocket, unauthenticated in the base protocol).

### 3.2 End-to-end sequence

```mermaid
sequenceDiagram
    participant C as Caller
    participant P as Telephony Provider
    participant A as Answer Webhook (control)
    participant U as Upgrade Handler (media)
    participant R as Realtime Inference

    C->>P: dial number
    P->>A: POST /answer (X-Signature = HMAC over URL+params)
    Note over A: GATE 0 — verify webhook HMAC (fail-closed)<br/>module-load failure => <Reject/>
    A-->>P: 403 <Reject/>  (if unverified — STOP)
    Note over A: on success: mint token{sid=CallId, exp}<br/>sign HMAC-SHA256, embed in Stream URL
    A-->>P: 200 <Connect><Stream url="wss://host/stream?t=TOKEN"/>
    P->>U: WS UPGRADE /stream?t=TOKEN  (no provider signature)
    Note over U: GATE 1 (pre-handshake, raw socket)<br/>flag ON? token constant-time-valid? unexpired?
    U-->>P: 503/403 + socket.destroy()  (if any check fails — STOP)
    U->>P: 101 Switching Protocols  (accept)
    P->>U: frame {event:"connected"}
    P->>U: frame {event:"start", start:{callSid=CallId}}
    Note over U: GATE 2 (post-handshake, in-band)<br/>start.callSid == token.sid ?
    U-->>P: ws.close()  (if mismatch — STOP)
    U->>R: open realtime session, relay audio
```

### 3.3 GATE 0 — Webhook anchoring (fail-closed)

The answer webhook is guarded by a provider-signature verifier that recomputes the provider's documented HMAC (for the Twilio family: HMAC-SHA1 over the exact request URL concatenated with every POST parameter appended in byte-sorted `key+value` order, base64-encoded) using the account auth token resolved from the configuration/registry, and compares it in constant time to the request's signature header.

The anchoring is **fail-closed in three independent ways**:

1. **Module-load failure ⇒ reject.** The verifier lives in a separately-resolved module (in production, a dual-path import that survives both a baked image and a config-overlay mount). If it cannot be loaded at all, the guard does **not** fall through to "no verifier, allow" — it answers `403` with a `<Reject/>` control document. Unavailability of the security control is treated as a security failure.
2. **Missing/invalid signature ⇒ reject.** Absent header, or a non-matching HMAC across all URL candidates, yields `<Reject/>`.
3. **Order of operations.** Feature-flag gate → signature verification → handler. The mint step is **downstream** of verification; it is unreachable on an unverified request.

Only a verified webhook proceeds to mint. This is what "anchoring" means: the token's trust is **derived** from the provider HMAC that the platform already trusts, adding no new externally-facing secret custodian.

### 3.4 Token minting and structure

On a verified answer, the handler mints a token bound to the call identifier (`CallSid`) carried in the verified webhook body:

```mermaid
flowchart LR
  subgraph Token ["token = payloadB64 . sigB64"]
    P["payload (base64url of JSON)<br/>{ sid: CallId, exp: unixSeconds }"]
    S["sig = HMAC-SHA256(payloadB64, secret)<br/>base64url, unpadded"]
  end
  P --> S
```

Properties:

- **Call-bound.** `sid` is the provider's call identifier. This is the field that GATE 2 later re-checks against in-band state. Without it, the token would authenticate "a bearer" rather than "this call's media."
- **Short-lived.** `exp` = now + TTL. The upgrade follows the answer within seconds; the window is intentionally small. The production TTL is empirically tuned to the observed answer→upgrade latency distribution: **[WITHHELD — trade secret]** (the reference uses an illustrative default).
- **Stateless.** The token is self-describing and self-verifying; no server-side row is written. Any replica can verify any token. Horizontal scaling needs no shared session store.
- **Not an identity token.** It proves "this socket belongs to a call this deployment just answered," nothing about a *user*. It is deliberately narrow.

The token is embedded as `?t=<token>` in the `wss://…/stream` URL inside the returned `<Stream>` directive.

### 3.5 GATE 1 — Raw-upgrade refusal (pre-handshake)

The platform attaches a listener to the HTTP server's raw `upgrade` event for the media path. Before any WebSocket handshake:

```mermaid
flowchart TD
  A[raw upgrade event] --> B{path == /stream ?}
  B -- no --> Z[return: not ours]
  B -- yes --> C{surface flag ON ?}
  C -- no (dark) --> R1[write 503, socket.destroy]
  C -- yes --> D[extract ?t= token]
  D --> E{verify: constant-time HMAC<br/>AND not expired ?}
  E -- no --> R2[write 403, socket.destroy]
  E -- yes --> F[handleUpgrade -> 101, attach frame binder]
```

Key points:

- **Dark by default.** The realtime surface is gated by a feature flag defaulting OFF. While dark, upgrades are refused with `503` **and** the answer handler does not mint — the surface is inert, not half-open.
- **Constant-time.** Signature comparison uses a constant-time equal after a length guard, so verification does not leak the expected signature via timing.
- **Refuse on the raw socket.** A failure writes a raw HTTP status line and destroys the TCP socket. The WebSocket handshake never completes; the peer never reaches application frame handling. This minimizes attack surface and resource commitment for rejected peers.

### 3.6 GATE 2 — Post-handshake in-band binding (the distinctive element)

An accepted socket is not yet trusted to *act*. The provider's media protocol emits a `connected` frame and then a `start` frame; the `start` frame carries the **live call identifier** (and a stream identifier). The binder:

```mermaid
stateDiagram-v2
  [*] --> AwaitingStart: socket accepted (GATE 1 passed)
  AwaitingStart --> AwaitingStart: frame == connected (ignore)
  AwaitingStart --> Check: frame == start
  Check --> Bound: start.callSid == token.sid
  Check --> Closed: start.callSid != token.sid (call-mismatch)
  Bound --> Relaying: open realtime session, relay audio
  AwaitingStart --> Closed: malformed frame
  Closed --> [*]
  Relaying --> [*]
```

- The binder fires **once** (idempotent after first `start`).
- If the token's `sid` and the frame's `callSid` are both present and **differ**, the socket is closed with reason `call-mismatch`. A leaked or replayed token minted for call *A* therefore cannot carry a media stream that announces call *B* (or a fabricated call), because the token binds the socket to call *A* and the media channel self-declares its call identity in-band.
- Only a matching pair proceeds to open the realtime session.

This is the step absent from signed-URL practice. A signed URL is validated **entirely out-of-band**; nothing forces the ensuing in-band stream to correspond to the call the URL was issued for. GATE 2 makes the out-of-band credential and the in-band protocol state **mutually consistent** as a precondition to spending realtime-inference resources.

### 3.7 Fail-closed secret resolution

The signing secret resolves by precedence: an explicit configured secret, then a shared internal secret, then a **per-process random secret** generated once at module initialization. The random fallback is the fail-closed guarantee: an operator who forgets to configure a secret does **not** ship a known/guessable constant. Tokens minted under the fallback verify only within the same process, so a mis-provisioned multi-replica deployment fails *closed* (upgrades that hit a different replica are refused) rather than *open* (accepting anything, or accepting a globally-known constant). Correct operation requires configuring the secret; the failure mode of omission is safe.

### 3.8 Why this composition is fail-closed end to end

Every hinge degrades to refusal: verifier missing → reject; signature bad → reject; flag dark → refuse + do-not-mint; token bad/expired → destroy socket; secret unconfigured → per-process random (cross-replica refusal); in-band call mismatch → close. There is no state in which the *absence* or *failure* of a control yields an *open* media socket into paid inference.

---

## 4. Data Model

The mechanism is deliberately **stateless on the server**; the only "data" is the self-describing token and the transient per-socket binding.

**Token payload (signed):**

| Field | Type | Meaning | Security role |
|---|---|---|---|
| `sid` | string | Provider call identifier (CallSid) | Bound at mint (GATE 0/mint); re-checked in-band (GATE 2) |
| `exp` | integer (unix seconds) | Expiry = mint time + TTL | Bounds replay window (GATE 1) |

**Token wire format:** `base64url(JSON(payload)) + "." + base64url(HMAC-SHA256(payloadB64, secret))`.

**Transient per-socket binding (in memory, lifetime = socket):**

| Field | Source | Use |
|---|---|---|
| `tokenPayload.sid` | verified token (GATE 1) | compared to first `start` frame |
| `start.callSid` | first in-band media frame | compared to `tokenPayload.sid` (GATE 2) |
| `bound` | binder-local boolean | idempotency (bind once) |

**Configuration inputs (all injectable / config-driven, zero hardcoded secrets):** stream-token secret (with fail-closed precedence), token TTL, surface feature flag, provider auth token for GATE 0, and the public WS host embedded in the `<Stream>` URL.

No database table, no session store, no cache is required. This is a design property, not an omission: statelessness removes a shared-state dependency and makes every replica independently able to verify.

---

## 5. Worked Example

The following walks the reference implementation's ten scenarios (all of which pass in the accompanying offline harness).

1. **Happy path.** Provider signs `POST /answer` for call `CA_a…`. GATE 0 verifies. A token `{sid:CA_a…, exp}` is minted and embedded. The provider upgrades `/stream?t=…`. GATE 1 verifies (valid, unexpired) and accepts. The provider sends `connected` then `start{callSid:CA_a…}`. GATE 2 matches. The realtime session opens. **Result: session established.**
2. **Path-only, no token.** Attacker upgrades `/stream` with no `t`. GATE 1: no token → `403`, socket destroyed. **Blocked.**
3. **Tampered token.** Attacker flips the signature tail. GATE 1: constant-time HMAC mismatch → `403`, destroyed. **Blocked.**
4. **Wrong-secret token.** Attacker mints their own token with a secret they control. GATE 1: signature computed under the platform secret does not match → refused. **Blocked.**
5. **Expired replay.** A previously-valid token is presented after TTL. GATE 1: `exp < now` → refused. **Blocked.**
6. **Cross-call reuse (the decisive case).** Attacker captures a *still-valid* token for call `CA_a…` and opens a socket, but the media channel's `start` frame announces call `CA_b…`. GATE 1 **passes** (the token is genuinely valid for `CA_a…`) — a signed-URL-only scheme stops here and would admit the session. GATE 2 detects `sid != callSid` and closes with `call-mismatch`. **Blocked by the post-handshake binding, and only by it.**
7. **Surface dark.** Flag OFF. The answer handler emits a hang-up, not a `<Stream>` (no token minted); a stray upgrade is refused `503`. **Inert.**
8. **Unsigned webhook.** `POST /answer` with no signature. GATE 0 → `<Reject/>`; no token is ever minted. **Blocked at the root.**
9. **Verifier unavailable.** The signature-verifier module cannot be resolved. GATE 0 fails closed → `<Reject/>`. **Blocked.**
10. **Unconfigured secret.** Two independent processes each fall back to their own per-process random secret; a token minted under one does not verify under the other, while it verifies within its own process. **Fails closed across replicas.**

The harness prints `16 passed, 0 failed`.

---

## 6. Prior-Art Delta

| Prior mechanism | What it provides | What it lacks vs. this disclosure |
|---|---|---|
| Provider webhook HMAC (e.g. X-Twilio-Signature) | Authenticates the *control* channel | Does not exist on the media socket; no call-bound media credential |
| Expiring signed URL (S3 pre-sign, JWT-in-query, capability URL) | Bearer credential in a URL, time-bounded | Not bound to media-channel in-band state; a valid captured URL admits *any* stream within the window |
| Random opaque token + server session store | Revocable bearer token | Requires shared state; still not re-bound to the in-band call identity; not anchored to the provider webhook |
| mTLS / IP allowlist to provider media edge | Peer authentication | Generally unavailable for provider media egress; not call-specific; brittle |
| Feature-flag / kill-switch gating | Turns a surface off | Coarse; not a per-call credential |

**The novelty nub (narrow, combinational):** anchoring the media credential in the **already-trusted provider webhook HMAC**, minting it **bound to the call identifier**, refusing the **raw upgrade** fail-closed, and then **re-binding that out-of-band credential to the media protocol's own first in-band frame (`start.callSid`)** as a precondition to consuming paid realtime inference. The post-handshake in-band re-binding, chained to webhook-anchored minting, for the telephony media-stream upgrade, is the element the author has not found in public samples or disclosures. Prior art for signed URLs is strong; prior art for **this composition, including the in-band re-binding step**, is what this document establishes as public.

---

## 7. Claims (defensive)

*The following are drafted as defensive claims to delimit the disclosed subject matter as public prior art. They are not filed patent claims; their purpose is to bar others from patenting the disclosed combination.*

**Independent claim 1.** A method for authorizing a telephony media-stream WebSocket upgrade, comprising: (a) receiving, at a control endpoint, a provider webhook request carrying a per-request message-authentication signature; (b) verifying said signature fail-closed, wherein an inability to load or execute the verification component causes the request to be rejected with a call-control rejection document; (c) responsive to successful verification, minting a token comprising a call identifier and an expiry, cryptographically signed with a keyed hash under a secret; (d) embedding said token in a media-stream connection URL returned to the provider; (e) refusing, at a raw HTTP upgrade handler, a WebSocket upgrade to the media-stream endpoint unless the token in the upgrade URL is verified by constant-time comparison and is unexpired; and (f) **after the upgrade completes, cross-checking a call identifier announced in a first in-band media-protocol frame against the call identifier bound in the token, and closing the connection upon mismatch.**

2. The method of claim 1, wherein the token is stateless and self-verifying, requiring no server-side session record for verification.
3. The method of claim 1, wherein the keyed hash of step (c) is HMAC-SHA256 over a base64url-encoded payload, and the token is `payloadB64 "." signatureB64`.
4. The method of claim 1, wherein the secret of step (c) is resolved by a fail-closed precedence that falls back to a per-process random secret when no secret is configured, such that an unconfigured deployment does not sign with a known constant.
5. The method of claim 1, wherein steps (c)–(f) are gated by a feature flag that, when disabled, both refuses upgrades and suppresses minting, rendering the surface inert.
6. The method of claim 1, wherein the refusal in step (e) writes a raw HTTP status line and destroys the underlying socket before completing the WebSocket handshake.
7. The method of claim 1, wherein the provider signature of step (a) is verified by recomputing a keyed hash over the request URL concatenated with request parameters in a canonical byte-sorted order and comparing in constant time.
8. The method of claim 7, wherein verification attempts a plurality of URL candidates accounting for proxy host and scheme rewrites and query-encoding variants, and succeeds if any candidate matches.
9. The method of claim 1, wherein the expiry defines a validity window sized to an observed answer-to-upgrade latency distribution.
10. The method of claim 1, wherein the first in-band frame is a protocol "start" event and the announced call identifier is a provider-assigned call SID.
11. The method of claim 1, wherein the cross-check of step (f) is performed at most once per connection and is idempotent thereafter.
12. The method of claim 1, wherein the token binds no user identity and asserts only that the connection corresponds to a call recently answered by the deployment.
13. The method of claim 1, wherein a malformed first in-band frame causes the connection to be closed without opening a downstream inference session.
14. A system comprising one or more processors and memory storing instructions that, when executed, perform the method of any of claims 1–13.
15. A non-transitory computer-readable medium storing instructions that, when executed, perform the method of any of claims 1–13.
16. The method of claim 1, wherein the media-stream endpoint, upon successful completion of steps (a)–(f), opens and relays audio to a paid realtime-inference provider, and wherein the combination of steps (b), (e), and (f) is a precondition to consuming said provider's resources.
17. The method of claim 1, wherein the control endpoint and the media-stream endpoint are served on the same public host, and the token is the sole cryptographic linkage between the authenticated control channel and the otherwise-unauthenticated media channel.

---

## Appendix A — Threat model

**In scope:** an attacker who knows the media-stream path; who can observe a still-valid signed/minted URL (via logs, a captured control document, or a shared sample); who can open arbitrary WebSocket upgrades and speak the media protocol; who can attempt cross-call and fabricated-call reuse; and a mis-provisioning operator who forgets to configure a secret or a flag. **Out of scope:** compromise of the signing secret itself; compromise of the provider's account auth token; a fully man-in-the-middle position that can forge both a valid provider signature and a matching in-band `start` frame for a live call (which requires already controlling the provider relationship). The mechanism raises the bar from "know a path" to "hold a live, matching, unexpired, correctly-signed, call-consistent credential."

## Appendix B — Deployment and operational notes

The mechanism is a drop-in over the canonical sample: no database migration, no session store, no second identity provider. It requires configuring one secret (with the fail-closed fallback covering omission), one TTL, one feature flag, and the provider auth token that GATE 0 already needs. The surface ships dark; enabling the flag is the go-live switch. Because verification is stateless, no replica affinity is required except under the *unconfigured-secret* degenerate case, which is itself a fail-closed signal to configure the secret.

## Appendix C — Reference implementation

A clean-room, dependency-free, offline-runnable Node.js (ESM) reference accompanies this publication (`src/`): `stream-token.js` (mint/verify with fail-closed secret resolution and constant-time comparison), `webhook-anchor.js` (fail-closed webhook guard and answer/mint handler), `upgrade-guard.js` (GATE 1 raw-upgrade decision and GATE 2 in-band binder), and `example.js` (a ten-scenario offline harness exercising the full attack matrix). The reference contains no proprietary code, no provider SDKs, and no credentials; all secrets and clocks are injected stubs. Empirically-tuned production constants are withheld as trade secrets and replaced with illustrative defaults.

## Appendix D — Provenance & license

Authored by Gustavo Assuncao, PhD; published by Gus IT LLC (Florida, USA) on 2026-07-03. Dual-licensed **AGPL-3.0-or-later** (for open use, with network-copyleft) **and a commercial license** available from Gus IT LLC. This document and its reference implementation are released as public prior art to bar third-party patenting of the disclosed combination. Contact: gus@gusit.de.
