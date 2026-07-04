# Figures

Diagrams for *Webhook-Anchored Call-Bound HMAC Token Chain for Telephony Media-Stream WebSocket Upgrades*. All are Mermaid source; render in any Mermaid-capable viewer.

## Figure 1 — The two channels and the single cryptographic linkage

The security problem in one picture: the control channel is authenticated (provider HMAC), the media channel is not, and a plain sample links them with an unauthenticated URL. This disclosure replaces that link with a webhook-anchored, call-bound token.

```mermaid
flowchart LR
  P[Telephony Provider]
  subgraph Platform
    A[Answer Webhook<br/>CONTROL — HMAC-authenticated]
    U[Upgrade Handler<br/>MEDIA — base protocol unauthenticated]
    R[Realtime Inference<br/>PAID]
  end
  P -- "1. signed webhook" --> A
  A -- "2. Stream URL w/ token" --> P
  P -- "3. WS upgrade w/ token" --> U
  A -. "mints call-bound token<br/>(the only linkage)" .-> U
  U -- "4. after GATE 2" --> R
```

**Caption.** The token is the sole cryptographic linkage between the authenticated control channel and the otherwise-unauthenticated media channel. Removing it returns the system to the vulnerable public-sample baseline.

## Figure 2 — Fail-closed decision tree across all four gates

Every branch that is not a full success terminates in refusal. There is no state in which a control's failure yields an open media socket.

```mermaid
flowchart TD
  W[POST /answer] --> G0{GATE 0<br/>verifier loads AND<br/>signature valid?}
  G0 -- no --> RJ["403 &lt;Reject/&gt; (no mint)"]
  G0 -- yes --> M[mint token sid,exp -> Stream URL]
  M --> UP[WS upgrade /stream?t=]
  UP --> G1a{GATE 1<br/>flag ON?}
  G1a -- no --> D5[503 + destroy]
  G1a -- yes --> G1b{token valid<br/>+ unexpired?}
  G1b -- no --> D4[403 + destroy]
  G1b -- yes --> HS[101 handshake]
  HS --> G2{GATE 2<br/>start.callSid == token.sid?}
  G2 -- no --> CL[ws.close call-mismatch]
  G2 -- yes --> OK[open realtime, relay]
```

**Caption.** GATE 0 anchors trust in the provider HMAC and fails closed on verifier unavailability; GATE 1 refuses the raw socket; GATE 2 re-binds to in-band state. Only the all-yes path spends inference.

## Figure 3 — Socket lifecycle and the post-handshake binding

The accepted socket is not yet trusted to act; it must survive the in-band `start` check first.

```mermaid
stateDiagram-v2
  [*] --> Accepted: GATE 1 passed
  Accepted --> Accepted: connected frame (ignore)
  Accepted --> Deciding: start frame
  Deciding --> Bound: callSid == token.sid
  Deciding --> Closed: callSid != token.sid
  Accepted --> Closed: malformed frame
  Bound --> Streaming
  Streaming --> [*]
  Closed --> [*]
```

**Caption.** The binder is idempotent (binds once) and gates the transition into billable streaming on agreement between the out-of-band token and the in-band call identifier.

## Figure 4 — Why the cross-call attack needs GATE 2

A captured-but-valid URL for call A passes GATE 1. Only GATE 2 — comparing the token's bound call to the media channel's self-announced call — stops it.

```mermaid
sequenceDiagram
  participant X as Attacker
  participant U as Upgrade Handler
  Note over X: holds valid token for call A (captured)
  X->>U: upgrade /stream?t=TOKEN_A
  Note over U: GATE 1: token A is genuinely valid -> ACCEPT
  U->>X: 101
  X->>U: start{callSid: B or fabricated}
  Note over U: GATE 2: token.sid=A != B -> close(call-mismatch)
  U-->>X: closed, no inference spent
```

**Caption.** This is the decisive scenario. A signed-URL-only design admits the attacker at GATE 1; the post-handshake in-band re-binding is the element that closes it.

## Figure 5 — Fail-closed secret resolution precedence

```mermaid
flowchart LR
  A{configured secret?} -- yes --> UseC[use configured]
  A -- no --> B{shared internal secret?}
  B -- yes --> UseS[use shared]
  B -- no --> R[per-process random<br/>fail-closed: never a constant]
```

**Caption.** Omitting configuration fails closed to a per-process random key; tokens then verify only within one process, so a mis-provisioned fleet refuses cross-replica rather than trusting a guessable constant.
