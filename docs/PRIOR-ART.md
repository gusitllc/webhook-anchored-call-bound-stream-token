# Prior Art

This section records the real, checkable prior art the disclosure is measured against, the delta, and the honest statement of what is and is not novel. Overall prior-art density: **MODERATE-HIGH** — signed/expiring URLs and HMAC request signing are ubiquitous; the specific combination with post-handshake in-band re-binding for the telephony media-stream upgrade is what is asserted as new.

## References

1. **Twilio — Request (webhook) validation.** The X-Twilio-Signature scheme: HMAC-SHA1 over the request URL concatenated with POST parameters in sorted order, base64-encoded, verified with the account auth token. `https://www.twilio.com/docs/usage/security#validating-requests`. This is the *root of trust* the disclosure anchors on; it authenticates the control channel only.
2. **Twilio — Media Streams / `<Connect><Stream>`.** The mechanism by which a call's audio is bridged to an application WebSocket, including the `start` event carrying `callSid` and `streamSid`. `https://www.twilio.com/docs/voice/twiml/stream`. The `start` frame's `callSid` is the in-band field GATE 2 re-binds to.
3. **Public "Twilio ↔ OpenAI Realtime" speech-assistant samples.** Widely-forked reference apps expose an unauthenticated `/media-stream` WebSocket and open a paid realtime session on the first frame. These embody the exact toll-fraud baseline (F2) this disclosure closes.
4. **OpenAI Realtime API over WebSocket.** The paid downstream whose access is being protected. `https://platform.openai.com/docs/guides/realtime`.
5. **AWS Signature Version 4 pre-signed URLs.** Canonical expiring signed-URL bearer credential in a query string. `https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html`. Represents the closest common practice — and its limitation: no binding to a subsequent in-band channel's state.
6. **JSON Web Token (JWT), RFC 7519,** and the "JWT in query string" pattern. A signed, expiring, self-describing token — structurally similar to the minted token — but, as commonly used, a pure bearer credential not re-bound to a media protocol's in-band identity.
7. **RFC 6455 — The WebSocket Protocol.** The upgrade handshake this mechanism refuses at the raw-socket layer (before `101 Switching Protocols`).
8. **RFC 2104 — HMAC.** The keyed-hash primitive used for both the provider signature (SHA-1 family, per provider) and the minted token (SHA-256).
9. **"Capability URLs" (W3C TAG finding).** The security properties and hazards of putting an authorization capability in a URL. `https://www.w3.org/TR/capability-urls/`. Motivates short TTLs and confirms the leak-replay hazard the in-band re-binding mitigates.
10. **OWASP — Unrestricted Resource Consumption / toll-fraud abuse.** Frames the paid-resource-abuse threat class the disclosure addresses.

## Delta table

| # | Prior art | Provides | Missing element closed here |
|---|---|---|---|
| 1 | Provider webhook HMAC | Control-channel auth | No media-channel credential; not call-bound to the socket |
| 5,6 | Pre-signed URL / JWT-in-query | Expiring signed bearer credential | No re-binding to media in-band state; valid capture replays within window |
| 3 | Public sample media socket | Working bridge | No auth at all on the upgrade (the F2 hole) |
| 9 | Capability URL | Authorization-in-URL model + hazards | Names the leak-replay hazard; offers no in-band remedy |
| — | *This disclosure* | Webhook-anchored, call-bound token + raw-upgrade refusal + **post-handshake in-band re-binding** | — |

## The honest novelty nub

Nothing here re-invents HMAC, signed URLs, or JWTs; each is decades-old and correctly attributed above. Two design choices are individually merely *good practice*: (a) verifying the provider webhook fail-closed, and (b) putting a short-TTL signed token in the `<Stream>` URL. What the author has **not** found in the public samples or in prior disclosures is the **third step chained to the first two**: after the media WebSocket handshake completes, re-verifying the out-of-band token's bound **call identifier** against the **call identifier the media protocol announces in its own first in-band frame**, and closing the socket on mismatch — thereby making a captured-but-valid credential insufficient to sustain a session that does not correspond to a real, matching, in-progress call. That post-handshake in-band re-binding, anchored in the provider webhook HMAC and applied to the telephony media-stream upgrade, is the narrow, combinational contribution this document establishes as dated public prior art. Because signed URLs are so common, the disclosure claims **only** the composition — not any component in isolation.
