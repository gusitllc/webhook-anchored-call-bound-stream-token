# From Reference to Open-Source App

This note sketches how the clean-room reference (`src/`) maps to a real, deployable open-source component and a Kubernetes/AKS deployment, without disclosing any proprietary code or secrets.

## Mapping the reference to a real service

The reference factors the mechanism into three transport-agnostic modules plus a harness. A production open-source app wires them into a real HTTP/WebSocket server:

| Reference module | Production role | Wiring |
|---|---|---|
| `stream-token.js` | Token mint/verify library | Imported by both the answer handler and the upgrade handler. `makeSecretResolver` is fed real config readers (env / secret store) instead of stubs. |
| `webhook-anchor.js` | Answer webhook route | `makeWebhookGuard`'s `loadVerifier` becomes the real provider-signature verifier (dual-path import so it survives both a baked image and a config-overlay mount); `makeAnswerHandler` is mounted on `POST /answer` and returns the provider's control document. |
| `upgrade-guard.js` | Raw `upgrade` listener + frame binder | `handleRawUpgrade` is attached to `httpServer.on('upgrade', …)`; on accept, `ws` library's `handleUpgrade` completes the handshake and `makeFrameBinder` is attached to the socket's `message` event; `onStart` opens the downstream realtime session. |
| `example.js` | Test suite | Becomes the CI conformance harness; the ten scenarios are the security regression tests. |

The only production dependencies added over the reference are an HTTP framework (e.g. Express) and a WebSocket library (e.g. `ws`); the security logic itself stays dependency-free `node:crypto`.

## Reference app shape

```
voice-stream-authgate/
  package.json          # type: module; deps: express, ws
  src/
    stream-token.js     # (from this repo, unmodified)
    webhook-anchor.js   # real loadVerifier + provider auth-token resolver
    upgrade-guard.js    # (from this repo, unmodified)
    server.js           # HTTP + WS wiring; mounts /answer and /stream
    config.js           # env-driven: TTL, flag, secret precedence, ws host
  test/
    conformance.test.js # the ten scenarios as CI gates
```

`server.js` is the only net-new file; it contains no security decisions — those live in the three reused modules, so the audited surface is small and shared.

## Configuration surface (all injectable, zero hardcoded secrets)

- `VOICE_STREAM_TOKEN_SECRET` → shared internal secret → per-process random (fail-closed precedence).
- `VOICE_STREAM_TOKEN_TTL_SEC` (production value tuned; see disclosure).
- `VOICE_REALTIME_ENABLED` — surface flag, default OFF (dark).
- Provider auth token — resolved from a secret store / provider registry for GATE 0.
- `WS_PUBLIC_HOST` — host embedded in the `<Stream>` URL.

## AKS / Kubernetes deployment sketch

The component is stateless, so it scales horizontally with no session affinity (except the degenerate unconfigured-secret case, which is itself a fail-closed signal to set the secret):

```yaml
# Deployment (sketch — not for direct use)
apiVersion: apps/v1
kind: Deployment
metadata: { name: voice-stream-authgate, namespace: voice }
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: gate
          image: <registry>/voice-stream-authgate:<tag>
          env:
            - name: VOICE_REALTIME_ENABLED
              value: "false"            # ship dark; flip to go live
            - name: VOICE_STREAM_TOKEN_TTL_SEC
              value: "120"
            - name: WS_PUBLIC_HOST
              value: "voice.example.com"
          envFrom:
            - secretRef: { name: voice-stream-secrets }  # token secret, provider auth token
          ports: [{ containerPort: 3000 }]
          readinessProbe: { httpGet: { path: /healthz, port: 3000 } }
```

Ingress must (a) route both `POST /answer` and the `/stream` WebSocket upgrade to the same Service, (b) preserve the `Host`/`X-Forwarded-*` headers GATE 0 needs to reconstruct the signed URL, and (c) allow WebSocket upgrades. A network policy can additionally restrict `/answer` ingress to provider webhook egress ranges as defense-in-depth, but the mechanism does **not** rely on it.

## Go-live and rollback

Ship with the flag OFF (surface inert: no mint, upgrades refused). Configure the secret and provider token, verify GATE 0 on a signed test webhook, then flip `VOICE_REALTIME_ENABLED=true`. Rollback is flipping the flag back to OFF — which both refuses new upgrades and stops minting — with no data to unwind because the design is stateless.

## License

The reference and any derived open-source app are dual-licensed **AGPL-3.0-or-later + commercial** (Gus IT LLC). The AGPL network-copyleft is deliberate for a network-served security component; a commercial license removes the copyleft obligation. Contact gus@gusit.de.
