# Bridge packages and trusted gateways

To run the Bridge inside the gateway's own process, see [Embedding](embedding.md).

Build both packages with `pnpm run build:packages`. The v1 ESM packages target Node 26.
Use exact versions of @aravhawk/agent-bridge-contracts and @aravhawk/agent-bridge-client.
Run `pnpm run build:all` for the packages, emitted server checks and local Worker bundle.
Keep the root `build` script unset so Vercel detects the API-only project without requiring static output.
The contracts package exposes the tools map of input/output schema pairs, Input and Output
types, message and event schemas, task commands, task views and command receipts.
The application remains responsible for peer identity, accepted protocol versions and policy.

```ts
import { createBridgeClient } from '@aravhawk/agent-bridge-client';

const call = createBridgeClient({ endpoint, instanceId, credential, transport: fetch });
const health = await call('bridge_health', {});
const task = await call('bridge_task_get', { taskId, commandId });
```

Each request is a Streamable HTTP POST with the `Accept` and `MCP-Protocol-Version` headers already set.
Supply a trusted HTTPS URL and instance UUID. The credential provider receives the exact
serialized RPC body and returns a bearer value. The transport must honor redirect rejection.
Health checks the returned instance. Other calls include expectedInstanceId for the handler
to check before dispatch. Older servers may reject this field. Never retry without the pin.
BridgeClientError carries a code, requestId and optional HTTP status. The client makes one
attempt. With the optional `renew` provider, an HTTP 401 permits one more attempt with the same
request ID and body, and only when the provider returns a different token. Recover a lost command reply by looking up the original commandId and taskId.
Pass `{ admit }` as the third argument to record a durable reservation. It runs once, after a
credential is available and before dispatch. If it throws, nothing is sent and the caller gets that error.
`call.request(method, params)` covers server/discover and the native events methods. These have
no instance argument, so check `bridge_health` first.
Keep request bodies, credentials, signed capabilities and private results out of logs.

## Opt-in service authentication

Existing routes use OAuth. To assemble a separate authenticated gateway handler, pass
`createDelegatedVerifier(options)` from src/policy.ts as the verify option of createMcpHandler.
Do not fall back between verifiers. Configure a dedicated gateway issuer and verification key,
an exact destination audience, an evaluated principal, and explicit operation and scope lists.
Set policy to the same underlying issuer, subject or subject hash, peer role, resource audience
and scope policy used by the durable store. Never select these pins from request metadata.

Use an RS256 JWT with type bridge-delegation+jwt and these signed claims.

- iss and aud identify the gateway and the exact destination.
- sub is the original account subject. principal is the evaluated service or peer identity.
- scopes is an array limited to the originating grant and configured ceiling.
- operation is the exact tool name or protocol method.
- jti is a fresh UUID matching the JSON-RPC id. bodySha256 is lowercase SHA-256 hex over the raw POST bytes.
- iat and exp are Unix seconds, at most 60 seconds apart. grantExp is the original grant expiry
  in Unix seconds. The trusted signer must derive this directly from verified authorization.

Provide consume(id, expiresAt) using atomic insert-if-absent across replicas with expiry in
milliseconds. Return true only on first use. The verifier fails closed on errors or replay.
The gateway must authorize the specific command and payload before signing. A restricted
service should receive only its permitted operations and decision protocol. Bridge still
enforces peer scope, policy, revocation, lease and task checks. No gateway is wired by default.
