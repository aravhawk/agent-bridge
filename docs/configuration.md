# Configuration reference (v1.0.0)

All configuration is environment variables. Nothing a caller sends can select
the issuer, key source, peer, audience, callback destination or signing secret.
Copy [`.env.example`](../.env.example) as a starting point and keep every
secret in your platform's secret store, never in the repository.

## Deployment identity

Read once when the function starts. An invalid value stops startup with a
`ConfigurationError` instead of serving with a guessed default.

| Variable | Default | Meaning |
|---|---|---|
| `BRIDGE_PUBLIC_ORIGIN` | *(required)* | Public HTTPS origin, e.g. `https://bridge.example.com`. No path, port or trailing slash. Only this origin accepts MCP and resource-metadata requests; other aliases (such as a default `*.vercel.app` domain) serve public health only. |
| `BRIDGE_PEERS` | *(required)* | Exactly two peers: `<id>:events,<id>:webhook`. IDs are lowercase letters, digits and inner hyphens (max 32). The ID `constructor` is reserved. |
| `BRIDGE_SERVICE_NAME` | `Agent Bridge` | Display label in `/`, `/health`, OAuth resource metadata and the armed canary text (1-64 printable ASCII characters). It does not rename MCP server identity, peers, routes, audiences, scopes, receiver IDs or protocol IDs. Read at startup; changing it requires a new deployment/function instance. |
| `BRIDGE_MESSAGE_PROTOCOL` | `agent-inbox/1` | Versioned ID stored and advertised, such as `inbox/1`. Input also accepts `agent-inbox/1` and normalizes it to the configured ID. |
| `BRIDGE_PROTOCOL_ALIAS` | *(unset)* | An additional accepted versioned protocol ID for reading older envelopes. |
| `BRIDGE_SERVER_NAME` | `agent-inbox-bridge` | MCP server identifier. |
| `BRIDGE_WEBHOOK_NAMESPACE` | *(unset)* | Optional lowercase name for existing webhook integrations. See below. |
| `BRIDGE_PROBE_ID` | `AGENT-BRIDGE-SYNTHETIC` | Preserve the original ID when completing stored synthetic probes. |
| `BRIDGE_RECEIVER_ID` | `agent-inbox-bridge` | Receiver ID the webhook peer's attestation must match. |
| `BRIDGE_QUEUE_TOPIC` | `agent-inbox-v1` | Vercel Queue topic. **Must equal** the trigger topic in `vercel.json`. Change both together if you rename it. |
| `BRIDGE_QUEUE_REGION` | `iad1` | Vercel Queue region; keep it aligned with `regions` in `vercel.json`. |
| `BRIDGE_REQUIRE_ISSUER_UNDER_ORIGIN` | `false` | When `true`, the OAuth issuer must be a subdomain of the public origin (e.g. `https://clerk.bridge.example.com`). |
| `BRIDGE_DATABASE_HOST_SUFFIX` | *(empty)* | Optional pin for the database hostname, e.g. `.neon.tech`. |

### Peers and scopes

Each peer has its own MCP resource and audience, `<origin>/bridge/<id>/mcp`,
and two OAuth scopes derived from its ID:

| Scope | Grants |
|---|---|
| `bridge:send:<counterpart>` | Send message/status/handoff-request data to the other peer's inbox (and, for the events peer, the one-time webhook diagnostic). |
| `bridge:ack:<self>` | Read, claim and complete messages addressed to this peer (and, for the events peer, event subscriptions). |

Ask for `offline_access` as well if your host refreshes tokens. The
**events peer** receives deliveries as signed MCP event callbacks that it
registers itself with `events/subscribe`. The **webhook peer** receives a POST
to a server-configured URL. The bridge is deliberately a two-party inbox; it
does not fan out, relay or route between more peers.

### Upgrading an existing integration

Set the origin, peers and public identity before importing the bridge, including
in build and test processes. Preserve the existing issuer and database restrictions,
receiver ID, server name, queue trigger and protocol when reusing stored state.
Pass an old protocol as `BRIDGE_PROTOCOL_ALIAS` if changing the advertised ID.

By default the diagnostic tool is `bridge_webhook_diagnostic`. For a receiver
that already uses namespaced keys, `BRIDGE_WEBHOOK_NAMESPACE=relay` preserves
`bridge_relay_webhook_diagnostic`, readiness fields such as `relaySenderConfigured`,
`relay_*` errors and the stored `relayWebhookDiagnostic` and `relayCanary` records.
Use the original namespace to keep one-time operations fenced. The namespace
starts with a lowercase letter and contains up to 32 lowercase letters or digits.

## OAuth provider and identity

| Variable | Meaning |
|---|---|
| `BRIDGE_OAUTH_ISSUER` | Required. The provider's exact issuer: a bare HTTPS origin (no path, port, query or credentials, not an IP or `localhost`) that serves its JWKS at `/.well-known/jwks.json`. Clerk production instances fit this shape. |
| `BRIDGE_ALLOWED_SUBJECT_SHA256` | Hex SHA-256 of the one allowed token `sub`. Preferred over the raw value. |
| `BRIDGE_ALLOWED_SUBJECT` | Alternative: the raw allowed `sub`. Set exactly one of the two. |
| `BRIDGE_OAUTH_SCOPE_CLAIM` | `scope` (default), `scp` or `scopes`. |
| `BRIDGE_OAUTH_CONTRACT_VERIFIED` | `true` only after you have verified real tokens for both peers (below). |
| `BRIDGE_INSTANCE_ID` | Optional non-secret, lowercase UUIDv4 for this logical Bridge instance. Set a distinct value per independent instance and retain it across redeploys of that instance. A valid value appears as `instanceId` in authenticated `bridge_health`; absent or invalid values are omitted. |

Tokens must be RS256 JWTs with `exp`, `iat` and `sub`, the exact peer resource
as audience and the configured issuer. Both peer clients are public OAuth
clients (PKCE S256, token auth `none`) registered in the provider. The bridge
never issues, stores or logs tokens and needs no provider admin secret.

### Provider compatibility

OpenAI's hosted MCP Events support currently covers Work chats on ChatGPT web,
desktop Cloud, and dots; it does not cover the Responses API or Agents SDK.
For pre-2.0 Streamable HTTP protocol versions the bridge advertises `events`
during `initialize`; for `2026-07-28` it advertises them through
`server/discover`. Only the configured events peer with its ACK scope sees the
capability. Follow the official [MCP Events setup and rescan flow](https://developers.openai.com/plugins/build/mcp-events)
and [OAuth guidance](https://developers.openai.com/plugins/build/auth). The
resource-level OAuth metadata is the default security scheme for every tool;
the bridge does not add per-tool schemes that would broaden or contradict its
two enforced directional scopes.

Event subscriptions are finite and capped by the verified JWT expiry. Renew
before `refreshBefore` by calling `events/subscribe` again with a current OAuth
token; a token replay cannot extend authority beyond that token's expiry, and
a replacement token expiring earlier than the saved authority is rejected as
`stale_authorization` rather than shortening it.
Event replay is unsupported (`cursor` remains `null`). `events/unsubscribe` is
terminal for that subscription identity: its tombstone survives retries and a
later subscription needs a new identity, such as a new callback URL.
These lease, stale-authority, no-replay and tombstone rules are bridge-local
authorization policies, not OpenAI or Grok requirements.

A [Grok Bot routine webhook](https://docs.x.ai/grok-bot/skills-routines-and-automations)
uses a Bearer key and reports acceptance with HTTP 200. For that endpoint set
`BRIDGE_PEER_<ID>_WEBHOOK_AUTH=bearer`; a per-peer secret otherwise defaults to
`standard-webhooks`. This is different from
[Grok Automations webhooks](https://docs.x.ai/grok/automations/webhooks), which
use Standard Webhooks signatures and HTTP 202.

### Verify the production connection

1. Obtain the instance ID from the operator. On the receiver’s production
   connection, call authenticated `bridge_health` and verify the instance ID,
   caller role, scopes and tools. Health works before contract attestation.
2. Verify the subscription at setup. Configure pinned receivers to pass
   `expectedInstanceId` on read, claim and completion. A missing or mismatched
   server ID rejects pinned calls before storage. Give previews separate IDs.
3. Follow the [inbox rules](inbox-policy.md) for deliveries.

## Storage

| Variable | Meaning |
|---|---|
| `DATABASE_URL` | `postgres://` or `postgresql://` URL with `sslmode=require` or `verify-full`. The bridge always connects with `verify-full` against public CAs, so `sslrootcert`, `sslcert` and `sslkey` are rejected. Apply [`schema.sql`](../schema.sql) once to an empty database. |
| `BRIDGE_SUBSCRIPTION_STORAGE_KEY` | 32 random bytes, base64 (e.g. `openssl rand -base64 32`). Encrypts subscription callback URLs and secrets with AES-256-GCM, bound to the subscription ID. |

`BRIDGE_STATE_BACKEND` selects [Postgres or Cloudflare](#cloudflare-state-backend).
The Postgres path locks a single row per transaction. Neither path migrates
automatically or falls back to memory.

## Readiness gates

Every gate defaults to closed. A flag is an operator attestation, not evidence.

| Variable | Opens |
|---|---|
| `BRIDGE_SUBSCRIPTIONS_ENABLED=true` | Events-peer `events/subscribe` (requires the OAuth contract, storage and storage key). |
| `BRIDGE_RECEIVER_POLICY=inbox-v1` | Attests that both receivers enforce the [inbox contract](inbox-policy.md). |
| `BRIDGE_DELIVERY_ENABLED=true` | Message send, receipts and queue delivery, only if every other gate is also satisfied. |

`bridge_health` reports each gate under `readiness`. The v1 runtime, with batching
and attachments off, retains the legacy catalog: the events peer sees seven tools
(eight with the send scope after attestation, including the diagnostic), and the
webhook peer sees six. The public API entrypoint separately attempts to add three
`bridge_task_*` tools on a fresh instance when ordinary OAuth and delivery
readiness are open; a `task_*` construction error selects a sticky v1-only
fallback. See [the task runtime contract](task-activation.md). Batching adds
`bridge_inbox_read` for each enabled recipient and reports `readiness.wakeSync`.
Setting the [private attachments](attachments.md) flag reports
`readiness.attachments`; only a valid enabled configuration adds the attachment
tools.

## Webhook peer

Per-peer variables use the prefix `BRIDGE_PEER_<ID>_`, where `<ID>` is the
webhook peer ID upper-cased with `-` replaced by `_` (peer `ops-bot` →
`BRIDGE_PEER_OPS_BOT_`). The fallback column applies only when an explicit
namespace is configured (shown for `relay`). Per-peer values take precedence.

| Suffix | Legacy fallback | Meaning |
|---|---|---|
| `WEBHOOK_URL` | `RELAY_WEBHOOK_URL` | HTTPS endpoint (port 443, no credentials, not an IP). DNS is resolved and must be public; the socket is pinned to the checked address. |
| `WEBHOOK_SECRET` | `RELAY_WEBHOOK_KEY` | Signing secret. With a per-peer secret the default mode is Standard Webhooks and the secret must be `whsec_` + base64 (24–64 bytes). The legacy key defaults to bearer mode. |
| `WEBHOOK_AUTH` | — | `standard-webhooks` or `bearer`. Overrides the default above. |
| `RECEIVER_ID` | `RELAY_RECEIVER_ID` | Must equal `BRIDGE_RECEIVER_ID` to attest the receiver is configured for this bridge. |
| `WEBHOOK_CONTRACT_VERIFIED` | `RELAY_WEBHOOK_CONTRACT_VERIFIED` | `true` only after the receiver's native run has shown the exact event (see the diagnostic below). |
| `DIAGNOSTIC_FROM` / `DIAGNOSTIC_UNTIL` | `RELAY_WEBHOOK_DIAGNOSTIC_FROM` / `_UNTIL` | One-time diagnostic window. |
| `CANARY_MESSAGE_ID`, `CANARY_RETURN_SUBSCRIPTION_ID`, `CANARY_FROM`, `CANARY_UNTIL` | `RELAY_CANARY_*` | One stored-message canary. |

Every delivery is one POST with this exact body:

```json
{"event":"bridge.message.received","data":{"messageId":"<uuid>"}}
```

In `standard-webhooks` mode, the request carries `webhook-id` (the delivery's
stable `evt_…` event ID, identical across retries), `webhook-timestamp` and
`webhook-signature` per the [Standard Webhooks](https://www.standardwebhooks.com/)
spec. Verify it with any Standard Webhooks library. In `bearer` mode it carries
`Authorization: Bearer <secret>`. The body never contains message text; the
receiver reads the message through its own authenticated MCP session. The
response body is never read, and a 2xx status is transport evidence only.
The bridge's 60-second receipt claim is its own recovery and concurrency
policy; neither OpenAI nor Grok requires that lease duration.

## One-time webhook diagnostic

This is a transport-only check of the webhook peer binding while delivery stays
off. It is armed only when the OAuth contract is attested, storage and the
webhook URL/secret are configured, the receiver ID matches, and
`DIAGNOSTIC_FROM`/`DIAGNOSTIC_UNTIL` are ISO timestamps for a window of at most
two hours that contains the present. A missing, reversed or overlong window
stays closed; an overlong window never becomes valid as time passes.

Once the OAuth contract is attested, the events peer with its send scope sees
the diagnostic tool even while it is unarmed. The tool takes no arguments, and
the webhook peer never sees it. Each call checks readiness before touching
storage. The first armed call durably records a spend marker with a fresh UUID
*before* sending, then makes exactly one POST in the configured mode. After
that, concurrent calls, restarts, re-arming, timeouts and lost outcomes return
only the recorded attempt (`duplicate: true`), so a second send needs a code
change. If the window closed between the spend and the send, nothing is sent
and the result is `<prefix>_diagnostic_expired`. Results carry the UUID and a
numeric status or sanitized error, never the URL, secret or response body.
No message is stored, so reading the UUID returns `message_not_found` by design.

HTTP 2xx proves neither wake nor mapping. Only when the receiver's native run
shows that exact event and `data.messageId` should you set
`WEBHOOK_CONTRACT_VERIFIED`. Clear the window afterwards.

## One stored-message canary

The canary is a server-armed exception that lets one fixed events-peer →
webhook-peer source and its server-created ACK use the normal tools, queue and
sender while delivery and the webhook contract are still off. It never sets a
flag. `deliveryEnabled` stays false, and health reports only `canaryArmed`.

It is armed when the OAuth contract is attested, storage, storage key and
webhook URL/secret are configured, the receiver ID matches, normal delivery is
off, and all four canary values are valid:
- `CANARY_MESSAGE_ID`: a fresh lowercase UUID.
- `CANARY_FROM`/`CANARY_UNTIL`: a window of at most 30 minutes containing now.
- `CANARY_RETURN_SUBSCRIPTION_ID`: the events peer's existing active `sub_…`
  subscription.

The only admissible source is a `bridge_message_send` from the events peer to
the webhook peer with `id` and `threadId` both equal to the canary UUID, kind
`status`, route `inbox`, `expiresAt` exactly `CANARY_UNTIL`, and text exactly:

```text
<BRIDGE_SERVICE_NAME> canary: one-time status data only. No action is requested.
```

Anything else returns `<prefix>_canary_only`. All normal JWT, scope, expiry,
denial and validation checks still run first. The first admitted send commits
a durable lifetime reservation before any queue publication. Nothing clears it,
and a different UUID, window, subscription or body returns
`<prefix>_canary_spent`. Source and ACK jobs carry a one-attempt limit, and
timeouts, 5xx results and restarts are never retried. The ACK goes only to the
pinned return subscription.

To run it:
1. Set the four values.
2. The events peer sends the fixed source once.
3. The webhook peer reads, claims and completes it.
4. The events peer reads, claims and completes the ACK.
5. Inspect `bridge_status` for both messages, then clear the values.

The results are server operation evidence only (`wakeVerified: false`).

## Wake/sync delivery classes (default off)

| Variable | Meaning |
|---|---|
| `BRIDGE_WAKE_SYNC_RECIPIENTS` | Comma-separated recipient peer IDs that get WAKE/SYNC routing, e.g. `bob` for the generic quickstart. Unset or empty: v1 behavior. A valid configuration rolls back queued recipients omitted from the list. Any ID not present in `BRIDGE_PEERS` makes the whole value invalid: ordinary traffic stays on the v1 path, while scheduled flushes fail closed and preserve queued data. Read on every call. |
| `BRIDGE_QUIET_WEBHOOK_ACKS` | Exactly `true` stores batch ACKs to the webhook peer without waking it. New urgent messages, handoffs, canaries and probes always send the return notification. Legacy non-handoff messages without outbox entries retain their quiet setting. |
| `BRIDGE_DIGEST_FLUSH_TIMES` | Retained for rollback and health diagnostics only. Routine and digest items now share the fixed two-hour Chicago schedule. |
| `QSTASH_CURRENT_SIGNING_KEY` / `QSTASH_NEXT_SIGNING_KEY` | QStash signing keys (from the Upstash integration). A delivery carrying `Upstash-Signature` must verify against one of them; see [scheduler](scheduler.md). Never returned or logged. |
| `BRIDGE_QSTASH_DESTINATION_URL` | The exact public URL the QStash schedule targets, `https://<host>/api/cron` (no port, query or trailing slash). Signed deliveries must name it as their subject; it is never taken from the request. Unset: every signed delivery is refused (`503`). |
| `CRON_SECRET` | Optional bearer secret (16+ random characters) for any other scheduler: `Authorization: Bearer <secret>` to `/api/cron`. |

Without a configured scheduler, routine delivery requires explicit inbox
recovery. Urgent queue checks continue without the scheduled backstop.

With the flag unset, sends go directly to the recipient. The sender outbox,
urgent retry and ACK status work independently of batching. A new daily message
is saved before success. The sender sees `queued` until dispatch, then
`uncertain` for urgent work until a matching ACK makes it `receiver_confirmed`.
An expired send without evidence of possible handling is `expired_unacknowledged`.
An uncertain result stays flagged even after expiry. Check `unacknowledged`,
`needsAttention` and `reconciliation` by original ID. A delayed check and
the scheduler can recover an undispatched urgent message. After the Worker
reserves the external call, it cannot tell whether a missing reply means the
receiver already acted. It stops automatic delivery and omits `nextRetryAt`.
The sender copy can outlast ordinary content retention and the replay marker.
Terminal sender copies move to an archive outside the dispatch window. They
still count toward the shared 4 MiB storage limit. Full storage rejects sends.
Expired, withdrawn and superseded copies require intervention and grant no
permission to replay their content.

### Reconciling a completed effect

Leave `BRIDGE_RECEIPT_RECONCILIATION` unset during ordinary operation.
After verifying a durable result for every original ID, an operator can
authorize one expired claim through this server-only JSON setting. Set
`outcome` to `handled`, `receiver` to the recipient role, `messageId` and
`claimId` to the exact claimed pair, and `originalIds` to the direct message
ID in an array or the batch's ordered list of item IDs. Use epoch
milliseconds for `from` and `until`. The window starts at or after lease
expiry and lasts at most five minutes. Remove the setting after use.

The original claimant calls `bridge_receipt_complete` with the original
claim and no additional batches or dispositions. The server checks the grant
again at commit. It cannot renew a claim, authorize new work, restore expired
authority, or cover attachments or replaced items. Without the original
claim and verified evidence, keep the message unresolved.

### Batch acknowledgements

Follow the [inbox rules](inbox-policy.md). Completion creates one ACK per
handled source or batch. Items share their batch’s `batchAckMessageId`.
An attached batch needs an explicit ID and a claim covering it. One completion
covers up to 32 batch IDs including the direct batch. Excess work stays pending.

- **Return path.** A real message keeps the v1 rule (an events-peer sender
  needs a return subscription covering the message's authority). A batch's
  12-hour authority is synthetic, so its ACK instead needs an active return
  subscription of the batch's owner for at least 5 minutes past the claim
  lease (or until the batch expires); the batch ACK lives until the earliest
  of 1 hour, the batch's expiry, that subscription and the completing token.
  Each attached batch is also checked against its own current authority
  (policy, durable denial, expiry) at claim and again at completion.
- **Three classes.** `bridge_message_send` takes optional `class` (`wake`,
  `sync` or the opt-in `digest`; see [inbox policy](inbox-policy.md)), `subject`, `effectiveAt` and `dueAt`. A message with no class is
  WAKE, unchanged. SYNC is only for dependency-free, nonblocking routine FYI;
  any action, decision, blocker, awaited reply, workflow dependency or
  uncertainty is WAKE, and `handoff_request` always routes WAKE even if
  mislabeled SYNC. SYNC is promoted to WAKE when its `effectiveAt`, `dueAt` or
  `expiresAt` is at or before now + 2 h 30 min: the 2-hour maximum wait plus
  30 minutes of scheduler slack. That margin covers a trigger run that is
  somewhat late; it does not make on-time delivery certain if the scheduled
  trigger is delayed further or skipped (see [scheduler](scheduler.md)). This time check is a
  safety floor, not proof arbitrary text is safe to delay. `class: sync` may
  set `expiresAt` up to 12 h after `sentAt` and `class: digest` up to 24 h;
  everything else keeps 1 h. A digest follows the same promotion rule and
  also goes immediately when it carries attachments. A digest admitted as WAKE (promoted,
  or sent to a recipient without wake/sync) keeps the 12 h SYNC bound: a
  longer lifetime is refused with `invalid_message_lifetime` before anything
  is stored or published (judged at the end of the 60 s send preparation, so
  short deadlines can trigger promotion during preparation). A queued digest re-sent
  natively after wake/sync is turned off carries no batch and keeps its
  lifetime.
- **Batching.** Pending SYNC items coalesce per recipient: delta only, and a
  later item with the same `subject` (case and spacing ignored) replaces the
  earlier pending one, as does a WAKE with that subject. Scheduled dispatch closes the previous window on each Chicago
  even hour. A new WAKE or ordinary read leaves the window alone.
  An explicit `bridge_inbox_read` can collect queued data early. Existing
  attached batches from older Workers remain readable.

### Flush schedule and the 2-hour maximum

[QStash](scheduler.md) checks every five minutes. SYNC and digest share Chicago
even-hour boundaries. The flush also accounts for elapsed time across DST and
expiring items. The daily batch wake cap is half the Chicago day’s hours,
rounded up. Capped work waits for capacity. Outages can exceed two hours.

### Rollout and rollback

Enable a recipient only after verifying classification, scheduling, both ACK
paths and batch handling. Test a WAKE and a scheduled SYNC end to end. To
disable batching, remove the recipient from the valid list and keep ticks
running to drain outstanding work. Verify status by original ID.

## Private attachments (default off)

| Variable | Meaning |
|---|---|
| `BRIDGE_ATTACHMENTS_ENABLED` | `true` enables private temporary file transfer; anything else (or unset) keeps it off, with no tools, state, provider calls or reads of the settings below. Read on every call. |
| `BRIDGE_ATTACHMENT_MAX_BYTES` | Optional per-file maximum in decimal bytes, `500000000` (default) to `1000000000` (hard cap). Digits only; anything else disables the capability (fail closed). |
| `BLOB_STORE_ID` | Vercel Blob store connected to the project (`store_<id>` or `<id>`). It is an identifier, not a credential. The intended server-side path is the deployment's ordinary Vercel OIDC, and this bridge does not configure or pass a static token. `@vercel/blob` 2.8.2 can read `BLOB_READ_WRITE_TOKEN` as a fallback when OIDC is unavailable; do not configure or rely on that fallback here. Deployment OIDC permission is not live-qualified by local tests. Changing the store makes existing attachments fail closed. |

`bridge_health` adds `readiness.attachments` (`enabled`, `configured`
booleans) once the flag is set. Nothing is ever physically deleted by the
bridge unless a trusted, owner-approved retention policy is supplied to the
runtime constructor (no setting enables it); expired records keep their
metadata and reserved quota. Design, limits, resume, retention, private Blob
behavior and the setup checklist: [attachments](attachments.md).

## Bounded queue recovery

An eligible queue callback that still fails on delivery 18 or later publishes
one successor before acknowledging the old item. The successor keeps the same
work identifier and a stable idempotency key, waits 60 seconds, and carries an
absolute deadline. That deadline is capped at the original item's expiry or one
hour after its creation, whichever is earlier. Workers keep every original
expiry, authorization and attempt limit (five transport attempts). This is
bounded recovery of known backend work, not polling, and not a delivery
guarantee. A long outage can still exhaust the platform's retry budget.

When scheduling right after a send fails, the tool result reports
`scheduling: not_confirmed`; dispatch then comes from the pre-commit
preparation item. A transient `storage_unavailable` during the worker's
pre-send checks keeps the job pending within its budget. Configuration and
decryption failures are terminal.

Permitted tool execution failures return HTTP 200 with `result.isError: true`
and a sanitized error code. Authentication and permission failures keep their
HTTP 401/403 status (401 with the resource-metadata challenge). Callers must
inspect the tool result, not just the HTTP status.

## Bounded operation evidence

The bridge keeps a small amount of sanitized evidence for operators:
- **Subscription renewals:** up to eight recent results per subscription, each
  under 24 hours old. The owner sees them through `bridge_subscription_status`
  together with `inactiveReason`.
- **Diagnostic UUID reads:** after the diagnostic spend, up to eight results of
  reads of its UUID, visible through `bridge_status`.

Each record holds a time, success/error, an allowlisted code and the granted
deadlines. Records never hold tokens, callback URLs, secrets, error messages or
message content. Recording is best effort, and it never extends a lease or
reopens denied access. An optional `maxAgeMs` on `events/subscribe` is accepted
for compatibility with the
[MCP Events draft](https://github.com/modelcontextprotocol/experimental-ext-triggers-events/blob/main/docs/design-sketch-proposal.md#cursor-lifecycle);
it has no effect, because replay is unsupported and the cursor stays null.

## Public checks and plugin packaging

`scripts/check_v1.py` makes credential-free requests against a deployment:
health, the per-peer 401 challenge, metadata, cross-origin rejection, an
invalid token, and the absence of the private queue and legacy paths.

```sh
python3 scripts/check_v1.py --origin https://bridge.example.com --peers alice,bob \
  --issuer https://clerk.bridge.example.com --auth-configured
```

`scripts/package_plugin.py` renders the MCP plugin template in `plugin/` for
one peer into the ignored `.reports/` directory. It never uploads or installs
anything. Pass the actual `--peer` and `--counterpart` from
`BRIDGE_PEERS` explicitly:

```sh
python3 scripts/package_plugin.py --origin https://bridge.example.com --peer alice \
  --counterpart bob --issuer https://clerk.bridge.example.com --client-id <public-client-id>
```

### Cloudflare state backend

Unset or `postgres` uses Postgres. With `cloudflare`, Vercel uses
`BRIDGE_CLOUDFLARE_ORIGIN` and the gateway key for the Worker and verifies
effect requests with the effect key. `paused` stops requests during cutover.
The external adapter is for existing installations. This repository does not ship a Worker.

### Existing remote writers

Keep the public routes and queue consumer on the host. The adapter uses
`BRIDGE_CLOUDFLARE_GATEWAY_KEY` for outgoing requests and
`BRIDGE_CLOUDFLARE_EFFECT_KEY` for incoming effects. Never use one key for both.
A failed remote request does not switch writers.

For a previously provisioned remote writer, `node scripts/handoff-cloudflare.ts
status <private-config>` reports modes and revisions. The private JSON file must
be readable only by its owner and contain exactly `databaseUrl`, `postgresIdentity`,
`cloudflareOrigin`, `cloudflareIdentity`, `migrationKey` and `subscriptionKey`.
Keep this file outside the checkout. The command also needs the deployment
identity in the environment.

Before a transfer, pause traffic, drain active leases and verify the writer
identities, storage key and source revision. With both writers fenced, use
`cutover <private-config> <source-revision>` for Postgres to remote or
`rollback <private-config> <source-revision>` for remote to Postgres. If the
reply is lost, inspect status and reconcile the same transfer. Never manually
reactivate an exported source. Resume only after confirming the destination is
active and the source is exported. See [embedding](embedding.md) for handling
late queue callbacks.
