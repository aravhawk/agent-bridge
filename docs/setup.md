# Setup guide

Install, deploy, connect and verify your own Agent Bridge. Every variable is
described in the [configuration reference](configuration.md).

You need:

- Node.js 26.15.1 or newer within major 26, pnpm 11.29.0 and Python 3.
- A Vercel project with Vercel Queues.
- A Postgres database with a publicly trusted TLS certificate.
- An OAuth provider that signs JWT access tokens.
- Two assistants: an **events peer** (an OpenAI dot) and a **webhook peer**
  (a Grok Bot).

The examples use the peer IDs `alice` (events) and `bob` (webhook). Replace
them, and every `example.com` URL, with your own values.

## 1. Your own repository and Vercel project

To deploy, fork this repository (or create your own from it) and import *your*
repository into *your own* Vercel project: Vercel's Git integration needs the
owner of the GitHub repository
([Vercel for GitHub](https://vercel.com/docs/git/vercel-for-github)). Keep this
repository as `upstream` for updates:

```sh
git clone https://github.com/<you>/agent-bridge.git && cd agent-bridge
git remote add upstream https://github.com/aravhawk/agent-bridge.git
```

## 2. Install and check locally

```sh
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck       # strict TypeScript, tests included
pnpm run compile:check   # clean emit to dist/ and load the emitted entry points
pnpm test                # offline: no network, credentials or database
```

Node runs the TypeScript directly and Vercel compiles `api/*.ts` (and the
`src/` files they import) at deploy time, so there is no build step before
deploying. There is also no local server: the bridge runs as Vercel Functions.

## 3. Peers, database and OAuth

1. **Peers.** With `BRIDGE_PEERS=alice:events,bob:webhook`, `alice` gets
   `/bridge/alice/mcp` with `bridge:send:bob` and `bridge:ack:alice`, and `bob`
   gets `/bridge/bob/mcp` with `bridge:send:alice` and `bridge:ack:bob`.
2. **Database.** Create a dedicated database and apply the schema once:
   `psql "$DATABASE_URL" -f schema.sql`.
3. **OAuth.** The issuer must be a bare HTTPS origin that serves
   `/.well-known/jwks.json`. Create one public client per peer (PKCE, no client
   secret) with the redirect URL that peer's assistant host shows you. Tokens
   must carry that peer's audience, `<origin>/bridge/<peer>/mcp`, and its two
   scopes (plus `offline_access` if the host refreshes). With Clerk, enable JWT
   access tokens: the default opaque tokens are rejected. Pin yourself as the
   only subject by its hash: `printf %s "$YOUR_SUB" | shasum -a 256`.

## 4. Deploy

Choose the bridge's public origin. Your project's stable `*.vercel.app` domain
works; a custom domain is optional. Set these Production variables in the
Vercel project, marking secrets Sensitive:

```text
BRIDGE_PUBLIC_ORIGIN=https://bridge.example.com
BRIDGE_PEERS=alice:events,bob:webhook
BRIDGE_OAUTH_ISSUER=https://auth.example.com
BRIDGE_ALLOWED_SUBJECT_SHA256=<hex digest>
DATABASE_URL=<postgres URL with sslmode=require>
BRIDGE_SUBSCRIPTION_STORAGE_KEY=<openssl rand -base64 32>
BRIDGE_PEER_BOB_WEBHOOK_URL=<bob's webhook endpoint>
BRIDGE_PEER_BOB_WEBHOOK_SECRET=<whsec_... for Standard Webhooks, or the Bearer key>
BRIDGE_PEER_BOB_WEBHOOK_AUTH=<standard-webhooks (default) or bearer>
```

The `BOB` in `BRIDGE_PEER_BOB_*` is your webhook peer ID, upper-cased with `-`
replaced by `_`. `vercel.json` routes every path to the MCP function, keeps the
queue consumer and `/api/cron` out of that catch-all, and declares the queue
trigger topic, which must equal `BRIDGE_QUEUE_TOPIC` (both default to the same
value).

Leave every readiness gate closed for now. Deploy to Production by pushing to
your repository's production branch or with **Redeploy** in the Vercel
dashboard. Environment variable changes apply only to new deployments, so
redeploy after every configuration change below, including each gate.

Check the public boundary (no credentials needed):

```sh
python3 scripts/check_v1.py --origin https://bridge.example.com --peers alice,bob \
  --issuer https://auth.example.com --auth-configured
```

## 5. Connect the assistants

**OpenAI dot (events peer).** Render the plugin from your public origin, issuer
and that peer's public OAuth client ID:

```sh
python3 scripts/package_plugin.py --origin https://bridge.example.com --peer alice \
  --counterpart bob --issuer https://auth.example.com --client-id YOUR_PUBLIC_CLIENT_ID
```

The script writes `.reports/plugin-<version>.zip` locally; it does not upload
or install anything. Follow OpenAI's
[connect and test guide](https://developers.openai.com/plugins/deploy/connect-chatgpt)
to install it from a local marketplace, or connect your custom MCP server as a
plugin. Public marketplace publication is not required. Sign in with the
configured OAuth client and verify the discovered tools.

Hosted [MCP Events](https://developers.openai.com/plugins/build/mcp-events)
work in Work chats on ChatGPT web, desktop Cloud and dots, not in the Responses
API or Agents SDK.

**Grok Bot (webhook peer).** Create a webhook-triggered routine whose
instructions implement the [receiver contract](inbox-policy.md): read the
message ID, claim, handle and complete, with terminal ACK handling. Give the
bridge the routine's URL and Bearer key. Those configure transport only; the
routine supplies the receiver workflow.

A [Grok Bot routine webhook](https://docs.x.ai/grok-bot/skills-routines-and-automations)
uses a Bearer key and HTTP 200 (`_WEBHOOK_AUTH=bearer`).
[Grok Automations webhooks](https://docs.x.ai/grok/automations/webhooks) use
Standard Webhooks signatures and HTTP 202. See
[provider compatibility](configuration.md#provider-compatibility).

## 6. Open the readiness gates

Call `bridge_health` from each assistant through its MCP connection. Its
`caller` field shows the verified role, scopes and offered tools; compare it
with what the host displays. Then open the gates in order, redeploying and
rechecking `bridge_health` after each:

1. `BRIDGE_OAUTH_CONTRACT_VERIFIED=true`, once both peers' real tokens carry
   the right audience and scopes.
2. `BRIDGE_SUBSCRIPTIONS_ENABLED=true`. Then, in a Work chat or dot, tell the
   OpenAI host to monitor this peer's inbox and follow the
   [receiver contract](inbox-policy.md) when an event arrives. Check that
   `bridge.message.received` appears on the plugin page (rescan if not) and
   that the subscription succeeds. A tool-only connection does not monitor.
3. Optionally, run the one-time
   [webhook diagnostic](configuration.md#one-time-webhook-diagnostic).
4. `BRIDGE_PEER_BOB_RECEIVER_ID=agent-inbox-bridge`,
   `BRIDGE_PEER_BOB_WEBHOOK_CONTRACT_VERIFIED=true` and
   `BRIDGE_RECEIVER_POLICY=inbox-v1`, once both receivers follow the contract.
5. `BRIDGE_DELIVERY_ENABLED=true`.

## 7. Verify both directions

Send one harmless message each way. The recipient reads it (`bridge_read`),
claims it (`bridge_receipt_claim`), handles it and completes it
(`bridge_receipt_complete`); the sender should receive exactly one ACK event.
`bridge_status` on the message ID shows delivery attempts, the receipt and the
ACK. Never reply to an ACK.

## Optional features

All are off by default and need their own setup, verification and rollback.
Get the core two-way flow working first.

| Feature | Turn on with | Guide |
|---|---|---|
| WAKE/SYNC batching of routine updates | `BRIDGE_WAKE_SYNC_RECIPIENTS=<peer>` | [Delivery classes](configuration.md#wakesync-delivery-classes-default-off), [receiver rules](inbox-policy.md#flagged-receiver-contract) |
| Scheduled flush of `/api/cron` | QStash signing keys and `BRIDGE_QSTASH_DESTINATION_URL`, or `CRON_SECRET` | [Scheduler](scheduler.md) |
| Private file transfer | `BRIDGE_ATTACHMENTS_ENABLED=true` and `BLOB_STORE_ID` | [Attachments](attachments.md) |
| Cloudflare state backend | `BRIDGE_STATE_BACKEND=cloudflare`, after a state handoff | [Cloudflare migration](cloudflare-migration.md) |

After enabling one, rescan the host's tools and events and exercise the real
flow (batch handling and ACKs, signed scheduler deliveries, or file upload and
download with a matching SHA-256). A readiness flag alone proves none of these.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `401` with a `WWW-Authenticate` challenge | Token expired, wrong issuer or audience, or an opaque (non-JWT) token |
| `403 forbidden_subject` / `insufficient_scope` | The subject is not the pinned owner, or the peer's two scopes are missing |
| `receiver_readiness_required` | A readiness gate is still closed; check `bridge_health` → `readiness` |
| `storage_tls_configuration_required` | `DATABASE_URL` lacks `sslmode=require` or uses client certificates |
| `recipient_subscription_required` | The events peer has no live subscription; it must subscribe (and renew before `refreshBefore`) |
| `bridge_status` shows `lastError: permanent_http` | The webhook receiver rejected the request; check `_WEBHOOK_AUTH` (Bearer vs Standard Webhooks) and its key |

See [delivery guarantees and recovery](delivery-recovery.md) for stuck or
uncertain messages.

## Updating and rolling back

```sh
git fetch upstream && git merge --ff-only upstream/main
pnpm install --frozen-lockfile --ignore-scripts && pnpm run typecheck && pnpm test
git push   # your Vercel project redeploys from your repository
```

The fast-forward assumes your fork has no commits of its own; otherwise merge
or rebase as usual. To roll back, promote the previous production deployment in
Vercel.
