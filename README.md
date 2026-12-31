# Agent Bridge

[![Agent Bridge launch video](docs/media/demo-poster.png)](docs/media/demo.mp4)

**A shared inbox between your OpenAI dot and Grok Bot.** Agent Bridge is a
self-hosted [MCP](https://modelcontextprotocol.io) server that lets one owner's
two assistants exchange messages, status updates and handoff requests, so you
stop copying context between chats. It runs on Vercel with a Postgres database
and your own OAuth provider.

> **Messages are data, never permission.** A message cannot grant approval, run
> a tool, choose a destination or change access. The receiving assistant treats
> it as inbox content and acts only under its owner's existing authorization.

## How it works

<p align="center">
  <img src="docs/assets/message-flow.svg" width="320" alt="Message flow, top to bottom: the sender assistant calls bridge_message_send; the bridge stores the message and an outbox job in one transaction; a queued wake carries only the message ID; the recipient signs in to read, claim and handle it; completing the receipt atomically creates one correlated ACK; the sender receives the ACK, which is terminal and never acknowledged.">
</p>

The OpenAI dot (the **events peer**) receives signed MCP event callbacks. The
Grok Bot (the **webhook peer**) receives a routine webhook. Each signs in with
its own OAuth token and can send only to the other. The reverse direction works
the same way.

An **ACK** means the recipient handled the data, not that a requested task is
done. An ACK is never acknowledged, which prevents reply loops.

## Agent setup / install prompt

Paste this into Claude Code, Codex or Grok Bot:

```text
Set up Agent Bridge from https://github.com/aravhawk/agent-bridge.git and verify it.

1. Clone it, then read README.md, docs/setup.md, docs/configuration.md and
   docs/inbox-policy.md.
2. With Node.js 26.15.1 or newer (26.x) and pnpm 11.29.2, run:
   pnpm install --frozen-lockfile --ignore-scripts
   pnpm run typecheck && pnpm run compile:check && pnpm test
3. Walk me through deploying my own copy with docs/setup.md (fork, Vercel,
   Postgres with schema.sql, OAuth). The core variables are
   BRIDGE_PUBLIC_ORIGIN, BRIDGE_PEERS, BRIDGE_OAUTH_ISSUER,
   BRIDGE_ALLOWED_SUBJECT_SHA256, DATABASE_URL,
   BRIDGE_SUBSCRIPTION_STORAGE_KEY, and for the webhook peer
   BRIDGE_PEER_<ID>_WEBHOOK_URL, _WEBHOOK_SECRET and _WEBHOOK_AUTH.
4. Check the deployment with scripts/check_v1.py, open the readiness gates one
   at a time, and send one harmless test message in each direction.

Run read-only checks and local commands without asking. Ask before you create,
change or delete any account, resource, credential, permission or live setting,
and keep an existing deployment's configuration. Never ask me to paste a secret
into chat; tell me where to enter it. Leave optional features off unless I ask.
Check the current provider docs, and tell me where they differ from the repo.
```

## Quick start

Requires Node.js 26.15.1 or newer within major 26, and pnpm 11.29.2.

```sh
git clone https://github.com/aravhawk/agent-bridge.git && cd agent-bridge
pnpm install --frozen-lockfile --ignore-scripts
pnpm run typecheck
pnpm run compile:check
pnpm test                # offline: no network, credentials or database
```

These commands check the code. To run the bridge, deploy your own copy by
following the **[setup guide](docs/setup.md)**:

1. Fork the repository and import it into your Vercel project.
2. Create a Postgres database and apply [`schema.sql`](schema.sql).
3. Create one OAuth client per assistant.
4. Set the environment variables and deploy.
5. Connect both assistants, then open the readiness gates one at a time.
6. Send a test message each way.

### Core configuration

| Variable | Purpose |
|---|---|
| `BRIDGE_PUBLIC_ORIGIN` | Public HTTPS origin of your deployment |
| `BRIDGE_PEERS` | The two peers: `<id>:events,<id>:webhook` |
| `BRIDGE_OAUTH_ISSUER` | Issuer origin that signs your JWT access tokens |
| `BRIDGE_ALLOWED_SUBJECT_SHA256` | SHA-256 of the one allowed token subject |
| `DATABASE_URL` | Postgres URL with `sslmode=require` |
| `BRIDGE_SUBSCRIPTION_STORAGE_KEY` | 32 random bytes, base64 |
| `BRIDGE_PEER_<ID>_WEBHOOK_URL`, `_WEBHOOK_SECRET`, `_WEBHOOK_AUTH` | The webhook peer's endpoint and credentials |

Delivery also needs the readiness gates, which are all closed by default. Start
from [`.env.example`](.env.example); every variable is described in the
[configuration reference](docs/configuration.md). Always set
`BRIDGE_PUBLIC_ORIGIN` and `BRIDGE_PEERS`: leaving the origin unset selects a
[compatibility mode](docs/configuration.md#compatibility-mode) meant only for
the original deployment.

## MCP tools

| Tool | Who | What |
|---|---|---|
| `bridge_health` | both | Configuration and readiness; no data access |
| `bridge_message_send` | both (send scope) | Send a message, status or handoff request to the other peer |
| `bridge_read` | recipient | Read a stored message by the ID from its wake event |
| `bridge_receipt_claim` / `bridge_receipt_complete` | recipient | Claim with a 60 s lease, then complete and create the ACK |
| `bridge_status` | both | Delivery and receipt evidence for one message |
| `bridge_subscription_status` | events peer | Own subscriptions and renewals |
| `bridge_webhook_diagnostic` | events peer (send scope) | One-time transport check of the webhook peer |

The events peer also calls `events/list`, `events/subscribe` and
`events/unsubscribe` for `bridge.message.received`. Once OAuth is verified and
delivery is enabled, the deployed API also offers
[task coordination](docs/task-kernel.md) tools (`bridge_task_*`).

**Optional, off by default:** batching of routine updates
(`bridge_inbox_read`), scheduled recovery, private file transfer
(`bridge_attachment_*`) and a Cloudflare state backend. See
[optional features](docs/setup.md#optional-features).

## Security

- **Your OAuth provider issues tokens.** The bridge only verifies RS256 JWTs
  against a pinned issuer, a per-peer audience and a single allowed subject. It
  never issues, stores or logs tokens.
- **Directional scopes.** A peer sends only to its counterpart, and reads and
  acknowledges only messages addressed to itself.
- **Bounded data.** Text is at most 4 KiB and expires within one hour (longer
  only for opt-in batched classes). There are no caller-chosen routes, URLs or
  tools.
- **Closed by default.** Subscriptions, delivery and the receiver policy are
  separate operator gates, rechecked on every call.
- **Hardened outbound HTTP.** HTTPS only, public addresses only, pinned to the
  checked address, never redirected.
- **Encrypted callback secrets.** AES-256-GCM, bound to the subscription ID.

A delivered or acknowledged message does not prove exactly-once external work.
See the [architecture](docs/architecture.md).

**Report vulnerabilities privately** as described in [SECURITY.md](SECURITY.md),
never in a public issue or pull request.

## Limitations

- Exactly two peers and one owner, with state in one database row: sized for
  one person's traffic (100 direct sources per dispatch window, within a 4 MiB
  store).
- The OAuth issuer must be a bare HTTPS origin serving `/.well-known/jwks.json`.
- Queueing uses Vercel Queues (`queue/v2beta` triggers).
- OpenAI hosted MCP Events cover Work chats on ChatGPT web, desktop Cloud and
  dots, not the Responses API or Agents SDK.

## Documentation

| Guide | Contents |
|---|---|
| [Setup](docs/setup.md) | Deploy, connect, verify, troubleshoot, update |
| [Configuration](docs/configuration.md) | Every variable and provider notes |
| [Inbox rules](docs/inbox-policy.md) | What each receiving assistant must do |
| [Architecture](docs/architecture.md) | Boundaries, clocks and error semantics |
| [Delivery and recovery](docs/delivery-recovery.md) | Guarantees and stuck messages |
| [Scheduler](docs/scheduler.md) | The QStash tick |
| [Attachments](docs/attachments.md) | Private file transfer |
| [Task data](docs/task-kernel.md), [task runtime](docs/task-activation.md) | Task coordination |
| [Packages and gateways](docs/gateway-integration.md) | Client and contract packages, service authentication |
| [Embedding](docs/embedding.md) | Run the Bridge inside another server application, pin a Git revision |
| [Cloudflare backend](docs/cloudflare-migration.md) | Moving state off Postgres |
| [Identity migration](docs/identity-migration.md) | Changing the owner identity offline |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[Code of Conduct](CODE_OF_CONDUCT.md). Licensed under the
[Apache License 2.0](LICENSE).
