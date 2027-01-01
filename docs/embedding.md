# Embed Agent Bridge in another application

`agent-inbox-bridge/embed` mounts the complete Bridge in a host's server process.
Use it when the host already has a Vercel project and a PostgreSQL database, and a
second deployment would add only another network hop. Peer URLs, OAuth audiences,
principals, message IDs, reservations and delivery behavior do not change.

Set `BRIDGE_PUBLIC_ORIGIN`, `BRIDGE_PEERS` and any other
[deployment identity](configuration.md#deployment-identity) settings in the
host process **before import**, including during builds. The `env` argument
supplies runtime settings and cannot change these values.

```ts
import { createEmbeddedBridge, runtimeDatabaseUrl } from 'agent-inbox-bridge/embed';

const url = runtimeDatabaseUrl(databaseUrl);
if (!url) throw new Error('verified database TLS is required');
const bridge = createEmbeddedBridge({ env, identity, pool: new Pool({ connectionString: url.href, max: 2 }) });

bridge.fetch(request);     // health, OAuth metadata, peer MCP resources, /api/cron, Worker handover
bridge.queue(request);     // private Vercel Queue consumer only
bridge.peerFetch(url, init); // transport for the host's own peer clients
```

The host must do the following.

1. Route the whole Bridge public host to `bridge.fetch`. The public origin comes from
   `BRIDGE_PUBLIC_ORIGIN` and is read once at startup. Other origins return 404.
2. Mount `bridge.queue` as a `queue/v2beta` consumer for `QUEUE_TOPIC` with 20 maximum
   deliveries. A queue consumer has no public URL. Never route to it from a public path.
3. Apply [schema.sql](../schema.sql) and
   [authority-schema.sql](../adapters/authority-schema.sql), then record the writer
   identity, epoch and storage-key fingerprint. Every transition checks all three plus the
   `active` mode in the same transaction. Reads and writes fail closed on a mismatch.
4. Pass only the settings the Bridge needs. `CRON_SECRET` authorizes the scheduler route,
   so omit it when signed QStash ticks are the only trigger and the host uses that name
   for its own jobs.

`peerFetch` avoids a network hop but grants no authority. It accepts only this Bridge's
exact peer resource URLs, and the bearer token goes through the ordinary verifier.
Aborting a mutation leaves its outcome unknown, as over HTTP. Look up the original ID.

## Moving from a standalone deployment

Vercel Queue consumers belong to one project. Keep the old deployment and its consumer
running until its queue drains. Both deployments can share one database because each
transition locks the document row and the authority row. Work already published by the
old deployment is delivered there, while new work goes to the host's topic. Claims and
durable job state prevent a second delivery of a completed job.

If the standalone deployment once used the Cloudflare writer, its frozen Worker may still
hold late callbacks. It hands them to `/api/bridge-effects` on the public host. Set
`BRIDGE_CLOUDFLARE_EFFECT_KEY` to that Worker's `EFFECT_KEY` and route the path to
`bridge.fetch`, which publishes each callback to the host's topic under the Worker's stable
key. Every other operation is refused, and the path returns 404 without the key. Remove the
setting once the Worker's `forwardStatus` reports nothing pending and the Worker is retired.

## Pin a revision

The package ships TypeScript source and needs no install script. Install all three packages
from the same commit and have the host's bundler compile them.

```json
{
  "agent-inbox-bridge": "github:aravhawk/agent-bridge#<commit>",
  "@aravhawk/agent-bridge-client": "github:aravhawk/agent-bridge#<commit>&path:/packages/client",
  "@aravhawk/agent-bridge-contracts": "github:aravhawk/agent-bridge#<commit>&path:/packages/contracts"
}
```

Contracts are a peer of the client, so the host's own pin supplies them and pnpm needs no
override or exotic sub-dependency exception. Published packages export compiled JavaScript
instead and need no bundler step.
