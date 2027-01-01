import pg from 'pg';
import { timingSafeEqual } from 'node:crypto';
import { bindingDigest } from './handoff.ts';
import { FencedPostgresStore, runtimeDatabaseUrl } from './postgres-migration.ts';
import { keyIdentity } from './sqlite-store.ts';
import { decodeStorageKey } from '../src/webhook.ts';
import { QueueClient } from '@vercel/queue';
import { BridgeError } from '../src/policy.ts';
import { PUBLIC_ORIGIN, QUEUE_REGION } from '../src/release.ts';
import { createCloudflareFrontend } from './frontend.ts';
import { errorResponse } from './protocol.ts';
import type { Env } from '../src/config.ts';
import type { QueuePayload } from '../src/queue.ts';
import type { Fetcher } from './protocol.ts';

export function selectStateBackend(env: Env, fetcher?: Fetcher) {
  // A named writer opts in to fencing. Previews and deployments without an
  // explicit backend then never inherit the implicit Postgres writer.
  if (env.BRIDGE_POSTGRES_IDENTITY !== undefined && (env.VERCEL || env.VERCEL_ENV) &&
      (env.VERCEL_ENV !== 'production' || !env.BRIDGE_STATE_BACKEND))
    throw new BridgeError('bridge_migration_paused', 503);
  switch (env.BRIDGE_STATE_BACKEND) {
    case undefined:
    case 'postgres':
      return null;
    case 'paused':
      throw new BridgeError('bridge_migration_paused', 503);
    case 'cloudflare':
      return createCloudflareFrontend({ endpoint: env.BRIDGE_CLOUDFLARE_ORIGIN ?? '',
        key: env.BRIDGE_CLOUDFLARE_GATEWAY_KEY ?? '', ...(fetcher ? { fetcher } : {}) });
    default:
      throw new BridgeError('backend_configuration_required', 503);
  }
}

export function createVercelQueueClient() {
  return new QueueClient({ region: QUEUE_REGION, telemetry: { isEnabled: false } });
}

export function cloudflareQueueHandler(frontend: NonNullable<ReturnType<typeof selectStateBackend>>, client = createVercelQueueClient()) {
  return client.handleCallback<QueuePayload>((payload, metadata) => frontend.consume(payload, metadata),
    { visibilityTimeoutSeconds: 60, retry: (error, metadata) => {
      if (metadata.deliveryCount >= 20) return { acknowledge: true };
      const afterSeconds = error instanceof BridgeError ? error.details?.retryAfterSeconds : undefined;
      return { afterSeconds: typeof afterSeconds === 'number' ? afterSeconds : 60 };
    } });
}

// Health stays unavailable while paused. Only a matching operator request
// may open the restricted connection. No transition or delivery is invoked.
export async function pausedBinding(request: Request, env: Env, Pool = pg.Pool) {
  const nonce = request.headers.get('x-bridge-nonce');
  const probe = request.headers.get('x-bridge-binding');
  const key = decodeStorageKey(env.BRIDGE_SUBSCRIPTION_STORAGE_KEY);
  const identity = env.BRIDGE_POSTGRES_IDENTITY;
  if (env.VERCEL_ENV !== 'production' || env.BRIDGE_STATE_BACKEND !== 'paused' ||
      !nonce || !/^[a-f0-9-]{36}$/.test(nonce) || !probe || !/^[a-f0-9]{64}$/.test(probe) ||
      !identity || !key || !env.DATABASE_URL) return;
  const fingerprint = keyIdentity(key);
  if (!timingSafeEqual(Buffer.from(probe), Buffer.from(bindingDigest(identity, fingerprint, nonce)))) return;
  const db = runtimeDatabaseUrl(env.DATABASE_URL);
  if (!db) return;
  const pool = new Pool({connectionString:db.href, max:1, connectionTimeoutMillis:4000, query_timeout:5000});
  try {
    const state = await new FencedPostgresStore(pool, identity, fingerprint).status();
    return bindingDigest(identity, fingerprint, nonce, state.epoch, state.revision);
  } finally { await pool.end(); }
}

export async function routeStateRequest(request: Request, postgres: (request: Request) => Response | Promise<Response>,
  env: Env = process.env, fetcher?: Fetcher) {
  try {
    if (env.BRIDGE_STATE_BACKEND === 'paused' && request.method === 'GET' &&
        new URL(request.url).pathname === '/health') {
      const response = errorResponse(new BridgeError('bridge_migration_paused', 503));
      // Preserve pause status on a failed probe. The operator reports the missing proof separately.
      const proof = await pausedBinding(request, env).catch(() => undefined);
      if (proof) response.headers.set('x-bridge-binding', proof);
      return response;
    }
    const frontend = selectStateBackend(env, fetcher);
    const url = new URL(request.url);
    if (frontend && request.method === 'GET' && ['/', '/health'].includes(url.pathname) && url.origin !== PUBLIC_ORIGIN) {
      return await frontend.fetch(new Request(PUBLIC_ORIGIN + url.pathname + url.search, request));
    }
    return await (frontend ? frontend.fetch(request) : postgres(request));
  } catch (error) { return errorResponse(error); }
}
