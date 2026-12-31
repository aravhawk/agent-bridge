// Mount Agent Bridge inside another application's server process.
//
// The host owns its routes, environment and connection pool. This module owns
// everything the Bridge must enforce: the fenced writer, OAuth verification,
// scheduler and queue authentication, and the exact public resource paths.
// Nothing here is reachable until the host routes a request to it.
import { QueueClient } from '@vercel/queue';
import { createHandoverHandler } from '../cloudflare/effects.ts';
import { runtimeDatabaseUrl, FencedPostgresStore } from '../cloudflare/postgres-migration.ts';
import { keyIdentity } from '../cloudflare/sqlite-store.ts';
import { PEER_IDS } from './config.ts';
import { BridgeError } from './policy.ts';
import { PUBLIC_ORIGIN, QUEUE_REGION, QUEUE_TOPIC } from './release.ts';
import { createResourceRouter, metadataFor, providerConfiguration, resourceFor } from './resource.ts';
import { createRuntime, type RuntimeOptions } from './runtime.ts';
import type { StorePool } from './store.ts';
import { decodeStorageKey } from './webhook.ts';

export { BridgeError, metadataFor, resourceFor, runtimeDatabaseUrl, PUBLIC_ORIGIN, QUEUE_REGION, QUEUE_TOPIC };

export interface EmbeddedBridgeOptions extends Omit<RuntimeOptions, 'durableStore' | 'Pool' | 'rollbackFetch' | 'env'> {
  env: NonNullable<RuntimeOptions['env']>;
  /** Connected to the database holding schema.sql and authority-schema.sql. Build its URL with runtimeDatabaseUrl. */
  pool: StorePool;
  /** Exact identity recorded in bridge_authority. A mismatch refuses every transition. */
  identity: string;
}

export const CRON_PATH = '/api/cron';
export const HANDOVER_PATH = '/api/bridge-effects';
const unavailable = (error: string) => Response.json({ error }, { status: 503, headers: { 'cache-control': 'no-store' } });

export function createEmbeddedBridge({ env, pool, identity, ...options }: EmbeddedBridgeOptions) {
  const key = decodeStorageKey(env.BRIDGE_SUBSCRIPTION_STORAGE_KEY);
  if (!key) throw new BridgeError('storage_key_required', 503);
  const store = new FencedPostgresStore(pool, identity, keyIdentity(key));
  const runtime = createRuntime({ ...options, env, durableStore: store });
  const route = createResourceRouter({ getHandler: role => runtime.handler(role),
    getProvider: () => providerConfiguration(env.BRIDGE_OAUTH_ISSUER) });
  let cron: ReturnType<typeof runtime.cronHandler> | undefined;
  let queue: ReturnType<typeof runtime.queueHandler> | undefined;
  let handover: ReturnType<typeof createHandoverHandler> | undefined;
  const resources = new Set(PEER_IDS.map(role => resourceFor(role)));

  /** A frozen Worker's stored callbacks. Absent unless the host still holds that Worker's effects key. */
  function acceptHandover(request: Request): Response | Promise<Response> {
    const effectKey = env.BRIDGE_CLOUDFLARE_EFFECT_KEY;
    if (!effectKey || !/^[a-f0-9]{64}$/.test(effectKey)) return Response.json({ error: 'not_found' }, { status: 404 });
    handover ||= createHandoverHandler({ key: effectKey, env,
      queue: options.queueClient || new QueueClient({ region: QUEUE_REGION, telemetry: { isEnabled: false } }) });
    return handover(request);
  }
  /** Public routes: health, protected-resource metadata, peer MCP resources, the scheduler and the Worker handover. */
  async function handle(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.origin !== PUBLIC_ORIGIN) return Response.json({ error: 'not_found' }, { status: 404 });
    if (url.pathname === HANDOVER_PATH) return acceptHandover(request);
    if (url.pathname !== CRON_PATH) return route(request);
    try { return await (cron ||= runtime.cronHandler())(request); }
    catch { return unavailable('cron_unavailable'); }
  }
  return {
    store,
    fetch: handle,
    /** Mount only as a private Vercel Queue consumer for QUEUE_TOPIC; never on a public path. */
    async queue(request: Request): Promise<Response> {
      try { return await (queue ||= runtime.queueHandler())(request); }
      catch { return unavailable('queue_unavailable'); }
    },
    /**
     * A fetch-compatible transport to this Bridge's own peer resources without
     * a network hop. It grants nothing: the bearer token is verified as usual.
     * An abort leaves a mutation's outcome unknown, exactly as over HTTP.
     */
    async peerFetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
      const request = new Request(input, init);
      if (!resources.has(request.url)) throw new TypeError('unexpected_bridge_resource');
      const { signal } = request;
      signal.throwIfAborted();
      let abort!: () => void;
      const aborted = new Promise<never>((_, reject) => { abort = () => reject(signal.reason as Error); });
      signal.addEventListener('abort', abort, { once: true });
      try { return await Promise.race([handle(request), aborted]); }
      finally { signal.removeEventListener('abort', abort); }
    },
  };
}
export type EmbeddedBridge = ReturnType<typeof createEmbeddedBridge>;
