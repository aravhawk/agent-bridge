import { createHash } from 'node:crypto';
import { QUEUE_TOPIC, QUEUE_REGION } from '../src/release.ts';
import { DurableObject } from 'cloudflare:workers';
import type { Request as CFRequest, Response as CFResponse, DurableObjectNamespace, DurableObjectState } from '@cloudflare/workers-types';
import { createRuntime } from '../src/runtime.ts';
import { BridgeError } from '../src/policy.ts';
import { createResourceRouter } from '../src/resource.ts';
import { CONFIG } from '../src/config.ts';
import { decodeStorageKey } from '../src/webhook.ts';
import { SQLiteStore, keyIdentity } from './sqlite-store.ts';
import { authorized, bounded, errorResponse, MAX_TRANSFER_BYTES } from './protocol.ts';
import { remoteEffects } from './effects.ts';
import type { QueueMetadata, QueuePayload } from '../src/queue.ts';

interface Bindings { BRIDGE: DurableObjectNamespace; GATEWAY_KEY: string; MIGRATION_KEY: string;
  EFFECT_KEY: string; EFFECT_ENDPOINT: string; STORE_IDENTITY: string; RUNTIME_ENV: string }
export { default } from './gateway.ts';
export class BridgeObject extends DurableObject<Bindings> {
  readonly store: SQLiteStore;
  readonly state: DurableObjectState;
  readonly runtime: ReturnType<typeof createRuntime>;
  readonly route: ReturnType<typeof createResourceRouter>;
  readonly environment: Readonly<Record<string, string | undefined>>;
  constructor(ctx: DurableObjectState, env: Bindings) {
    super(ctx, env);
    this.state = ctx;
    ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS bridge_forward (
      id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT, due INTEGER NOT NULL)`);
    if (ctx.storage.sql.exec('SELECT 1 FROM bridge_forward WHERE payload IS NOT NULL LIMIT 1').toArray().length)
      ctx.blockConcurrencyWhile(async () => {
        if (await ctx.storage.getAlarm() === null) await ctx.storage.setAlarm(Date.now()+100);
      });
    this.store = new SQLiteStore(ctx.storage, env.STORE_IDENTITY);
    const settings: unknown = JSON.parse(env.RUNTIME_ENV);
    if (!settings || typeof settings !== 'object' || Array.isArray(settings) || Object.values(settings).some(v => typeof v !== 'string')) throw Error('backend_configuration_required');
    this.environment = settings as Record<string, string>;
    if (this.environment.BRIDGE_PUBLIC_ORIGIN && this.environment.BRIDGE_PUBLIC_ORIGIN !== CONFIG.origin) throw Error('backend_identity_mismatch');
    if ([env.GATEWAY_KEY, env.MIGRATION_KEY, env.EFFECT_KEY].some(k => !/^[a-f0-9]{64}$/.test(k)) ||
        new Set([env.GATEWAY_KEY, env.MIGRATION_KEY, env.EFFECT_KEY]).size !== 3) throw Error('backend_key_separation_required');
    const effects = remoteEffects(env.EFFECT_ENDPOINT, env.EFFECT_KEY);
    const options = { env: this.environment, durableStore: this.store, queueClient: effects.queue,
      transportFactory: () => effects.transport, attachmentProviderFactory: effects.blob };
    try {
      this.runtime = createRuntime({ ...options,
        taskData: { enabled: true, leaseMs: 60000, linkRetentionMs: 172800000, purgeEnabled: false } });
    } catch (error) {
      if (!(error instanceof BridgeError) || !error.code.startsWith('task_')) throw error;
      // Match api/index.ts: optional task policy cannot disable v1 or migration.
      this.runtime = createRuntime(options);
    }
    this.route = createResourceRouter({ getHandler: role => this.runtime.handler(role), getProvider: () => {
      // Default resourceRouter provider resolution must use the same trusted environment.
      return this.provider();
    } });
  }
  // Independent of the frozen document. Commit ownership before returning
  // success to an older deployment, including its last delivery attempt.
  private async acceptLate(payload: QueuePayload, meta: QueueMetadata) {
    if (meta.topicName !== QUEUE_TOPIC || meta.region !== QUEUE_REGION ||
        typeof meta.messageId !== 'string' || !meta.messageId || meta.messageId.length > 256)
      throw new BridgeError('invalid_params',400);
    const keys = Object.keys(payload).filter(k => k !== 'recoveryUntil');
    const key = keys[0];
    if (keys.length !== 1 || !key || !['jobId','dispatchMessageId','dispatchReceiptOf','cleanupMessageId'].includes(key) ||
        typeof payload[key] !== 'string' ||
        !(key === 'jobId' ? /^job_[a-f0-9]{64}$/ : /^[a-f0-9-]{36}$/).test(payload[key]) ||
        ('recoveryUntil' in payload && (!Number.isSafeInteger(payload.recoveryUntil) || Number(payload.recoveryUntil)<1)))
      throw new BridgeError('invalid_params',400);
    const id = createHash('sha256').update(meta.messageId).digest('hex');
    const body = JSON.stringify(payload, Object.keys(payload).sort());
    const digest = createHash('sha256').update(body).digest('hex');
    const sql = this.state.storage.sql;
    const prior = sql.exec('SELECT digest,payload FROM bridge_forward WHERE id=?',id).toArray()[0];
    if (prior && prior.digest !== digest) throw new BridgeError('invalid_params',400);
    if (!prior && this.store.status().mode === 'active') return;
    if (!prior) sql.exec('INSERT INTO bridge_forward VALUES (?,?,?,?)',id,digest,body,Date.now());
    if (!prior || prior.payload !== null) await this.state.storage.setAlarm(Date.now()+100);
    return Response.json({ok:true});
  }

  async alarm() {
    const sql = this.state.storage.sql;
    const rows = sql.exec('SELECT id,payload FROM bridge_forward WHERE payload IS NOT NULL ORDER BY due LIMIT 8').toArray();
    if (!rows.length) return;
    // Persist a wake before network I/O. The same publication key covers
    // timeouts after the queue accepted a send but the reply was lost.
    await this.state.storage.setAlarm(Date.now()+30000);
    // Old deployments must refuse this operation until the Worker is
    // active again. Otherwise they enqueue a new callback to a frozen store.
    const queue = remoteEffects(this.env.EFFECT_ENDPOINT,this.env.EFFECT_KEY,async request => {
      if (this.store.status().mode === 'active') return fetch(request);
      const {args} = await request.json() as {args:unknown[]};
      return fetch(new Request(request.url, {method:'POST',headers:request.headers,
        signal:request.signal,redirect:'manual',body:JSON.stringify({operation:'queue.move',args})}));
    }).queue;
    for (const row of rows) {
      try {
        await queue.send(QUEUE_TOPIC,JSON.parse(String(row.payload)),{
          region:QUEUE_REGION,delaySeconds:1,retentionSeconds:3601,idempotencyKey:'forward:'+row.id,
        });
        sql.exec('UPDATE bridge_forward SET payload=NULL WHERE id=?',row.id);
      } catch {
        sql.exec('UPDATE bridge_forward SET due=? WHERE id=?',Date.now(),row.id);
      }
    }
  }

  private provider() { return providerConfiguration(this.environment.BRIDGE_OAUTH_ISSUER); }
  override async fetch(request: CFRequest): Promise<CFResponse> {
    return this.handle(request as unknown as Request) as unknown as Promise<CFResponse>;
  }
  private async handle(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (!authorized(request, path === '/migration' ? this.env.MIGRATION_KEY : this.env.GATEWAY_KEY)) return Response.json({ error: 'unauthorized' }, { status: 401 });
    try {
      if (path === '/migration') {
        const command: unknown = JSON.parse(await bounded(request, MAX_TRANSFER_BYTES));
        if (!command || typeof command !== 'object' || Array.isArray(command)) throw Error();
        const c = command as Record<string, unknown>;
        const key = decodeStorageKey(this.environment.BRIDGE_SUBSCRIPTION_STORAGE_KEY); if (!key) throw Error();
        switch (c.operation) {
          case 'forwardStatus':
            return Response.json(this.state.storage.sql.exec('SELECT count(*) AS total, count(payload) AS pending FROM bridge_forward').one());
          case 'identity': return Response.json({ identity: this.store.identity });
          case 'status': return Response.json(this.store.status());
          case 'slots':
            if (c.revision !== undefined && typeof c.revision !== 'number') throw Error();
            return Response.json(this.store.slots(c.revision), { headers: { 'cache-control': 'no-store' } });
          case 'inspect': if(typeof c.revision!=='number')throw Error();return Response.json(this.store.inspect(c.revision));
          case 'import': return Response.json(this.store.importFrozen(c.transfer, keyIdentity(key)));
          case 'activate':
            if (typeof c.handoff !== 'string' || typeof c.revision !== 'number') throw Error();
            return Response.json(this.store.activate(c.handoff, c.revision));
          case 'freeze':
            if (typeof c.revision !== 'number' || typeof c.target !== 'string') throw Error();
            return Response.json(this.store.freeze(c.revision, c.target));
          default: throw Error();
        }
      }
      if (path === '/queue') {
        const c = JSON.parse(await bounded(request)) as { payload: QueuePayload; metadata: QueueMetadata & { createdAt?: number; expiresAt?: number } };
        const m = c.metadata;
        const { createdAt, expiresAt, ...rest } = m;
        const metadata = { ...rest, ...(typeof createdAt === 'number' ? { createdAt: new Date(createdAt) } : {}),
          ...(typeof expiresAt === 'number' ? { expiresAt: new Date(expiresAt) } : {}) };
        const accepted = await this.acceptLate(c.payload,metadata);
        if (accepted) return accepted;
        try {
          await this.runtime.consumeQueue(c.payload, metadata);
        } catch (error) {
          const deferred = await this.acceptLate(c.payload,metadata);
          if (deferred) return deferred;
          const directive = this.runtime.queueRetry(error, metadata);
          if (!directive.acknowledge) {
            return Response.json({ error: 'backend_queue_retry' }, {
              status: 503, headers: { 'retry-after': String(directive.afterSeconds) },
            });
          }
        }
        return Response.json({ ok: true });
      }
      if (path !== '/invoke') return Response.json({ error: 'not_found' }, { status: 404 });
      const url = new URL(request.headers.get('x-bridge-url') || '');
      const method = request.headers.get('x-bridge-method') || '';
      if (url.origin !== CONFIG.origin || !['GET', 'POST', 'DELETE'].includes(method)) return Response.json({ error: 'invalid_params' }, { status: 400 });
      const headers = new Headers();
      for (const name of ['authorization', 'content-type', 'origin', 'upstash-signature']) {
        const value = request.headers.get('x-bridge-original-' + name); if (value !== null) headers.set(name, value);
      }
      const body = await bounded(request);
      const original = new Request(url, { method, headers, ...(method === 'GET' ? {} : { body }) });
      if (url.pathname === '/api/cron') return this.runtime.cronHandler()(original);
      return this.route(original);
    } catch (error) { return errorResponse(error); }
  }
}
import { providerConfiguration } from '../src/resource.ts';
