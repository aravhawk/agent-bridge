import pg from 'pg';
import { createRemoteJWKSet } from 'jose';
import { QueueClient } from '@vercel/queue';
import { createAccessVerifier, BridgeError, authorizationPolicyId, DELIVERY_TRANSPORT_OUTCOME } from './policy.ts';
import { FencedPostgresStore, runtimeDatabaseUrl } from '../adapters/postgres-migration.ts';
import { keyIdentity } from '../adapters/sqlite-store.ts';
import { PostgresStore } from './store.ts';
import { Bridge } from './bridge.ts';
import { NativeEvents, authorizeRecipient } from './events.ts';
import { createProtector, createPublicWebhookTransport, decodeStorageKey } from './webhook.ts';
import { DeliveryWorker, reofferOverdueJobs } from './worker.ts';
import { createMcpHandler } from './mcp.ts';
import { createCloudflareFrontend } from '../adapters/frontend.ts';
import { createQueueAdapter } from './queue.ts';
import { resourceFor, metadataFor, providerConfiguration } from './resource.ts';
import { messageAccessAllowed, subscriptionAccessAllowed } from './access.ts';
import { dailyMessage } from './messages.ts';
import { createWebhookSender, webhookSenderConfigured } from './webhook-sender.ts';
import { createWebhookDiagnostic, diagnosticWindowOpen } from './webhook-diagnostic.ts';
import { canaryConfiguration, canaryTarget, canaryJob, canaryDispatch } from './canary.ts';
import { VERSION, RECEIVER_ID, QUEUE_REGION } from './release.ts';
import { EVENTS_PEER, WEBHOOK_PEER, PEER_IDS, NAMES, peerCode, webhookPeerSettings } from './config.ts';
import { createTaskCapability, validateTaskCapabilityOptions } from './task-capability.ts';
import { createTaskAccess } from './task-access.ts';
import { wakeSyncRecipients, WAKE_SYNC_FLAG, digestFlushTimes, DIGEST_FLUSH_FLAG } from './sync.ts';
const QUIET_ACKS_FLAG = 'BRIDGE_QUIET_WEBHOOK_ACKS';
import { attachmentConfig, createBlobProvider } from './blob.ts';
import { createAttachments, admitAttachments, validRetentionPolicy } from './attachments.ts';
import { qstashConfig, verifyQStashTick, boundedBody, tickSeen, recordTick, createQStashFailureDiagnostic } from './qstash.ts';
import { timingSafeEqual } from 'node:crypto';
import type { KeyResolver } from './policy.ts';
import type { StorePool } from './store.ts';
import type { QueueClient as QueuePublisher } from './queue.ts';
import type { Env } from './config.ts';
import type { DeliveryAccessCheck, DeliveryTransport } from './worker.ts';
import type { McpAttachments, McpBridge, McpTasks } from './mcp.ts';
import type { PublicTransportOptions, Protector, TransportRequest, TransportResponse, WebhookTransport } from './webhook.ts';
import type { WebhookSend } from './webhook-sender.ts';
import type { CanaryConfig } from './canary.ts';
import type { FlushResult } from './sync.ts';
import type { WakeCounts } from './events.ts';
import type { BlobProvider, ValidAttachmentConfig } from './blob.ts';
import type { TaskIntegration } from './task-integration.ts';
import type { TaskCapabilityLimits } from './task-capability.ts';
import type { TaskRetentionOptions } from './task-retention.ts';
import type { VerifiedTick } from './qstash.ts';
import type { BridgeState, Millis, PolicyIds, Role, Store, VerifiedPrincipal } from './types.ts';

/** Constructor-only task DATA opt-in (validated below; never from env or a request). */
export interface TaskRuntimeOptions extends TaskCapabilityLimits {
  enabled?: boolean; purgeEnabled?: boolean | undefined; retention?: TaskRetentionOptions | undefined;
}
/** The pg Pool surface the runtime uses (pg.Pool in production; tests inject fakes). */
export type RuntimePool = StorePool & { on(event: 'error', listener: (error: Error) => void): unknown; end(): Promise<void> };
export type RuntimePoolConstructor = new (config: pg.PoolConfig) => RuntimePool;
/** Publishing (queue.ts), plus the SDK callback handler that only queueHandler() uses. */
export type RuntimeQueueClient = QueuePublisher & { handleCallback?: QueueClient['handleCallback'] };
export interface RuntimeOptions {
  /** Test seam for forwarding a queue item to the Worker after a storage reversal. */
  rollbackFetch?: (request: Request) => Promise<Response>;
  /** Constructor-only durable backend: state transitions execute in its host, never serialized closures. */
  durableStore?: Store | undefined;
  env?: Env; Pool?: RuntimePoolConstructor; keyResolver?: KeyResolver | undefined; queueClient?: RuntimeQueueClient | undefined;
  accessAllowed?: DeliveryAccessCheck | undefined; webhookSender?: WebhookSend | undefined; clock?: () => Millis;
  transportFactory?: (options: PublicTransportOptions) => WebhookTransport; taskData?: TaskRuntimeOptions | undefined;
  attachmentProviderFactory?: ((config: ValidAttachmentConfig) => BlobProvider) | undefined; attachmentRetention?: unknown;
}
type AccessFacts = Parameters<DeliveryAccessCheck>[0];
type Authorize = (input: AccessFacts, canary?: CanaryConfig | null) => Promise<boolean>;
type QueueAdapter = ReturnType<typeof createQueueAdapter>;
type BridgeMethod = 'sendMessage' | 'claim' | 'complete' | 'read' | 'status' | 'inboxRead';

// Pending outbox jobs this long past their due time are re-offered to the
// native queue by each scheduled tick (fresh jobs are left to their own
// dispatch); jobs whose lease expired are re-offered at once. A lost queue
// publication or missed ticks therefore cannot strand a WAKE, ACK or batch.
export const OUTBOX_RECONCILE_GRACE_MS = 10 * 60000;

// Canary callbacks are one-shot: every invocation is recorded as a terminal
// outcome, so no ambiguous result is retried. Response bodies are dropped.
function terminalTransport(transport: WebhookTransport): DeliveryTransport {
  const mark = <T extends object>(value: T, error: string | null = null): T => Object.defineProperty(value, DELIVERY_TRANSPORT_OUTCOME,
    { value: Object.freeze({ terminal: true, error }) });
  return async (...args: [string, TransportRequest]) => {
    let response: TransportResponse;
    try { response = await transport(...args); } catch (error) {
      const code = error instanceof BridgeError ? error.code : 'callback_transport_failed';
      throw mark(new BridgeError(code, 503), code);
    }
    return mark({ status: response?.status });
  };
}

// Resource server only. The approved production provider owns consent,
// credentials, issuance and refresh. Secrets are injected by the platform, never pulled.
export function createRuntime({ env = process.env, Pool = pg.Pool, keyResolver,
  rollbackFetch, queueClient, accessAllowed, webhookSender, clock = Date.now, transportFactory = createPublicWebhookTransport,
  taskData, attachmentProviderFactory, attachmentRetention, durableStore }: RuntimeOptions = {}) {
  // Constructor-only opt-in. No environment variable or request can enable it;
  // the exported production instance below deliberately supplies no option.
  if (taskData !== undefined && (!taskData || typeof taskData !== 'object' || Array.isArray(taskData)))
    throw new BridgeError('task_runtime_configuration_required', 503);
  const taskOptions = taskData === undefined ? null : structuredClone(taskData);
  if (taskOptions && ((taskOptions.purgeEnabled !== undefined && taskOptions.purgeEnabled !== false) ||
      taskOptions.retention !== undefined)) throw new BridgeError('task_purge_not_enabled', 503);
  if (taskOptions && (Object.keys(taskOptions).some(key => !['enabled', 'leaseMs', 'linkRetentionMs', 'limits',
    'maxLinks', 'maxLinksPerTask', 'purgeEnabled', 'retention'].includes(key)) ||
    (taskOptions.enabled !== undefined && typeof taskOptions.enabled !== 'boolean')))
    throw new BridgeError('task_runtime_configuration_required', 503);
  // Physical deletion of attachment objects: only with a trusted,
  // owner-approved retention policy passed here (constructor-only, like
  // taskData). No environment variable, setting or request can supply one,
  // and the exported production instance supplies none, so by default no
  // DELETE is ever sent and no quota is released.
  if (attachmentRetention !== undefined && !validRetentionPolicy(attachmentRetention)) {
    throw new BridgeError('attachment_retention_policy_invalid', 503);
  }
  const retention = attachmentRetention === undefined ? undefined : Object.freeze(structuredClone(attachmentRetention));
  const taskOptedIn = taskOptions?.enabled === true;
  if (taskOptedIn && [taskOptions!.leaseMs, taskOptions!.linkRetentionMs].some(value => !Number.isSafeInteger(value) || (value as number) <= 0))
    throw new BridgeError('task_runtime_configuration_required', 503);
  if (taskOptedIn) validateTaskCapabilityOptions(taskOptions!); // enabled === true implies options.
  const provider = providerConfiguration(env.BRIDGE_OAUTH_ISSUER);
  // Select a protocol field name once, shared by the verifier, tasks and
  // stored access policy. No arbitrary configuration value enters the digest.
  const configuredClaim = env.BRIDGE_OAUTH_SCOPE_CLAIM;
  const scopeClaim = !configuredClaim || configuredClaim === 'scope' ? 'scope' :
    configuredClaim === 'scp' ? 'scp' : configuredClaim === 'scopes' ? 'scopes' : null;
  if (!scopeClaim) throw new BridgeError(taskOptedIn ? 'task_access_configuration_required' : 'provider_configuration_required', 503);
  const identityConfigured = !!provider &&
    (!!env.BRIDGE_ALLOWED_SUBJECT || /^[a-f0-9]{64}$/.test(env.BRIDGE_ALLOWED_SUBJECT_SHA256 || ''));
  const contractReady = identityConfigured && env.BRIDGE_OAUTH_CONTRACT_VERIFIED === 'true';
  const configuredInstanceId = env.BRIDGE_INSTANCE_ID;
  const instanceId = configuredInstanceId &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(configuredInstanceId)
    ? configuredInstanceId : undefined;
  // Webhook peer settings: BRIDGE_PEER_<ID>_* with optional namespaced fallbacks. Read per
  // use, like every other readiness input, so withdrawn settings close at once.
  const peerSettings = () => webhookPeerSettings(env);
  const destination = () => { const peer = peerSettings(); return { endpoint: peer.url, secret: peer.secret, auth: peer.auth }; };
  // Wake/sync rollout flag, read per use so flipping it rolls back at once.
  // Preserve the parser's validity bit: malformed explicit configuration is
  // v1 for ordinary traffic, but a flush must distinguish it from an explicit
  // valid empty or recipient-removing rollout (which intentionally drains
  // queued data through rollback).
  const wakeSyncStatus = () => wakeSyncRecipients(env[WAKE_SYNC_FLAG]);
  const wakeSync = () => wakeSyncStatus().recipients;
  // Exactly 'true' enables quiet ACKs to the webhook peer (see Bridge.createAck); read per use.
  const quietAcks = () => env[QUIET_ACKS_FLAG] === 'true';
  // Assigned by configure() before any use (only pool, transport, protector and the task capability may stay unset).
  let pool: RuntimePool | undefined, store: Store, bridge: Bridge, events: NativeEvents, queue: QueueAdapter,
    diagnostic: ReturnType<typeof createWebhookDiagnostic>, transport: WebhookTransport | undefined, protector: Protector | undefined,
    authorize: Authorize, taskCapability: TaskIntegration | undefined;
  const resolver = keyResolver || (provider ? createRemoteJWKSet(new URL(provider.jwks), { timeoutDuration: 5000 }) : undefined);
  const client = queueClient || new QueueClient({ region: QUEUE_REGION, telemetry: { isEnabled: false } });
  // A null policy ID (identity not configured) fails every hash check that reads it.
  const policyIds = Object.fromEntries(PEER_IDS.map(role => [role, identityConfigured
    ? authorizationPolicyId({ issuer: provider!.issuer, audience: resourceFor(role), role,
      subject: env.BRIDGE_ALLOWED_SUBJECT, subjectHash: env.BRIDGE_ALLOWED_SUBJECT_SHA256,
      scopeClaim }) : null])) as PolicyIds;
  // Private attachments: read per invocation; off unless BRIDGE_ATTACHMENTS_ENABLED
  // is 'true' and the Blob store ID (and any size limit) validate. While off, no
  // attachment tool, state, credential or limit read, or provider call
  // exists. Readiness shows only booleans, and only once the flag is set.
  const attachmentSettings = () => attachmentConfig(env);
  const providerFor = (config: ValidAttachmentConfig): BlobProvider => (attachmentProviderFactory || (c => createBlobProvider({ config: c, clock, timeoutMs: 5000 })))(config);
  function attachmentCapability() {
    const config = attachmentSettings();
    if (!config.valid) throw new BridgeError('attachments_not_enabled', 503);
    configure();
    return createAttachments({ store, clock, policyIds, config, provider: providerFor(config), configNow: attachmentSettings, retention });
  }
  function attachmentReadiness() {
    const config = attachmentSettings();
    return config.configured ? { attachments: { enabled: config.enabled, configured: config.valid } } : {};
  }
  // Reported only once the flag is set, so the v1 health shape is unchanged.
  function wakeSyncReadiness() {
    const parsed = wakeSyncRecipients(env[WAKE_SYNC_FLAG]);
    return parsed.configured ? { wakeSync: { valid: parsed.valid, recipients: parsed.recipients,
      // A boolean only: a valid QStash configuration, or a usable bearer secret.
      flushScheduleConfigured: qstashConfig(env).valid || (typeof env.CRON_SECRET === 'string' && env.CRON_SECRET.length >= 16) } } : {};
  }
  function readiness() {
    const callbackProtectorConfigured = !!decodeStorageKey(env.BRIDGE_SUBSCRIPTION_STORAGE_KEY);
    const base = contractReady && callbackProtectorConfigured && !!(durableStore || env.DATABASE_URL);
    const peer = peerSettings();
    const senderConfigured = webhookSenderConfigured(destination());
    const receiverPolicyVerified = env.BRIDGE_RECEIVER_POLICY === 'inbox-v1' && peer.receiverId === RECEIVER_ID;
    const webhookContractVerified = peer.contractVerified === 'true';
    // Independent of delivery: one operator-armed transport check only.
    const webhookDiagnosticArmed = contractReady && !!(durableStore || env.DATABASE_URL) && senderConfigured &&
      peer.receiverId === RECEIVER_ID && diagnosticWindowOpen(peer.diagnosticFrom, peer.diagnosticUntil, clock());
    const deliveryEnabled = !!base && env.BRIDGE_DELIVERY_ENABLED === 'true' &&
      senderConfigured && receiverPolicyVerified && webhookContractVerified;
    // Stored-message canary: only while normal delivery is off. Its ID is never
    // reported; a durable reservation (not this flag) decides whether it is spent.
    const canaryArmed = base && senderConfigured && peer.receiverId === RECEIVER_ID &&
      !deliveryEnabled && !!canaryConfiguration(env, clock());
    return { storageConfigured: !!(durableStore || env.DATABASE_URL), callbackProtectorConfigured,
      currentAccessCheckConfigured: !!policyIds[EVENTS_PEER],
      subscriptionSetupEnabled: !!base && env.BRIDGE_SUBSCRIPTIONS_ENABLED === 'true',
      [NAMES.senderConfigured]: senderConfigured, receiverPolicyVerified,
      [NAMES.contractVerified]: webhookContractVerified, [NAMES.diagnosticArmed]: webhookDiagnosticArmed,
      canaryArmed, deliveryEnabled, ...wakeSyncReadiness(), ...attachmentReadiness(),
      // Reported only once set, so the v1 health shape is unchanged.
      ...(env[QUIET_ACKS_FLAG] !== undefined ? { quietWebhookAcks: quietAcks() } : {}),
      ...(digestFlushTimes(env[DIGEST_FLUSH_FLAG]).configured ? { digestFlushTimesValid: digestFlushTimes(env[DIGEST_FLUSH_FLAG]).valid } : {}) };
  }
  const taskPolicy = { issuer: provider?.issuer, subject: env.BRIDGE_ALLOWED_SUBJECT,
    subjectHash: env.BRIDGE_ALLOWED_SUBJECT_SHA256, scopeClaim };
  const tasksReady = () => taskOptedIn && contractReady && env.BRIDGE_OAUTH_CONTRACT_VERIFIED === 'true' && readiness().deliveryEnabled;
  if (taskOptedIn) {
    if (!tasksReady()) throw new BridgeError('task_runtime_policy_required', 503);
    createTaskAccess(taskPolicy); // Validate trusted policy before advertising any task tool.
  }
  const armedCanary = () => readiness().canaryArmed ? canaryConfiguration(env, clock()) : null;
  function configure() {
    if (store) return;
    if (durableStore) store = durableStore;
    else {
      if (!env.DATABASE_URL) throw new BridgeError('storage_configuration_required', 503);
      const db = runtimeDatabaseUrl(env.DATABASE_URL);
      if (!db) throw new BridgeError('storage_tls_configuration_required', 503);
      // Naming the writer opts in to fencing: every transition then proves
      // this identity, key and active mode. Unset keeps the plain store.
      const identity = env.BRIDGE_POSTGRES_IDENTITY;
      let fingerprint: string | undefined;
      if (identity !== undefined) {
        if (env.BRIDGE_STATE_BACKEND !== 'postgres' || ((env.VERCEL || env.VERCEL_ENV) && env.VERCEL_ENV !== 'production'))
          throw new BridgeError('bridge_migration_paused', 503);
        const storageKey = decodeStorageKey(env.BRIDGE_SUBSCRIPTION_STORAGE_KEY);
        if (!storageKey) throw new BridgeError('storage_key_required', 503);
        fingerprint = keyIdentity(storageKey);
      }
      pool = new Pool({ connectionString: db.href, max: 2, connectionTimeoutMillis: 5000,
        idleTimeoutMillis: 10000, query_timeout: 10000 });
      pool.on('error', () => {});
      store = identity !== undefined && fingerprint ? new FencedPostgresStore(pool, identity, fingerprint) : new PostgresStore(pool);
    }
    const ready = readiness(), delivery = ready.deliveryEnabled;
    const key = decodeStorageKey(env.BRIDGE_SUBSCRIPTION_STORAGE_KEY);
    protector = key ? createProtector(key) : undefined;
    transport = ready.subscriptionSetupEnabled || delivery ? transportFactory({ enabled: true }) : undefined;
    events = new NativeEvents({ store, protector, transport, policyId: policyIds[EVENTS_PEER], clock, enabled: ready.subscriptionSetupEnabled });
    const nativeSender = delivery ? webhookSender || createWebhookSender({ enabled: true, contractVerified: true,
      ...destination(), transport, clock }) : undefined;
    // With a canary configuration, only its reserved source/ACK on the pinned
    // return subscription passes, and only while the canary is still armed.
    const nativeAccess = async (input: AccessFacts, canary?: CanaryConfig | null) => store.transaction(state => {
      const message = state.messages[input.messageId];
      if (!dailyMessage(message?.envelope) || !messageAccessAllowed(state, message, policyIds, clock()) || message.envelope.to !== input.recipient) return false;
      if (canary && !(canaryTarget(state, canary, input) && readiness().canaryArmed)) return false;
      if (input.recipient === EVENTS_PEER) {
        const sub = state.subscriptions[input.subscriptionId as string];
        return sub?.owner === input.owner && subscriptionAccessAllowed(state, sub, policyIds[EVENTS_PEER], clock());
      }
      return input.recipient === WEBHOOK_PEER && (!!canary || readiness().deliveryEnabled);
    });
    authorize = async (input, canary) => (await nativeAccess(input, canary)) && (!accessAllowed || await accessAllowed(input));
    const worker = new DeliveryWorker({ store, protector, transport, policyId: policyIds[EVENTS_PEER],
      messagePolicyIds: policyIds, clock, accessAllowed: authorize, webhookSender: nativeSender, enabled: delivery });
    queue = createQueueAdapter({ client, store, worker, policyIds, clock, enabled: delivery, maintenanceEnabled: true });
    const peer = peerSettings();
    diagnostic = createWebhookDiagnostic({ store, ...destination(),
      transport: transport || transportFactory({ enabled: true }), from: peer.diagnosticFrom,
      until: peer.diagnosticUntil, clock });
    bridge = new Bridge({ store, clock, messagePolicyIds: policyIds, dailyEnabled: true, wakeSync: wakeSyncStatus, quietAcks,
      receiptReconciliation: () => env.BRIDGE_RECEIPT_RECONCILIATION,
      admitAttachments: (state, envelope, principal, now) => {
        const config = attachmentSettings();
        if (!config.valid) throw new BridgeError('attachments_not_enabled', 503);
        admitAttachments(state, envelope, principal, now, { namespace: config.namespace, policyIds, maxBytes: config.maxBytes });
      },
      prepareMessage: id => queue.prepareMessage(id), prepareReceipt: id => queue.prepareReceipt(id) });
  }
  // Built per use from the current armed configuration. The webhook sender's
  // unverified probe mode permits one first-attempt job for this source only;
  // canary jobs also persist a one-attempt limit, so no ambiguous send repeats.
  function canaryParts(config: CanaryConfig) {
    const post = transport || transportFactory({ enabled: true });
    const worker = new DeliveryWorker({ store, protector, transport: terminalTransport(post), policyId: policyIds[EVENTS_PEER], messagePolicyIds: policyIds, clock,
      accessAllowed: input => authorize(input, config), enabled: true, maxAttempts: 1, deliveryUntil: config.until,
      webhookSender: createWebhookSender({ enabled: true, probeMessageId: config.messageId,
        ...destination(), transport: post, clock }),
      jobAllowed: (state, job) => canaryJob(state, config, job) });
    const canaryQueue = createQueueAdapter({ client, store, worker, clock, enabled: true });
    return { queue: canaryQueue, bridge: new Bridge({ store, clock, messagePolicyIds: policyIds, dailyEnabled: true,
      deliveryUntil: config.until, canary: config,
      prepareMessage: id => canaryQueue.prepareMessage(id), prepareReceipt: id => canaryQueue.prepareReceipt(id) }) };
  }
  const taskOperations = taskOptedIn ? {
    get enabled() { return tasksReady(); },
    ...Object.fromEntries((['apply', 'get', 'getByMessageId'] as const).map(method => [method, async (...args: [VerifiedPrincipal, unknown]) => {
      if (!tasksReady()) throw new BridgeError('task_runtime_policy_required', 503);
      configure();
      taskCapability ||= createTaskCapability({ ...taskOptions, enabled: true, store, bridge, policy: taskPolicy, clock });
      return taskCapability[method](...args);
    }])),
  } as McpTasks : undefined;
  const consumeLocal = async (...args: Parameters<QueueAdapter['consume']>) => {
    configure();
    const payload = args[0];
    const cleanup = payload && Object.keys(payload).length === 1 &&
      /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test((payload as { cleanupMessageId?: string }).cleanupMessageId || '');
    // The SDK's (payload, metadata) pair, checked by the adapter.
    if (readiness().deliveryEnabled || cleanup) return queue.consume(...(args as Parameters<QueueAdapter['consume']>));
    // Canary mode admits only its own source/ACK dispatch items; direct job
    // IDs and all other queued work stay closed and untouched.
    const canary = armedCanary();
    if (canary && canaryDispatch(payload, canary)) return canaryParts(canary).queue.consume(...(args as Parameters<QueueAdapter['consume']>));
    throw new BridgeError('delivery_not_enabled', 503);

  };
  // Only a definite writer fence permits a callback to follow a reversal.
  // Connection errors and ambiguous commits stay on the SDK retry path.
  const consumeQueue = async (...args: Parameters<QueueAdapter['consume']>) => {
    try { return await consumeLocal(...args); }
    catch (error) {
      if (!(error instanceof BridgeError) || error.code !== 'storage_writer_frozen' ||
          durableStore || env.VERCEL_ENV !== 'production' || env.BRIDGE_STATE_BACKEND !== 'postgres' ||
          !env.BRIDGE_CLOUDFLARE_ORIGIN || !env.BRIDGE_CLOUDFLARE_GATEWAY_KEY) throw error;
      return createCloudflareFrontend({
        endpoint: env.BRIDGE_CLOUDFLARE_ORIGIN,
        key: env.BRIDGE_CLOUDFLARE_GATEWAY_KEY,
        ...(rollbackFetch ? {fetcher:rollbackFetch} : {}),
      }).consume(...args);
    }
  };
  return {
    // Only a trusted queue SDK adapter may call this constructor-assembled path.
    consumeQueue,
    queueRetry(error: unknown, metadata: Parameters<QueueAdapter['retry']>[1]) {
      configure();
      return queue.retry(error, metadata);
    },
    handler(role: Role) {
      if (!identityConfigured) throw new BridgeError('provider_contract_verification_required', 503);
      // identityConfigured implies a provider.
      const verify = createAccessVerifier({ issuer: provider!.issuer, audience: resourceFor(role),
        subject: env.BRIDGE_ALLOWED_SUBJECT, subjectHash: env.BRIDGE_ALLOWED_SUBJECT_SHA256,
        scopeClaim, role, keyResolver: resolver! }); // Present with a provider (or injected).
      const run = (method: BridgeMethod) => async (...args: [VerifiedPrincipal, unknown]) => {
        if (['sendMessage', 'claim', 'complete'].includes(method) && !readiness().deliveryEnabled) {
          // Narrow server-armed exception: the fixed canary source and its ACK only.
          const canary = armedCanary();
          if (!canary) throw new BridgeError('receiver_readiness_required', 503);
          configure(); return canaryParts(canary).bridge[method](...args);
        }
        configure(); return bridge[method](...args);
      };
      const operations = Object.fromEntries((['sendMessage', 'claim', 'complete', 'read', 'status', 'inboxRead'] as const).map(m => [m, run(m)])) as unknown as McpBridge; // fromEntries drops the fixed key set.
      const nativeEvents = {
        // list() reads no store or transport.
        list: (...args: Parameters<NativeEvents['list']>) => new NativeEvents({} as ConstructorParameters<typeof NativeEvents>[0]).list(...args),
        subscribe: async (...args: Parameters<NativeEvents['subscribe']>) => {
          authorizeRecipient(args[0], EVENTS_PEER);
          if (!readiness().subscriptionSetupEnabled) throw new BridgeError('events_not_enabled', 503);
          configure(); return events.subscribe(...args);
        },
        unsubscribe: async (...args: Parameters<NativeEvents['unsubscribe']>) => { configure(); return events.unsubscribe(...args); },
        status: async (...args: Parameters<NativeEvents['status']>) => { configure(); return events.status(...args); },
      };
      const webhookDiagnostic = { run: async (principal: VerifiedPrincipal) => {
        if (!(readiness() as Record<string, unknown>)[NAMES.diagnosticArmed]) throw new BridgeError(peerCode('diagnostic_not_armed'), 503);
        configure(); return diagnostic(principal);
      } };
      return createMcpHandler({ enabled: true, verify, bridge: operations, events: nativeEvents, instanceId,
        dailyEnabled: true, healthOnly: !contractReady, webhookDiagnostic, tasks: taskOperations, wakeSync,
        attachments: { enabled: () => attachmentSettings().valid, maxBytes: () => (attachmentSettings() as Partial<ValidAttachmentConfig>).maxBytes,
          ...Object.fromEntries((['begin', 'finalize', 'download'] as const).map(m => [m, async (...args: [VerifiedPrincipal, unknown]) => attachmentCapability()[m](...args)])) } as McpAttachments,
        health: () => ({ status: 'ok', authenticated: true, serverVersion: VERSION,
          ...(instanceId ? { instanceId } : {}), readiness: readiness() }),
        scheduleJobs: async (ids: string[]) => {
          if (!readiness().deliveryEnabled) throw new BridgeError('queue_not_enabled', 503);
          configure(); return queue.scheduleJobs(ids);
        }, resourceMetadataUrl: metadataFor(role) });
    },
    queueHandler() {
      configure();
      // The SDK client provides handleCallback; an injected client used for queue callbacks must too.
      return client.handleCallback!(consumeQueue, { visibilityTimeoutSeconds: 60, retry: queue.retry });
    },
    // Scheduled trigger. Authenticated either by a verified QStash signature
    // (POST with Upstash-Signature; see qstash.ts) or, for any other
    // scheduler, GET/POST with `Authorization: Bearer $CRON_SECRET`. Every
    // check fails closed before storage is touched. Runs may arrive every few
    // minutes; flush decisions are unchanged (extra runs are no-ops). Each run flushes a recipient only
    // when due (see flushDue: America/Chicago even hour, the 2h elapsed maximum,
    // or expiry); otherwise it is a 200 no-op. A flush that cannot commit, or
    // a committed batch that cannot be published or recorded as published, is
    // a 503 so the caller retries. Without CRON_SECRET the route stays closed.
    // No request input besides the bearer is used.
    cronHandler() {
      const reply = (body: unknown, status = 200): Response => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
      // A permanently bad signed delivery: QStash must not retry (and bill) it.
      const permanent = (code: string): Response => Response.json({ error: code }, { status: 489,
        headers: { 'cache-control': 'no-store', 'upstash-nonretryable-error': 'true' } });
      return async (request: Request) => {
        let tick: VerifiedTick | null = null;
        if (request.headers.has('upstash-signature')) {
          if (request.method !== 'POST') return reply({ error: 'method_not_allowed' }, 405);
          const config = qstashConfig(env);
          if (!config.valid) return reply({ error: 'scheduler_not_configured' }, 503);
          const diagnostic = createQStashFailureDiagnostic();
          try {
            const body = await boundedBody(request);
            tick = await verifyQStashTick({ config, signature: request.headers.get('upstash-signature'), body, now: clock(), diagnostic });
          } catch (error) {
            diagnostic.emit();
            // An interrupted or timed-out body is retryable.
            if (error instanceof BridgeError && (error.code === 'scheduler_body_timeout' || error.code === 'scheduler_body_aborted'))
              return reply({ error: error.code }, 408);
            return permanent(error instanceof BridgeError && error.status === 401 ? error.code : 'scheduler_signature_invalid');
          }
          // Rechecked after the awaits: the key that verified and the exact
          // destination are still configured (a withdrawn key stops here).
          const current = qstashConfig(env);
          if (!current.valid || current.destination !== config.destination || ![current.current, current.next].includes(tick.key)) {
            return reply({ error: 'scheduler_not_configured' }, 503);
          }
        } else {
          if (!['GET', 'POST'].includes(request.method)) return reply({ error: 'method_not_allowed' }, 405);
          const secret = env.CRON_SECRET;
          if (typeof secret !== 'string' || secret.length < 16) return reply({ error: 'cron_not_configured' }, 503);
          const wanted = Buffer.from('Bearer ' + secret), actual = Buffer.from(request.headers.get('authorization') || '');
          if (actual.length !== wanted.length || !timingSafeEqual(actual, wanted)) return reply({ error: 'unauthorized' }, 401);
        }
        // Attachments appear only while enabled, so every other response keeps
        // its exact shape. Without an approved retention policy this is a
        // read-only report (no DELETE, no quota released, never a failure by
        // itself); with one, a failed or blocked delete is a retryable 503.
        const cleanup = async () => {
          if (!attachmentSettings().valid) return null;
          try { return await attachmentCapability().cleanup(); } catch { return { error: 'attachment_cleanup_unavailable' }; }
        };
        const cleanupFailed = (c: { error?: string; retention?: string; failed?: number; namespaceMismatch?: number } | null): boolean => !!c && (!!c.error || (c.retention === 'approved' && ((c.failed as number) > 0 || (c.namespaceMismatch as number) > 0)));
        if (!readiness().deliveryEnabled) {
          const attachments = await cleanup();
          return attachments ? reply({ status: cleanupFailed(attachments) ? 'attachment_cleanup_pending' : 'skipped',
            reason: 'delivery_not_enabled', attachments }, cleanupFailed(attachments) ? 503 : 200)
            : reply({ status: 'skipped', reason: 'delivery_not_enabled' });
        }
        configure();
        // A signed tick already accepted (a replay within its token lifetime) does nothing.
        if (tick) {
          let seen: boolean;
          try { seen = await store.transaction(state => tickSeen(state, tick.jti, clock())); }
          catch { return reply({ error: 'flush_unavailable' }, 503); }
          if (seen) return reply({ status: 'duplicate_tick' });
        }
        let flush: FlushResult & { wakeCounts: WakeCounts };
        // The flush commit failed or could not be confirmed (it may have
        // committed server-side). No publication is attempted by this call; a
        // retry discovers any committed batches through the undispatched list.
        try { flush = await bridge.flushSync({ withWakeCounts: true }); } catch { return reply({ error: 'flush_unavailable' }, 503); }
        const { boundary, results, dispatch } = flush;
        const published: string[] = [];
        // Publish after commit. Committed batch IDs stay in the queue's
        // undispatched list until a publication is recorded, so a retry of
        // this request re-offers exactly those IDs: no re-cut and no extra
        // daily-cap slot. Republishing one already published is harmless
        // (dispatch runs each job's idempotent worker; an accepted job is not
        // sent again).
        for (const id of dispatch) { try { await queue.prepareMessage(id); published.push(id); } catch { /* reported below */ } }
        let recorded = 0, unconfirmed = false;
        if (published.length) {
          try { await bridge.markSyncDispatched(published); recorded = published.length; } catch { unconfirmed = true; }
        }
        const dispatchPending = dispatch.length - recorded;
        // Anything still unpublished (or not recorded as published) is a
        // retryable 503, so the trigger's retries and failure reporting apply.
        // Catch-up after missed ticks or lost publications: overdue outbox
        // jobs are re-offered in fair rotation, urgent first (see
        // reofferOverdueJobs); any publication failure makes this run a 503.
        let outbox = { scheduled: 0, failed: 0, deferred: 0 }, outboxFailed = false;
        try { outbox = await reofferOverdueJobs(store, id => queue.scheduleJobs([id]), clock(), { pendingGraceMs: OUTBOX_RECONCILE_GRACE_MS }); }
        catch { outboxFailed = true; }
        outboxFailed ||= outbox.failed > 0;
        const attachments = await cleanup(), attachmentsFailed = cleanupFailed(attachments);
        const failed = dispatchPending || outboxFailed || attachmentsFailed;
        const response = reply({ status: dispatchPending ? (unconfirmed ? 'dispatch_unconfirmed' : 'dispatch_pending')
          : outboxFailed ? 'outbox_pending' : attachmentsFailed ? 'attachment_cleanup_pending' : 'ok',
          ...(flush.deferredForCapacity ? { deferredForCapacity: true } : {}),
          boundary: new Date(boundary).toISOString(),
          flushed: results.filter(r => r.outcome === 'flushed').length, capped: results.filter(r => r.outcome === 'daily_cap').length,
          redeliveredNative: results.filter(r => r.outcome === 'native').reduce((n, r) => n + (r.items as number), 0), // Native outcomes always count items.
          dispatched: published.length, dispatchPending, ...(outbox.scheduled ? { outboxRescheduled: outbox.scheduled } : {}),
          ...(outbox.failed ? { outboxFailed: outbox.failed } : {}), ...(outbox.deferred ? { outboxDeferred: outbox.deferred } : {}),
          ...(attachments ? { attachments } : {}), wakeCounts: flush.wakeCounts }, failed ? 503 : 200);
        // Remember a fully handled signed tick (best effort; replays are idempotent anyway).
        if (tick && !failed) await store.transaction(state => recordTick(state, tick.jti, tick.expiresAt, clock())).catch(() => {});
        return response;
      };
    },
    async close() { await pool?.end(); },
  };
}
export const runtime = createRuntime();
