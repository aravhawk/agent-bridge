import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { generateKeyPair, SignJWT } from 'jose';
import { Webhook } from 'standardwebhooks';
import { createRuntime } from '../src/runtime.ts';
import { CANARY_TEXT, CANARY_MAX_WINDOW_MS } from '../src/canary.ts';
import { emptyState, PostgresStore } from '../src/store.ts';
import { resourceFor } from '../src/resource.ts';
import { SCOPES, BridgeError } from '../src/policy.ts';
import { denyResourceAccess } from '../src/access.ts';
import { MESSAGE_PROTOCOL } from '../src/messages.ts';
import { TOPIC } from '../src/queue.ts';
import { ISSUER } from './fixtures/provider.ts';
import type { RuntimePool, RuntimePoolConstructor, RuntimeQueueClient } from '../src/runtime.ts';
import type { DeliveryStatus } from '../src/bridge.ts';
import type { TransportRequest, TransportResponse } from '../src/webhook.ts';
import type { BridgeState, CanaryReservation, JsonObject } from '../src/types.ts';
import type { RpcResponse, ToolCallResult } from './types.ts';

/** A serialized fake Postgres (see lockingDatabase). */
interface FakeDatabase {
  document: BridgeState; failUpdates: number; tail: Promise<void>; storageKey: string; secrets: Record<string, string>;
  Pool: RuntimePoolConstructor & (new () => RuntimePool); afterCommit?: () => void;
}
/** Tool outputs as these canary tests read them. */
type Output = { [field: string]: unknown; error?: string; readiness: Record<string, unknown>; messageId: string; claimId: string;
  ackMessageId: string; jobIds: string[]; envelope: Record<string, unknown>; id: string; caller: { tools: string[] };
  deliveries: DeliveryStatus[]; canary: { readObservations: { outcome: string; code: string }[] } & Record<string, unknown> };
type Reply = { status: number; headers: Headers; body: RpcResponse<ToolCallResult<Output> & { id: string }> };
type Post = { url: string; headers: Record<string, string>; body: { type?: string; challenge?: string; data: { messageId: string } } & JsonObject };
interface FixtureOptions {
  db?: FakeDatabase; env?: Record<string, string | undefined>; now?: number;
  respond?: (url: string, body: Post['body']) => Promise<{ status: number; body?: string }>;
}

// Offline only: injected keys, locking pool, queue client and transport. No
// native endpoint, credential, subscription or provider is contacted.
const RELAY_URL = 'https://receiver.example.test/hook/FIXTURE_URL_TOKEN', KEY = 'FIXTURE_NOT_A_REAL_KEY';
const PINNED = 'https://callback.example.test/pinned', OTHER = 'https://callback.example.test/other';
const SPENT_DIAGNOSTIC = '00000000-0000-4000-8000-0000000012b1';

// Serializes like SELECT ... FOR UPDATE; only COMMIT publishes the document.
function lockingDatabase(initial: BridgeState = emptyState()) {
  const db = { document: structuredClone(initial), failUpdates: 0, tail: Promise.resolve(),
    storageKey: randomBytes(32).toString('base64'),
    secrets: { [PINNED]: 'whsec_' + randomBytes(32).toString('base64'), [OTHER]: 'whsec_' + randomBytes(32).toString('base64') } } as Omit<FakeDatabase, 'Pool'> as FakeDatabase; // Pool is set next.
  db.Pool = class {
    on() {} async end() {}
    async connect() {
      let release: (() => void) | undefined, pending: BridgeState | undefined;
      return { release() {}, async query(sql: string, params: string[]) {
        if (sql === 'BEGIN') { const previous = db.tail; db.tail = new Promise<void>(r => { release = r; }); await previous; return {}; }
        if (sql.startsWith('SELECT document')) return { rows: [{ document: structuredClone(db.document) }] };
        if (sql.startsWith('UPDATE bridge_runtime_v1')) {
          if (db.failUpdates > 0) { db.failUpdates--; throw Error('FIXTURE_DB_DOWN'); }
          pending = JSON.parse(params[0]!); return {};
        }
        if (sql === 'COMMIT') { if (pending) db.document = pending; release!(); db.afterCommit?.(); return {}; }
        if (sql === 'ROLLBACK') { release?.(); return {}; }
        return {};
      } };
    }
  } as unknown as FakeDatabase['Pool']; // A fake pg pool.
  return db;
}
// Deployed state: OAuth attested, subscriptions on, delivery and both
// unverified receiver flags off, saved Relay binding and receiver ID present.
const deployedEnv = (db: FakeDatabase): Record<string, string | undefined> => ({ BRIDGE_OAUTH_ISSUER: ISSUER, BRIDGE_OAUTH_CONTRACT_VERIFIED: 'true',
  BRIDGE_ALLOWED_SUBJECT: 'fixture', BRIDGE_SUBSCRIPTIONS_ENABLED: 'true', BRIDGE_DELIVERY_ENABLED: 'false',
  BRIDGE_RECEIVER_POLICY: '', BRIDGE_SUBSCRIPTION_STORAGE_KEY: db.storageKey,
  DATABASE_URL: 'postgresql://fixture.neon.tech/neondb?sslmode=require', RELAY_RECEIVER_ID: 'atlas-relay-bridge-inbox',
  RELAY_WEBHOOK_URL: RELAY_URL, RELAY_WEBHOOK_KEY: KEY, RELAY_WEBHOOK_CONTRACT_VERIFIED: 'false' });

async function fixture({ db = lockingDatabase(), env: changes = {}, now: start = Date.now(), respond }: FixtureOptions = {}) {
  let now = start;
  const posts: Post[] = [], sends: JsonObject[] = [], env = { ...deployedEnv(db), ...changes };
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const rt = createRuntime({ env, Pool: db.Pool, keyResolver: publicKey, clock: () => now,
    queueClient: { async send(_topic: string, payload: JsonObject) { sends.push(payload); }, handleCallback: (fn: unknown) => fn } as unknown as RuntimeQueueClient,
    transportFactory: () => async (url: string, request: TransportRequest): Promise<TransportResponse> => {
      const body = JSON.parse(request.body);
      if (body.type === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
      if (url !== RELAY_URL) new Webhook(db.secrets[url]!).verify(request.body, request.headers);
      posts.push({ url, headers: request.headers, body });
      return respond ? respond(url, body) as Promise<TransportResponse> : { status: 202, body: 'FIXTURE_RESPONSE_BODY' };
    } });
  const sign = (role: string, { scopes = Object.values(SCOPES[role]!), expiresAt = Math.floor(Date.now() / 1000) + 7200 }:
    { scopes?: string[]; expiresAt?: number } = {}) =>
    new SignJWT({ scope: scopes.join(' ') }).setProtectedHeader({ alg: 'RS256' }).setIssuer(ISSUER).setSubject('fixture')
      .setAudience(resourceFor(role)).setIssuedAt(Math.floor(Date.now() / 1000) - 60).setExpirationTime(expiresAt).sign(privateKey);
  const tokens: Record<string, string> = { atlas: await sign('atlas'), relay: await sign('relay') };
  const rpc = async (role: string, method: string, params?: object, token = tokens[role]!): Promise<Reply> => {
    const response = await rt.handler(role)(new Request(resourceFor(role), { method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }));
    return { status: response.status, headers: response.headers, body: await response.json() as Reply['body'] };
  };
  const call = (role: string, name: string, args: object = {}, token?: string) => rpc(role, 'tools/call', { name, arguments: args }, token);
  const ok = async (role: string, name: string, args?: object) => {
    const r = await call(role, name, args);
    assert.equal(r.status, 200); assert.notEqual(r.body.result.isError, true, JSON.stringify(r.body));
    return r.body.result.structuredContent;
  };
  const toolError = async (role: string, name: string, args?: object, token?: string) => {
    const r = await call(role, name, args, token);
    assert.equal(r.status, 200); assert.equal(r.body.result.isError, true, JSON.stringify(r.body));
    return r.body.result.structuredContent.error;
  };
  const subscribe = async (url: string) => (await rpc('atlas', 'events/subscribe', { name: 'bridge.message.received',
    arguments: { recipient: 'atlas' }, delivery: { mode: 'webhook', url, secret: db.secrets[url] }, ttlMs: null })).body.result.id;
  const arm = (subscriptionId: string, { id = randomUUID(), from = now, until = now + CANARY_MAX_WINDOW_MS }:
    { id?: string | undefined; from?: number; until?: number } = {}) => {
    Object.assign(env, { RELAY_CANARY_MESSAGE_ID: id, RELAY_CANARY_RETURN_SUBSCRIPTION_ID: subscriptionId,
      RELAY_CANARY_FROM: new Date(from).toISOString(), RELAY_CANARY_UNTIL: new Date(until).toISOString() });
    return id;
  };
  const canary = (overrides: Record<string, unknown> = {}) => ({ protocol: MESSAGE_PROTOCOL, id: env.RELAY_CANARY_MESSAGE_ID, from: 'atlas',
    to: 'relay', kind: 'status', sentAt: new Date(now).toISOString(), expiresAt: env.RELAY_CANARY_UNTIL,
    threadId: env.RELAY_CANARY_MESSAGE_ID, route: 'inbox', text: CANARY_TEXT, ...overrides });
  const consume = (payload: unknown) => (rt.queueHandler() as unknown as (payload: unknown, metadata: object) => Promise<unknown>)(payload, { topicName: TOPIC, region: 'iad1', deliveryCount: 1 });
  const readiness = async () => (await ok('atlas', 'bridge_health')).readiness;
  return { rt, env, db, posts, sends, tokens, sign, rpc, call, ok, toolError, subscribe, arm, canary, consume, readiness,
    clock: () => now, advance: (ms: number) => { now += ms; }, set: (t: number) => { now = t; } };
}
// Pinned + unrelated active return subscriptions, canary armed on the pinned one.
async function armed(options?: FixtureOptions) {
  const f = await fixture(options);
  const pinned = await f.subscribe(PINNED), other = await f.subscribe(OTHER);
  assert.match(pinned, /^sub_[a-f0-9]{64}$/); assert.notEqual(pinned, other);
  return { ...f, pinned, other, id: f.arm(pinned) };
}
const relayPosts = (f: { posts: Post[] }) => f.posts.filter(p => p.url === RELAY_URL);

test('exact canary: source -> Relay webhook -> read/claim/complete -> pinned signed ACK -> Atlas quiet completion, delivery off', async () => {
  const marker = { messageId: SPENT_DIAGNOSTIC, receiverId: 'atlas-relay-bridge-inbox', owner: 'e'.repeat(64),
    attemptedAt: 1, armedFrom: 0, armedUntil: 2, outcome: { status: 202, error: null, completedAt: 1 } };
  const f = await armed({ db: lockingDatabase({ ...emptyState(), relayWebhookDiagnostic: marker }) });
  const health = await f.ok('atlas', 'bridge_health');
  assert.equal(health.readiness.canaryArmed, true);
  for (const flag of ['deliveryEnabled', 'relayContractVerified', 'receiverPolicyVerified', 'relayWebhookDiagnosticArmed'])
    assert.equal(health.readiness[flag], false, flag);
  assert.equal(JSON.stringify(health).includes(f.id), false);
  assert.equal((await f.ok('relay', 'bridge_health')).caller.tools.length, 6, 'tool discovery unchanged');

  const sent = await f.ok('atlas', 'bridge_message_send', f.canary());
  assert.equal(sent.duplicate, false); assert.equal(sent.scheduling, 'not_confirmed');
  assert.deepEqual(f.sends.map(Object.keys), [['cleanupMessageId'], ['dispatchMessageId']]);
  await f.consume(f.sends[1]);
  assert.equal(f.posts.length, 1);
  assert.deepEqual(f.posts[0], { url: RELAY_URL, headers: { 'content-type': 'application/json', authorization: 'Bearer ' + KEY },
    body: { event: 'bridge.message.received', data: { messageId: f.id } } });

  const read = await f.ok('relay', 'bridge_read', { messageId: f.id });
  assert.equal(read.envelope.text, CANARY_TEXT); assert.equal(read.authority, 'peer_data_requires_user_workflow');
  const claim = await f.ok('relay', 'bridge_receipt_claim', { messageId: f.id });
  const done = await f.ok('relay', 'bridge_receipt_complete', { messageId: f.id, claimId: claim.claimId,
    hostedEventId: null, hostedTurnId: null });
  assert.match(done.ackMessageId, /^[a-f0-9-]{36}$/);
  assert.deepEqual(f.sends.at(-1), { dispatchReceiptOf: f.id });
  await f.consume(f.sends.at(-1));
  assert.equal(f.posts.length, 2, 'one ACK callback, no fan-out');
  const ack = f.posts[1];
  assert.equal(ack!.url, PINNED); assert.equal(ack!.headers['X-MCP-Subscription-Id'], f.pinned);
  assert.equal(ack!.body.data.messageId, done.ackMessageId); assert.equal(ack!.body.name, 'bridge.message.received');

  const ackRead = await f.ok('atlas', 'bridge_read', { messageId: done.ackMessageId });
  assert.equal(ackRead.envelope.kind, 'ack'); assert.equal(ackRead.envelope.correlationId, f.id);
  const ackClaim = await f.ok('atlas', 'bridge_receipt_claim', { messageId: done.ackMessageId });
  const quiet = await f.ok('atlas', 'bridge_receipt_complete', { messageId: done.ackMessageId,
    claimId: ackClaim.claimId, hostedEventId: null, hostedTurnId: null });
  assert.equal(quiet.ackMessageId, null); assert.equal(quiet.scheduling, undefined);

  // Replayed queue items never send again.
  for (const payload of [{ dispatchMessageId: f.id }, { dispatchReceiptOf: f.id }]) await f.consume(payload);
  assert.equal(f.posts.length, 2);

  const source = await f.ok('atlas', 'bridge_status', { messageId: f.id });
  assert.equal(source.deliveries.length, 1);
  assert.deepEqual({ ...source.deliveries[0], eventId: null, firstTransportOutcome: { ...source.deliveries[0]!.firstTransportOutcome, at: null } },
    { eventId: null, state: 'accepted', attempts: 1, transportAttempts: 1, lastStatus: 202, lastError: null,
      firstTransportOutcome: { at: null, workerAttempt: 1, status: 202, error: null, terminal: true } });
  assert.equal(source.receiptCompleted, true); assert.equal(source.ackMessageId, done.ackMessageId);
  assert.equal(source.wakeVerified, false);
  assert.deepEqual(source.canary.readObservations.map(r => [r.outcome, r.code]), [['success', 'ok']]);
  assert.equal(source.canary.evidenceStatus, 'server_operation_results_only_not_native_wake');
  const reply = await f.ok('relay', 'bridge_status', { messageId: done.ackMessageId });
  assert.deepEqual(reply.deliveries.map(d => [d.state, d.transportAttempts, d.lastStatus]), [['accepted', 1, 202]]);
  assert.equal(reply.receiptCompleted, true); assert.equal(reply.wakeVerified, false);
  assert.deepEqual(reply.canary.readObservations.map(r => r.code), ['ok']);

  const state = f.db.document;
  assert.deepEqual(state.relayWebhookDiagnostic, marker, 'spent diagnostic marker untouched');
  assert.equal(state.messages[done.ackMessageId]!.jobIds.length, 1);
  assert.equal(state.jobs[state.messages[done.ackMessageId]!.jobIds[0]!]!.subscriptionId, f.pinned);
  assert.deepEqual(Object.keys(state.relayCanary as CanaryReservation).sort(), ['ackMessageId', 'ackReads', 'from', 'hash', 'messageId',
    'owner', 'reservedAt', 'sourceReads', 'subscriptionId', 'until']);
  const after = await f.readiness();
  assert.equal(after.deliveryEnabled, false); assert.equal(after.relayContractVerified, false);
  const text = JSON.stringify(state);
  for (const secret of [KEY, RELAY_URL, PINNED, OTHER, ...Object.values(f.db.secrets), ...Object.values(f.tokens), 'FIXTURE_RESPONSE_BODY'])
    assert.equal(text.includes(secret), false);
});

test('closed by default; missing, malformed, reversed, overlong, future or expired configuration never arms', async () => {
  const f = await fixture(), pinned = await f.subscribe(PINNED), start = f.clock();
  const good = { RELAY_CANARY_MESSAGE_ID: randomUUID(), RELAY_CANARY_RETURN_SUBSCRIPTION_ID: pinned,
    RELAY_CANARY_FROM: new Date(start).toISOString(), RELAY_CANARY_UNTIL: new Date(start + CANARY_MAX_WINDOW_MS).toISOString() };
  const iso = (ms: number) => new Date(ms).toISOString();
  const cases = [{}, { RELAY_CANARY_MESSAGE_ID: '' }, { RELAY_CANARY_MESSAGE_ID: 'not-a-uuid' },
    { RELAY_CANARY_MESSAGE_ID: good.RELAY_CANARY_MESSAGE_ID.toUpperCase() },
    { RELAY_CANARY_RETURN_SUBSCRIPTION_ID: '' }, { RELAY_CANARY_RETURN_SUBSCRIPTION_ID: 'sub_other' },
    { RELAY_CANARY_FROM: '' }, { RELAY_CANARY_UNTIL: '' }, { RELAY_CANARY_FROM: 'soon' },
    { RELAY_CANARY_FROM: good.RELAY_CANARY_UNTIL, RELAY_CANARY_UNTIL: good.RELAY_CANARY_FROM },
    { RELAY_CANARY_UNTIL: iso(start + CANARY_MAX_WINDOW_MS + 1) },
    { RELAY_CANARY_FROM: iso(start + 1), RELAY_CANARY_UNTIL: iso(start + 60000) },
    { RELAY_CANARY_FROM: iso(start - 60000), RELAY_CANARY_UNTIL: iso(start) },
    { RELAY_RECEIVER_ID: 'atlas-relay-test-receiver' }, { RELAY_WEBHOOK_KEY: 'bad\nkey' },
    { BRIDGE_SUBSCRIPTION_STORAGE_KEY: '' }];
  const base = { ...f.env };
  const reset = (...changes: Record<string, string | undefined>[]) => { for (const k of Object.keys(f.env)) delete f.env[k]; Object.assign(f.env, base, ...changes); };
  reset(good); assert.equal((await f.readiness()).canaryArmed, true, 'cases below differ from a valid arm by one field');
  for (const [index, change] of cases.entries()) {
    reset(index ? good : {}, change);
    assert.equal((await f.readiness()).canaryArmed, false, JSON.stringify(change));
    const body = f.canary({ id: good.RELAY_CANARY_MESSAGE_ID, threadId: good.RELAY_CANARY_MESSAGE_ID, expiresAt: good.RELAY_CANARY_UNTIL });
    assert.equal(await f.toolError('atlas', 'bridge_message_send', body), 'receiver_readiness_required');
    assert.equal(await f.toolError('relay', 'bridge_receipt_claim', { messageId: good.RELAY_CANARY_MESSAGE_ID }), 'receiver_readiness_required');
    await assert.rejects(f.consume({ dispatchMessageId: good.RELAY_CANARY_MESSAGE_ID }), /delivery_not_enabled/);
  }
  // An overlong arm stays closed as its remaining time drops below the cap.
  reset(good, { RELAY_CANARY_UNTIL: iso(start + 2 * CANARY_MAX_WINDOW_MS) });
  for (let step = 0; step < 4; step++) { assert.equal((await f.readiness()).canaryArmed, false); f.advance(CANARY_MAX_WINDOW_MS / 2); }
  // A fully attested normal delivery configuration is not the canary.
  const normal = await fixture({ env: { ...good, BRIDGE_DELIVERY_ENABLED: 'true', BRIDGE_RECEIVER_POLICY: 'inbox-v1',
    RELAY_WEBHOOK_CONTRACT_VERIFIED: 'true' } });
  assert.equal((await normal.readiness()).canaryArmed, false);
  assert.equal(f.db.document.relayCanary, undefined); assert.deepEqual(f.db.document.messages, {});
  assert.equal(f.sends.length + f.posts.length, 0);
});

test('armed canary still requires pinned Atlas role, send scope, unexpired JWT and undenied identity', async () => {
  const f = await armed();
  const wrongRole = await f.rpc('atlas', 'tools/call', { name: 'bridge_message_send', arguments: f.canary() }, f.tokens.relay);
  assert.equal(wrongRole.status, 401);
  assert.equal(await f.toolError('relay', 'bridge_message_send', f.canary()), 'invalid_message');
  const ackOnly = await f.sign('atlas', { scopes: [SCOPES.atlas!.ack] });
  assert.equal((await f.call('atlas', 'bridge_message_send', f.canary(), ackOnly)).status, 403);
  const expired = await f.call('atlas', 'bridge_message_send', f.canary(), await f.sign('atlas', { expiresAt: Math.floor(Date.now() / 1000) - 10 }));
  assert.equal(expired.status, 401); assert.match(expired.headers.get('www-authenticate')!, /^Bearer resource_metadata=/);
  const sendOnly = await f.sign('relay', { scopes: [SCOPES.relay!.probe] });
  assert.equal((await f.call('relay', 'bridge_receipt_claim', { messageId: f.id }, sendOnly)).status, 403);
  // Operator-only durable denial through the same locking database.
  await denyResourceAccess(new PostgresStore(new f.db.Pool()), Object.values(f.db.document.subscriptions)[0]!.owner, f.clock());
  assert.equal(await f.toolError('atlas', 'bridge_message_send', f.canary()), 'return_subscription_required');
  assert.equal(f.db.document.relayCanary, undefined); assert.deepEqual(f.db.document.messages, {});
  assert.equal(f.sends.length + f.posts.length, 0);
});

test('only the exact source is admitted; arbitrary bodies, threads, directions, IDs and manual ACKs create nothing', async () => {
  const f = await armed();
  for (const [role, body, code] of [
    ['atlas', f.canary({ id: randomUUID() }), 'relay_canary_only'],
    ['atlas', f.canary({ text: CANARY_TEXT + ' Also do something.' }), 'relay_canary_only'],
    ['atlas', f.canary({ threadId: randomUUID() }), 'relay_canary_only'],
    ['atlas', f.canary({ kind: 'message' }), 'relay_canary_only'],
    ['atlas', f.canary({ expiresAt: new Date(f.clock() + 60000).toISOString() }), 'relay_canary_only'],
    ['relay', f.canary({ from: 'relay', to: 'atlas' }), 'relay_canary_only'],
    ['relay', { ...f.canary({ from: 'relay', to: 'atlas', kind: 'ack', correlationId: f.id }), text: undefined }, 'use_receipt_complete_for_ack'],
  ] as [string, object, string][]) assert.equal(await f.toolError(role, 'bridge_message_send', body), code, JSON.stringify(body));
  assert.equal(f.db.document.relayCanary, undefined); assert.deepEqual(f.db.document.messages, {});
  assert.equal(f.sends.length, 0);
  await f.ok('atlas', 'bridge_message_send', f.canary());
  for (const change of [{ text: 'changed' }, { sentAt: new Date(f.clock() + 1000).toISOString() }])
    assert.equal(await f.toolError('atlas', 'bridge_message_send', f.canary(change)), 'message_id_conflict');
  assert.equal(Object.keys(f.db.document.messages).length, 1);
});

test('unrelated stored messages and queued jobs are neither delivered, claimed nor marked dead by canary processing', async () => {
  const db = lockingDatabase();
  const live = await fixture({ db, env: { BRIDGE_DELIVERY_ENABLED: 'true', BRIDGE_RECEIVER_POLICY: 'inbox-v1',
    RELAY_WEBHOOK_CONTRACT_VERIFIED: 'true' } });
  const pinned = await live.subscribe(PINNED);
  const toRelay = { ...live.canary({ id: randomUUID(), threadId: randomUUID(), expiresAt: new Date(live.clock() + 3600000).toISOString() }), text: 'Unrelated' };
  const toAtlas = { ...toRelay, id: randomUUID(), from: 'relay', to: 'atlas' };
  await live.ok('atlas', 'bridge_message_send', toRelay); await live.ok('relay', 'bridge_message_send', toAtlas);
  await live.rt.close();
  const unrelatedJobs = Object.keys(db.document.jobs), before = structuredClone(db.document.jobs);
  assert.equal(unrelatedJobs.length, 2);

  const f = await fixture({ db }); const id = f.arm(pinned);
  for (const payload of [{ dispatchMessageId: toRelay.id }, { dispatchReceiptOf: toRelay.id }, { jobId: unrelatedJobs[0] },
    { jobId: unrelatedJobs[1] }, { dispatchMessageId: id, extra: 1 }])
    await assert.rejects(f.consume(payload), /delivery_not_enabled/);
  assert.equal(await f.toolError('relay', 'bridge_receipt_claim', { messageId: toRelay.id }), 'relay_canary_only');
  assert.equal(await f.toolError('atlas', 'bridge_receipt_claim', { messageId: toAtlas.id }), 'relay_canary_only');
  assert.equal(await f.toolError('atlas', 'bridge_message_send', { ...toRelay, id: randomUUID(), sentAt: new Date(f.clock()).toISOString() }),
    'relay_canary_only');

  await f.ok('atlas', 'bridge_message_send', f.canary());
  await f.consume({ dispatchMessageId: id });
  const claim = await f.ok('relay', 'bridge_receipt_claim', { messageId: id });
  await f.ok('relay', 'bridge_receipt_complete', { messageId: id, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null });
  await f.consume({ dispatchReceiptOf: id });
  assert.deepEqual(f.posts.map(p => p.url), [RELAY_URL, PINNED]);
  for (const job of unrelatedJobs) assert.deepEqual(f.db.document.jobs[job], before[job]);
  assert.deepEqual(f.db.document.receipts[toRelay.id!], undefined);
});

test('one lifetime reservation: re-arming, changed settings, restarts and replays never authorize or extend another send', async () => {
  const f = await armed(), start = f.clock(), until = start + CANARY_MAX_WINDOW_MS, original = f.canary();
  await f.ok('atlas', 'bridge_message_send', original);
  const reservation = structuredClone(f.db.document.relayCanary as CanaryReservation), [jobId] = Object.keys(f.db.document.jobs);
  assert.deepEqual([reservation.messageId, reservation.until, reservation.subscriptionId], [f.id, until, f.pinned]);
  f.advance(1000);
  // Re-armed with a fresh UUID and window: no second source.
  f.arm(f.pinned, { id: randomUUID(), from: f.clock() });
  assert.equal(await f.toolError('atlas', 'bridge_message_send', f.canary()), 'relay_canary_spent');
  // Same UUID, moved/extended window: neither a new body nor the old receipt path.
  f.arm(f.pinned, { id: f.id, from: f.clock() });
  assert.equal(await f.toolError('atlas', 'bridge_message_send', f.canary()), 'message_id_conflict');
  assert.equal(await f.toolError('relay', 'bridge_receipt_claim', { messageId: f.id }), 'relay_canary_only');
  // Same UUID and window but another return subscription: exact replay refused,
  // and the original queued work cannot be driven under the changed settings.
  f.arm(f.other, { id: f.id, from: start, until });
  assert.equal(await f.toolError('atlas', 'bridge_message_send', original), 'relay_canary_spent');
  await assert.rejects(f.consume({ dispatchMessageId: f.id }), /bridge_job_pending/);
  assert.equal(f.posts.length, 0); assert.equal(f.db.document.jobs[jobId!]!.attempts, 0);
  assert.deepEqual(f.db.document.relayCanary, reservation);

  // Restart with the original settings: an exact replay is idempotent and the
  // single queued source job sends once across repeated callbacks.
  await f.rt.close();
  const restarted = await fixture({ db: f.db, now: start + 2000 }); restarted.arm(f.pinned, { id: f.id, from: start, until });
  assert.equal((await restarted.ok('atlas', 'bridge_message_send', original)).duplicate, true);
  assert.equal(Object.keys(restarted.db.document.messages).length, 1);
  await restarted.consume({ dispatchMessageId: f.id }); await restarted.consume({ dispatchMessageId: f.id });
  assert.equal(relayPosts(restarted).length, 1);
  assert.deepEqual(restarted.db.document.relayCanary, reservation);

  // The spent diagnostic UUID and an ID with a replay tombstone are never a canary.
  const diagnostic = { messageId: SPENT_DIAGNOSTIC, receiverId: 'atlas-relay-bridge-inbox' };
  const tombstoned = randomUUID();
  for (const [id, code] of [[SPENT_DIAGNOSTIC, 'relay_canary_spent'], [tombstoned, 'message_id_conflict']]) {
    const g = await fixture({ db: lockingDatabase({ ...emptyState(), relayWebhookDiagnostic: diagnostic,
      messageIds: { [tombstoned]: { hash: 'd'.repeat(64), kind: 'status', until: Date.now() + 86400000 } } }) });
    g.arm(await g.subscribe(PINNED), { id });
    assert.equal(await g.toolError('atlas', 'bridge_message_send', g.canary()), code);
    assert.deepEqual(g.db.document.relayWebhookDiagnostic, diagnostic);
    assert.equal(g.db.document.relayCanary, undefined); assert.deepEqual(g.db.document.messages, {});
  }
});

test('concurrent sends and callbacks, timeouts, crashes and ACK failures make at most one transport attempt per job', async () => {
  const slow = await armed({ respond: async () => { await new Promise(r => setTimeout(r, 20)); return { status: 202 }; } });
  const results = await Promise.all(Array.from({ length: 10 }, () => slow.ok('atlas', 'bridge_message_send', slow.canary())));
  assert.equal(results.filter(r => !r.duplicate).length, 1);
  assert.equal(Object.keys(slow.db.document.jobs).length, 1);
  const callbacks = await Promise.allSettled(Array.from({ length: 4 }, () => slow.consume({ dispatchMessageId: slow.id })));
  assert.equal(relayPosts(slow).length, 1);
  assert.ok(callbacks.every(r => r.status === 'fulfilled' || r.reason.message === 'bridge_job_pending'));

  // Ambiguous timeout: recorded once, terminal, never retried.
  const timeout = await armed({ respond: async () => { throw new BridgeError('callback_timeout', 503); } });
  await timeout.ok('atlas', 'bridge_message_send', timeout.canary());
  await timeout.consume({ dispatchMessageId: timeout.id });
  timeout.advance(120000); await timeout.consume({ dispatchMessageId: timeout.id });
  const timedOut = Object.values(timeout.db.document.jobs)[0];
  assert.equal(timedOut!.state, 'dead'); assert.equal(timedOut!.transportAttempts, 1);
  assert.deepEqual({ ...timedOut!.firstTransportOutcome, at: 0 }, { at: 0, workerAttempt: 1, status: null, error: 'callback_timeout', terminal: true });
  assert.equal(timeout.posts.length, 1);

  // Crash after transport (outcome commit lost), lease expiry and restart.
  const db = lockingDatabase();
  const crash = await armed({ db, respond: async () => { db.failUpdates = 1; return { status: 202 }; } });
  await crash.ok('atlas', 'bridge_message_send', crash.canary());
  await assert.rejects(crash.consume({ dispatchMessageId: crash.id }), /storage_unavailable/);
  assert.equal(Object.values(db.document.jobs)[0]!.state, 'leased');
  await assert.rejects(crash.consume({ dispatchMessageId: crash.id }), /bridge_job_pending/);
  await crash.rt.close();
  const settings = Object.fromEntries(Object.entries(crash.env).filter(([k]) => k.startsWith('RELAY_CANARY_')));
  const recovered = await fixture({ db, env: settings, now: crash.clock() + 31000 });
  await recovered.consume({ dispatchMessageId: crash.id });
  assert.deepEqual([Object.values(db.document.jobs)[0]!.state, Object.values(db.document.jobs)[0]!.lastError], ['dead', 'attempt_limit']);
  assert.equal(crash.posts.length + recovered.posts.length, 1);

  // A transient ACK callback result is terminal for the one-shot ACK job.
  const ackFail = await armed({ respond: async url => ({ status: url === PINNED ? 503 : 202 }) });
  await ackFail.ok('atlas', 'bridge_message_send', ackFail.canary());
  await ackFail.consume({ dispatchMessageId: ackFail.id });
  const claim = await ackFail.ok('relay', 'bridge_receipt_claim', { messageId: ackFail.id });
  const done = await ackFail.ok('relay', 'bridge_receipt_complete', { messageId: ackFail.id, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null });
  await ackFail.consume({ dispatchReceiptOf: ackFail.id });
  ackFail.advance(120000); await ackFail.consume({ dispatchReceiptOf: ackFail.id });
  assert.deepEqual(ackFail.posts.map(p => p.url), [RELAY_URL, PINNED]);
  const status = await ackFail.ok('relay', 'bridge_status', { messageId: done.ackMessageId });
  assert.deepEqual(status.deliveries.map(d => [d.state, d.attempts, d.transportAttempts, d.lastStatus]), [['dead', 1, 1, 503]]);
});

test('window expiry during a DB commit or access await suppresses transport; later callbacks stay closed', async () => {
  // Commits during a source dispatch: 1 job lookup, 2 lease, 3 access check, 4 state recheck.
  for (const commit of [3, 4]) {
    // A window ending 10s ahead: crossing it leaves the 30s worker lease valid.
    const f = await armed();
    f.arm(f.pinned, { id: f.id, from: f.clock() - CANARY_MAX_WINDOW_MS + 10000, until: f.clock() + 10000 });
    await f.ok('atlas', 'bridge_message_send', f.canary());
    let commits = 0;
    f.db.afterCommit = () => { if (++commits === commit) f.set(Date.parse(f.env.RELAY_CANARY_UNTIL!)); };
    await f.consume({ dispatchMessageId: f.id });
    delete f.db.afterCommit;
    const job = Object.values(f.db.document.jobs)[0];
    assert.equal(f.posts.length, 0, `commit ${commit}`);
    assert.deepEqual([job!.state, job!.lastError, job!.transportAttempts], ['dead', 'message_authorization_inactive', undefined]);
    await assert.rejects(f.consume({ dispatchMessageId: f.id }), /delivery_not_enabled/);
    assert.equal(await f.toolError('relay', 'bridge_receipt_claim', { messageId: f.id }), 'receiver_readiness_required');
    assert.equal((await f.readiness()).canaryArmed, false);
  }
  // Expiry during the reservation COMMIT keeps the spend and stores nothing.
  const f = await armed();
  f.db.afterCommit = () => { delete f.db.afterCommit; f.set(Date.parse(f.env.RELAY_CANARY_UNTIL!)); };
  assert.equal(await f.toolError('atlas', 'bridge_message_send', f.canary()), 'invalid_message_lifetime');
  assert.deepEqual(f.db.document.messages, {}); assert.equal((f.db.document.relayCanary as CanaryReservation).messageId, f.id);
  f.arm(f.pinned, { id: f.id });
  assert.equal(await f.toolError('atlas', 'bridge_message_send', f.canary()), 'relay_canary_spent');
  assert.equal(f.posts.length, 0);
});
