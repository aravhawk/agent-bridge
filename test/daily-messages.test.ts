import { slotSnapshot } from '../cloudflare/slots.ts';
import test from 'node:test';
import { packageClient } from './fixtures/package-client.ts';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { generateKeyPair, SignJWT } from 'jose';
import { Bridge } from '../src/bridge.ts';
import { MemoryStore, emptyState } from '../src/store.ts';
import { VERIFIED_AUTHORIZATION, SCOPES } from '../src/policy.ts';
import { validateMessage, MESSAGE_PROTOCOL, retainMessages, CONTENT_RETENTION_MS, IDEMPOTENCY_RETENTION_MS } from '../src/messages.ts';
import { createProtector } from '../src/webhook.ts';
import { appendDeliveryJobs, NativeEvents } from '../src/events.ts';
import { DeliveryWorker, reofferOverdueJobs } from '../src/worker.ts';
import { createWebhookSender } from '../src/webhook-sender.ts';
import { createRuntime } from '../src/runtime.ts';
import { resourceFor } from '../src/resource.ts';
import { ISSUER } from './fixtures/provider.ts';
import { TOPIC } from '../src/queue.ts';
import type { TransportRequest, TransportResponse } from '../src/webhook.ts';
import type { BridgeState, JsonObject, Principal, ResourceDenial, StoredMessage, Subscription, VerifiedPrincipal } from '../src/types.ts';
import type { RuntimePoolConstructor, RuntimeQueueClient } from '../src/runtime.ts';
import type { QueueAdapterOptions, QueueClient, QueuePayload } from '../src/queue.ts';
import type { ListedTool, RpcResponse, ToolCallResult } from './types.ts';

import { sqlite } from './fixtures/sqlite.ts';
import { MAX_STATE_BYTES, serialize, keyIdentity } from '../cloudflare/sqlite-store.ts';
import { completionReserve, expandOutbox } from '../src/completion-capacity.ts';
import { cutBatch, reconcileSync, nextFlushBoundary } from '../src/sync.ts';

type SendArgs = Parameters<QueueClient['send']>;
type Consumer = (payload: unknown, metadata: object) => Promise<unknown>;
/** Tool outputs as these runtime tests read them. */
type Output = { [field: string]: unknown; scheduling?: string; duplicate?: boolean; claimId?: string; ackMessageId?: string;
  envelope: { text?: string }; subscriptions: { active: boolean }[]; error?: string;
  deliveries: { transportAttempts: number | null; firstTransportOutcome: { status: number | null } | null }[] };
type Reply = { status: number; body: RpcResponse<ToolCallResult<Output> & { tools: ListedTool[]; id: string }> };

const start = Date.UTC(2026, 9, 19), policy = 'c'.repeat(64);
function who(role: string, until = start + 2 * 86400000) {
  return Object.defineProperty<Principal>({ role, scopes: Object.values(SCOPES[role]!), principalKey: (role === 'jarvis' ? 'a' : 'b').repeat(64) },
    VERIFIED_AUTHORIZATION, { value: { policyId: policy, expiresAt: until } }) as VerifiedPrincipal;
}
const jarvis = who('jarvis'), friday = who('friday');
function fixture(snapshot?: BridgeState) {
  let now = start;
  const store = new MemoryStore(snapshot), protector = createProtector(randomBytes(32));
  const clock = () => now, bridge = new Bridge({ store, clock, dailyEnabled: true,
    messagePolicyIds: { jarvis: policy, friday: policy } });
  const events = new NativeEvents({ store, protector, clock, policyId: policy, enabled: true,
    transport: async (_url: string, req: TransportRequest): Promise<TransportResponse> => ({ status: 200, body: JSON.stringify({ challenge: JSON.parse(req.body).challenge }) }) });
  const subscription = { name: 'bridge.message.received', arguments: { recipient: 'jarvis' }, ttlMs: null,
    delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret: 'whsec_' + randomBytes(32).toString('base64') } };
  const message = (from = 'jarvis', extra: Record<string, unknown> = {}) => ({ protocol: MESSAGE_PROTOCOL, id: randomUUID(), from,
    to: from === 'jarvis' ? 'friday' : 'jarvis', kind: 'message', sentAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 3600000).toISOString(), threadId: randomUUID(), route: 'inbox', text: 'Please review this request under the owner’s existing workflow.', ...extra });
  return { store, bridge, events, protector, clock, subscription, message, advance: (n: number) => { now += n; } };
}
const complete = (bridge: Bridge, recipient: Principal, messageId: string, claimId: string | undefined) => bridge.complete(recipient,
  { messageId, claimId, hostedEventId: null, hostedTurnId: null });
async function readyFixture() {
  const f = fixture(); await f.events.subscribe(jarvis, f.subscription); return f;
}

test('daily messages accept only a scoped opposite-role inbox with bounded text and lifetime', () => {
  const f = fixture(), good = f.message();
  for (const kind of ['message', 'status', 'handoff_request']) assert.equal(validateMessage({ ...good, kind }, jarvis, start).envelope.kind, kind);
  for (const bad of [{ ...good, from: 'friday' }, { ...good, to: 'jarvis' }, { ...good, route: 'task-123' },
    { ...good, taskId: 'arbitrary' }, { ...good, url: 'https://untrusted.test' }, { ...good, approval: true },
    { ...good, text: 'a'.repeat(4097) }, { ...good, text: '😀'.repeat(1025) }, { ...good, text: ' ' },
    { ...good, text: '\u0000'.repeat(4096) }, { ...good, expiresAt: new Date(start + 3600001).toISOString() },
    { ...good, sentAt: new Date(start - 300001).toISOString() }, { ...good, sentAt: good.sentAt.slice(0, -1) }, { ...good, kind: 'execute' },
    { ...good, correlationId: randomUUID() }]) assert.throws(() => validateMessage(bad, jarvis, start));
  assert.throws(() => validateMessage(good, { ...jarvis, scopes: ['bridge:ack:jarvis'] }, start), /insufficient_scope/);
});

test('daily sends reject text and subjects incompatible with jsonb before queue publication', async () => {
  const f = await readyFixture(), message = f.message();
  let published = 0;
  f.bridge.prepareMessage = async () => { published++; };
  for (const fields of [{ text: 'a\0b' }, { text: 'a\ud800b' }, { subject: 'a\udc00b' }]) {
    await assert.rejects(f.bridge.sendMessage(jarvis, { ...message, ...fields }), /invalid_message_content/);
  }
  assert.equal(published, 0);
  const text = '😀 literal \\u0000';
  await f.bridge.sendMessage(jarvis, { ...message, text, subject: '😀' });
  assert.equal(f.store.snapshot().messages[message.id]!.envelope.text, text);
});

test('package client recognizes the canonical ID of a committed mixed-case send', async () => {
  const f = await readyFixture(), call = packageClient(jarvis, f.bridge, f.events);
  const id = 'aBcDef01-2345-4678-9ABC-def012345678';
  const input = { ...f.message(), id, route: 'inbox', kind: 'message' } as const;
  const sent = await call('bridge_message_send', input);
  assert.equal(sent.messageId, id.toLowerCase());
  assert.equal(sent.duplicate, false);
  assert.equal((await call('bridge_message_send', { ...input, id: sent.messageId })).duplicate, true);
  assert.equal(Object.keys(f.store.snapshot().jobs).length, 1);
});

test('package client accepts the same offset timestamps as message admission', async () => {
  const f = await readyFixture(), call = packageClient(jarvis, f.bridge, f.events);
  const input = { ...f.message(), route: 'inbox', kind: 'message', sentAt: '2026-10-18T19:00:00-05:00',
    expiresAt: '2026-10-18T20:00:00-05:00', effectiveAt: '2026-10-19T02:00:00+02:00',
    dueAt: '2026-10-19T02:30:00.123+02:00' } as const;
  const expected = validateMessage(input, jarvis, f.clock()).envelope;
  await call('bridge_message_send', input);
  assert.deepEqual(f.store.snapshot().messages[input.id]!.envelope, expected);
});

test('package client reports an expired duplicate without scheduling a new delivery', async () => {
  const f = await readyFixture(), call = packageClient(jarvis, f.bridge, f.events);
  const input = { ...f.message(), route: 'inbox', kind: 'message' } as const;
  assert.equal((await call('bridge_message_send', input)).queued, true);
  f.advance(CONTENT_RETENTION_MS);
  assert.deepEqual(await call('bridge_message_send', input),
    { messageId: input.id, queued: false, duplicate: true, expired: true });
  assert.deepEqual(f.store.snapshot().jobs, {});
});

test('concurrent duplicate daily sends commit once and conflicting text never changes the saved body', async () => {
  const f = await readyFixture(), m = f.message(); m.from = 'jarvis'; m.to = 'friday';
  const results = await Promise.all(Array.from({ length: 20 }, () => f.bridge.sendMessage(jarvis, m)));
  assert.equal(results.filter(r => !r.duplicate).length, 1);
  assert.equal(Object.keys(f.store.snapshot().jobs).length, 1);
  f.advance(600000);
  assert.equal((await f.bridge.sendMessage(jarvis, m)).duplicate, true);
  await assert.rejects(f.bridge.sendMessage(jarvis, { ...m, text: 'changed' }), /message_id_conflict/);
  assert.equal(f.store.snapshot().messages[m.id]!.envelope.text, m.text);
});

test('recipient isolation, source expiry and durable denial apply to daily reads/receipts/jobs', async () => {
  const f = await readyFixture(), m = f.message();
  const sent = await f.bridge.sendMessage(who('jarvis', start + 1000), m);
  assert.equal(f.store.snapshot().messages[m.id]!.authorization.expiresAt, start + 1000);
  await assert.rejects(f.bridge.read(jarvis, { messageId: m.id }), /message_not_found/);
  const read = await f.bridge.read(friday, { messageId: m.id });
  assert.equal(read.authority, 'peer_data_requires_user_workflow');
  f.advance(1000);
  await assert.rejects(f.bridge.claim(friday, { messageId: m.id }), /message_authorization_inactive/);
  let posts = 0;
  const worker = new DeliveryWorker({ store: f.store, clock: f.clock, enabled: true,
    messagePolicyIds: { jarvis: policy, friday: policy }, accessAllowed: async () => true,
    webhookSender: async () => { posts++; return { status: 200 }; } });
  await worker.run(sent.jobIds[0]!); assert.equal(posts, 0);
  const next = f.message(); await f.bridge.sendMessage(jarvis, next);
  await f.store.transaction(s => { s.resourceDenials = { [jarvis.principalKey]: { status: 'denied' } as ResourceDenial }; });
  await assert.rejects(f.bridge.claim(friday, { messageId: next.id }), /message_authorization_inactive/);
});

test('daily receipt commits exactly one correlated ACK, and ACK completion is terminal', async () => {
  const f = fixture(); await f.events.subscribe(jarvis, f.subscription);
  const m = f.message('friday', { kind: 'handoff_request' });
  await f.bridge.sendMessage(friday, m);
  const claim = await f.bridge.claim(jarvis, { messageId: m.id });
  const first = await complete(f.bridge, jarvis, m.id, claim.claimId);
  assert.ok(first.ackMessageId);
  assert.equal((await complete(f.bridge, jarvis, m.id, claim.claimId)).ackMessageId, first.ackMessageId);
  const ack = (await f.bridge.read(friday, { messageId: first.ackMessageId })).envelope;
  assert.equal(ack.protocol, MESSAGE_PROTOCOL); assert.equal(ack.correlationId, m.id);
  assert.equal(ack.threadId, m.threadId); assert.equal(ack.text, undefined);
  assert.equal(ack.expiresAt, m.expiresAt);
  const ackClaim = await f.bridge.claim(friday, { messageId: ack.id });
  assert.equal((await complete(f.bridge, friday, ack.id, ackClaim.claimId)).ackMessageId, null);
  assert.equal(Object.keys(f.store.snapshot().messages).length, 2);
  await assert.rejects(f.bridge.sendMessage(friday, ack), /use_receipt_complete_for_ack/);
});

test('retention clears recipient access but preserves the unacknowledged sender copy across cleanup and restart', async () => {
  const f = await readyFixture(), m = f.message(); await f.bridge.sendMessage(jarvis, m);
  await f.store.transaction(s => { s.messages.legacy = { envelope: { kind: 'probe' } } as StoredMessage; s.subscriptions.keep = { sealed: 'ciphertext' } as Subscription; s.resourceDenials = { keep: { status: 'denied' } as ResourceDenial }; }); // Minimal unrelated records.
  f.advance(CONTENT_RETENTION_MS);
  assert.deepEqual(await f.bridge.sendMessage(jarvis, m), { messageId: m.id, queued: false, duplicate: true, expired: true, jobIds: [] });
  let s = f.store.snapshot(); assert.equal(s.messages[m.id], undefined); assert.equal(Object.keys(s.jobs).length, 0);
  assert.ok(s.messageIds![m.id]); assert.ok(s.messages.legacy); assert.equal(s.subscriptions.keep!.sealed, 'ciphertext'); assert.ok(s.resourceDenials!.keep);
  await assert.rejects(f.bridge.sendMessage(jarvis, { ...m, text: 'resurrect' }), /message_id_conflict/);
  f.advance(IDEMPOTENCY_RETENTION_MS);
  await f.store.transaction(s => retainMessages(s, f.clock()));
  assert.equal(f.store.snapshot().messageIds![m.id], undefined);
  assert.equal(f.store.snapshot().senderArchive![m.id]!.envelope.text, m.text);
  const restarted = new Bridge({ store: new MemoryStore(f.store.snapshot()), dailyEnabled: true, clock: f.clock });
  assert.equal((await restarted.status(jarvis, { messageId: m.id })).deliveryState, 'expired_unacknowledged');
  await assert.rejects(restarted.read(friday, { messageId: m.id }), /message_not_found/);
  assert.equal((await restarted.sendMessage(jarvis, m)).duplicate, true);
  await assert.rejects(restarted.sendMessage(jarvis, { ...m, text: 'changed' }), /message_id_conflict/);
});

for (const release of ['ACK', 'terminal failure']) test(release + ' frees a dispatch slot while retained, including after restart', async () => {
  const f = await readyFixture();
  const first = f.message();
  const original = await f.bridge.sendMessage(jarvis, first);
  for (let i = 1; i < 100; i++) {
    if (i % 10 === 0) f.advance(60000);
    await f.bridge.sendMessage(jarvis, f.message());
  }
  f.advance(60000);
  const overflow = f.message(), sent = await f.bridge.sendMessage(jarvis, overflow);
  assert.equal(sent.queued, true);
  const store = new MemoryStore(f.store.snapshot()), posts: string[] = [];
  const bridge = new Bridge({ store, dailyEnabled: true, clock: f.clock, messagePolicyIds: { jarvis: policy, friday: policy } });
  const worker = new DeliveryWorker({ store, clock: f.clock, enabled: true, accessAllowed: async () => true,
    messagePolicyIds: { jarvis: policy, friday: policy }, webhookSender: async job => {
      posts.push(job.messageId); return { status: job.messageId === first.id ? 400 : 200 };
    } });
  const id = sent.jobIds[0]!;
  const expiredLease = release === 'terminal failure';
  if (expiredLease) await store.transaction(state => {
    Object.assign(state.jobs[id]!, { state: 'leased', attempts: 1, beforeDispatch: true,
      leaseId: randomUUID(), leaseUntil: f.clock() - 1 });
  });
  assert.equal((await worker.run(id)).attempted, false);
  const deferred = store.snapshot().jobs[id]!;
  assert.deepEqual([deferred.state, deferred.attempts, deferred.leaseId, deferred.leaseUntil],
    ['pending', Number(expiredLease), null, null]);
  if (release === 'ACK') {
    const claim = await bridge.claim(friday, { messageId: first.id });
    assert.ok((await complete(bridge, friday, first.id, claim.claimId)).ackMessageId);
  } else {
    await worker.run(original.jobIds[0]!);
    assert.equal(store.snapshot().jobs[original.jobIds[0]!]!.state, 'dead');
  }
  assert.ok(store.snapshot().messages[first.id]);
  f.advance(60000);
  await Promise.all([worker.run(id), worker.run(id)]);
  assert.equal((await bridge.sendMessage(jarvis, overflow)).duplicate, true);
  f.advance(60000); await bridge.flushSync(); await worker.run(id);
  assert.equal(posts.filter(key => key === overflow.id).length, 1);
  assert.equal((await bridge.status(jarvis, { messageId: overflow.id })).deliveryState, 'uncertain');
});

test('a transient HTTP status cannot authorize repeating an urgent effect', async () => {
  const f = await readyFixture(), m = f.message(); const sent = await f.bridge.sendMessage(jarvis, m), bodies: string[] = [];
  const fridaySender = createWebhookSender({ enabled: true, contractVerified: true, endpoint: 'https://receiver.example.test/event',
    secret: 'FIXTURE_ONLY', transport: async (_url, req) => { bodies.push(req.body); return { status: 503 }; } });
  const worker = new DeliveryWorker({ store: f.store, clock: f.clock, enabled: true, webhookSender: fridaySender,
    messagePolicyIds: { jarvis: policy, friday: policy }, accessAllowed: async () => true });
  for (let i = 0; i < 8; i++) { await worker.run(sent.jobIds[0]!); f.advance(60000); }
  assert.equal(bodies.length, 1); assert.equal(new Set(bodies).size, 1);
  assert.deepEqual(JSON.parse(bodies[0]!), { event: 'bridge.message.received', data: { messageId: m.id } });
  assert.equal(f.store.snapshot().jobs[sent.jobIds[0]!]!.state, 'dead');
});

test('subscription renewal records safe lifecycle metadata; same-token renewal never extends lease and denied renewal stays closed', async () => {
  const f = fixture(), firstToken = who('jarvis', start + 3600000);
  const first = await f.events.subscribe(firstToken, f.subscription);
  f.advance(60000);
  const same = await f.events.subscribe(firstToken, f.subscription); assert.equal(same.refreshBefore, first.refreshBefore);
  const renewed = await f.events.subscribe(who('jarvis', start + 7200000), f.subscription);
  assert.equal(renewed.id, first.id); assert.equal(Date.parse(renewed.refreshBefore), start + 7200000);
  const restarted = fixture(f.store.snapshot());
  const safe = await restarted.events.status(jarvis, {});
  assert.equal(safe.subscriptions[0]!.renewalCount, 2); assert.equal(safe.subscriptions[0]!.active, true);
  for (const secret of [f.subscription.delivery.url, f.subscription.delivery.secret, jarvis.principalKey]) assert.equal(JSON.stringify(safe).includes(secret), false);
  await assert.rejects(f.events.status(friday, {}), /insufficient_scope/);
  await f.store.transaction(s => { s.resourceDenials = { [jarvis.principalKey]: { status: 'denied' } as ResourceDenial }; });
  await assert.rejects(f.events.subscribe(who('jarvis', start + 10800000), f.subscription), /access_revoked/);
});

async function runtimeFixture(changes: Record<string, string | undefined> = {}) {
  let document: BridgeState = emptyState(), sends: SendArgs[] = [], failQueue = false, now = Date.now(), consumer!: Consumer;
  const posts: { event?: string; name?: string; challenge?: string; data: { messageId: string } }[] = [];
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  class Pool { on() {} async connect() { return { release() {}, async query(sql: string, params: string[]) {
    if (sql.startsWith('SELECT document')) return { rows: [{ document: structuredClone(document) }] };
    if (sql.startsWith('UPDATE bridge_runtime_v1')) document = JSON.parse(params[0]!);
    return { rows: [] };
  } }; } }
  const env = { BRIDGE_OAUTH_ISSUER: ISSUER, BRIDGE_OAUTH_CONTRACT_VERIFIED: 'true', BRIDGE_ALLOWED_SUBJECT: 'fixture', BRIDGE_DELIVERY_ENABLED: 'true',
    BRIDGE_SUBSCRIPTIONS_ENABLED: 'true', BRIDGE_SUBSCRIPTION_STORAGE_KEY: randomBytes(32).toString('base64'),
    DATABASE_URL: 'postgresql://fixture.neon.tech/neondb?sslmode=require',
    BRIDGE_RECEIVER_POLICY: 'inbox-v1', FRIDAY_WEBHOOK_CONTRACT_VERIFIED: 'true',
    FRIDAY_RECEIVER_ID: 'jarvis-friday-bridge-inbox', FRIDAY_WEBHOOK_URL: 'https://receiver.example.test/event', FRIDAY_WEBHOOK_KEY: 'FIXTURE_ONLY', ...changes };
  const rt = createRuntime({ env, Pool: Pool as unknown as RuntimePoolConstructor, keyResolver: publicKey, clock: () => now,
    queueClient: { async send(...args: SendArgs) { if (failQueue) throw Error('FIXTURE_PRIVATE'); sends.push(args); },
      handleCallback(fn: Consumer) { consumer = fn; return fn; } } as unknown as RuntimeQueueClient, // Captures the consumer.
    transportFactory: () => async (_url: string, req: TransportRequest): Promise<TransportResponse> => { const body = JSON.parse(req.body); posts.push(body);
      return { status: 200, body: JSON.stringify({ challenge: body.challenge }) }; } });
  const tokens: Record<string, string> = {};
  for (const role of ['jarvis', 'friday']) tokens[role] = await new SignJWT({ scope: Object.values(SCOPES[role]!).join(' ') })
    .setProtectedHeader({ alg: 'RS256' }).setIssuer(ISSUER).setSubject('fixture').setAudience(resourceFor(role)).setIssuedAt().setExpirationTime('2h').sign(privateKey);
  const rpc = async (role: string, method: string, params?: object): Promise<Reply> => {
    const response = await rt.handler(role)(new Request(resourceFor(role), { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + tokens[role] },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) })); return { status: response.status, body: await response.json() as Reply['body'] };
  };
  return { rpc, sends, posts, env, advance: (n: number) => { now += n; },
    async consume(payload: unknown) { rt.queueHandler(); return consumer(payload, { topicName: TOPIC, region: 'iad1', deliveryCount: 1 }); },
    document: () => document, setQueueFailure: (value: boolean) => { failQueue = value; },
    message: () => ({ protocol: MESSAGE_PROTOCOL, id: randomUUID(), from: 'jarvis', to: 'friday', kind: 'message', sentAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 3600000).toISOString(), threadId: randomUUID(), route: 'inbox', text: 'Fixture request data' }) };
}
async function readyRuntimeFixture(changes = {}) {
  const f = await runtimeFixture(changes);
  const sub = await f.rpc('jarvis', 'events/subscribe', { name: 'bridge.message.received', arguments: { recipient: 'jarvis' }, ttlMs: null,
    delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret: 'whsec_' + randomBytes(32).toString('base64') } });
  assert.ok(sub.body.result.id); return f;
}

test('real runtime daily gates require reviewed policy and contract independently of expired synthetic configuration', async () => {
  for (const env of [{ BRIDGE_DELIVERY_ENABLED: 'false' }, { BRIDGE_RECEIVER_POLICY: '' }, { FRIDAY_WEBHOOK_CONTRACT_VERIFIED: 'false' }]) {
    const f = await runtimeFixture(env), m = f.message();
    const denied = await f.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: m });
    assert.equal(denied.status, 200); assert.equal(denied.body.result.isError, true);
    assert.deepEqual(denied.body.result.structuredContent, { error: 'receiver_readiness_required' });
    assert.equal(Object.keys(f.document().messages).length, 0); assert.equal(f.sends.length, 0);
  }
  const f = await readyRuntimeFixture({ FRIDAY_TEST_AUTHORIZED_UNTIL: '2020-01-01T00:00:00Z', FRIDAY_CONTRACT_PROBE_MESSAGE_ID: 'invalid' });
  const list = await f.rpc('jarvis', 'tools/list');
  assert.ok(list.body.result.tools.some(t => t.name === 'bridge_message_send'));
  assert.ok(list.body.result.tools.some(t => t.name === 'bridge_subscription_status'));
  const m = f.message(), sent = await f.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: m });
  assert.equal(sent.status, 200); assert.equal(sent.body.result.structuredContent.scheduling, 'requested');
  assert.equal(f.sends[0]![0], TOPIC); assert.deepEqual(Object.keys(f.sends[0]![1]), ['cleanupMessageId']);
  assert.deepEqual(Object.keys(f.sends[1]![1]), ['dispatchMessageId']);
  assert.deepEqual(Object.keys(f.sends[2]![1]), ['jobId']);
  assert.equal((await f.rpc('jarvis', 'tools/call', { name: 'bridge_read', arguments: { messageId: m.id } })).status, 200);
  // A missing incoming message is an explicit MCP tool error, never a body leak.
  assert.equal((await f.rpc('jarvis', 'tools/call', { name: 'bridge_read', arguments: { messageId: m.id } })).body.result.isError, true);
  const read = await f.rpc('friday', 'tools/call', { name: 'bridge_read', arguments: { messageId: m.id } });
  assert.equal(read.body.result.structuredContent.envelope.text, m.text);
  assert.equal((await f.rpc('jarvis', 'tools/call', { name: 'bridge_send', arguments: {} })).status, 403);
});

test('real runtime refuses a missing return lease before queue publication and rechecks it before Friday claims', async () => {
  const f = await runtimeFixture(), m = f.message();
  const missing = await f.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: m });
  assert.equal(missing.status, 200); assert.equal(missing.body.result.isError, true);
  assert.deepEqual(missing.body.result.structuredContent, { error: 'return_subscription_required' });
  assert.equal(f.sends.length, 0); assert.deepEqual(f.document().messages, {});
  const ready = await readyRuntimeFixture(), accepted = ready.message();
  assert.equal((await ready.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: accepted })).status, 200);
  Object.values(ready.document().subscriptions)[0]!.expiresAt = Date.now() - 1;
  const claim = await ready.rpc('friday', 'tools/call', { name: 'bridge_receipt_claim', arguments: { messageId: accepted.id } });
  assert.equal(claim.status, 200); assert.equal(claim.body.result.isError, true);
  assert.deepEqual(claim.body.result.structuredContent, { error: 'return_subscription_required' });
  assert.deepEqual(ready.document().receipts, {});
});

test('daily prearmed queue failure stores no content; retry creates one identity and dispatch survives later scheduling failure', async () => {
  const f = await readyRuntimeFixture(), m = f.message(); f.setQueueFailure(true);
  const response = await f.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: m });
  assert.equal(response.status, 200); assert.equal(response.body.result.isError, true);
  assert.deepEqual(response.body.result.structuredContent, { error: 'bridge_unavailable' });
  assert.equal(Object.keys(f.document().messages).length, 0); assert.equal(f.sends.length, 0);
  assert.equal(JSON.stringify(response).includes('FIXTURE_PRIVATE'), false);
  f.setQueueFailure(false);
  const retry = await f.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: m });
  assert.equal(retry.body.result.structuredContent.duplicate, false); assert.equal(retry.body.result.structuredContent.scheduling, 'requested');
  assert.equal(Object.keys(f.document().messages).length, 1); assert.equal(Object.keys(f.document().jobs).length, 1); assert.equal(f.sends.length, 4);
  assert.equal(f.sends[3]![2].delaySeconds, 60);
  assert.ok(f.sends[3]![2].idempotencyKey.startsWith('urgent:' + m.id + ':'));
});

test('prearmed native dispatcher survives an early callback/restart and queued cleanup removes idle content with delivery off', async () => {
  const { createQueueAdapter } = await import('../src/queue.ts');
  const f = await readyFixture(), published: SendArgs[] = [], m = f.message();
  const metadata = { topicName: TOPIC, region: 'iad1', deliveryCount: 1 };
  const adapter = createQueueAdapter({ store: f.store, clock: f.clock, enabled: true, maintenanceEnabled: true,
    client: { async send(...args: SendArgs) { published.push(args); } }, worker: { async run(id: string) { await f.store.transaction(s => { s.jobs[id]!.state = 'accepted'; }); } } });
  await adapter.prepareMessage(m.id);
  assert.equal(published[0]![2].delaySeconds, 86400);
  assert.deepEqual(published[1]![1], { dispatchMessageId: m.id });
  await assert.rejects(adapter.consume(published[1]![1], metadata), /bridge_job_pending/);
  await f.bridge.sendMessage(jarvis, m);
  await adapter.consume(published[1]![1], metadata);
  assert.equal(Object.values(f.store.snapshot().jobs)[0]!.state, 'accepted');
  f.advance(CONTENT_RETENTION_MS);
  let transport = 0;
  const restarted = createQueueAdapter({ store: new MemoryStore(f.store.snapshot()), clock: f.clock,
    enabled: false, maintenanceEnabled: true, client: { async send(...args) { published.push(args); } },
    worker: { async run() { transport++; } } });
  // Also exercise the actual original store so deletion is observable.
  const off = createQueueAdapter({ store: f.store, clock: f.clock, enabled: false, maintenanceEnabled: true,
    client: { async send(...args) { published.push(args); } }, worker: { async run() { transport++; } } });
  await restarted.consume({ cleanupMessageId: m.id }, metadata);
  await off.consume({ cleanupMessageId: m.id }, metadata);
  assert.equal(transport, 0); assert.equal(f.store.snapshot().messages[m.id], undefined);
  assert.ok(f.store.snapshot().messageIds![m.id]);
  assert.ok(published.at(-1)![2].delaySeconds > 5 * 86400);
  f.advance(IDEMPOTENCY_RETENTION_MS);
  await off.consume({ cleanupMessageId: m.id }, metadata);
  assert.equal(f.store.snapshot().messageIds![m.id], undefined);
  await assert.rejects(off.consume({ dispatchMessageId: m.id }, metadata), /queue_not_enabled/);
});

test('idle cleanup requeues when content expires during the cleanup commit', async () => {
  const { createQueueAdapter } = await import('../src/queue.ts');
  const f = await readyFixture(), m = f.message(), published: SendArgs[] = [];
  await f.bridge.sendMessage(jarvis, m);
  f.advance(CONTENT_RETENTION_MS - 1);
  const adapter = createQueueAdapter({ maintenanceEnabled: true, clock: f.clock,
    store: { async transaction(operation) {
      const result = await f.store.transaction(operation);
      f.advance(1);
      return result;
    } },
    client: { async send(...args) { published.push(args); } }, worker: { async run() { assert.fail(); } } });
  const metadata = { topicName: TOPIC, region: 'iad1', deliveryCount: 1 };
  await adapter.consume({ cleanupMessageId: m.id }, metadata);
  assert.ok(f.store.snapshot().messages[m.id]);
  assert.deepEqual(published.map(([, , options]) => options.delaySeconds), [1]);
  f.advance(1000);
  await adapter.consume(published[0]![1], metadata);
  assert.equal(f.store.snapshot().messages[m.id], undefined);
});

test('prearmed ACK dispatcher waits for atomic completion and ACK content shares the original retention deadline', async () => {
  const { createQueueAdapter } = await import('../src/queue.ts');
  const f = fixture(); await f.events.subscribe(jarvis, f.subscription);
  const m = f.message(); await f.bridge.sendMessage(jarvis, m);
  const metadata = { topicName: TOPIC, region: 'iad1', deliveryCount: 1 };
  let published!: QueuePayload;
  const adapter = createQueueAdapter({ store: f.store, clock: f.clock, enabled: true,
    client: { async send(_topic: string, payload: JsonObject) { published = payload; } }, worker: { async run(id: string) {
      await f.store.transaction(s => { s.jobs[id]!.state = 'accepted'; });
    } } });
  await adapter.prepareReceipt(m.id);
  await assert.rejects(adapter.consume(published, metadata), /bridge_job_pending/);
  f.advance(1000);
  const claim = await f.bridge.claim(friday, { messageId: m.id });
  const done = await complete(f.bridge, friday, m.id, claim.claimId);
  await adapter.consume(published, metadata);
  const s = f.store.snapshot();
  assert.equal(s.messages[done.ackMessageId!]!.retainUntil, s.messages[m.id]!.retainUntil);
  assert.equal(s.messageIds![done.ackMessageId!]!.until, s.messageIds![m.id]!.until);
  assert.equal(s.jobs[s.messages[done.ackMessageId!]!.jobIds[0]!]!.state, 'accepted');
});

test('daily admission bounds prearmed queue work before publication, including failed publication retries', async () => {
  const f = await readyFixture(); let publishes = 0;
  const bridge = new Bridge({ store: f.store, clock: f.clock, dailyEnabled: true,
    messagePolicyIds: { jarvis: policy, friday: policy }, prepareMessage: async () => { publishes++; throw Error('fixture publish failure'); } });
  for (let i = 0; i < 10; i++) await assert.rejects(bridge.sendMessage(jarvis, f.message()), /fixture publish failure/);
  await assert.rejects(bridge.sendMessage(jarvis, f.message()), /message_rate_limited/);
  assert.equal(publishes, 10); assert.equal(Object.keys(f.store.snapshot().messages).length, 0);
  assert.equal(Object.keys(f.store.snapshot().messagePreparations!).length, 10);
});

test('preparation dispatch keys rotate before a missing-commit retry budget can exhaust', async () => {
  const { createQueueAdapter } = await import('../src/queue.ts');
  const f = fixture(), keys: string[] = [], id = randomUUID();
  // No worker: only dispatch-key publication is exercised.
  const adapter = createQueueAdapter({ store: f.store, enabled: true, clock: f.clock,
    client: { async send(_topic: string, _payload: JsonObject, options: SendArgs[2]) { keys.push(options.idempotencyKey); } } } as Partial<QueueAdapterOptions> as QueueAdapterOptions);
  await adapter.prepareMessage(id); await adapter.prepareReceipt(id);
  f.advance(120000);
  await adapter.prepareMessage(id); await adapter.prepareReceipt(id);
  assert.notEqual(keys[1], keys[4]); assert.notEqual(keys[2], keys[5]);
});

test('real runtime delivers daily source and native signed ACK, then retains cleanup access during a global shutdown', async () => {
  const f = await runtimeFixture();
  const subscription = await f.rpc('jarvis', 'events/subscribe', { name: 'bridge.message.received', arguments: { recipient: 'jarvis' }, ttlMs: null,
    delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret: 'whsec_' + randomBytes(32).toString('base64') } });
  assert.ok(subscription.body.result.id);
  const m = f.message();
  await f.rpc('jarvis', 'tools/call', { name: 'bridge_message_send', arguments: m });
  await f.consume({ dispatchMessageId: m.id });
  assert.ok(f.posts.some(body => body.event === 'bridge.message.received' && body.data.messageId === m.id));
  const claim = await f.rpc('friday', 'tools/call', { name: 'bridge_receipt_claim', arguments: { messageId: m.id } });
  const done = await f.rpc('friday', 'tools/call', { name: 'bridge_receipt_complete', arguments: { messageId: m.id,
    claimId: claim.body.result.structuredContent.claimId, hostedEventId: null, hostedTurnId: null } });
  const ackId = done.body.result.structuredContent.ackMessageId;
  await f.consume({ dispatchReceiptOf: m.id });
  assert.ok(f.posts.some(body => body.name === 'bridge.message.received' && body.data.messageId === ackId));
  const ackStatus = (await f.rpc('jarvis', 'tools/call', { name: 'bridge_status', arguments: { messageId: ackId } })).body.result.structuredContent;
  assert.equal(ackStatus.deliveries[0]!.transportAttempts, 1);
  assert.equal(ackStatus.deliveries[0]!.firstTransportOutcome!.status, 200);
  assert.equal(ackStatus.receiptCompleted, false); assert.equal(ackStatus.wakeVerified, false);
  const status = await f.rpc('jarvis', 'tools/call', { name: 'bridge_subscription_status', arguments: {} });
  assert.equal(status.body.result.structuredContent.subscriptions[0]!.active, true);
  const before = f.posts.length;
  f.env.BRIDGE_DELIVERY_ENABLED = 'false';
  await assert.rejects(f.consume({ dispatchMessageId: m.id }), /delivery_not_enabled/);
  f.advance(CONTENT_RETENTION_MS + 1000);
  await f.consume({ cleanupMessageId: m.id });
  assert.equal(f.document().messages[m.id], undefined); assert.equal(f.document().messages[ackId!], undefined);
  assert.equal(f.posts.length, before);
});

test('future-skew completion caps ACK lifetime while preserving the receiver JWT authority limit', async () => {
  const f = fixture(); await f.events.subscribe(jarvis, f.subscription);
  const m = f.message('jarvis', { sentAt: new Date(start + 60000).toISOString(), expiresAt: new Date(start + 3660000).toISOString() });
  const receiver = who('friday', start + 30000);
  await f.bridge.sendMessage(jarvis, m);
  const claim = await f.bridge.claim(receiver, { messageId: m.id });
  const done = await complete(f.bridge, receiver, m.id, claim.claimId);
  const ack = (await f.bridge.read(jarvis, { messageId: done.ackMessageId })).envelope;
  assert.equal(ack.sentAt, new Date(start).toISOString());
  assert.equal(ack.expiresAt, new Date(start + 3600000).toISOString());
  assert.ok(Date.parse(ack.expiresAt) <= Date.parse(m.expiresAt));
  assert.equal(f.store.snapshot().messages[ack.id]!.authorization.expiresAt, start + 30000);
  const ackClaim = await f.bridge.claim(jarvis, { messageId: ack.id });
  assert.equal((await complete(f.bridge, jarvis, ack.id, ackClaim.claimId)).ackMessageId, null);
});

async function durableFixture(subscriptions = 1) {
  const f = await readyFixture(), { db, store } = sqlite();
  for (let i = 1; i < subscriptions; i++) await f.events.subscribe(jarvis, {
    ...f.subscription, delivery: { ...f.subscription.delivery, url: f.subscription.delivery.url + '/' + i } });
  store.seedForTest(f.store.snapshot(), 1, keyIdentity(randomBytes(32)));
  const clock = f.clock, policies = { jarvis: policy, friday: policy };
  const bridge = new Bridge({ store, clock, dailyEnabled: true, wakeSync: () => ['jarvis', 'friday'], messagePolicyIds: policies });
  const hits: string[] = [];
  const worker = new DeliveryWorker({ store, clock, enabled: true, accessAllowed: async () => true, messagePolicyIds: policies,
    webhookSender: async job => { hits.push(job.messageId); return { status: 200 }; } });
  const snap = (): BridgeState => JSON.parse(store.inspect(store.status().revision!).document);
  const flush = () => store.transaction(s => cutBatch(s, 'friday', clock(), { reason: 'flush', policyIds: policies, deliver: true }));
  const fill = () => store.transaction(s => {
    s.padding = '';
    s.padding = 'x'.repeat(MAX_STATE_BYTES - Buffer.byteLength(serialize(s)) - completionReserve(s));
  });
  return { ...f, bridge, worker, store, hits, db, snap, flush, fill };
}

test('one atomic send wins alongside a batch cut, then expiry and duplicate callbacks are inert', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const stale = await z.bridge.sendMessage(jarvis, z.message('jarvis', { expiresAt: new Date(z.clock() + 1000).toISOString() }));
  const sync = z.message('jarvis', { class: 'sync', expiresAt: new Date(z.clock() + 6 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, sync);
  const u = z.message();
  await Promise.all([z.bridge.prepareMessageSend(jarvis, u), z.bridge.prepareMessageSend(jarvis, u)]);
  const stage = () => z.store.transaction(s => z.bridge.stageMessage(s, jarvis, u));
  const [batch, b, c] = await Promise.all([z.flush(), stage(), stage()]);
  assert.deepEqual([b.duplicate, c.duplicate], [false, true]);
  assert.deepEqual(batch!.syncBatch.itemIds, [sync.id]);
  z.advance(1500); await z.worker.run(stale.jobIds[0]!);
  assert.equal(z.hits.length, 0); assert.equal(z.snap().receipts[stale.messageId], undefined);
  await Promise.all([z.worker.run(b.jobIds[0]!), z.worker.run(b.jobIds[0]!)]);
  assert.deepEqual(z.hits, [u.id]);
});

test('urgent fairness under sustained arrivals, older work and expiry', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const jobs: string[] = [];
  const send = async () => jobs.push((await z.bridge.sendMessage(jarvis, z.message())).jobIds[0]!);
  for (let i = 0; i < 105; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    await send();
  }
  const run = (i: number) => z.worker.run(jobs[i]!);
  for (let i = 104; i >= 100; i--) assert.equal((await run(i)).attempted, false);
  assert.equal(z.hits.length, 0);
  for (let i = 0; i < 5; i++) await run(i);
  z.advance(60001);
  for (let i = 0; i < 5; i++) await send();
  for (let i = 109; i >= 105; i--) assert.equal((await run(i)).attempted, false);
  for (let i = 100; i < 105; i++) assert.equal((await run(i)).transportAccepted, true);
  assert.equal(z.hits.length, 10);
  for (let i = 0; i < 5; i++) await run(i);
  z.advance(3600001);
  for (let i = 105; i < 110; i++) await run(i);
  assert.equal(z.hits.length, 10); assert.equal(Object.keys(z.snap().receipts).length, 0);
});

test('1005 real original IDs retain conflict and duplicate protection across a supersession chain', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const replay = [];
  for (let i = 0; i < 1005; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const m = z.message('jarvis', { class: 'sync', subject: 'Status', text: 'Update ' + i, expiresAt: new Date(z.clock() + 6 * 3600000).toISOString() });
    assert.equal((await z.bridge.sendMessage(jarvis, m)).duplicate, false);
    if ([0, 999, 1000, 1004].includes(i)) replay.push(m);
  }
  for (const item of replay) {
    assert.equal((await z.bridge.sendMessage(jarvis, item)).duplicate, true);
    await assert.rejects(z.bridge.sendMessage(jarvis, { ...item, text: 'changed' }), /message_id_conflict/);
  }
  const end = z.snap();
  assert.equal(Object.keys(end.messageIds!).length, 1005);
  assert.equal(Object.keys(end.senderOutbox!).length, 1005);
  assert.equal(Object.keys(end.receipts).length, 0); assert.equal(Object.keys(end.jobs).length, 0);
});

test('32 held batches with 100 long originals can complete together at the storage boundary', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const syncBatchIds: string[] = [], ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const m = z.message('jarvis', { class: 'sync', text: String(i).padEnd(4096, 'a'),
      expiresAt: new Date(start + (i % 2 ? 5 : 6) * 3600000).toISOString() });
    await z.bridge.sendMessage(jarvis, m); ids.push(m.id);
    if (i < 31 || i === 99) syncBatchIds.push((await z.flush())!.envelope.id);
  }
  z.advance(start + 5 * 3600000 - z.clock() - 10000);
  const { messageId } = await z.bridge.sendMessage(jarvis, z.message());
  await z.store.transaction(s => { s.messages[messageId]!.syncBatchIds = syncBatchIds; });
  await z.fill();
  await assert.rejects(z.bridge.sendMessage(jarvis, z.message()), /bridge_store_capacity_reached/);
  await z.bridge.read(friday, { messageId });
  const c = await z.bridge.claim(friday, { messageId });
  assert.deepEqual(c.syncBatchIds, syncBatchIds);
  const before = z.snap(); z.advance(12000);
  const syncItemDispositions = ids.flatMap((id, i) => i % 2 ? [{
    messageId: id, batchMessageId: before.messages[id]!.sync!.batchId, disposition: 'skipped_expired' }] : []);
  const args = { messageId, claimId: c.claimId, hostedEventId: 'h'.repeat(160), hostedTurnId: 't'.repeat(160),
    syncBatchIds, syncItemDispositions };
  const result = await z.bridge.complete(friday, args);
  assert.equal(result.syncBatchAcks?.length, 32);
  assert.equal((await z.bridge.complete(friday, args)).duplicate, true);
  const end = z.snap();
  assert.equal(Object.values(end.messages).filter(m => m.envelope.kind === 'ack').length, 33);
  for (const [i, id] of ids.entries()) {
    assert.equal(end.receipts[id]?.state === 'complete', !(i % 2));
    assert.equal(!!end.messageIds?.[id]?.confirmation, !(i % 2));
  }
  assert.ok(Buffer.byteLength(serialize(end)) + completionReserve(end) <= MAX_STATE_BYTES);
  for (const id of syncBatchIds) {
    const ack = end.receipts[id]!.ackMessageId!;
    const claim = await z.bridge.claim(jarvis, { messageId: ack });
    assert.equal((await complete(z.bridge, jarvis, ack, claim.claimId)).ackMessageId, null);
  }
});

test('old writer debt with 411 actual originals drains a completed claim without losing an outbox copy', async t => {
  // MemoryStore models the old admission limit here. Persist the post-claim
  // state directly, without any new writer having reserved those bytes.
  const f = await readyFixture();
  const first = f.message(), ids = [first.id];
  await f.bridge.sendMessage(jarvis, first);
  for (let i = 1; i <= 410; i++) {
    if (i % 10 === 0) f.advance(60001);
    const item = f.message('jarvis', { text: 'a'.repeat(i === 410 ? 1 : 4096) });
    await f.bridge.sendMessage(jarvis, item); ids.push(item.id);
  }
  const c = await f.bridge.claim(friday, { messageId: first.id });
  const seeded = f.store.snapshot(); seeded.padding = '';
  seeded.padding = 'x'.repeat(MAX_STATE_BYTES - Buffer.byteLength(serialize(seeded)) - 655);
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seeded, 1, keyIdentity(randomBytes(32)));
  const bridge = new Bridge({ store, clock: f.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
  const args = { messageId: first.id, claimId: c.claimId, hostedEventId: 'x'.repeat(160), hostedTurnId: 'y'.repeat(160) };
  const done = await bridge.complete(friday, args);
  assert.ok(done.ackMessageId);
  assert.equal((await bridge.complete(friday, args)).ackMessageId, done.ackMessageId);
  await assert.rejects(bridge.sendMessage(jarvis, f.message()), /bridge_store_capacity_reached/);
  const raw = JSON.parse(store.inspect(store.status().revision!).document) as BridgeState;
  const sample = ids[1]!;
  assert.ok('envelopeRef' in raw.senderOutbox![sample]!);
  raw.senderOutbox![sample]!.hash = '0'.repeat(64);
  assert.throws(() => expandOutbox(raw), /storage_version_mismatch/);
  await store.transaction(s => {
    assert.equal(Object.keys(s.senderOutbox!).length, 410);
    for (const id of ids.slice(1)) assert.deepEqual(s.senderOutbox![id], seeded.senderOutbox![id]);
    assert.equal(s.messageIds![first.id]!.confirmation!.ackId, done.ackMessageId);
    assert.equal(Object.values(s.messages).filter(m => m.envelope.kind === 'ack').length, 1);
  });
  f.advance(25 * 3600000);
  await store.transaction(s => retainMessages(s, f.clock()));
  await store.transaction(s => {
    for (const id of ids.slice(1)) assert.deepEqual(s.senderArchive![id]!.envelope, seeded.senderOutbox![id]!.envelope);
  });
});

test('last available bytes stay reserved during a simultaneous send, cut and completion', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const queued = z.message('jarvis', { class: 'sync', expiresAt: new Date(start + 6 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, queued);
  const first = await z.bridge.sendMessage(jarvis, z.message());
  const next = z.message('jarvis', { text: 'a'.repeat(4096) });
  await z.bridge.prepareMessageSend(jarvis, next);
  const c = await z.bridge.claim(friday, { messageId: first.messageId });
  await z.fill();
  const [, batch, done] = await Promise.all([
    assert.rejects(z.store.transaction(s => z.bridge.stageMessage(s, jarvis, next)), /bridge_store_capacity_reached/),
    z.flush(), complete(z.bridge, friday, first.messageId, c.claimId)
  ]);
  assert.ok(done.ackMessageId); assert.deepEqual(batch!.syncBatch.itemIds, [queued.id]);
  const messageId = batch!.envelope.id;
  await z.fill();
  await z.bridge.read(friday, { messageId });
  const claim = await z.bridge.claim(friday, { messageId });
  const result = await complete(z.bridge, friday, messageId, claim.claimId);
  const final = z.snap();
  assert.ok(result.ackMessageId);
  assert.equal(final.receipts[queued.id]?.batchAckMessageId, result.ackMessageId);
  assert.ok(!final.messages[next.id] && !final.messageIds?.[next.id] && !final.senderOutbox?.[next.id]);
  assert.equal(Object.values(final.messages).filter(m => m.envelope.kind === 'ack').length, 2);
});

test('each bounded batch recovery can commit at capacity without consuming completion space', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const item = z.message('jarvis', { class: 'sync', expiresAt: new Date(start + 8 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, item);
  await z.fill();
  z.advance(2 * 3600000);
  const [messageId] = (await z.bridge.flushSync()).dispatch;
  assert.ok(messageId);
  const dispatch = async () => {
    await z.bridge.markSyncDispatched([messageId]);
    const job = z.snap().messages[messageId]!.jobIds.at(-1)!;
    assert.ok((await z.worker.run(job)).transportAccepted);
    assert.equal((await z.worker.run(job)).attempted, false);
  };
  await dispatch();
  for (let generation = 1; generation <= 4; generation++) {
    await z.fill();
    await assert.rejects(z.bridge.sendMessage(jarvis, z.message()), /bridge_store_capacity_reached/);
    z.advance(5 * 60000 * 2 ** (generation - 1) + 1);
    const result = await z.bridge.flushSync();
    assert.deepEqual(result.dispatch, [messageId]);
    const s = z.snap();
    assert.equal(s.messages[messageId]!.syncBatch!.recovery?.generation, generation);
    assert.equal(s.messages[messageId]!.jobIds.length, generation + 1);
    assert.ok(!s.receipts[item.id] && !s.messageIds?.[item.id]?.confirmation);
    assert.ok(Buffer.byteLength(serialize(s)) + completionReserve(s) <= MAX_STATE_BYTES);
    await dispatch();
  }
  await z.fill();
  z.advance(80 * 60000 + 1);
  assert.deepEqual((await z.bridge.flushSync()).dispatch, []);
  assert.equal(z.hits.length, 5);
  await z.bridge.read(friday, { messageId });
  const claim = await z.bridge.claim(friday, { messageId });
  const done = await complete(z.bridge, friday, messageId, claim.claimId);
  assert.ok(done.ackMessageId);
  assert.equal((await complete(z.bridge, friday, messageId, claim.claimId)).ackMessageId, done.ackMessageId);
  const final = z.snap();
  assert.equal(final.messageIds?.[item.id]?.confirmation?.ackId, done.ackMessageId);
  assert.equal(Object.values(final.messages).filter(m => m.envelope.kind === 'ack').length, 1);
});

test('stranded inbox pointer and repeated pre-dispatch urgent recovery each fit at capacity', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const urgent = await z.bridge.sendMessage(jarvis, z.message());
  const denied = new DeliveryWorker({ store: z.store, clock: z.clock, enabled: true, accessAllowed: async () => false,
    messagePolicyIds: { jarvis: policy, friday: policy }, webhookSender: async () => assert.fail('no transport before authorization') });
  const refuse = async () => {
    const job = z.snap().messages[urgent.messageId]!.jobIds.at(-1)!;
    await denied.run(job);
    assert.equal(z.snap().jobs[job]?.state, 'dead');
  };
  await refuse();
  for (let generation = 1; generation <= 3; generation++) {
    await z.fill(); z.advance(60001);
    assert.deepEqual((await z.bridge.flushSync()).dispatch, [urgent.messageId]);
    await z.bridge.markSyncDispatched([urgent.messageId]);
    assert.equal(z.snap().senderOutbox![urgent.messageId]!.urgent?.generation, generation);
    if (generation < 3) await refuse();
  }
  await z.worker.run(z.snap().messages[urgent.messageId]!.jobIds.at(-1)!);
  assert.deepEqual(z.hits, [urgent.messageId]);
  z.advance(60001); await z.bridge.flushSync();
  assert.equal(z.snap().messages[urgent.messageId]!.reconciliation, 'urgent');
  assert.ok(!z.snap().receipts[urgent.messageId]);
  await z.store.transaction(s => { delete s.padding; });
  const source = z.message('jarvis', { class: 'sync', expiresAt: new Date(start + 8 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, source);
  await z.bridge.inboxRead(friday);
  const batch = z.snap().messages[source.id]!.sync!.batchId!;
  assert.equal(z.snap().messages[batch]!.jobIds.length, 0);
  await z.fill(); z.advance(2 * 3600000);
  assert.ok((await z.bridge.flushSync()).dispatch.includes(batch));
  assert.equal(z.snap().messages[batch]!.jobIds.length, 1);
  assert.equal(z.snap().receipts[source.id], undefined);
});

test('100 live digests survive expiry and requeue at the limit, including legacy claim before read', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const item = z.message('jarvis', { class: 'digest', text: 'long ' + i, expiresAt: new Date(start + 23 * 3600000).toISOString() });
    await z.bridge.sendMessage(jarvis, item); ids.push(item.id);
  }
  await z.fill();
  const original = await z.flush();
  assert.equal(original?.syncBatch.itemIds.length, 100);
  await z.fill();
  z.advance(12 * 3600000 + 1);
  await z.bridge.read(friday, { messageId: ids[0] });
  assert.equal(Object.keys(z.snap().syncQueues!.friday!.pending).length, 100);
  await z.fill();
  const replacement = await z.flush();
  const messageId = replacement!.envelope.id;
  assert.deepEqual([...replacement!.syncBatch.itemIds].sort(), [...ids].sort());
  await z.store.transaction(s => { delete s.messages[messageId]!.syncBatch!.rollbackRetention; });
  const claim = await z.bridge.claim(friday, { messageId });
  await z.fill();
  await z.bridge.read(friday, { messageId });
  const result = await complete(z.bridge, friday, messageId, claim.claimId);
  assert.ok(result.ackMessageId);
  const end = z.snap();
  assert.ok(ids.every(id => end.receipts[id]?.batchAckMessageId === result.ackMessageId));
  assert.ok(!end.receipts[original!.envelope.id]);
});

test('expiry of a carrier cannot borrow the space for a claimed terminal ACK', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: 'digest', text: 'expiry ' + i,
      expiresAt: new Date(start + 23 * 3600000).toISOString() }));
  }
  const batch = (await z.flush())!;
  assert.equal(Object.keys(batch.syncBatch.rollbackRetention!).length, 101);
  z.advance(12 * 3600000 - 30000);
  const urgent = z.message('friday');
  await z.bridge.sendMessage(friday, urgent);
  const work = await z.bridge.claim(jarvis, { messageId: urgent.id });
  const messageId = (await complete(z.bridge, jarvis, urgent.id, work.claimId)).ackMessageId!;
  const claim = await z.bridge.claim(friday, { messageId });
  await z.fill();
  z.advance(31000);
  await z.bridge.status(friday, { messageId: urgent.id });
  const expired = z.snap().messages[batch.envelope.id]!.syncBatch!;
  assert.ok(!expired.rollbackRetention && !expired.reclaimedAt);
  await z.bridge.read(jarvis, { messageId: urgent.id });
  const args = { messageId, claimId: claim.claimId, hostedEventId: 'e'.repeat(160), hostedTurnId: 't'.repeat(160) };
  await z.bridge.complete(friday, args);
  assert.equal((await z.bridge.complete(friday, args)).duplicate, true);
  const end = z.snap();
  assert.equal(end.receipts[messageId]!.state, 'complete');
  assert.ok(batch.syncBatch.itemIds.every(id => !end.receipts[id] && end.senderOutbox?.[id]));
});

for (const lane of ['sync', 'digest']) for (const paths of [1, 5])
test('staggered native failures keep independent recovery space for ' + lane + ' with ' + paths + ' destinations', async t => {
  const z = await durableFixture(paths); t.after(() => z.db.close());
  const from = paths === 1 ? 'jarvis' : 'friday', ids: string[] = [];
  for (let i = 0; i < 3; i++) {
    const item = z.message(from, { class: lane, text: 'staggered ' + i,
      expiresAt: new Date(start + (lane === 'sync' ? 11 : 23) * 3600000).toISOString() });
    await z.bridge.sendMessage(paths === 1 ? jarvis : friday, item);
    ids.push(item.id);
  }
  z.bridge.wakeSync = () => [];
  assert.deepEqual([...(await z.bridge.flushSync()).dispatch].sort(), [...ids].sort());
  await z.bridge.markSyncDispatched(ids);
  const batches = new Set<string>();
  for (const id of ids) {
    await z.fill();
    await z.store.transaction(s => {
      assert.equal(s.messages[id]!.jobIds.length, paths);
      for (const key of s.messages[id]!.jobIds) s.jobs[key]!.state = 'dead';
    });
    z.advance(60001);
    const [batch] = (await z.bridge.flushSync()).dispatch;
    assert.ok(batch && !batches.has(batch));
    batches.add(batch);
    const s = z.snap();
    assert.deepEqual(s.messages[batch]!.syncBatch!.itemIds, [id]);
    assert.ok(s.messages[id]!.sync!.nativeFailed && !s.receipts[id] && s.senderOutbox?.[id]);
    await z.bridge.markSyncDispatched([batch]);
  }
});

for (const separate of [true, false]) test('failed native digests fit at capacity with ' +
  (separate ? 'separate requeue and batch cut' : 'atomic requeue and batch cut'), async t => {
  const z = await durableFixture(separate ? 1 : 5); t.after(() => z.db.close());
  const from = separate ? 'jarvis' : 'friday';
  const ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const item = z.message(from, { class: 'digest', text: 'digest ' + i, expiresAt: new Date(start + 23 * 3600000).toISOString() });
    await z.bridge.sendMessage(separate ? jarvis : friday, item);
    ids.push(item.id);
  }
  z.bridge.wakeSync = () => [];
  // Old writers could convert an entire window without funding 100
  // independent failures. Recreate their settled jobs under the same IDs.
  await z.store.transaction(s => {
    for (const id of ids) {
      const m = s.messages[id]!, sync = m.sync!, q = s.syncQueues![m.envelope.to]!;
      delete q.pending[sync.slot ?? sync.key!];
      delete sync.slot;
      Object.assign(sync, { state: 'delivered', via: 'native', deliveredAt: z.clock() });
      m.jobIds = appendDeliveryJobs(s, m.envelope, z.clock());
      assert.equal(m.jobIds.length, separate ? 1 : 5);
      for (const key of m.jobIds) s.jobs[key]!.state = 'dead';
    }
    if (separate) reconcileSync(s, 'friday', { jarvis: policy, friday: policy }, z.clock());
  });
  await z.fill();
  const [batch] = (await z.bridge.flushSync()).dispatch;
  assert.ok(batch);
  const cut = z.snap();
  assert.deepEqual([...cut.messages[batch]!.syncBatch!.itemIds].sort(), [...ids].sort());
  assert.ok(ids.every(id => cut.messages[id]!.sync!.nativeFailed && !cut.receipts[id]));
  await z.fill();
  z.advance(12 * 3600000 + 1);
  const [next] = (await z.bridge.flushSync()).dispatch;
  const end = z.snap(), replacement = end.messages[ids[0]!]!.sync!.batchId!;
  assert.ok(next && replacement && replacement !== batch);
  assert.deepEqual([...end.messages[replacement]!.syncBatch!.itemIds].sort(), [...ids].sort());
  assert.ok(ids.every(id => end.messages[id]!.sync!.nativeFailed && !end.receipts[id] && end.senderOutbox?.[id]));
  assert.equal(z.hits.length, 0);
});

for (const paths of [1, 5]) for (const step of ['completion', 'tick', 'inbox read'])
test('a superseded native item releases its reservation before a ' + step + ' at capacity with ' + paths + ' destinations', async t => {
  const z = await durableFixture(paths); t.after(() => z.db.close());
  const policies = { jarvis: policy, friday: policy };
  const [from, to, sender, recipient] = paths === 1 ? ['jarvis', 'friday', jarvis, friday] : ['friday', 'jarvis', friday, jarvis];
  const charge = (s: BridgeState) => Buffer.byteLength(serialize(s)) + completionReserve(s);
  const fyi = (text: string) => z.message(from, { class: 'sync', subject: 'status', text,
    expiresAt: new Date(start + 11 * 3600000).toISOString() });
  const old = fyi('first');
  await z.bridge.sendMessage(sender, old);
  // A rollback re-sent the item natively and every job died before dispatch.
  await z.store.transaction(s => {
    const m = s.messages[old.id]!, sync = m.sync!;
    delete s.syncQueues![to]!.pending[sync.slot ?? sync.key!];
    Object.assign(sync, { state: 'delivered', via: 'native', deliveredAt: z.clock() });
    m.jobIds = appendDeliveryJobs(s, m.envelope, z.clock());
    for (const key of m.jobIds) s.jobs[key]!.state = 'dead';
  });
  // A newer urgent update for the same subject arrives and is claimed.
  z.advance(1000);
  const { messageId } = await z.bridge.sendMessage(sender, z.message(from, { subject: 'status' }));
  const live = await z.bridge.claim(recipient, { messageId });
  await z.fill();
  const seed = z.snap();
  assert.equal(charge(seed), MAX_STATE_BYTES);

  // The exact release: afterwards the item costs what a never-native one does.
  const s = structuredClone(seed);
  reconcileSync(s, to, policies, z.clock());
  const item = s.messages[old.id]!;
  assert.equal(item.sync!.state, 'superseded');
  assert.equal(item.sync!.supersededBy, messageId);
  assert.ok(!s.receipts[old.id] && !item.reconciliation);
  const plain = structuredClone(s);
  delete plain.messages[old.id]!.sync!.via;
  assert.equal(completionReserve(s), completionReserve(plain));
  assert.ok(charge(s) <= MAX_STATE_BYTES, 'stale reservation of ' + (charge(s) - charge(plain)) + ' bytes');

  if (step === 'completion') {
    await z.bridge.read(recipient, { messageId });
    assert.ok((await complete(z.bridge, recipient, messageId, live.claimId)).ackMessageId);
  }
  else if (step === 'tick') assert.equal((await z.bridge.flushSync()).deferredForCapacity, undefined);
  else assert.equal((await z.bridge.inboxRead(recipient) as { deferredForCapacity?: boolean }).deferredForCapacity, undefined);
  const end = z.snap();
  assert.ok(charge(end) <= MAX_STATE_BYTES);
  assert.ok(end.senderOutbox?.[old.id] && end.messages[old.id]);
  assert.equal(end.messages[old.id]!.sync!.state, 'superseded');
});

// The historical a35763b build recovered a dead native attempt without
// checking for a claim. Build the rows it leaves behind after the lease.
async function claimedNativeFixture(t: { after(fn: () => void): void }) {
  const z = await durableFixture(); t.after(() => z.db.close());
  const charge = (s: BridgeState) => Buffer.byteLength(serialize(s)) + completionReserve(s);
  const old = z.message('jarvis', { class: 'sync', subject: 'status', expiresAt: new Date(start + 11 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, old);
  await z.store.transaction(s => {
    const m = s.messages[old.id]!, sync = m.sync!;
    delete s.syncQueues!.friday!.pending[sync.slot ?? sync.key!];
    Object.assign(sync, { state: 'delivered', via: 'native', deliveredAt: z.clock() });
    m.jobIds = appendDeliveryJobs(s, m.envelope, z.clock());
  });
  const claim = await z.bridge.claim(friday, { messageId: old.id });
  assert.ok(claim.claimId);
  // That build also wrote no reconciliation hold when it issued the claim.
  const kill = (s: BridgeState) => {
    for (const key of s.messages[old.id]!.jobIds) s.jobs[key]!.state = 'dead';
    delete s.messages[old.id]!.reconciliation;
  };
  return { z, charge, id: old.id, claimId: claim.claimId, kill };
}

test('a claimed native item superseded by an older build keeps its completion reserve at capacity', async t => {
  const { z, charge, id, claimId, kill } = await claimedNativeFixture(t);
  z.advance(1000);
  const newer = await z.bridge.sendMessage(jarvis, z.message('jarvis', { subject: 'status' }));
  z.advance(61000);
  await z.store.transaction(s => {
    kill(s);
    Object.assign(s.messages[id]!.sync!, { state: 'superseded', supersededBy: newer.messageId, supersededAt: z.clock() });
  });
  await z.fill();
  const seed = z.snap();
  assert.equal(charge(seed), MAX_STATE_BYTES);
  assert.deepEqual([seed.messages[id]!.sync!.via, seed.receipts[id]!.state, seed.messages[id]!.reconciliation], ['native', 'claimed', undefined]);
  // The operator attests the exact expired claim. Its ACK must still fit.
  z.bridge.receiptReconciliation = () => JSON.stringify({ outcome: 'handled', messageId: id, receiver: 'friday', claimId,
    originalIds: [id], from: z.clock(), until: z.clock() + 60000 });
  // Other writers come first. None may spend the claim's space.
  assert.equal((await z.bridge.flushSync()).deferredForCapacity, undefined);
  await z.bridge.read(friday, { messageId: newer.messageId });
  assert.ok(charge(z.snap()) <= MAX_STATE_BYTES);
  const done = await complete(z.bridge, friday, id, claimId);
  assert.ok(done.ackMessageId);
  assert.equal((await complete(z.bridge, friday, id, claimId)).duplicate, true);
  const end = z.snap();
  assert.equal(end.receipts[id]!.state, 'complete');
  assert.equal(end.messageIds?.[id]?.confirmation?.ackId, done.ackMessageId);
  assert.ok(charge(end) <= MAX_STATE_BYTES);
});

for (const step of ['tick', 'inbox read'])
test('a claimed item requeued by an older build funds its batch before a ' + step + ' at capacity', async t => {
  const { z, charge, id, kill } = await claimedNativeFixture(t);
  z.advance(61000);
  await z.store.transaction(s => {
    kill(s);
    const m = s.messages[id]!, key = m.sync!.key!;
    m.sync = { state: 'pending', key, queuedAt: m.storedAt, redeliveries: 1, nativeFailed: true };
    s.syncQueues!.friday!.pending[key] = id;
  });
  await z.fill();
  const seed = z.snap();
  assert.equal(charge(seed), MAX_STATE_BYTES);
  assert.deepEqual([seed.receipts[id]!.state, seed.messages[id]!.reconciliation], ['claimed', undefined]);
  // The lapsed claim is not live work. Its queue budget is not protected.
  const unclaimed = structuredClone(seed);
  delete unclaimed.receipts[id];
  assert.equal(completionReserve(seed), completionReserve(unclaimed));
  assert.equal(completionReserve(seed, true), completionReserve(unclaimed, true));
  z.advance(nextFlushBoundary(z.clock() + 2 * 3600000) - z.clock());
  if (step === 'tick') {
    const result = await z.bridge.flushSync();
    assert.equal(result.deferredForCapacity, undefined);
    assert.equal(result.dispatch.length, 1);
  } else assert.equal((await z.bridge.inboxRead(friday) as { deferredForCapacity?: boolean }).deferredForCapacity, undefined);
  const end = z.snap(), batch = end.messages[id]!.sync!.batchId!;
  assert.deepEqual(end.messages[batch]!.syncBatch!.itemIds, [id]);
  assert.equal(end.receipts[id]!.state, 'claimed');
  assert.ok(charge(end) <= MAX_STATE_BYTES);
  // The uncertain claim still fences the carrier, through its expiry too.
  await z.fill();
  await assert.rejects(z.bridge.claim(friday, { messageId: batch }), { code: 'receipt_reconciliation_required' });
  z.advance(12 * 3600000 + 1);
  assert.equal((await z.bridge.flushSync()).deferredForCapacity, undefined);
  const last = z.snap();
  assert.ok(last.messages[batch]!.syncBatch!.reclaimedAt && last.senderOutbox?.[id]);
  assert.equal(last.messages[id]!.reconciliation, 'batch');
  assert.ok(charge(last) <= MAX_STATE_BYTES);
});

test('a mixed full cut funds digest expiry even when both lanes still have pending items', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  for (let i = 0; i < 102; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const digest = i === 0 || i === 101;
    await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: digest ? 'digest' : 'sync', text: 'mixed ' + i,
      expiresAt: new Date(start + (digest ? 23 : 11) * 3600000).toISOString() }));
  }
  await z.store.transaction(s => {
    for (const m of Object.values(s.messages)) Object.assign(m.sync!, { nativeFailed: true, redeliveries: 1 });
  });
  await z.fill();
  const batch = (await z.flush())!;
  assert.equal(batch.syncBatch.itemIds.length, 100);
  assert.equal(Object.keys(z.snap().syncQueues!.friday!.pending).length, 2);
});

test('mixed full cuts pay for every survivor group without borrowing from pending windows', async t => {
  const policies = { jarvis: policy, friday: policy }, hour = 3600000;
  const charge = (s: BridgeState) => Buffer.byteLength(serialize(s)) + completionReserve(s);
  for (const paths of [1, 5]) {
    const z = await durableFixture(paths); t.after(() => z.db.close());
    const from = paths === 1 ? 'jarvis' : 'friday', to = paths === 1 ? 'friday' : 'jarvis';
    const ids: string[] = [];
    for (let i = 0; i < 102; i++) {
      if (i && i % 10 === 0) z.advance(60001);
      const m = z.message(from, { class: 'digest', text: 'age ' + i, expiresAt: new Date(start + 23 * hour).toISOString() });
      await z.bridge.sendMessage(paths === 1 ? jarvis : friday, m);
      ids.push(m.id);
    }
    // Project the pending queue after a failed native attempt and zero,
    // one or two carrier expiries. Sender skew leaves even the oldest live.
    // Leave one of each younger cohort behind so neither window pays out.
    const now = z.clock();
    for (const [old, middle] of [[99, 0], [98, 1], [49, 50], [0, 99], [0, 100], [0, 0]] as const) {
      const s = z.snap();
      ids.forEach((id, i) => {
        const m = s.messages[id]!;
        const lapses = i < old ? 2 : i < old + middle || i === 100 ? 1 : 0;
        m.storedAt = now - (lapses === 2 ? 24 : 12) * hour - 1000 + i;
        m.sync!.queuedAt = m.storedAt;
        Object.assign(m.sync!, { nativeFailed: true, redeliveries: lapses + 1 });
        m.envelope.expiresAt = new Date(m.storedAt + 24 * hour + 240000).toISOString();
      });
      const before = charge(s);
      assert.ok(before <= MAX_STATE_BYTES);
      const cut = cutBatch(s, to, now, { reason: 'flush', policyIds: policies, deliver: true })!;
      assert.deepEqual(cut.syncBatch.itemIds, ids.slice(0, 100));
      assert.equal(Object.keys(s.syncQueues![to]!.pending).length, 2);
      const after = charge(s);
      assert.ok(after <= before, JSON.stringify({ paths, old, middle, before, after }));
      reconcileSync(s, to, policies, now + 12 * hour + 1);
      assert.ok(charge(s) <= after);
      assert.equal(Object.keys(s.syncQueues![to]!.pending).length, ids.length - old);
      assert.ok(ids.every(id => s.senderOutbox?.[id] && !s.receipts[id]));
    }
  }
});

test('rollback uses the funded batch when independent native failures would exceed capacity', async t => {
  const z = await durableFixture(5); t.after(() => z.db.close());
  const ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const m = z.message('friday', { class: 'digest', text: 'overflow ' + i, expiresAt: new Date(start + 23 * 3600000).toISOString() });
    await z.bridge.sendMessage(friday, m);
    ids.push(m.id);
  }
  z.bridge.wakeSync = () => [];
  await z.fill();
  const result = await z.bridge.flushSync();
  assert.equal(result.dispatch.length, 1);
  const s = z.snap(), batch = s.messages[result.dispatch[0]!]!;
  assert.deepEqual([...batch.syncBatch!.itemIds].sort(), [...ids].sort());
  assert.equal(batch.jobIds.length, 5);
  assert.ok(ids.every(id => !s.messages[id]!.jobIds.length && !s.receipts[id] && s.senderOutbox?.[id]));
});

test('urgent delivery precedes 100 native rollback FYIs and a degraded peer cannot take every slot', async t => {
  for (const native of [true, false]) {
    const z = await durableFixture(); t.after(() => z.db.close());
    for (let i = 0; i < 100; i++) {
      if (i && i % 10 === 0) z.advance(60001);
      const from = native ? 'jarvis' : 'friday';
      await z.bridge.sendMessage(native ? jarvis : friday, z.message(from, { text: 'work ' + i,
        ...(native ? { class: 'sync', expiresAt: new Date(start + 8 * 3600000).toISOString() } : {}) }));
    }
    z.advance(60001);
    if (native) {
      z.bridge.wakeSync = () => [];
      assert.equal((await z.bridge.flushSync()).dispatch.length, 100);
    }
    const urgent = await z.bridge.sendMessage(jarvis, z.message());
    assert.ok((await z.worker.run(urgent.jobIds[0]!)).transportAccepted);
    assert.deepEqual(z.hits, [urgent.messageId]);
  }
});

test('pre-outbox inventory and expiry leave room for an existing claim in legacy debt', async t => {
  const f = await readyFixture(), ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) f.advance(60001);
    ids.push((await f.bridge.sendMessage(jarvis, f.message())).messageId);
  }
  const first = ids[0]!, next = ids[1]!;
  const claim = await f.bridge.claim(friday, { messageId: first });
  const seeded = f.store.snapshot();
  delete seeded.senderOutbox; delete seeded.legacyUnresolved;
  for (const m of Object.values(seeded.messages)) delete m.reconciliation;
  seeded.padding = '';
  seeded.padding = 'x'.repeat(MAX_STATE_BYTES - 500000 - Buffer.byteLength(serialize(seeded)));
  assert.ok(completionReserve(seeded) > 500000);
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seeded, 1, keyIdentity(randomBytes(32)));
  const b = new Bridge({ store, clock: f.clock, dailyEnabled: true, wakeSync: () => ['jarvis', 'friday'],
    messagePolicyIds: { jarvis: policy, friday: policy } });
  await b.status(jarvis, { messageId: first });
  await b.read(friday, { messageId: next });
  assert.deepEqual((await b.flushSync()).dispatch, []);
  const inventory = () => store.transaction(s => Object.values(s.legacyUnresolved ?? {}));
  assert.equal((await inventory()).length, 100);
  assert.ok((await b.claim(friday, { messageId: next })).claimId);
  const done = await complete(b, friday, first, claim.claimId);
  assert.ok(done.ackMessageId);
  assert.equal((await complete(b, friday, first, claim.claimId)).ackMessageId, done.ackMessageId);
  f.advance(3600001);
  await b.flushSync();
  const pending = await inventory();
  assert.equal(pending.length, 99);
  assert.ok(pending.every(entry => entry.recoveryState === 'expired_unacknowledged'));
  assert.equal(await store.transaction(s => Object.values(s.messages).filter(m => m.envelope.kind === 'ack').length), 1);
});

test('legacy inventory and four claims share one decreasing debt across upgrade, replay and retention', async t => {
  const f = await readyFixture(), ids: string[] = [], claims: { messageId: string; claimId?: string }[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) f.advance(60001);
    ids.push((await f.bridge.sendMessage(jarvis, f.message())).messageId);
  }
  for (const messageId of ids.slice(0, 4))
    claims.push({ messageId, ...(await f.bridge.claim(friday, { messageId })) });
  const seed = f.store.snapshot();
  for (const [id, m] of Object.entries(seed.messages)) {
    m.retainUntil = seed.senderOutbox![id]!.urgent!.retainUntil;
    delete m.reconciliation;
  }
  delete seed.senderOutbox;
  const holds = ids.slice(-4);
  seed.legacyUnresolved = Object.fromEntries(holds.map(id => [id, {
    expiresAt: seed.messages[id]!.envelope.expiresAt!, recoveryState: 'needs_reconciliation' as const }]));
  const clock = f.clock();
  for (const free of [0, 14000, 24000, 30000, 500000]) {
    let now = clock;
    const { db, store } = sqlite(); t.after(() => db.close());
    seed.padding = '';
    seed.padding = 'x'.repeat(MAX_STATE_BYTES - free - Buffer.byteLength(serialize(seed)));
    store.seedForTest(seed, 1, keyIdentity(randomBytes(32)));
    const b = new Bridge({ store, clock: () => now, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
    let debt = Infinity, deficit = Infinity;
    const check = (completed = false) => {
      const document = store.inspect(store.status().revision!).document, size = Buffer.byteLength(document);
      const current: BridgeState = JSON.parse(document);
      const next = (protectedOnly: boolean) => Math.max(0, size + completionReserve(current, protectedOnly) - MAX_STATE_BYTES);
      assert.ok(size <= MAX_STATE_BYTES && next(false) <= debt && next(true) <= deficit);
      if (completed && deficit > 0) assert.ok(next(true) < deficit);
      debt = next(false); deficit = next(true);
      for (const id of holds) assert.ok(current.legacyUnresolved?.[id]);
      for (const id of ids.slice(4)) {
        assert.ok(current.messages[id] || current.legacyUnresolved?.[id]);
        assert.ok(!current.messageIds?.[id]?.confirmation);
      }
      return current;
    };
    check();
    await b.status(jarvis, { messageId: ids[0]! });
    check();
    await assert.rejects(b.sendMessage(friday, f.message('friday')), /bridge_store_capacity_reached/);
    if (deficit) await assert.rejects(b.claim(friday, { messageId: ids[4]! }), /bridge_store_capacity_reached/);
    if (free === 0) {
      const unchanged = check(), first = claims[0]!;
      await assert.rejects(complete(b, friday, first.messageId, first.claimId), /bridge_store_capacity_reached/);
      assert.deepEqual(check(), unchanged);
      continue;
    }
    for (const { messageId, claimId } of claims) {
      const input = { messageId, claimId, hostedEventId: 'e'.repeat(160), hostedTurnId: 't'.repeat(160) };
      const done = await b.complete(friday, input);
      assert.ok(done.ackMessageId);
      check(true);
      assert.equal((await b.complete(friday, input)).ackMessageId, done.ackMessageId);
      check();
    }
    const final = check();
    assert.equal(Object.values(final.messages).filter(m => m.envelope.kind === 'ack').length, 4);
    if (free === 14000) assert.equal(Object.keys(final.legacyUnresolved!).length, 4);
    now += 25 * 3600000;
    await b.flushSync();
    const expired = check();
    assert.deepEqual(Object.keys(expired.legacyUnresolved!).sort(), ids.slice(4).sort());
    assert.ok(Object.values(expired.legacyUnresolved!).every(entry => entry.recoveryState === 'expired_unacknowledged'));
  }
});

test('old confirmed pairs cannot take the last bytes needed by four unfinished claims', async t => {
  const f = await readyFixture(), done = new Map<string, string>(), claims = [];
  for (let i = 0; i < 46; i++) {
    if (i && i % 10 === 0) f.advance(60001);
    const { messageId } = await f.bridge.sendMessage(jarvis, f.message());
    const { claimId } = await f.bridge.claim(friday, { messageId });
    if (i >= 42) claims.push({ messageId, claimId });
    else done.set(messageId, (await complete(f.bridge, friday, messageId, claimId)).ackMessageId!);
  }
  const seed = f.store.snapshot();
  for (const [id, m] of Object.entries(seed.messages)) {
    if (seed.senderOutbox?.[id]?.urgent) m.retainUntil = seed.senderOutbox[id].urgent.retainUntil;
    delete m.reconciliation;
    delete seed.messageIds![id]!.confirmation;
  }
  delete seed.senderOutbox;
  seed.padding = '';
  seed.padding = 'x'.repeat(MAX_STATE_BYTES - 12000 - Buffer.byteLength(serialize(seed)));
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seed, 1, keyIdentity(randomBytes(32)));
  const b = new Bridge({ store, clock: f.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
  for (const { messageId, claimId } of claims) {
    const result = await b.complete(friday, { messageId, claimId, hostedEventId: 'e'.repeat(160), hostedTurnId: 't'.repeat(160) });
    assert.ok(result.ackMessageId);
    done.set(messageId, result.ackMessageId);
  }
  const [id] = done.keys();
  assert.equal((await b.status(jarvis, { messageId: id! })).deliveryState, 'receiver_confirmed');
  f.advance(25 * 3600000);
  await b.flushSync();
  const after = await store.transaction(s => s.messageIds!);
  for (const [key, ack] of done) assert.equal(after[key]?.confirmation?.ackId, ack);
});

test('old batch proofs share their original ACK while a live claim needs the last 8000 bytes', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const item = z.message('jarvis', { class: 'sync', subject: 'legacy-' + i,
      expiresAt: new Date(start + (i < 2 ? 14400000 : 21600000)).toISOString() });
    await z.bridge.sendMessage(jarvis, item);
    ids.push(item.id);
  }
  const batch = (await z.flush())!.envelope.id;
  z.advance(start + 14380000 - z.clock());
  await z.bridge.read(friday, { messageId: batch });
  const c = await z.bridge.claim(friday, { messageId: batch });
  const handledAt = new Date(z.clock()).toISOString();
  z.advance(20001);
  const old = await z.bridge.complete(friday, { messageId: batch, claimId: c.claimId,
    hostedEventId: null, hostedTurnId: null, syncItemDispositions: [
      { batchMessageId: batch, messageId: ids[0], disposition: 'handled', handledAt },
      { batchMessageId: batch, messageId: ids[1], disposition: 'skipped_expired' },
    ] });
  assert.ok(old.ackMessageId);
  const wake = await z.bridge.sendMessage(jarvis, z.message());
  const claim = await z.bridge.claim(friday, { messageId: wake.messageId });
  const seed = z.snap();
  assert.ok(!seed.receipts[ids[0]!] && !seed.receipts[ids[1]!]);
  for (const entry of Object.values(seed.messageIds!)) delete entry.confirmation;
  delete seed.senderOutbox;
  seed.padding = '';
  seed.padding = 'x'.repeat(MAX_STATE_BYTES - 8000 - Buffer.byteLength(serialize(seed)));
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seed, 1, keyIdentity(randomBytes(32)));
  const b = new Bridge({ store, clock: z.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
  const result = await complete(b, friday, wake.messageId, claim.claimId);
  assert.ok(result.ackMessageId);
  assert.equal((await complete(b, friday, wake.messageId, claim.claimId)).ackMessageId, result.ackMessageId);
  const during = await store.transaction(s => s);
  assert.ok(during.messages[old.ackMessageId]);
  assert.ok(!during.messageIds![ids[0]!]!.confirmation);
  assert.equal((await b.status(jarvis, { messageId: ids[0] })).deliveryState, 'receiver_confirmed');
  assert.notEqual((await b.status(jarvis, { messageId: ids[1] })).deliveryState, 'receiver_confirmed');
  z.advance(25 * 3600000);
  await b.flushSync();
  const after = await store.transaction(s => s.messageIds!);
  assert.ok(!after[ids[1]!]!.confirmation);
  for (const id of [ids[0]!, ...ids.slice(2)]) assert.equal(after[id]!.confirmation?.ackId, old.ackMessageId);
});

for (const source of ['replay', 'carrier', 'ack']) test('pruning space protects receipt work during queue cuts and reads: ' + source, async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  if (source === 'carrier') {
    for (let i = 0; i < 100; i++) {
      if (i && i % 10 === 0) z.advance(60001);
      await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: 'sync', subject: 'old' + i,
        expiresAt: new Date(start + 10 * 3600000).toISOString() }));
    }
    const old = (await z.flush())!.envelope.id;
    await z.bridge.read(friday, { messageId: old });
    await z.bridge.claim(friday, { messageId: old });
    // Leave 15 seconds on the old carrier when the new claim is taken.
    z.advance(10 * 3600000 - 3 * 60001 - 15000);
  }
  const sendGroup = async (group: string) => {
    for (let i = 0; i < 10; i++) await z.bridge.sendMessage(jarvis, z.message('jarvis', {
      class: 'sync', subject: group + i, expiresAt: new Date(z.clock() + 8 * 3600000).toISOString() }));
    z.advance(60001);
  };
  await sendGroup('claimed');
  const messageId = (await z.flush())!.envelope.id;
  await sendGroup('unread');
  const unread = (await z.flush())!.envelope.id;
  await sendGroup('pending');
  z.advance(2 * 3600000);
  await z.bridge.read(friday, { messageId });
  const { claimId } = await z.bridge.claim(friday, { messageId });
  if (source === 'carrier') z.advance(30000);
  const ack = source === 'ack' ? (await complete(z.bridge, friday, messageId, claimId)).ackMessageId : undefined;
  const seed = z.snap();
  // Isolate the carrier cleanup from retention of its rollback metadata.
  if (source === 'carrier') retainMessages(seed, z.clock());
  for (const [id, entry] of Object.entries(seed.senderOutbox!))
    Object.assign(entry, { envelope: undefined, envelopeRef: id });
  const actions = source === 'carrier' ? ['tick', 'inbox'] : source === 'ack' ? ['tick', 'read'] : ['direct', 'tick', 'inbox', 'read'];
  for (const action of actions) await t.test(action, async t => {
    const { db, store } = sqlite(); t.after(() => db.close());
    const row = structuredClone(seed);
    // Free enough for completion or optional presentation, but not both.
    const records = source === 'carrier' ? 0 : source === 'ack' ? (action === 'read' ? 6 : 22) : 45;
    for (let i = 0; i < records; i++) row.messageIds![randomUUID()] = { kind: 'status', hash: policy, until: z.clock() };
    const free = source === 'carrier' ? 3500 : source === 'ack' ? 10 : action === 'inbox' || action === 'tick' ? 4000 : 1600;
    assert.ok(completionReserve(row, true) > free);
    row.padding = '';
    row.padding = 'x'.repeat(MAX_STATE_BYTES - free - Buffer.byteLength(serialize(row)));
    store.seedForTest(row, 1, keyIdentity(randomBytes(32)));
    const policies = { jarvis: policy, friday: policy };
    const b = new Bridge({ store, clock: z.clock, dailyEnabled: true, wakeSync: () => ['friday'], messagePolicyIds: policies });
    if (action === 'tick') await b.flushSync();
    if (action === 'inbox') await b.inboxRead(friday);
    if (action === 'read') await assert.rejects(b.read(friday, { messageId: unread }), { code: 'bridge_store_capacity_reached' });
    if (ack) {
      assert.ok(!Object.values(row.receipts).some(r => r.state === 'claimed'));
      const worker = new DeliveryWorker({ store, clock: z.clock, enabled: true, accessAllowed: async () => true,
        messagePolicyIds: policies, policyId: policy, protector: z.protector, transport: async () => ({ status: 200 }) });
      assert.ok((await worker.run(row.messages[ack]!.jobIds[0]!)).transportAccepted);
    } else assert.ok((await complete(b, friday, messageId, claimId)).ackMessageId);
    const after = JSON.parse(store.inspect(store.status().revision!).document) as BridgeState;
    assert.equal(after.messages[unread]!.syncBatch!.offeredAt, undefined);
    assert.equal(Object.values(after.messages).filter(m => m.syncBatch).length, source === 'carrier' ? 3 : 2);
  });
});

test('an unread batch with an expired claim cannot spend a live completion’s space', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  for (let i = 0; i < 30; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: 'sync', subject: 'unread-' + i,
      expiresAt: new Date(start + 8 * 3600000).toISOString() }));
  }
  const batch = (await z.flush())!.envelope.id;
  const expired = await z.bridge.claim(friday, { messageId: batch });
  z.advance(60000);
  const { messageId } = await z.bridge.sendMessage(jarvis, z.message());
  const live = await z.bridge.claim(friday, { messageId });
  const seed = z.snap();
  assert.equal(seed.receipts[batch]!.leaseUntil, z.clock());
  assert.equal(seed.messages[batch]!.syncBatch!.offeredAt, undefined);
  for (const [id, entry] of Object.entries(seed.senderOutbox!))
    Object.assign(entry, { envelope: undefined, envelopeRef: id });
  for (const prune of [false, true]) for (const read of [false, true]) {
    const row = structuredClone(seed);
    if (prune) for (let i = 0; i < 22; i++)
      row.messageIds![randomUUID()] = { kind: 'status', hash: policy, until: z.clock() };
    row.padding = '';
    row.padding = 'x'.repeat(MAX_STATE_BYTES - (prune ? 100 : 3000) - Buffer.byteLength(serialize(row)));
    const { db, store } = sqlite(); t.after(() => db.close());
    store.seedForTest(row, 1, keyIdentity(randomBytes(32)));
    const b = new Bridge({ store, clock: z.clock, dailyEnabled: true, wakeSync: () => ['friday'],
      messagePolicyIds: { jarvis: policy, friday: policy } });
    if (read) await b.read(friday, { messageId: batch });
    assert.ok((await complete(b, friday, messageId, live.claimId)).ackMessageId);
    const after = JSON.parse(store.inspect(store.status().revision!).document) as BridgeState;
    assert.equal(after.receipts[batch]!.claimId, expired.claimId);
    const carrier = after.messages[batch]!.syncBatch!;
    assert.equal(carrier.offeredAt, undefined);
    assert.equal(carrier.presentedAt, undefined);
    assert.equal(carrier.livePresentedAt, undefined);
    assert.ok(carrier.itemIds.every(id => after.messages[id]!.sync!.livePresentedAt === undefined));
  }
});

test('an expired legacy batch retires under claim debt without reoffering its originals', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const item = z.message('jarvis', { class: 'digest', expiresAt: new Date(start + 23 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, item);
  const messageId = (await z.flush())!.envelope.id;
  await z.bridge.read(friday, { messageId });
  await z.bridge.claim(friday, { messageId });
  z.advance(12 * 3600000 + 1);
  for (let i = 0; i < 5; i++) {
    const wake = await z.bridge.sendMessage(jarvis, z.message());
    await z.bridge.claim(friday, { messageId: wake.messageId });
  }
  const seed = z.snap();
  delete seed.senderOutbox;
  delete seed.messages[messageId]!.syncBatch!.rollbackRetention;
  assert.ok(!seed.messages[messageId]!.syncBatch!.reclaimedAt);
  seed.padding = '';
  seed.padding = 'x'.repeat(MAX_STATE_BYTES - 20000 - Buffer.byteLength(serialize(seed)));
  assert.ok(completionReserve(seed, true) > 32000);
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seed, 1, keyIdentity(randomBytes(32)));
  const b = new Bridge({ store, clock: z.clock, dailyEnabled: true, wakeSync: () => ['friday'],
    messagePolicyIds: { jarvis: policy, friday: policy } });
  assert.deepEqual((await b.inboxRead(friday)).syncBatches, []);
  await b.flushSync();
  const s = await store.transaction(state => state);
  assert.ok(s.messages[messageId]!.syncBatch!.reclaimedAt);
  assert.equal(s.messages[item.id]!.reconciliation, 'batch');
  assert.equal(s.messages[item.id]!.sync!.batchId, messageId);
  assert.ok(!s.messageIds![item.id]!.confirmation);
});

for (const source of ['expired', 'native', 'damaged'] as const)
test('protected work and deferred queue recovery for ' + source + ' originals', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const policies = { jarvis: policy, friday: policy };
  const item = z.message('jarvis', { class: source === 'damaged' ? 'sync' : 'digest',
    subject: '\u0958'.repeat(198), expiresAt: new Date(start + (source === 'damaged' ? 10 : 23) * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, item);
  if (source === 'native') {
    const off = new Bridge({ store: z.store, clock: z.clock, dailyEnabled: true, wakeSync: () => [], messagePolicyIds: policies });
    await off.flushSync();
  } else {
    await z.flush();
    if (source === 'expired') z.advance(12 * 3600000 + 1);
  }
  const claims = [];
  for (let i = 0; i < 6; i++) {
    const { messageId } = await z.bridge.sendMessage(jarvis, z.message());
    const { claimId } = await z.bridge.claim(friday, { messageId });
    claims.push({ messageId, claimId });
  }
  // An unoffered attachment must never consume an unrelated claim's budget.
  let extra: string | undefined;
  if (source !== 'expired') {
    await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: 'sync', subject: 'other',
      expiresAt: new Date(z.clock() + 6 * 3600000).toISOString() }));
    extra = (await z.flush())!.envelope.id;
  }
  const seed = z.snap(), original = seed.messages[item.id]!, carrier = original.sync!.batchId;
  if (source === 'native') {
    assert.equal(original.sync!.via, 'native');
    for (const key of original.jobIds) seed.jobs[key]!.state = 'dead';
  } else if (source === 'damaged') {
    seed.messages[carrier!]!.syncBatch!.itemIds.push(randomUUID());
  }
  if (extra) seed.messages[claims[0]!.messageId]!.syncBatchIds = [extra];
  for (const [id, entry] of Object.entries(seed.senderOutbox!))
    Object.assign(entry, { envelope: undefined, envelopeRef: id });
  const free = source === 'damaged' ? completionReserve(seed) - 5000 : completionReserve(seed, true) - 12000;
  seed.padding = '';
  seed.padding = 'x'.repeat(MAX_STATE_BYTES - free - Buffer.byteLength(serialize(seed)));
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seed, 1, keyIdentity(randomBytes(32)));
  const b = new Bridge({ store, clock: z.clock, dailyEnabled: true, wakeSync: () => ['friday'], messagePolicyIds: policies });
  const messageId = claims[0]!.messageId;
  await b.read(friday, { messageId });
  if (extra) assert.equal(await store.transaction(s => s.messages[extra!]!.syncBatch!.offeredAt), undefined);
  const offered: string[] = [];
  const rotate = () => reofferOverdueJobs(store, async key => { offered.push(key); }, z.clock());
  if (source !== 'damaged') {
    const tick = await b.flushSync();
    assert.equal(tick.deferredForCapacity, true);
    const inbox = await b.inboxRead(friday);
    assert.ok('deferredForCapacity' in inbox && inbox.deferredForCapacity);
    assert.ok((await rotate()).deferred >= 6);
    assert.equal(offered.length, 0);
    assert.ok(await store.transaction(s => !s.receipts[item.id] && (!extra || !s.messages[extra]!.syncBatch!.offeredAt)));
  }
  for (const [index, c] of claims.entries()) {
    const done = await complete(b, friday, c.messageId, c.claimId);
    assert.ok(done.ackMessageId);
    if (index === 0 && source !== 'damaged') {
      const before = store.inspect(store.status().revision!).document;
      assert.equal((await rotate()).scheduled, 1);
      assert.equal(store.inspect(store.status().revision!).document, before, 'ACK hints leave claim space untouched');
      assert.deepEqual(offered, await store.transaction(s => s.messages[done.ackMessageId!]!.jobIds));
    }
  }
  assert.ok((await rotate()).scheduled >= 6);
  assert.ok(!(await b.flushSync()).deferredForCapacity);
  await b.inboxRead(friday);
  const recovered = await store.transaction(s => s);
  const next = recovered.messages[item.id]!.sync!.batchId;
  assert.ok(next && next !== carrier);
  assert.ok(recovered.messages[next]!.syncBatch!.itemIds.includes(item.id));
  assert.ok(!recovered.receipts[item.id] && !recovered.messageIds![item.id]!.confirmation);
});

test('a claimed batch can be read in debt and reclaimed legacy claims still fence every original', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: 'sync', subject: 'prior-' + i,
      expiresAt: new Date(start + 10 * 3600000).toISOString() }));
  }
  const messageId = (await z.flush())!.envelope.id;
  const { claimId } = await z.bridge.claim(friday, { messageId });
  for (const reclaimed of [false, true]) {
    if (reclaimed) {
      const urgent = await z.bridge.sendMessage(friday, z.message('friday'));
      await z.bridge.claim(jarvis, { messageId: urgent.messageId });
    }
    const seed = z.snap(), batch = seed.messages[messageId]!.syncBatch!;
    assert.equal(batch.offeredAt, undefined);
    if (reclaimed) {
      batch.reclaimedAt = z.clock();
      for (const id of batch.itemIds) {
        delete seed.messages[id]!.reconciliation;
        seed.messages[id]!.sync = { state: 'expired', expiredAt: z.clock() };
      }
    }
    const free = reclaimed ? 5000 : 180000;
    // Pad against the same lossless representation the recovery writer uses.
    const compact = structuredClone(seed);
    for (const [id, entry] of Object.entries(compact.senderOutbox!)) Object.assign(entry, { envelope: undefined, envelopeRef: id });
    compact.padding = '';
    compact.padding = 'x'.repeat(MAX_STATE_BYTES - free - Buffer.byteLength(serialize(compact)));
    const { db, store } = sqlite(); t.after(() => db.close());
    store.seedForTest(compact, 1, keyIdentity(randomBytes(32)));
    const b = new Bridge({ store, clock: z.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
    const budget = () => {
      const document = store.inspect(store.status().revision!).document;
      return Buffer.byteLength(document) + completionReserve(JSON.parse(document), true);
    };
    const before = budget();
    assert.ok(before > MAX_STATE_BYTES);
    if (reclaimed) {
      await b.status(jarvis, { messageId });
      assert.ok(budget() <= before);
      await store.transaction(s => {
        assert.ok(batch.itemIds.every(id => s.messages[id]?.reconciliation === 'batch' && !s.receipts[id]));
        assert.equal(s.receipts[messageId]?.state, 'claimed');
      });
    } else {
      await b.read(friday, { messageId });
      assert.ok(budget() <= before);
      const done = await complete(b, friday, messageId, claimId);
      assert.ok(done.ackMessageId);
      assert.equal((await complete(b, friday, messageId, claimId)).ackMessageId, done.ackMessageId);
      await store.transaction(s => assert.ok(batch.itemIds.every(id => s.receipts[id]?.batchAckMessageId === done.ackMessageId)));
    }
  }
});

test('only a shrinking claim deficit may spend folded legacy space above the claim budget', async t => {
  const f = await readyFixture(), claims = [];
  for (let i = 0; i < 2; i++) {
    const { messageId } = await f.bridge.sendMessage(jarvis, f.message());
    claims.push({ messageId, ...(await f.bridge.claim(friday, { messageId })) });
  }
  const seeded = f.store.snapshot(), folded = structuredClone(seeded);
  for (const [id, entry] of Object.entries(folded.senderOutbox!))
    Object.assign(entry, { envelope: undefined, envelopeRef: id });
  folded.padding = '';
  seeded.padding = 'x'.repeat(MAX_STATE_BYTES - 8000 - Buffer.byteLength(serialize(folded)));
  assert.ok(completionReserve(seeded, true) > 8000);
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seeded, 1, keyIdentity(randomBytes(32)));
  const b = new Bridge({ store, clock: f.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
  await assert.rejects(store.transaction(s => { s.other = 'unrelated growth'; }), /bridge_store_capacity_reached/);
  const acks = new Set<string>();
  for (const { messageId, claimId } of claims) {
    const done = await complete(b, friday, messageId, claimId);
    assert.ok(done.ackMessageId);
    assert.equal((await complete(b, friday, messageId, claimId)).ackMessageId, done.ackMessageId);
    acks.add(done.ackMessageId);
    const document = store.inspect(store.status().revision!).document;
    assert.ok(Buffer.byteLength(document) <= MAX_STATE_BYTES);
    if (acks.size === 1) assert.ok(Buffer.byteLength(document) + completionReserve(JSON.parse(document), true) > MAX_STATE_BYTES);
  }
  assert.equal(acks.size, 2);
  assert.equal(await store.transaction(s => Object.values(s.messages).filter(m => m.envelope.kind === 'ack').length), 2);
});

for (const [character, recoveries] of [['\u0958', 0], ['あ', 4], ['"', 0]] as const)
test('encoded queue slots survive standalone expiry at capacity, code point ' + character.codePointAt(0), async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const ids: string[] = [];
  for (let i = 0; i < 100; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const subject = character.repeat(197) + String(i).padStart(3, '0');
    const m = z.message('jarvis', { class: 'digest', subject, expiresAt: new Date(start + 23 * 3600000).toISOString() });
    await z.bridge.sendMessage(jarvis, m);
    ids.push(m.id);
  }
  z.advance(2 * 3600000);
  await z.fill();
  const [messageId] = (await z.bridge.flushSync()).dispatch;
  assert.ok(messageId);
  await z.bridge.markSyncDispatched([messageId]);
  if (recoveries) await z.bridge.read(friday, { messageId });
  for (let i = 0; i < recoveries; i++) {
    assert.ok((await z.worker.run(z.snap().messages[messageId]!.jobIds.at(-1)!)).transportAccepted);
    z.advance(5 * 60000 * 2 ** i + 1);
    assert.deepEqual((await z.bridge.flushSync()).dispatch, [messageId]);
    await z.bridge.markSyncDispatched([messageId]);
  }
  await z.fill();
  const batch = z.snap().messages[messageId]!;
  assert.equal(batch.syncBatch!.recovery?.generation ?? 0, recoveries);
  z.advance(Date.parse(batch.envelope.expiresAt!) - z.clock() + 1);
  await z.bridge.read(friday, { messageId: ids[0]! });
  const s = z.snap();
  assert.deepEqual(Object.values(s.syncQueues!.friday!.pending).sort(), [...ids].sort());
  assert.ok(ids.every(id => s.senderOutbox?.[id] && !s.receipts[id]));
  assert.ok(Buffer.byteLength(serialize(s)) + completionReserve(s) <= MAX_STATE_BYTES);
});

test('legacy space debt rejects new prearms and protects prior claims during other writes', async t => {
  const f = await readyFixture();
  const a = await f.bridge.sendMessage(jarvis, f.message());
  const b = await f.bridge.sendMessage(jarvis, f.message());
  const c = await f.bridge.claim(friday, { messageId: a.messageId });
  const seeded = f.store.snapshot();
  seeded.padding = '';
  const headroom = completionReserve(seeded, true);
  const compact = structuredClone(seeded);
  for (const [id, entry] of Object.entries(compact.senderOutbox!))
    Object.assign(entry, { envelope: undefined, envelopeRef: id });
  seeded.padding = 'x'.repeat(MAX_STATE_BYTES - Buffer.byteLength(serialize(compact)) - headroom);
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seeded, 1, keyIdentity(randomBytes(32)));
  let published = 0;
  const bridge = new Bridge({ store, clock: f.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy },
    prepareMessage: async () => { published++; } });
  await assert.rejects(bridge.sendMessage(jarvis, f.message()), /bridge_store_capacity_reached/);
  assert.equal(published, 0);
  await assert.rejects(store.transaction(s => {
    const j = s.jobs[b.jobIds[0]!]!;
    j.state = 'accepted'; j.acceptedAt = f.clock();
  }), /bridge_store_capacity_reached/);
  assert.equal(store.status().revision, 1);
  const result = await complete(bridge, friday, a.messageId, c.claimId);
  assert.ok(result.ackMessageId);
  assert.equal((await complete(bridge, friday, a.messageId, c.claimId)).ackMessageId, result.ackMessageId);
  assert.equal(await store.transaction(s => s.jobs[b.jobIds[0]!]!.state), 'pending');
});

test('a fallback offer and claim keep room for retention even in legacy storage debt', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const item = z.message('jarvis', { class: 'sync', expiresAt: new Date(start + 6 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, item);
  const messageId = (await z.flush())!.envelope.id;
  await z.bridge.read(friday, { messageId });
  const claim = await z.bridge.claim(friday, { messageId });
  const seeded = z.snap(), batch = seeded.messages[messageId]!.syncBatch!;
  assert.ok(batch.offeredAt && batch.presentedAt);
  // Restore the pre-protection deadlines, as on a fallback-cut carrier.
  for (const [id, until] of Object.entries(batch.rollbackRetention!)) seeded.messages[id]!.retainUntil = until;
  delete batch.rollbackRetention;
  seeded.padding = '';
  const compact = structuredClone(seeded);
  Object.assign(compact.senderOutbox![item.id]!, { envelope: undefined, envelopeRef: item.id });
  seeded.padding = 'x'.repeat(MAX_STATE_BYTES - Buffer.byteLength(serialize(compact)) - completionReserve(seeded, true));
  assert.ok(Buffer.byteLength(serialize(seeded)) + completionReserve(seeded) > MAX_STATE_BYTES);
  const { db, store } = sqlite(); t.after(() => db.close());
  store.seedForTest(seeded, 1, keyIdentity(randomBytes(32)));
  const bridge = new Bridge({ store, clock: z.clock, dailyEnabled: true, messagePolicyIds: { jarvis: policy, friday: policy } });
  await bridge.read(friday, { messageId });
  const held = await store.transaction(s => s.messages[messageId]!.syncBatch!.rollbackRetention);
  assert.deepEqual(Object.keys(held!).sort(), [item.id, messageId].sort());
  const done = await complete(bridge, friday, messageId, claim.claimId);
  assert.ok(done.ackMessageId);
  assert.equal((await complete(bridge, friday, messageId, claim.claimId)).ackMessageId, done.ackMessageId);
});

test('slot counts distinguish live batch item leases from expired reconciliation holds', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  const m = z.message('jarvis', { class: 'sync', expiresAt: new Date(start + 6 * 3600000).toISOString() });
  await z.bridge.sendMessage(jarvis, m);
  const batch = await z.flush();
  await z.bridge.claim(friday, { messageId: batch!.envelope.id });
  const s = z.snap();
  assert.equal(slotSnapshot(s, 1, z.clock()).counts.claimed, 2);
  assert.equal(slotSnapshot(s, 1, z.clock()).counts.uncertain, 0);
  assert.equal(slotSnapshot(s, 1, z.clock() + 60001).counts.uncertain, 2);
});

test('a partial overflow cut keeps room through both clock-skew digest expiries', async t => {
  const z = await durableFixture(); t.after(() => z.db.close());
  for (let i = 0; i < 101; i++) {
    if (i && i % 10 === 0) z.advance(60001);
    const sent = z.clock() + 240000;
    await z.bridge.sendMessage(jarvis, z.message('jarvis', { class: 'digest', text: 'extended ' + i,
      sentAt: new Date(sent).toISOString(), expiresAt: new Date(sent + 24 * 3600000).toISOString() }));
  }
  await z.fill();
  const first = await z.flush();
  assert.equal(first!.syncBatch.itemIds.length, 100);
  assert.equal(Object.keys(z.snap().syncQueues!.friday!.pending).length, 1);
  await z.fill(); z.advance(12 * 3600000 + 1);
  const next = await z.flush();
  assert.equal(next!.syncBatch.itemIds.length, 100);
  await z.fill(); z.advance(12 * 3600000 + 1);
  const last = await z.flush();
  assert.ok(last && last.syncBatch.itemIds.length > 1);
  assert.equal(Object.keys(z.snap().receipts).length, 0);
});
