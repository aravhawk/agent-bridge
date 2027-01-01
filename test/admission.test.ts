import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { Bridge } from '../src/bridge.ts';
import { MemoryStore } from '../src/store.ts';
import { BridgeError, SCOPES, VERIFIED_AUTHORIZATION } from '../src/policy.ts';
import { NativeEvents } from '../src/events.ts';
import { createProtector } from '../src/webhook.ts';
import { createMcpHandler } from './fixtures/probe-mcp.ts';
import type { McpEvents } from '../src/mcp.ts';
import type { TransportRequest, TransportResponse } from '../src/webhook.ts';
import type { BridgeState, Principal, VerifiedPrincipal } from '../src/types.ts';
import type { RpcResponse, ToolResponse } from './types.ts';

const start = Date.UTC(2026, 9, 19);
const policyId = 'c'.repeat(64);
const principal = (role: string) => Object.defineProperty<Principal>({ role, scopes: Object.values(SCOPES[role]!),
  principalKey: (role === 'atlas' ? 'a' : 'b').repeat(64) }, VERIFIED_AUTHORIZATION,
  { value: { policyId, expiresAt: start + 86400000 } }) as VerifiedPrincipal;
const atlas = principal('atlas'), relay = principal('relay');
const code = (name: string, status: number) => (e: unknown) => e instanceof BridgeError && e.code === name && e.status === status;
function fixture(snapshot?: BridgeState) {
  let time = start;
  const store = new MemoryStore(snapshot), clock = () => time;
  return { store, clock, bridge: new Bridge({ store, clock, messagePolicyIds: { atlas: policyId, relay: policyId } }), advance: (ms: number) => { time += ms; },
    probe: (role = 'atlas', extra: Record<string, unknown> = {}) => ({ id: randomUUID(), testId: 'AGENT-BRIDGE-SYNTHETIC',
      from: role, to: role === 'atlas' ? 'relay' : 'atlas', kind: 'probe',
      sentAt: new Date(time).toISOString(), marker: 'RN-SYNTHETIC-NO-ACTIONS', ...extra }) };
}
async function subscribe(f: ReturnType<typeof fixture>) {
  const events = new NativeEvents({ store: f.store, clock: f.clock, policyId, enabled: true,
    protector: createProtector(randomBytes(32)), transport: async (_url: string, request: TransportRequest): Promise<TransportResponse> => ({ status: 200,
      body: JSON.stringify({ challenge: JSON.parse(request.body).challenge }) }) });
  await events.subscribe(atlas, { name: 'bridge.message.received', arguments: { recipient: 'atlas' },
    delivery: { mode: 'webhook', url: 'https://callback.example.test/events',
      secret: 'whsec_' + randomBytes(32).toString('base64') } });
}
async function fill(f: ReturnType<typeof fixture>, who = atlas) {
  const probes = Array.from({ length: 10 }, () => f.probe(who.role));
  for (const p of probes) await f.bridge.send(who, p);
  return probes;
}

test('concurrent fresh IDs share one durable budget across bridge instances and restart', async () => {
  const f = fixture();
  const other = new Bridge({ store: f.store, clock: f.clock });
  const outcomes = await Promise.allSettled(Array.from({ length: 40 }, (_, i) =>
    (i % 2 ? other : f.bridge).send(atlas, f.probe())));
  assert.equal(outcomes.filter(x => x.status === 'fulfilled').length, 10);
  for (const x of outcomes.filter(x => x.status === 'rejected')) assert.ok(code('message_rate_limited', 429)(x.reason));
  const snapshot = f.store.snapshot();
  assert.equal(Object.keys(snapshot.messages).length, 10);
  assert.equal(Object.keys(snapshot.jobs).length, 10);
  assert.equal(snapshot.probeAdmissions!.atlas!.length, 10);
  const restarted = fixture(snapshot);
  await assert.rejects(restarted.bridge.send(atlas, restarted.probe()), code('message_rate_limited', 429));
});

test('rolling admission expires each entry at 60 seconds without a fixed-window double burst', async () => {
  const f = fixture();
  for (let i = 0; i < 5; i++) await f.bridge.send(atlas, f.probe());
  f.advance(30000);
  for (let i = 0; i < 5; i++) await f.bridge.send(atlas, f.probe());
  f.advance(29999);
  await assert.rejects(f.bridge.send(atlas, f.probe()), code('message_rate_limited', 429));
  f.advance(1);
  for (let i = 0; i < 5; i++) await f.bridge.send(atlas, f.probe());
  await assert.rejects(f.bridge.send(atlas, f.probe()), code('message_rate_limited', 429));
  assert.equal(f.store.snapshot().probeAdmissions!.atlas!.length, 10);
});

test('exact duplicates bypass a full budget, survive freshness expiry, and conflicts remain conflicts', async () => {
  const f = fixture(); const probes = await fill(f);
  const snapshot = f.store.snapshot();
  const reordered = Object.fromEntries(Object.entries(probes[0]!).reverse());
  const duplicates = await Promise.all(Array.from({ length: 15 }, () => f.bridge.send(atlas,
    { ...reordered, id: reordered.id!.toUpperCase() })));
  assert.ok(duplicates.every(x => x.duplicate));
  await assert.rejects(f.bridge.send(atlas, { ...probes[0], sentAt: new Date(start + 1).toISOString() }),
    code('message_id_conflict', 409));
  assert.deepEqual(f.store.snapshot(), snapshot);
  f.advance(300001);
  assert.equal((await f.bridge.send(atlas, probes[0])).duplicate, true);
  assert.deepEqual(f.store.snapshot(), snapshot);
});

test('invalid envelopes and failed insertion do not spend admission or create jobs', async () => {
  const f = fixture();
  await assert.rejects(f.bridge.send(atlas, f.probe('atlas', { unexpected: 'data' })), code('invalid_envelope', 400));
  await assert.rejects(f.bridge.send({ ...atlas, scopes: [] }, f.probe()), code('insufficient_scope', 403));
  await assert.rejects(f.bridge.send(relay, f.probe('relay')), code('recipient_subscription_required', 503));
  assert.equal(f.store.snapshot().probeAdmissions, undefined);
  assert.deepEqual(f.store.snapshot().messages, {});
  assert.deepEqual(f.store.snapshot().jobs, {});
  await fill(f);
});

test('sender roles have independent bounded budgets and receipt ACKs do not consume probe admission', async () => {
  const f = fixture(); await subscribe(f);
  const probes = await fill(f);
  await fill(f, relay);
  for (const who of [atlas, relay]) {
    await assert.rejects(f.bridge.send(who, f.probe(who.role)), code('message_rate_limited', 429));
  }
  const budgets = f.store.snapshot().probeAdmissions;
  const claim = await f.bridge.claim(relay, { messageId: probes[0]!.id });
  const completed = await f.bridge.complete(relay, { messageId: probes[0]!.id, claimId: claim.claimId,
    hostedEventId: null, hostedTurnId: null });
  assert.ok(completed.ackMessageId);
  assert.deepEqual(f.store.snapshot().probeAdmissions, budgets);
  const ackClaim = await f.bridge.claim(atlas, { messageId: completed.ackMessageId });
  const ackReceipt = await f.bridge.complete(atlas, { messageId: completed.ackMessageId,
    claimId: ackClaim.claimId, hostedEventId: null, hostedTurnId: null });
  assert.equal(ackReceipt.ackMessageId, null);
  assert.equal(Object.values(f.store.snapshot().messages).filter(m => m.envelope.kind === 'ack').length, 1);
  assert.deepEqual(Object.keys(budgets!).sort(), ['atlas', 'relay']);
});

test('authenticated MCP surfaces 429 without scheduling another job, and duplicate retry still succeeds', async () => {
  const f = fixture(); const probes = await fill(f); let schedules = 0;
  const handler = createMcpHandler({ enabled: true, verify: async () => atlas, bridge: f.bridge, events: {} as McpEvents,
    scheduleJobs: async () => { schedules++; } });
  const call = (input: object) => handler(new Request('https://bridge.example.test/mcp', { method: 'POST',
    headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1,
      method: 'tools/call', params: { name: 'bridge_send', arguments: input } }) }));
  const limited = await call(f.probe());
  assert.equal(limited.status, 429);
  assert.equal((await limited.json() as RpcResponse).error.message, 'message_rate_limited');
  assert.equal(schedules, 0);
  const duplicate = await call(probes[0]!);
  assert.equal(duplicate.status, 200);
  assert.equal((await duplicate.json() as ToolResponse).result.structuredContent.duplicate, true);
});
