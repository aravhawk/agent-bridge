// Release qualification: the exact live-baseline Worker bundle, then the
// candidate, then the baseline again (rollback), all in real workerd on ONE
// persisted SQLite Durable Object, through the unchanged Vercel frontend and
// effects adapter. Synthetic keys, identities and traffic only.
//
// Needs BRIDGE_BASELINE_DIR: a checkout of the live Worker source with its own
// dependencies and built bundle (CI builds it; see .github/workflows/ci.yml):
//   use the pnpm import and hoisted installation in Worker release qualification.
// Skipped when unset. Legacy history is written by the baseline's own source
// with a controlled clock; the Workers then run on the real clock.
import test from 'node:test';
import assert from 'node:assert/strict';
import { sqlite } from './fixtures/sqlite.ts';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { readFile, cp } from 'node:fs/promises';
import { join } from 'node:path';
import { Webhook } from 'standardwebhooks';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions, Response as MFResponse } from 'miniflare';
import { createAccessVerifier, authorizationPolicyId, SCOPES } from '../src/policy.ts';
import { resourceFor } from '../src/resource.ts';
import { ISSUER as issuer } from './fixtures/provider.ts';
import { createCloudflareFrontend } from '../cloudflare/frontend.ts';
import { createEffectHandler } from '../cloudflare/effects.ts';
import { QSTASH_TICK_BODY } from '../src/qstash.ts';
import { TOPIC } from '../src/queue.ts';
import { keyIdentity, makeTransfer, MAX_STATE_BYTES } from '../cloudflare/sqlite-store.ts';
import { completionReserve } from '../src/completion-capacity.ts';
import { appendDeliveryJobs } from '../src/events.ts';
import { TaskKernel } from '../src/tasks.ts';
import { emptyState } from '../src/store.ts';
import { LegacyCarriers } from './fixtures/legacy-carriers.ts';
import { nextFlushBoundary } from '../src/sync.ts';
import { MESSAGE_PROTOCOL } from '../src/messages.ts';
import type { QueuePayload, QueueMetadata } from '../src/queue.ts';
import type { Fetcher } from '../cloudflare/protocol.ts';
import type { BridgeState, VerifiedPrincipal } from '../src/types.ts';
import { tempDir } from './fixtures/temp.ts';

// The live Worker's source (0e2dfb0; its Worker bundle equals beeec65's).
const BASELINE_SHA256 = 'de54023ad676e0859a202ca36e61688d50db538b2b9d818ae670c6f3f4677931';
const baseline = process.env.BRIDGE_BASELINE_DIR;
const HOUR = 3600000, MINUTE = 60000;
const gatewayKey = '1'.repeat(64), migrationKey = '2'.repeat(64), effectKey = '3'.repeat(64), storageKey = randomBytes(32);
const environment = { BRIDGE_SUBSCRIPTION_STORAGE_KEY: storageKey.toString('base64'), BRIDGE_OAUTH_ISSUER: issuer,
  BRIDGE_ALLOWED_SUBJECT: 'fixture', BRIDGE_OAUTH_CONTRACT_VERIFIED: 'true', BRIDGE_DELIVERY_ENABLED: 'true', BRIDGE_SUBSCRIPTIONS_ENABLED: 'true',
  FRIDAY_WEBHOOK_URL: 'https://receiver.example.test/events', FRIDAY_WEBHOOK_KEY: 'fixture-webhook-key', FRIDAY_WEBHOOK_CONTRACT_VERIFIED: 'true',
  FRIDAY_RECEIVER_ID: 'jarvis-friday-bridge-inbox', BRIDGE_RECEIVER_POLICY: 'inbox-v1', BRIDGE_WAKE_SYNC_RECIPIENTS: 'jarvis,friday',
  QSTASH_CURRENT_SIGNING_KEY: 'sig_SYNTHETIC_CURRENT_123456', QSTASH_NEXT_SIGNING_KEY: 'sig_SYNTHETIC_NEXT_123456',
  BRIDGE_QSTASH_DESTINATION_URL: 'https://jarvis-friday-bridge.aravhawk.com/api/cron' };
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');
const iso = (ms: number) => new Date(ms).toISOString();
const peer = (role: string) => role === 'jarvis' ? 'friday' : 'jarvis';

async function candidateBundle() {
  // The options of scripts/build-cloudflare.ts.
  const out = await build({ entryPoints: ['cloudflare/worker.ts'], bundle: true, write: false, format: 'esm', platform: 'node', target: 'es2024',
    external: ['cloudflare:workers', 'node:*'], alias: { pg: './cloudflare/no-postgres.ts' },
    banner: { js: "import { createRequire } from 'node:module'; const require = createRequire('/worker.js');" }, logLevel: 'warning' });
  return out.outputFiles[0]!.text;
}
function worker(script: string, persist: string, outbound: Fetcher, grant?: string) {
  const options = convertV4MiniflareOptions({ modules: true, script, compatibilityDate: '2026-11-16', compatibilityFlags: ['nodejs_compat', 'enable_nodejs_http_modules'],
    cf: false, host: '127.0.0.1', inspectorHost: '127.0.0.1', durableObjects: { BRIDGE: { className: 'BridgeObject', useSQLite: true } }, durableObjectsPersist: persist,
    bindings: { GATEWAY_KEY: gatewayKey, MIGRATION_KEY: migrationKey, EFFECT_KEY: effectKey, EFFECT_ENDPOINT: 'https://effects.example.test/api/bridge-effects',
      STORE_IDENTITY: 'test:cloudflare', RUNTIME_ENV: JSON.stringify({ ...environment, BRIDGE_RECEIPT_RECONCILIATION: grant }) },
    outboundService: async request => { const r = await outbound(request as unknown as Request);
      return new MFResponse(await r.text(), { status: r.status, headers: Object.fromEntries(r.headers) }); } });
  return new Miniflare({ ...options, resourcePersistencePath: join(persist, 'shared'), isolatedResourcePersistencePath: join(persist, 'isolated'),
    enableDevRegistry: false, telemetry: { enabled: false } });
}

type Out = Record<string, any>;
test('Worker release: baseline -> candidate -> baseline on one SQLite Durable Object keeps reads, claims, ACKs, retention and retries bounded',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set (CI builds the live baseline)' }, async () => {
  const oldScript = await readFile(join(baseline!, 'dist-cloudflare/worker.js'), 'utf8'), newScript = await candidateBundle();
  assert.equal(sha256(oldScript), BASELINE_SHA256, 'exact live baseline bundle');
  console.log('candidate bundle sha256', sha256(newScript));
  const Old = { bridge: await import(join(baseline!, 'src/bridge.ts')), policy: await import(join(baseline!, 'src/policy.ts')),
    events: await import(join(baseline!, 'src/events.ts')), webhook: await import(join(baseline!, 'src/webhook.ts')) };

  // Synthetic identities.
  const { publicKey, privateKey } = await generateKeyPair('RS256'); const jwk = await exportJWK(publicKey); jwk.kid = 'synthetic'; jwk.alg = 'RS256';
  const N = Date.now(), tokens: Record<string, string> = {}, real: Record<string, VerifiedPrincipal> = {};
  for (const role of ['jarvis', 'friday']) {
    tokens[role] = await new SignJWT({ scope: Object.values(SCOPES[role]!).join(' ') }).setProtectedHeader({ alg: 'RS256', kid: 'synthetic' })
      .setIssuer(issuer).setSubject('fixture').setAudience(resourceFor(role)).setIssuedAt().setExpirationTime(Math.floor(N / 1000) + 86400).sign(privateKey);
    real[role] = await createAccessVerifier({ issuer, audience: resourceFor(role), role, subject: 'fixture', keyResolver: () => Promise.resolve(publicKey) })(
      new Request(resourceFor(role), { headers: { authorization: 'Bearer ' + tokens[role] } }));
  }
  const policies = Object.fromEntries(['jarvis', 'friday'].map(role => [role, authorizationPolicyId({ issuer, audience: resourceFor(role), role, subject: 'fixture' })]));

  // ---- Legacy history written by the BASELINE source, ending 11.5h before now ----
  // Per direction: X queued at T, rides WAKE W at T+1h (batch B1, never read),
  // Y queued at T+10.5h, missed ticks, flush at T+12.5h cuts B2 (Y) and rehomes
  // B1 into it. B1 lapses at T+13h; X expired at T+6h; X's content retention
  // ends at T+24h, just before now, while B2 stays live until T+24h30m.
  const T = N - 24 * HOUR - 2 * MINUTE;
  let clock = T; const source = sqlite(); source.store.seedForTest(emptyState(), 1, keyIdentity(storageKey));
  const oldWho = (role: string) => Object.defineProperty({ role, scopes: Object.values(Old.policy.SCOPES[role]), principalKey: real[role]!.principalKey },
    Old.policy.VERIFIED_AUTHORIZATION, { value: { policyId: policies[role], expiresAt: N + 86400000 } });
  const secret = 'whsec_' + randomBytes(32).toString('base64');
  await new Old.events.NativeEvents({ store: source.store, protector: Old.webhook.createProtector(storageKey), policyId: policies.jarvis, clock: () => clock, enabled: true,
    transport: async (_u: string, r: { body: string }) => ({ status: 200, body: JSON.stringify({ challenge: JSON.parse(r.body).challenge }) }) })
    .subscribe(oldWho('jarvis'), { name: Old.events.EVENT_NAME, arguments: { recipient: 'jarvis' }, ttlMs: null,
      delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret } });
  const seed = new Old.bridge.Bridge({ store: source.store, clock: () => clock, messagePolicyIds: policies, dailyEnabled: true, wakeSync: () => ['jarvis', 'friday'] });
  const draft = (from: string, at: number, extra: Out = {}) => ({ protocol: MESSAGE_PROTOCOL, id: randomUUID(), from, to: peer(from), kind: 'status', route: 'inbox',
    threadId: randomUUID(), text: 'Synthetic ' + randomUUID(), sentAt: iso(at), expiresAt: iso(at + HOUR), ...extra });
  const legacy: Record<string, { x: string; w: string; y: string }> = {};
  for (const from of ['jarvis', 'friday']) legacy[from] = { x: '', w: '', y: '' };
  for (const from of ['jarvis', 'friday']) { const m = draft(from, T, { class: 'sync', subject: 'x-' + from, expiresAt: iso(T + 6 * HOUR) }); await seed.sendMessage(oldWho(from), m); legacy[from]!.x = m.id; }
  clock = T + HOUR;
  for (const from of ['jarvis', 'friday']) { const m = draft(from, clock, { kind: 'message' }); await seed.sendMessage(oldWho(from), m); legacy[from]!.w = m.id; }
  clock = T + 10.5 * HOUR;
  for (const from of ['jarvis', 'friday']) { const m = draft(from, clock, { class: 'sync', subject: 'y-' + from, expiresAt: iso(T + 16 * HOUR) }); await seed.sendMessage(oldWho(from), m); legacy[from]!.y = m.id; }
  clock = T + 12.5 * HOUR; await seed.flushSync();

  // ---- Synthetic Vercel side: effects adapter, queue and receivers ----
  const publications: QueuePayload[] = [], notified: { to: string; messageId: string }[] = [], effectErrors: string[] = []; let unexpected = 0;
  const effects = createEffectHandler({ key: effectKey, env: environment, queue: { send: async (_topic, payload, opts) => { if (!opts.idempotencyKey.startsWith('urgent:')) publications.push(payload); } },
    transport: async (url, r) => { const body = JSON.parse(r.body);
      if (url === 'https://callback.example.test/events') { new Webhook(secret).verify(r.body, r.headers); notified.push({ to: 'jarvis', messageId: body.data?.messageId }); }
      else { assert.equal(new Headers(r.headers).get('authorization'), 'Bearer fixture-webhook-key'); notified.push({ to: 'friday', messageId: body.data?.messageId || body.messageId }); }
      return { status: 200, body: '' }; } });
  const outbound: Fetcher = async request => { const u = new URL(request.url);
    if (u.origin === issuer && u.pathname === '/.well-known/jwks.json') return Response.json({ keys: [jwk] });
    if (u.origin === 'https://effects.example.test') { const r = await effects(request); if (!r.ok) effectErrors.push(await r.clone().text()); return r; }
    unexpected++; return new Response(null, { status: 503 }); };
  const dir = tempDir('bridge-worker-rollback-');
  let mf = worker(oldScript, dir, outbound);
  const frontend = () => createCloudflareFrontend({ endpoint: 'https://gateway.example.test', key: gatewayKey, fetcher: async request => {
    const r = await mf.dispatchFetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body: await request.text() });
    return new Response(await r.text(), { status: r.status, headers: Object.fromEntries(r.headers) }); } });
  const admin = async (command: unknown): Promise<Out> => (await mf.dispatchFetch('https://gateway.example.test/migration',
    { method: 'POST', headers: { authorization: 'Bearer ' + migrationKey }, body: JSON.stringify(command) })).json() as Promise<Out>;
  const state = async (): Promise<BridgeState> => { const { revision } = await admin({ operation: 'status' });
    return JSON.parse((await admin({ operation: 'inspect', revision })).document as string) as BridgeState; };
  const call = async (role: string, name: string, args: unknown): Promise<{ isError: boolean; out: Out }> => {
    const r = await frontend().fetch(new Request(resourceFor(role), { method: 'POST', headers: { authorization: 'Bearer ' + tokens[role], 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) }));
    assert.equal(r.status, 200); const body = await r.json() as Out; assert.equal(body.error, undefined);
    return { isError: !!body.result.isError, out: body.result.structuredContent as Out }; };
  const rpc = async (role: string, name: string, args: unknown) => { const r = await call(role, name, args); assert.equal(r.isError, false, name + ' ' + JSON.stringify(r.out)); return r.out; };
  // Every publication is consumed twice (at-least-once), which settles its job.
  const drain = async () => { let n = 0; while (publications.length) { assert.ok(++n < 100); const payload = publications.shift()!;
    if (Object.hasOwn(payload, 'cleanupMessageId')) continue;
    const md: QueueMetadata = { topicName: TOPIC, region: 'iad1', deliveryCount: 1, messageId: 'q_' + randomUUID(), createdAt: new Date(), expiresAt: new Date(Date.now() + HOUR) };
    await frontend().consume(payload, md); await frontend().consume(payload, md); } };
  const signedTick = async (jti: string) => { const secs = Math.floor(Date.now() / 1000);
    const signature = await new SignJWT({ iss: 'Upstash', sub: environment.BRIDGE_QSTASH_DESTINATION_URL, iat: secs, nbf: -1, exp: secs + 300, jti,
      body: createHash('sha256').update(QSTASH_TICK_BODY).digest('base64url') }).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode(environment.QSTASH_CURRENT_SIGNING_KEY));
    return async () => { const r = await frontend().fetch(new Request(environment.BRIDGE_QSTASH_DESTINATION_URL, { method: 'POST', headers: { 'upstash-signature': signature }, body: QSTASH_TICK_BODY }));
      assert.equal(r.status, 200); const out = await r.json() as Out; await drain(); return out; }; };
  const unsettled = (s: BridgeState) => Object.values(s.jobs).filter(j => j.state === 'pending' || j.state === 'leased').length;
  // Read, claim, complete naming the batches this claim may handle; the replay returns the same ACK.
  const handle = async (role: string, id: string) => {
    const read = await rpc(role, 'bridge_read', { messageId: id }), claim = await rpc(role, 'bridge_receipt_claim', { messageId: id });
    const syncBatchIds = ((read.syncBatches || []) as Out[]).map(b => b.messageId as string).filter(b => b === id || (claim.syncBatchIds as string[] | undefined)?.includes(b));
    const args = { messageId: id, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, ...(syncBatchIds.length ? { syncBatchIds } : {}) };
    const done = await rpc(role, 'bridge_receipt_complete', args), again = await rpc(role, 'bridge_receipt_complete', args);
    assert.equal(again.duplicate, true); assert.equal(again.ackMessageId, done.ackMessageId); assert.ok(done.ackMessageId);
    return { read, ack: done.ackMessageId as string }; };
  // The ACK reaches the original sender at once, names the original, and is terminal.
  let acks = 0;
  const confirmAck = async (ack: string, original: string, sender: string) => {
    await drain(); assert.ok(notified.some(n => n.messageId === ack && n.to === sender), 'ACK delivered to ' + sender);
    const read = await rpc(sender, 'bridge_read', { messageId: ack }); assert.equal(read.envelope.kind, 'ack'); assert.equal(read.envelope.correlationId, original);
    const status = await rpc(sender, 'bridge_status', { messageId: original }); assert.equal(status.receiptCompleted, true); assert.equal(status.ackMessageId, ack);
    const before = notified.length, c = await rpc(sender, 'bridge_receipt_claim', { messageId: ack });
    const end = await rpc(sender, 'bridge_receipt_complete', { messageId: ack, claimId: c.claimId, hostedEventId: null, hostedTurnId: null });
    assert.equal(end.ackMessageId, null); await drain(); assert.equal(notified.length, before); acks++; };
  const wakeRoundTrip = async () => { for (const from of ['jarvis', 'friday']) {
    const m = draft(from, Date.now(), { kind: 'message', class: 'wake' }); await rpc(from, 'bridge_message_send', m); await drain();
    assert.ok(notified.some(n => n.messageId === m.id && n.to === peer(from)), 'immediate WAKE delivery');
    await confirmAck((await handle(peer(from), m.id)).ack, m.id, from); } };
  const b2Of = (s: BridgeState, from: string) => Object.values(s.messages).find(m => m.syncBatch?.itemIds.includes(legacy[from]!.y))!;
  const b1Of = (s: BridgeState, from: string) => Object.values(s.messages).find(m => m.syncBatch?.itemIds.includes(legacy[from]!.x))!;

  try {
    // ======== Baseline Worker: activates the legacy document ========
    const transfer = source.store.freeze(source.store.status().revision!, 'test:cloudflare');
    assert.ok((await admin({ operation: 'import', transfer })).mode); await admin({ operation: 'activate', handoff: transfer.handoff, revision: transfer.revision });
    const legacyState = await state();
    for (const from of ['jarvis', 'friday']) {
      const b1 = b1Of(legacyState, from), b2 = b2Of(legacyState, from);
      assert.ok(b1 && b2 && b1 !== b2, 'legacy B1/B2'); assert.ok(b2.syncBatchIds?.includes(b1.envelope.id), 'B1 rehomed into the live B2');
    }
    const revBaseline = (await admin({ operation: 'status' })).revision as number;
    await mf.dispose();

    // ======== Candidate Worker, same SQLite directory ========
    mf = worker(newScript, dir, outbound);
    assert.equal((await admin({ operation: 'status' })).revision, revBaseline, 'same document after the code swap');
    // Real signed scheduled flush on the real clock: reclaims B1 (lapsed) and settles the legacy outbox.
    const tickA = await signedTick('tick_A'), first = await tickA();
    assert.equal((await tickA()).status, 'duplicate_tick'); let s = await state();
    assert.equal(unsettled(s), 0, 'all delivery jobs settled after the flush and queue drain');
    for (const from of ['jarvis', 'friday']) {
      const x = s.messages[legacy[from]!.x]!, b1 = b1Of(s, from);
      assert.equal(x.sync!.state, 'expired'); assert.ok(b1.syncBatch!.reclaimedAt);
      // Retention a rolled-back Worker honors: X outlives the batch that presents it.
      assert.ok((x.retainUntil as number) >= (b1.retainUntil as number), 'expired item retained as long as its batch');
      const claim = await call(peer(from), 'bridge_receipt_claim', { messageId: x.envelope.id }); assert.equal(claim.isError, true); assert.equal(claim.out.error, 'sync_item_expired');
      assert.equal((await rpc(from, 'bridge_status', { messageId: x.envelope.id })).sync.state, 'expired');
    }
    const jobsAfterA = Object.keys(s.jobs).length;
    const tickB = await signedTick('tick_B'); await tickB(); s = await state();
    assert.equal(Object.keys(s.jobs).length, jobsAfterA, 'a second flush with nothing due creates no delivery'); void first;
    await wakeRoundTrip();
    // Promoted digest: bounded like a promoted SYNC; within the bound it is an immediate WAKE.
    const handoff = (hours: number) => draft('jarvis', Date.now(), { kind: 'handoff_request', class: 'digest', expiresAt: iso(Date.now() + hours * HOUR) });
    const long = await call('jarvis', 'bridge_message_send', handoff(20)); assert.equal(long.isError, true); assert.equal(long.out.error, 'invalid_message_lifetime');
    const short = handoff(11); const sent = await rpc('jarvis', 'bridge_message_send', short); assert.equal(sent.class, 'wake'); await drain();
    assert.ok(notified.some(n => n.messageId === short.id && n.to === 'friday')); await confirmAck((await handle('friday', short.id)).ack, short.id, 'jarvis');
    // Thread-scoped dedupe: the same subjectless line in two threads stays two items.
    const text = 'Same routine line, two threads';
    const t1 = draft('jarvis', Date.now(), { class: 'sync', text, expiresAt: iso(Date.now() + 6 * HOUR) }), t2 = draft('jarvis', Date.now(), { class: 'sync', text, expiresAt: iso(Date.now() + 6 * HOUR) });
    await rpc('jarvis', 'bridge_message_send', t1); await rpc('jarvis', 'bridge_message_send', t2);
    const inbox = await rpc('friday', 'bridge_inbox_read', {});
    const items = (inbox.syncBatches as Out[]).flatMap(b => (b.items as Out[]).map(i => i.messageId as string));
    assert.ok(items.includes(t1.id) && items.includes(t2.id), 'both threads delivered');
    const tb = (inbox.syncBatches as Out[]).find(b => (b.items as Out[]).some(i => i.messageId === t1.id))!.messageId as string;
    await confirmAck((await handle('friday', tb)).ack, tb, 'jarvis');
    // Left for the baseline: a queued digest-lane item and a queued exact repeat.
    const digest = draft('friday', Date.now(), { class: 'digest', subject: 'digest-left', expiresAt: iso(Date.now() + 23 * HOUR) });
    assert.equal((await rpc('friday', 'bridge_message_send', digest)).delivery, 'batched');
    const repeatThread = randomUUID(), repeats: string[] = [];
    for (let i = 0; i < 2; i++) { const m = draft('friday', Date.now(), { class: 'sync', text: 'Queued repeat', threadId: repeatThread, expiresAt: iso(Date.now() + 6 * HOUR) });
      await rpc('friday', 'bridge_message_send', m); repeats.push(m.id); }
    s = await state(); assert.equal(s.messages[repeats[0]!]!.sync!.collapsedInto, repeats[1]); assert.equal(s.messages[repeats[1]!]!.sync!.repeatCount, 2);
    const revCandidate = (await admin({ operation: 'status' })).revision as number;
    await mf.dispose();

    // ======== Baseline Worker again (rollback), same directory ========
    mf = worker(oldScript, dir, outbound);
    assert.equal((await admin({ operation: 'status' })).revision, revCandidate);
    // Known: the baseline refuses class digest, even an exact replay of an accepted one. Senders stay off digest during the soak.
    const replay = await call('friday', 'bridge_message_send', digest); assert.equal(replay.isError, true); assert.equal(replay.out.error, 'invalid_message');
    assert.equal((await (await signedTick('tick_B'))()).status, 'duplicate_tick', 'candidate-recorded tick honored after rollback');
    const tickC = await signedTick('tick_C'); await tickC(); s = await state();       // baseline retention runs here
    assert.equal(unsettled(s), 0);
    for (const from of ['jarvis', 'friday']) {
      const to = peer(from), b2 = b2Of(s, from).envelope.id;
      assert.ok(s.messages[legacy[from]!.x], 'expired item survives baseline retention while its batch is presented');
      // The still-live legacy batch reads, presents the expired item, and completes with one ACK.
      const { read, ack } = await handle(to, b2);
      const shown = (read.syncBatches as Out[]).flatMap(b => b.items as Out[]).find(i => i.messageId === legacy[from]!.x)!;
      assert.equal(shown.expired, true); assert.equal(shown.text, '');
      await confirmAck(ack, b2, from);
      const refused = await call(to, 'bridge_receipt_claim', { messageId: legacy[from]!.x }); assert.equal(refused.isError, true, 'expired item stays unclaimable');
    }
    // Candidate-queued data (a digest-lane item and a collapsed repeat) rode the
    // baseline's read of the legacy batch and was acknowledged with it.
    s = await state();
    const holder = s.messages[s.messages[digest.id]!.sync!.batchId!]!;
    assert.ok(holder.syncBatch!.ackedAt, 'candidate-queued items acknowledged under the baseline');
    assert.deepEqual([...holder.syncBatch!.itemIds].sort(), [digest.id, repeats[1]!].sort());
    assert.equal(s.messages[repeats[0]!]!.sync!.state, 'superseded');
    await wakeRoundTrip();
    const jobsAfterC = Object.keys((await state()).jobs).length;
    await (await signedTick('tick_D'))(); assert.equal(Object.keys((await state()).jobs).length, jobsAfterC, 'no retry storm after rollback');
    assert.equal(unexpected, 0, 'no traffic leaves the synthetic harness'); assert.deepEqual(effectErrors, []);
    assert.equal(acks, 8, 'every exact-correlation ACK check ran');
  } finally { await mf.dispose(); source.db.close(); }
});

// ---- Controlled clock: the baseline's source and the candidate's take turns
// on ONE state document (store.ts is identical in both), with every delivery
// job settled by the delivery worker after each tick. ----
const CC_START = Date.UTC(2026, 9, 19, 15, 30); // 10:30 CDT
const ccPolicy = 'c'.repeat(64);
type Ver = 'old' | 'new';
async function crossVersionWorld(legacyCarriers = false) {
  const New = { Bridge: (await import('../src/bridge.ts')).Bridge, policy: await import('../src/policy.ts'), events: await import('../src/events.ts'), webhook: await import('../src/webhook.ts') };
  const Old = { Bridge: (await import(join(baseline!, 'src/bridge.ts'))).Bridge, policy: await import(join(baseline!, 'src/policy.ts')) };
  const { MemoryStore } = await import('../src/store.ts'); const { DeliveryWorker } = await import('../src/worker.ts');
  let now = CC_START, armed = false;
  const store = new MemoryStore(emptyState()), clock = () => now;
  // Invariant once the candidate has run: no stored batch ever lacks an item.
  const missing = () => { const ms = store.state.messages; return Object.values(ms).flatMap(m => (m.syncBatch?.itemIds ?? []).filter(i => !ms[i]).map(i => m.envelope.id + '/' + i)); };
  const checked = { transaction: async <T>(fn: (s: BridgeState) => T) => { const r = await store.transaction(fn); if (armed) assert.deepEqual(missing(), [], 'a stored batch lost an item'); return r; } };
  const opts = { store: checked as never, clock, dailyEnabled: true, messagePolicyIds: { jarvis: ccPolicy, friday: ccPolicy }, wakeSync: () => ['jarvis', 'friday'] };
  const bridges: Record<Ver, any> = { old: new Old.Bridge(opts), new: new (legacyCarriers ? LegacyCarriers : New.Bridge)(opts) };
  const who = (v: Ver, role: string) => { const P = v === 'old' ? Old.policy : New.policy;
    return Object.defineProperty({ role, scopes: Object.values(P.SCOPES[role]!), principalKey: (role === 'jarvis' ? 'a' : 'b').repeat(64) }, P.VERIFIED_AUTHORIZATION,
      { value: { policyId: ccPolicy, expiresAt: CC_START + 30 * 24 * HOUR } }); };
  const protector = New.webhook.createProtector(randomBytes(32));
  await new New.events.NativeEvents({ store, protector, clock, policyId: ccPolicy, enabled: true,
    transport: async (_u: string, r: { body: string }) => ({ status: 200, body: JSON.stringify({ challenge: JSON.parse(r.body).challenge }) }) })
    .subscribe(who('new', 'jarvis') as unknown as VerifiedPrincipal, { name: New.events.EVENT_NAME, arguments: { recipient: 'jarvis' }, ttlMs: null,
      delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret: 'whsec_' + randomBytes(32).toString('base64') } });
  const deliveries = new DeliveryWorker({ store, clock, enabled: true, policyId: ccPolicy, messagePolicyIds: { jarvis: ccPolicy, friday: ccPolicy }, protector,
    accessAllowed: async () => true, webhookSender: async () => ({ status: 200 }), transport: async () => ({ status: 200 }) } as never);
  const settle = async () => { for (const [id, job] of Object.entries(store.state.jobs)) if (job.state === 'pending') await deliveries.run(id); };
  const draft = (from: string, extra: Out = {}) => ({ protocol: MESSAGE_PROTOCOL, id: randomUUID(), from, to: peer(from), kind: 'status', route: 'inbox',
    threadId: randomUUID(), text: 'Synthetic ' + randomUUID(), sentAt: iso(now), expiresAt: iso(now + HOUR), ...extra });
  const sync = (from: string, extra: Out = {}) => draft(from, { class: 'sync', expiresAt: iso(now + 6 * HOUR), ...extra });
  const send = async (v: Ver, d: Out) => { const r = await bridges[v].sendMessage(who(v, d.from), d); await settle(); return r; };
  const tick = async (v: Ver) => { const r = await bridges[v].flushSync(); await settle(); if (r.dispatch.length) await bridges[v].markSyncDispatched(r.dispatch); return r; };
  const at = (ms: number) => { now = CC_START + ms; };
  const liveReads = async (v: Ver, role: string) => { const out: string[] = [];
    for (const m of Object.values(store.snapshot().messages)) if (m.envelope.to === role && m.envelope.kind !== 'ack' && Date.parse(m.envelope.expiresAt as string) > now)
      out.push(await bridges[v].read(who(v, role), { messageId: m.envelope.id }).then(() => 'ok', (e: { code: string }) => e.code)); return out; };
  return { store, bridges, who, draft, sync, send, tick, at, liveReads, arm: () => { armed = true; }, clock };
}

test('Worker release, controlled clock: items ended by the candidate stay presentable after rollback, whichever version cut their batch',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const from of ['jarvis', 'friday']) for (const [cut, reader] of [['old', 'old'], ['new', 'old'], ['old', 'new'], ['new', 'new']] as Ver[][]) {
    const w = await crossVersionWorld(true), to = peer(from);
    const x = w.sync(from); await w.send(cut!, x);                                     // expires T+6h
    w.at(HOUR); await w.send(cut!, w.draft(from, { kind: 'message' }));                // carrier B1, never read
    w.at(10.5 * HOUR); await w.send(cut!, w.sync(from, { expiresAt: iso(w.clock() + 5.5 * HOUR) }));
    w.at(12.5 * HOUR); await w.tick(cut!);                                             // B2 rehomes B1
    w.arm(); w.at(13 * HOUR); await w.tick('new');                                     // candidate ends X
    assert.equal(w.store.state.messages[x.id]!.sync!.state, 'expired');
    for (const t of [24 * HOUR + MINUTE, 24.4 * HOUR]) { w.at(t); await w.tick(reader!); assert.deepEqual((await w.liveReads(reader!, to)).filter(r => r !== 'ok'), [], `${from} ${cut}->${reader}`); }
  }
});

test('Worker release, controlled clock: a live digest requeued from a lapsed batch and handled elsewhere stays presentable to both versions',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const reader of ['old', 'new'] as Ver[]) {
    const w = await crossVersionWorld(true); w.arm();
    const x = w.draft('jarvis', { class: 'digest', expiresAt: iso(w.clock() + 24 * HOUR) }); await w.send('new', x);
    w.at(HOUR); await w.send('new', w.draft('jarvis', { kind: 'message' }));
    w.at(10.5 * HOUR); await w.send('new', w.sync('jarvis', { expiresAt: iso(w.clock() + 5.5 * HOUR) }));
    w.at(12.5 * HOUR); await w.tick('new'); w.at(13.1 * HOUR); await w.tick('new');
    const inbox = await w.bridges.new.inboxRead(w.who('new', 'friday'));
    const b3 = inbox.syncBatches.find((b: Out) => b.items.some((i: Out) => i.messageId === x.id)).messageId;
    const as = w.who('new', 'friday'), claim = await w.bridges.new.claim(as, { messageId: b3 });
    await w.bridges.new.complete(as, { messageId: b3, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, syncBatchIds: [b3] });
    w.at(24 * HOUR + MINUTE); await w.tick(reader);
    assert.deepEqual((await w.liveReads(reader, 'friday')).filter(r => r !== 'ok'), [], reader);
  }
});

test('Worker release, controlled clock: after rollback the baseline completes a live carrier holding candidate-ended items (skipped and live-presented) with one ACK and no item receipt',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const presentLive of [false, true]) {
    const w = await crossVersionWorld(true); w.arm(); const friday = w.who('new', 'friday');
    let carrier: string, x: Out;
    if (presentLive) {
      // A 24h digest shown live in B0, requeued live when B0 lapses, re-sent
      // unread in B1, rehomed into B2; then it expires and B1 lapses.
      x = w.draft('jarvis', { class: 'digest', expiresAt: iso(w.clock() + 24 * HOUR) }); await w.send('new', x);
      w.at(0.5 * HOUR); const w0 = w.draft('jarvis', { kind: 'message' }); await w.send('new', w0);
      await w.bridges.new.read(friday, { messageId: w0.id });                            // X shown live in B0
      w.at(12.6 * HOUR); await w.send('new', w.draft('jarvis', { kind: 'message' }));    // B0 reclaimed; X rides B1, never read
      w.at(23 * HOUR); await w.send('new', w.sync('jarvis', { expiresAt: iso(w.clock() + 11 * HOUR) }));
      w.at(23.5 * HOUR); await w.tick('new');                                            // B2 rehomes B1
      w.at(24.7 * HOUR); await w.tick('new');                                            // B1 lapses; X ends expired
    } else {
      x = w.sync('jarvis'); await w.send('new', x);                                       // expires T+6h
      w.at(HOUR); await w.send('new', w.draft('jarvis', { kind: 'message' }));            // B1, never read
      w.at(10.5 * HOUR); await w.send('new', w.sync('jarvis', { expiresAt: iso(w.clock() + 11 * HOUR) }));
      w.at(12.5 * HOUR); await w.tick('new'); w.at(13 * HOUR); await w.tick('new');      // B2 rehomes B1; X ends expired
      w.at(24 * HOUR + MINUTE);
    }
    carrier = Object.values(w.store.state.messages).find(m => m.syncBatch && (m.syncBatchIds ?? []).length && Date.parse(m.envelope.expiresAt as string) > w.clock())!.envelope.id;
    assert.equal(w.store.state.messages[x.id]!.sync!.state, 'expired');
    await w.tick('old');                                                                // rollback; baseline retention runs
    const as = w.who('old', 'friday'), read = await w.bridges.old.read(as, { messageId: carrier });
    const shown = read.syncBatches.flatMap((b: Out) => b.items.map((i: Out) => ({ ...i, batch: b.messageId }))).find((i: Out) => i.messageId === x.id);
    assert.equal(shown.disposition, presentLive ? 'requires_disposition' : 'skipped_expired'); assert.equal(shown.text, '');
    const claim = await w.bridges.old.claim(as, { messageId: carrier });
    const args = { messageId: carrier, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null,
      syncBatchIds: read.syncBatches.map((b: Out) => b.messageId).filter((b: string) => b === carrier || claim.syncBatchIds?.includes(b)) };
    // The lapsed batch that shows X is not this claim's to acknowledge, so no disposition is due or accepted for X.
    assert.equal(args.syncBatchIds.includes(shown.batch), false);
    const disposed = await w.bridges.old.complete(as, { ...args, syncItemDispositions: [{ batchMessageId: shown.batch, messageId: x.id, disposition: 'skipped_expired' }] })
      .then(() => 'accepted', (e: { code: string }) => e.code);
    assert.equal(disposed, 'invalid_sync_item_disposition');
    const done = await w.bridges.old.complete(as, args), again = await w.bridges.old.complete(as, args);
    assert.ok(done.ackMessageId); assert.equal(again.ackMessageId, done.ackMessageId);
    const acks = Object.values(w.store.state.messages).filter(m => m.envelope.kind === 'ack' && m.envelope.correlationId === carrier);
    assert.equal(acks.length, 1); assert.equal(w.store.state.receipts[x.id], undefined, 'no receipt for the ended item');
  }
});

test('Worker release, controlled clock: receipt recovery is bounded on the candidate, and single-item rollback schedules stay within baseline counts',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const from of ['jarvis', 'friday']) {
    const run = async (version: (t: number) => Ver) => {
      const w = await crossVersionWorld(), to = peer(from), x = w.sync(from); if (version(0) === 'new' && version(8 * 24 * HOUR) === 'new') w.arm();
      await w.send(version(0), x);
      let recoveries = 0, flushes = 0, damaged = 0;
      // Past the six-day hold, with one missed tick near its end.
      for (let t = 1.5 * HOUR; t <= 7 * 24 * HOUR; t += 15 * MINUTE) {
        if (t === 145.5 * HOUR) continue;
        w.at(t); const r = (await w.tick(version(t))).results.filter((x: Out) => x.recipient === to);
        recoveries += r.filter((x: Out) => x.outcome === 'receipt_recovery').length; flushes += r.filter((x: Out) => x.outcome === 'flushed').length;
        // Ticks at which a live message would present a batch with an item missing.
        const ms = w.store.state.messages;
        damaged += Object.values(ms).some(m => Date.parse(m.envelope.expiresAt as string) > t + CC_START &&
          [m.envelope.id, ...(m.syncBatchIds ?? [])].some(id => ms[id]?.syncBatch?.itemIds.some(i => !ms[i]))) ? 1 : 0;
      }
      const jobs = Object.keys(w.store.state.jobs).length; w.at(8 * 24 * HOUR); await w.tick(version(8 * 24 * HOUR));
      return { recoveries, flushes, damaged, quiet: Object.keys(w.store.state.jobs).length === jobs, gone: !w.store.state.messages[x.id] };
    };
    const candidate = await run(() => 'new'), baselineOnly = await run(() => 'old');
    const rolledBack = await run(t => t < 7 * HOUR ? 'new' : 'old'), lateRollback = await run(t => t < 14 * HOUR ? 'new' : 'old');
    // The candidate runs one tick late in the hold, or every other tick.
    const oneLateTick = await run(t => t === 134 * HOUR ? 'new' : 'old'), alternating = await run(t => Math.round(t / (15 * MINUTE)) % 2 ? 'new' : 'old');
    console.log(from, { candidate, baselineOnly, rolledBack, lateRollback, oneLateTick, alternating });
    assert.deepEqual([candidate.flushes, candidate.recoveries <= 4, candidate.quiet, candidate.damaged], [1, true, true, 0]);
    for (const r of [rolledBack, lateRollback, oneLateTick, alternating]) {
      assert.ok(r.flushes <= baselineOnly.flushes && r.recoveries <= baselineOnly.recoveries && r.damaged <= baselineOnly.damaged &&
        (r.quiet || !baselineOnly.quiet), 'single-item schedule exceeds baseline counts');
    }
    for (const r of [candidate, baselineOnly, rolledBack, lateRollback, oneLateTick, alternating]) assert.ok(r.gone, 'content never outlives the hold');
  }
});

test('Worker release, controlled clock: after rollback the baseline does not prune a candidate digest it batched while that batch is live',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  const w = await crossVersionWorld(); w.arm(); const as = w.who('old', 'friday');
  await w.send('new', w.draft('jarvis', { class: 'digest', expiresAt: iso(w.clock() + 24 * HOUR) }));
  // Rollback: a promoted 12 h handoff picks up the digest; its batch is completed directly, the handoff is not.
  w.at(12.5 * HOUR); const h = w.draft('jarvis', { kind: 'handoff_request', class: 'sync', expiresAt: iso(w.clock() + 12 * HOUR) }); await w.send('old', h);
  const batch = w.store.state.messages[h.id]!.syncBatchIds![0]!;
  await w.bridges.old.read(as, { messageId: batch }); const claim = await w.bridges.old.claim(as, { messageId: batch });
  await w.bridges.old.complete(as, { messageId: batch, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, syncBatchIds: [batch] });
  w.at(24 * HOUR + MINUTE); await w.tick('old');                                       // baseline retention runs
  for (const v of ['old', 'new'] as Ver[]) assert.deepEqual((await w.liveReads(v, 'friday')).filter(r => r !== 'ok'), [], v);
});

test('Worker release, controlled clock: a candidate digest the baseline batches just before it expires outlives every carrier of that batch (12 h margin)',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  const w = await crossVersionWorld(); w.arm(); const as = w.who('old', 'friday');
  await w.send('new', w.draft('jarvis', { class: 'digest', expiresAt: iso(w.clock() + 24 * HOUR) }));
  // Rollback: a 12 h handoff picks the digest up just before it expires; its batch is completed directly, the handoff is not.
  w.at(23.9 * HOUR); const h = w.draft('jarvis', { kind: 'handoff_request', class: 'sync', expiresAt: iso(w.clock() + 12 * HOUR) }); await w.send('old', h);
  const batch = w.store.state.messages[h.id]!.syncBatchIds![0]!;
  await w.bridges.old.read(as, { messageId: batch }); const claim = await w.bridges.old.claim(as, { messageId: batch });
  await w.bridges.old.complete(as, { messageId: batch, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, syncBatchIds: [batch] });
  w.at(35.8 * HOUR); await w.tick('old');                                              // baseline retention runs while the handoff is live
  for (const v of ['old', 'new'] as Ver[]) assert.deepEqual((await w.liveReads(v, 'friday')).filter(r => r !== 'ok'), [], v);
});

test('Worker release, controlled clock: a live carrier whose attached batch the baseline already damaged reads and completes on the candidate',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const from of ['jarvis', 'friday']) {
    const w = await crossVersionWorld(), to = peer(from), subject = 'Synthetic subject';
    await w.send('old', w.sync(from, { subject }));                                          // X, expires T+6h
    w.at(HOUR); await w.send('old', w.draft(from, { kind: 'message' }));                     // B1, never read
    w.at(10.5 * HOUR); await w.send('old', w.sync(from, { subject, expiresAt: iso(w.clock() + 5.5 * HOUR) }));
    w.at(12.5 * HOUR); await w.tick('old'); w.at(13 * HOUR); await w.tick('old');           // B2 rehomes B1; X superseded
    w.at(24 * HOUR + MINUTE); await w.tick('old');                                           // baseline prunes X
    assert.ok((await w.liveReads('old', to)).includes('sync_batch_item_missing'), 'pre-existing baseline damage');
    const b2 = Object.values(w.store.state.messages).find(m => m.syncBatch && m.envelope.to === to && m.syncBatchIds?.length)!.envelope.id;
    assert.deepEqual((await w.liveReads('new', to)).filter(r => r !== 'ok'), [], from);
    assert.equal(w.store.state.messages[b2]!.syncBatchIds, undefined, 'repair detached the damaged batch for both versions');
    assert.deepEqual((await w.liveReads('old', to)).filter(r => r !== 'ok'), [], from);
    const as = w.who('new', to), read = await w.bridges.new.read(as, { messageId: b2 }), claim = await w.bridges.new.claim(as, { messageId: b2 });
    assert.deepEqual(read.syncBatches.map((b: Out) => b.messageId), [b2], 'the damaged batch is not presented');
    const done = await w.bridges.new.complete(as, { messageId: b2, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, syncBatchIds: [b2] });
    assert.ok(done.ackMessageId);
  }
});

test('Worker release, controlled clock: a batch the candidate cuts late keeps its items through an immediate rollback',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  const w = await crossVersionWorld(); w.arm(); const as = w.who('old', 'friday');
  await w.send('new', w.sync('jarvis'));                                                  // expires T+6h; ticks missed until T+12.5h
  w.at(12.5 * HOUR); await w.tick('new');                                                 // cut late, live until T+24.5h
  const b = Object.values(w.store.state.messages).find(m => m.syncBatch)!.envelope.id;
  await w.bridges.old.read(as, { messageId: b }); const claim = await w.bridges.old.claim(as, { messageId: b });
  await w.bridges.old.complete(as, { messageId: b, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, syncBatchIds: [b] });
  w.at(24 * HOUR + MINUTE); await w.tick('old');                                          // baseline retention runs
  assert.deepEqual((await w.liveReads('old', 'friday')).filter(r => r !== 'ok'), []);
});

test('Worker release: removing an expired item preserves the due flush across multi-item rollback (B1)',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const from of ['jarvis', 'friday']) {
    const run = async (version: Ver) => {
      const w = await crossVersionWorld();
      const send = async (minute: number, carrier: boolean) => {
        w.at(minute * MINUTE); await w.send('old', w.sync(from));
        if (carrier) await w.send('old', w.draft(from, { kind: 'message' }));
      };
      await send(0, true);
      let flushes = 0, recoveries = 0, damaged = 0;
      for (let minute = 90; minute <= 192 * 60; minute += 15) {
        if (minute === 720) await send(719, false);
        if (minute === 1440) await send(1440, true);
        w.at(minute * MINUTE);
        const r = (await w.tick(minute === 720 ? version : 'old')).results.filter((x: Out) => x.recipient === peer(from));
        flushes += r.filter((x: Out) => x.outcome === 'flushed').length;
        recoveries += r.filter((x: Out) => x.outcome === 'receipt_recovery').length;
        const ms = w.store.state.messages;
        if (Object.values(ms).some(m => Date.parse(m.envelope.expiresAt as string) > w.clock() &&
          [m.envelope.id, ...(m.syncBatchIds ?? [])].some(id => ms[id]?.syncBatch?.itemIds.some(i => !ms[i])))) damaged++;
      }
      return { flushes, recoveries, damaged };
    };
    const reference = await run('old'), mix = await run('new');
    console.log('multi-item rollback', from, { reference, mix });
    assert.equal(reference.damaged, 0);
    assert.ok(mix.flushes <= reference.flushes && mix.recoveries <= reference.recoveries);
    assert.equal(mix.damaged, 0);
  }
});

test('Worker release: an expiring six-day hold cannot cancel the last useful flush for a three-hour item',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set' }, async () => {
  for (const from of ['jarvis', 'friday']) {
    const w = await crossVersionWorld(), as = w.who('old', peer(from)), x = w.sync(from);
    await w.send('old', x);
    w.at(132 * HOUR - MINUTE);
    const y = w.sync(from, { expiresAt: iso(w.clock() + 3 * HOUR) });
    await w.send('old', y);
    w.at(132 * HOUR); const { dispatch } = await w.tick('new');
    assert.equal(dispatch.length, 1);
    const messageId = dispatch[0];
    assert.deepEqual(w.store.state.messages[messageId]!.syncBatch!.itemIds, [y.id]);
    await w.bridges.old.read(as, { messageId });
    const { claimId } = await w.bridges.old.claim(as, { messageId });
    await w.bridges.old.complete(as, { messageId, claimId, hostedEventId: null, hostedTurnId: null });
    w.at(135 * HOUR); await w.tick('old');
    assert.equal(w.store.state.receipts[y.id]?.state, 'complete');
    assert.equal(w.store.state.receipts[x.id], undefined);
  }
});

// Acceptance (Jarvis, round 3): live bundle alone vs candidate then rollback to
// the live bundle, in real workerd on copies of ONE baseline-written document.
// Per recipient: a damaged outstanding batch (one live survivor), a
// healthy four-item batch (one late, expired item) whose carrier woke the
// recipient 2h20m ago and was never read, and a fresh queued item. The
// recipient's inbox read response is lost once; afterwards it acts only on
// wakes (read, claim, complete). Delivered = live items with a completed receipt.
test('Worker release acceptance: ten completed receipts in both directions, including rollback after a lost read',
  { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set (CI builds the live baseline)' }, async () => {
  const fallback = process.env.BRIDGE_FALLBACK_DIR;
  const guarded = fallback && await readFile(join(fallback, 'dist-cloudflare/worker.js'), 'utf8');
  if (guarded) assert.equal(sha256(guarded), 'ad8b4936d70648d3f411ee647fc2744cd43f1f32bdc3eb8cd39f5ac23f48bdd6');
  const main = process.env.BRIDGE_MAIN_DIR;
  const recovery = process.env.BRIDGE_RECOVERY_DIR;
  const recoveryScript = recovery && await readFile(join(recovery, 'dist-cloudflare/worker.js'), 'utf8');
  if (recoveryScript) assert.equal(sha256(recoveryScript), 'bf2a7766da46d55e2570bcc59be451deb058f1af426da255e517a5c1e7dbcc02');
  const mainScript = main && await readFile(join(main, 'dist-cloudflare/worker.js'), 'utf8');
  if (mainScript) assert.equal(sha256(mainScript), 'f6bffb8be1fb4349e78e61be1524338b2dcc5abe34deafc8844b9544b28be802');
  const oldScript = await readFile(join(baseline!, 'dist-cloudflare/worker.js'), 'utf8'), newScript = await candidateBundle();
  assert.equal(sha256(oldScript), BASELINE_SHA256);
  const at = (f: string) => import(join(baseline!, 'src', f + '.ts'));
  const Old = { bridge: await at('bridge'), policy: await at('policy'), events: await at('events'), webhook: await at('webhook'), worker: await at('worker') };
  const { publicKey, privateKey } = await generateKeyPair('RS256'); const jwk = await exportJWK(publicKey); jwk.kid = 'synthetic'; jwk.alg = 'RS256';
  const N = Date.now(), tokens: Record<string, string> = {}, keys: Record<string, string> = {};
  for (const role of ['jarvis', 'friday']) {
    tokens[role] = await new SignJWT({ scope: Object.values(SCOPES[role]!).join(' ') }).setProtectedHeader({ alg: 'RS256', kid: 'synthetic' })
      .setIssuer(issuer).setSubject('fixture').setAudience(resourceFor(role)).setIssuedAt().setExpirationTime(Math.floor(N / 1000) + 3 * 86400).sign(privateKey);
    keys[role] = (await createAccessVerifier({ issuer, audience: resourceFor(role), role, subject: 'fixture', keyResolver: () => Promise.resolve(publicKey) })(
      new Request(resourceFor(role), { headers: { authorization: 'Bearer ' + tokens[role] } }))).principalKey;
  }
  const policies = Object.fromEntries(['jarvis', 'friday'].map(role => [role, authorizationPolicyId({ issuer, audience: resourceFor(role), role, subject: 'fixture' })]));
  // ---- History written by the BASELINE source on a controlled clock ----
  let clock = N - 6 * 24 * HOUR - 5 * HOUR; const source = sqlite(); source.store.seedForTest(emptyState(), 1, keyIdentity(storageKey));
  const who = (role: string) => Object.defineProperty({ role, scopes: Object.values(Old.policy.SCOPES[role]), principalKey: keys[role] },
    Old.policy.VERIFIED_AUTHORIZATION, { value: { policyId: policies[role], expiresAt: N + 86400000 } });
  const secret = 'whsec_' + randomBytes(32).toString('base64');
  await new Old.events.NativeEvents({ store: source.store, protector: Old.webhook.createProtector(storageKey), policyId: policies.jarvis, clock: () => clock, enabled: true,
    transport: async (_u: string, r: { body: string }) => ({ status: 200, body: JSON.stringify({ challenge: JSON.parse(r.body).challenge }) }) })
    .subscribe(who('jarvis'), { name: Old.events.EVENT_NAME, arguments: { recipient: 'jarvis' }, ttlMs: null, delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret } });
  const clean = sqlite();
  clean.store.seedForTest(JSON.parse(source.store.inspect(source.store.status().revision!).document), 1, keyIdentity(storageKey));
  const cleanTransfer = clean.store.freeze(clean.store.status().revision!, 'test:cloudflare');
  clean.db.close();
  const seed = new Old.bridge.Bridge({ store: source.store, clock: () => clock, messagePolicyIds: policies, dailyEnabled: true, wakeSync: () => ['jarvis', 'friday'] });
  const live: Record<string, string[]> = { jarvis: [], friday: [] };
  const send = async (from: string, t: number, hours: number, extra: Out = {}) => { clock = t;
    const m = { protocol: MESSAGE_PROTOCOL, id: randomUUID(), from, to: peer(from), kind: 'status', route: 'inbox', threadId: randomUUID(), text: 'Synthetic ' + randomUUID(),
      sentAt: iso(t), expiresAt: iso(t + hours * HOUR), class: 'sync', ...extra }; await seed.sendMessage(who(from), m);
    if (t + hours * HOUR > N + HOUR && m.kind !== 'message') live[peer(from)]!.push(m.id); return m.id; };
  for (const from of ['jarvis', 'friday']) await send(from, N - 6 * 24 * HOUR - 5 * HOUR, 12);           // O: its hold ends at N-5h
  for (const from of ['jarvis', 'friday']) { await send(from, N - 5 * HOUR - MINUTE, 12); clock = N - 5 * HOUR - 30000; await seed.inboxRead(who(peer(from))); }
  clock = N - 5 * HOUR + MINUTE; await seed.flushSync();                                             // baseline retention: B_D loses O
  for (const from of ['jarvis', 'friday']) { await send(from, N - 4 * HOUR - 50 * MINUTE, 3); for (let i = 0; i < 3; i++) await send(from, N - 2 * HOUR - 40 * MINUTE, 6); }
  for (const from of ['jarvis', 'friday']) await send(from, N - 2 * HOUR - 20 * MINUTE, 1, { kind: 'message', class: 'wake' }); // W carries B_H
  clock = N - 2 * HOUR - 19 * MINUTE;
  const accepted = new Old.worker.DeliveryWorker({ store: source.store, clock: () => clock, enabled: true, policyId: policies.jarvis, messagePolicyIds: policies,
    protector: Old.webhook.createProtector(storageKey), accessAllowed: async () => true, webhookSender: async () => ({ status: 200 }), transport: async () => ({ status: 200 }) });
  for (const [id, job] of Object.entries(JSON.parse(source.store.inspect(source.store.status().revision!).document).jobs as Out)) if (job.state === 'pending') await accepted.run(id);
  for (const from of ['jarvis', 'friday']) await send(from, N - 10 * MINUTE, 6);                       // F, still queued
  // ---- Synthetic Vercel side ----
  const delayed = new Map<string, { payload: QueuePayload; due: number }>();
  let simulated = 0;
  const now = () => simulated || Date.now();
  const publications: QueuePayload[] = [], notified: { to: string; messageId: string }[] = []; let unexpected = 0;
  const effects = createEffectHandler({ key: effectKey, env: environment, queue: { send: async (_t, payload, options) => {
      if (options.idempotencyKey.startsWith('urgent:')) {
        if (!delayed.has(options.idempotencyKey)) delayed.set(options.idempotencyKey, { payload, due: now() + 1000 * options.delaySeconds });
      }
      else publications.push(payload);
    } },
    transport: async (url, r) => { const body = JSON.parse(r.body); if (url === 'https://callback.example.test/events') {
        const realNow = Date.now;
        try { if (simulated) Date.now = () => simulated; new Webhook(secret).verify(r.body, r.headers); }
        finally { Date.now = realNow; }
      } else {
        assert.equal(url, environment.FRIDAY_WEBHOOK_URL);
        assert.equal(new Headers(r.headers).get('authorization'), 'Bearer ' + environment.FRIDAY_WEBHOOK_KEY);
      }
      notified.push({ to: url === 'https://callback.example.test/events' ? 'jarvis' : 'friday', messageId: body.data?.messageId }); return { status: 200, body: '' }; } });
  const outbound: Fetcher = async request => { const u = new URL(request.url);
    if (u.origin === issuer) return Response.json({ keys: [jwk] }); if (u.origin === 'https://effects.example.test') return effects(request);
    unexpected++; return new Response(null, { status: 503 }); };
  let mf = worker(oldScript, tempDir('bridge-acceptance-'), outbound);
  const frontend = () => createCloudflareFrontend({ endpoint: 'https://gateway.example.test', key: gatewayKey, fetcher: async request => {
    const r = await mf.dispatchFetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body: await request.text() });
    return new Response(await r.text(), { status: r.status, headers: Object.fromEntries(r.headers) }); } });
  const admin = async (command: unknown): Promise<Out> => (await mf.dispatchFetch('https://gateway.example.test/migration',
    { method: 'POST', headers: { authorization: 'Bearer ' + migrationKey }, body: JSON.stringify(command) })).json() as Promise<Out>;
  const state = async (): Promise<BridgeState> => JSON.parse((await admin({ operation: 'inspect', revision: (await admin({ operation: 'status' })).revision })).document as string);
  const call = async (role: string, name: string, args: unknown): Promise<Out> => { const r = await frontend().fetch(new Request(resourceFor(role), { method: 'POST',
    headers: { authorization: 'Bearer ' + tokens[role], 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) }));
    const body = await r.json() as Out; return body.result.isError ? { error: body.result.structuredContent.error } : body.result.structuredContent; };
  const drain = async () => { let count = 0; while (publications.length) { assert.ok(++count < 1200); const payload = publications.shift()!; if (Object.hasOwn(payload, 'cleanupMessageId')) continue;
    const md: QueueMetadata = { topicName: TOPIC, region: 'iad1', deliveryCount: 1, messageId: 'q_' + randomUUID(), createdAt: new Date(now()), expiresAt: new Date(now() + HOUR) };
    await frontend().consume(payload, md); await frontend().consume(payload, md); } };
  const tick = async (jti: string) => { const secs = Math.floor(now() / 1000);
    const signature = await new SignJWT({ iss: 'Upstash', sub: environment.BRIDGE_QSTASH_DESTINATION_URL, iat: secs, nbf: -1, exp: secs + 300, jti,
      body: createHash('sha256').update(QSTASH_TICK_BODY).digest('base64url') }).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode(environment.QSTASH_CURRENT_SIGNING_KEY));
    assert.equal((await frontend().fetch(new Request(environment.BRIDGE_QSTASH_DESTINATION_URL, { method: 'POST', headers: { 'upstash-signature': signature }, body: QSTASH_TICK_BODY }))).status, 200);
    await drain(); };
  // Receiver evidence is independent of the bridge's receipt records. Consume
  // every notification, including repeated bearer bodies after a lost response.
  const handled = new Set<string>(), observed = new Set<string>();
  let cursor = 0, duplicateEffects = 0, replays = 0, receiver = '';
  // Use a real transactional DATA handler for the crash cases. The work here
  // is creating a task, with its command receipt in the same SQLite commit.
  // Reopen on every invocation. No in-memory set gates execution. External
  // receivers must provide equivalent atomicity for their own effects.
  const work = async (id: string, to: string) => {
    if (receiver) {
      const { db, store } = sqlite(receiver);
      try {
        const handler = new TaskKernel({ store, clock: now, leaseMs: MINUTE,
          authorize: () => ({ dataAllowed: true, ownerKey: keys[to]!, role: to, coordinate: true }) });
        const result = await store.transaction(s => handler.stage(s, { role: to, scopes: [], principalKey: keys[to]! }, {
          operation: 'create', taskId: id, commandId: id, sequence: 1, assignee: peer(to),
          description: 'Synthetic receipt work', deadline: N + 22 * HOUR }));
        assert.ifError(result.failure);
        if (result.duplicate) { replays++; return; }
      } finally { db.close(); }
    }
    if (handled.has(id)) duplicateEffects++;
    handled.add(id);
  };
  const reset = () => {
    assert.equal(publications.length, 0);
    notified.length = cursor = duplicateEffects = simulated = 0;
    receiver = ''; replays = 0; handled.clear(); observed.clear(); delayed.clear();
  };
  const handleOne = async (to: string, messageId: string, fault: string) => {
    if (fault === 'lost transit') return;
    const read = await call(to, 'bridge_read', { messageId });
    assert.ifError(read.error);
    if (read.envelope.kind === 'ack' || fault === 'lost read') return;
    const claim = await call(to, 'bridge_receipt_claim', { messageId });
    if (claim.completed) { assert.equal(claim.duplicate, true); return; }
    assert.ok(claim.claimId, claim.error);
    if (fault === 'duplicate claim') assert.equal((await call(to, 'bridge_receipt_claim', { messageId })).error, 'receipt_busy');
    const batches = ((read.syncBatches || []) as Out[]).filter(b => b.messageId === messageId || claim.syncBatchIds?.includes(b.messageId));
    const syncBatchIds = batches.map(b => b.messageId);
    if (fault === 'crash' || fault.startsWith('claim rollback')) return; // Lease committed, no work or ACK committed.
    const items = batches.flatMap(b => b.items.filter((item: Out) => !item.expired && item.text).map((item: Out) => item.messageId));
    if (!syncBatchIds.includes(messageId)) items.push(messageId);
    for (const id of items) await work(id, to);
    if (fault === 'after work' || fault === 'rebatched work') return;
    for (const id of [messageId, ...syncBatchIds]) observed.add(id);
    const args = { messageId, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null, ...(syncBatchIds.length ? { syncBatchIds } : {}) };
    const done = await call(to, 'bridge_receipt_complete', args);
    assert.ok(done.ackMessageId, done.error);
    if (fault === 'duplicate claim' || fault === 'lost complete') {
      const retry = await call(to, 'bridge_receipt_complete', args);
      assert.equal(retry.duplicate, true); assert.equal(retry.ackMessageId, done.ackMessageId);
    }
    await drain();
  };
  const handleWakes = async (fault = '') => {
    while (cursor < notified.length) {
      const { to, messageId } = notified[cursor++]!;
      await handleOne(to, messageId, fault);
    }
  };
  const measure = async (name: string, ids: string[], required: boolean) => {
    const s = await state();
    assert.equal(new Set(ids).size, 10);
    if (receiver) {
      const { db, store } = sqlite(receiver);
      try {
        const tasks = await store.transaction(s => s.collaboration?.tasks ?? {});
        assert.deepEqual(Object.keys(tasks).sort(), [...ids].sort());
        assert.ok(Object.values(tasks).every(t => t.revision === 1));
      } finally { db.close(); }
    }
    const delivered = ids.filter(id => s.receipts[id]?.state === 'complete' && handled.has(id));
    const acks = Object.values(s.messages).filter(m => m.envelope.kind === 'ack');
    const duplicateAcks = acks.length - new Set(acks.map(m => m.envelope.correlationId)).size;
    const falseAcks = acks.filter(m => {
      const id = m.envelope.correlationId as string, b = s.messages[id]?.syncBatch;
      return !observed.has(id) || s.receipts[id]?.ackMessageId !== m.envelope.id ||
        (b && (!b.outcome || b.itemIds.some(i => !s.messages[i] ||
          b.outcome!.items.find(x => x.messageId === i)?.disposition !== (handled.has(i) ? 'handled' : 'skipped_expired'))));
    }).length;
    const accepted = Object.values(s.jobs).filter(j => j.state === 'accepted');
    // Friday's bearer notification has no event ID in the body. Match
    // actual posts to distinct accepted jobs, including recovery generations.
    for (const id of new Set(notified.map(n => n.messageId))) {
      const jobs = accepted.filter(j => j.messageId === id);
      assert.equal(notified.filter(n => n.messageId === id).length, new Set(jobs.map(j => j.eventId)).size, 'one POST per event');
    }
    assert.ok(!Object.values(s.jobs).some(j => j.state === 'pending' || j.state === 'leased'));
    assert.equal(acks.every(m => notified.some(n => n.messageId === m.envelope.id)), true, 'all ACKs delivered');
    console.log('delivery', name, JSON.stringify({ delivered: delivered.length, acks: acks.length, duplicateAcks, duplicateEffects, falseAcks, replays }));
    assert.deepEqual([duplicateAcks, duplicateEffects, falseAcks, unexpected], [0, 0, 0, 0]);
    if (required) assert.equal(delivered.length, 10, name);
    return delivered.length;
  };
  const run = async (name: string, versions: [string, string], required: boolean) => {
    reset(); const dir = tempDir('bridge-acceptance-');
    await mf.dispose(); await cp(template, dir, { recursive: true }); mf = worker(versions[0], dir, outbound);
    const lost = await Promise.all(['jarvis', 'friday'].map(role => call(role, 'bridge_inbox_read', {})));
    if (required) {
      for (const reply of lost) assert.ok(reply.syncBatches.length >= 2);
      const s = await state();
      for (const m of Object.values(s.messages)) if (m.syncBatch?.offeredAt) assert.equal(m.syncBatch.presentedAt, undefined);
    }
    if (guarded && versions[1] === guarded) {
      await mf.dispose(); mf = worker(guarded, dir, outbound);
    }
    await tick('a_' + randomUUID()); await handleWakes();
    await mf.dispose(); mf = worker(versions[1] === guarded ? newScript : versions[1], dir, outbound);
    await tick('b_' + randomUUID()); await handleWakes(); await tick('c_' + randomUUID()); await handleWakes();
    return measure(name, Object.values(live).flat(), required);
  };
  const scenario = async (script: string, version: string, fault: string, rollback?: string) => {
    reset();
    const dir = tempDir('bridge-scenario-');
    // Each restart uses the same SQLite directory. An operator grant is
    // supplied only after the durable result has been checked for every ID.
    const atTime = async (ms: number, grant?: string) => {
      await mf.dispose(); simulated = ms;
      mf = worker('Date.now = () => ' + ms + ';\n' + script, dir, outbound, grant);
    };
    const reconcile = async (to: string, messageId: string) => {
      const stored = await state(), claimId = stored.receipts[messageId]!.claimId;
      const originals = stored.messages[messageId]!.syncBatch?.itemIds ?? [messageId];
      const duplicate = async () => {
        await call(to, 'bridge_read', { messageId });
        const c = await call(to, 'bridge_receipt_claim', { messageId });
        assert.equal(c.error, 'receipt_reconciliation_required');
        assert.equal(c.claimId, undefined);
      };
      await duplicate();
      assert.ok(claimId);
      const args = { messageId, claimId, hostedEventId: null, hostedTurnId: null };
      assert.equal((await call(to, 'bridge_receipt_complete', args)).error, 'stale_receipt_claim');
      if (!receiver) return; // No result evidence. Never infer an ACK.
      const db = sqlite(receiver);
      try {
        const tasks = await db.store.transaction(s => s.collaboration!.tasks);
        for (const id of originals) assert.equal(tasks[id]?.revision, 1);
      } finally { db.db.close(); }
      await atTime(now(), JSON.stringify({ outcome: 'handled', receiver: to, messageId, claimId,
        originalIds: originals, from: now(), until: now() + MINUTE }));
      await duplicate(); // The grant cannot issue another execution lease.
      const done = await call(to, 'bridge_receipt_complete', args);
      assert.ok(done.ackMessageId, done.error);
      observed.add(messageId);
      const again = await call(to, 'bridge_receipt_complete', args);
      assert.equal(again.duplicate, true);
      assert.equal(again.ackMessageId, done.ackMessageId);
      await drain();
    };
    const boundary = nextFlushBoundary(N + 15 * MINUTE);
    await atTime(boundary - 10 * MINUTE);
    await admin({ operation: 'import', transfer: cleanTransfer });
    await admin({ operation: 'activate', handoff: cleanTransfer.handoff, revision: cleanTransfer.revision });
    const lostDispatch = fault === 'lost urgent dispatch', lostClaim = fault === 'lost urgent claim';
    const urgentWork = fault === 'urgent after work', reverse = fault === 'reverse instant';
    const urgentRollback = fault === 'urgent rollback cleanup';
    const urgent = urgentRollback || fault === 'instant' || lostClaim || lostDispatch || urgentWork || reverse, ids: string[] = [], rebatched = fault === 'rebatched work';
    if (rebatched || urgentWork || fault === 'after work') {
      receiver = join(dir, 'receiver.sqlite');
      const handler = sqlite(receiver);
      handler.store.seedForTest(emptyState(), 1, keyIdentity(storageKey));
      handler.db.close();
    }
    const checkSender = async (expected: string) => {
      if (version !== 'head') return;
      for (const [i, messageId] of ids.entries()) {
        const r = await call(i < 5 ? 'jarvis' : 'friday', 'bridge_status', { messageId });
        assert.equal(r.deliveryState, expected, r.error);
        assert.equal(r.unacknowledged, expected !== 'receiver_confirmed');
        if (r.receiptCompleted !== undefined || expected !== 'receiver_confirmed') assert.equal(r.receiptCompleted, !r.unacknowledged);
        if (expected === 'receiver_confirmed') assert.ok(urgent ? r.ackMessageId : r.batchAckMessageId);
        if (expected === 'expired_unacknowledged') assert.equal(r.needsAttention, true);
      }
    };
    for (const from of ['jarvis', 'friday']) for (let i = 0; i < 5; i++) {
      const id = randomUUID(); ids.push(id);
      const sent = await call(from, 'bridge_message_send', { protocol: MESSAGE_PROTOCOL, id, from, to: peer(from),
        kind: 'message', route: 'inbox', threadId: randomUUID(), text: 'Synthetic ' + id, sentAt: iso(now()),
        expiresAt: iso(now() + (lostClaim ? 90000 : lostDispatch ? 9 * MINUTE : (urgent ? 1 : rebatched ? 16 : 6) * HOUR)), class: urgent ? 'wake' : rebatched ? 'digest' : 'sync' });
      assert.equal(sent.delivery, urgent ? 'immediate' : 'batched', sent.error);
      if (version === 'head') assert.deepEqual([sent.deliveryState, sent.unacknowledged], ['queued', true]);
      if (lostDispatch && ids.length === 1) {
        // The first queue dispatch and its immediate job offer vanish.
        publications.length = 0;
        continue;
      }
      await drain();
      assert.equal(notified.length, urgent ? ids.length - Number(lostDispatch) : 0);
      if (urgent) assert.equal(notified.at(-1)!.messageId, id);
    }
    if (fault === 'sender state') await checkSender('queued');
    if (rebatched) {
      const pull = async (fault: string) => {
        const batches: string[] = [];
        for (const to of ['jarvis', 'friday']) {
          const result = await call(to, 'bridge_inbox_read', {});
          assert.equal(result.syncBatches.length, 1);
          const id = result.syncBatches[0].messageId;
          batches.push(id);
          await handleOne(to, id, fault);
        }
        return batches;
      };
      const original = await pull(fault);
      await atTime(now() + 13 * HOUR);
      if (version === 'head') {
        for (const to of ['jarvis', 'friday']) assert.deepEqual((await call(to, 'bridge_inbox_read', {})).syncBatches, []);
        await tick(randomUUID()); await handleWakes();
        await checkSender('uncertain');
        assert.equal(await measure('head regroup after work (held)', ids, false), 0);
        assert.equal(replays, 0);
        return;
      }
      for (const id of await pull('')) assert.ok(!original.includes(id));
      await handleWakes();
      assert.equal(replays, 10);
      return measure(version + ' ' + fault, ids, version === 'head');
    }
    if (!urgent) {
      await atTime(boundary - 1); await tick(randomUUID()); assert.equal(notified.length, 0);
      await atTime(boundary); await tick(randomUUID()); assert.equal(notified.length, 2);
      if (fault === 'lost read') for (const role of ['jarvis', 'friday']) {
        assert.equal((await call(role, 'bridge_inbox_read', {})).syncBatches.length, 1);
      }
    }
    if (urgentRollback) {
      // A pending direct message also needs to survive original-Worker
      // cleanup after a successful ACK during rollback.
      script = oldScript;
      await atTime(now());
      await handleWakes();
      await measure(version + ' ' + fault, ids, version === 'head');
      await atTime(now() + 25 * HOUR);
      await tick(randomUUID());
      if (version === 'head') {
        script = newScript;
        await atTime(now() + MINUTE);
        await checkSender('receiver_confirmed');
        assert.equal(Object.keys((await state()).senderOutbox ?? {}).length, 0);
      }
      return;
    }
    const sentAt = now();
    if (urgentWork) await checkSender('uncertain');
    if (lostClaim || fault === 'instant' || reverse) {
      if (reverse) notified.unshift(...notified.splice(5, 1));
      // Lose only the first response. Handle the other nine immediately.
      const first = notified[cursor++]!;
      assert.equal((await call(first.to, 'bridge_read', { messageId: first.messageId })).envelope.id, first.messageId);
      if (lostClaim) {
        await atTime(sentAt + 2000);
        assert.ok((await call(first.to, 'bridge_receipt_claim', { messageId: first.messageId })).claimId);
      }
    }
    if (fault === 'sender state') await checkSender('queued'); // Transport accepted.
    await handleWakes(fault === 'sender state' ? 'crash' : urgentWork ? 'after work' : fault);
    if (urgentWork) await checkSender('uncertain');
    if (fault === 'sender state' && version === 'head') {
      await checkSender('uncertain'); // Claim committed.
      // Fork the identical outstanding state to test expiry without
      // advancing the successful delivery history past authorization.
      await mf.dispose();
      const expired = tempDir('bridge-expired-');
      await cp(dir, expired, { recursive: true });
      mf = worker('Date.now = () => ' + (now() + 7 * HOUR) + ';\n' + script, expired, outbound);
      await checkSender('uncertain');
    }
    const guardedRollback = !!guarded && rollback === guarded;
    if (rollback) {
      script = rollback;
      await atTime(now()); // No intervening tick or work after losing the claim reply.
      if (!urgent) assert.equal(Object.values((await state()).messages).filter(m => m.syncBatch?.presentedAt).length, 2);
    }
    if (urgent && version === 'head') {
      // Drop the first accepted read (or claim reply), or interrupt all
      // receivers after their task commits. Only the missing dispatch can
      // run automatically. Observe the hold before explicit reconciliation.
      await atTime(sentAt + (lostClaim ? 62001 : MINUTE));
      for (const [key, entry] of delayed) if (entry.due <= now()) {
        publications.push(entry.payload); delayed.delete(key);
      }
      await drain(); await tick(randomUUID()); await handleWakes();
      const originalPosts = notified.filter(n => ids.includes(n.messageId));
      assert.equal(originalPosts.length, 10);
      assert.equal(new Set(originalPosts.map(n => n.messageId)).size, 10);
      if (!lostDispatch) {
        const unresolved = urgentWork ? originalPosts : originalPosts.slice(0, 1);
        assert.equal(await measure('head automatic ' + fault, ids, false), 10 - unresolved.length);
        for (const { to, messageId } of unresolved) {
          const r = await call(peer(to), 'bridge_status', { messageId });
          assert.deepEqual([r.deliveryState, r.reconciliation, r.needsAttention, r.unacknowledged, r.nextRetryAt],
            ['uncertain', 'urgent', true, true, undefined]);
          if (urgentWork || lostClaim) await reconcile(to, messageId);
          else await handleOne(to, messageId, ''); // First claim after a lost read.
        }
        await handleWakes();
        if (lostClaim) {
          assert.equal(await measure('head claim reply lost (held)', ids, false), 9);
          return;
        }
      }
      await checkSender('receiver_confirmed');
    }
    await atTime(now() + (lostDispatch ? 11 : 6) * MINUTE);
    await tick(randomUUID()); await handleWakes(fault === 'lost read' ? 'lost complete' : '');
    await tick(randomUUID()); await handleWakes();
    if (version === 'head' && ['sender state', 'crash', 'after work', 'claim rollback guarded'].includes(fault)) {
      await checkSender('uncertain');
      assert.equal(await measure('head automatic ' + fault, ids, false), 0);
      assert.equal(notified.length, 2);
      if (!receiver) assert.equal(handled.size, 0);
      for (const n of notified.slice()) await reconcile(n.to, n.messageId);
      await handleWakes();
      if (!receiver) {
        assert.equal(await measure('head unresolved ' + fault, ids, false), 0);
        if (guardedRollback) {
          await atTime(now() + 25 * HOUR); await tick(randomUUID());
          script = newScript;
          await atTime(now() + MINUTE);
        }
        await checkSender('uncertain');
        assert.equal(notified.length, 2);
        assert.equal(Object.values((await state()).messages).filter(m => m.envelope.kind === 'ack').length, 0);
        return;
      }
      await checkSender('receiver_confirmed');
    }
    if (receiver && version === 'head') assert.equal(replays, 0, 'reconciliation never invokes the effect');
    const count = await measure(version + (guardedRollback ? ' via guarded fallback ' : ' ') + fault, ids, version === 'head' && rollback !== oldScript);
    if (guardedRollback) {
      await atTime(now() + 25 * HOUR); await tick(randomUUID());
      await checkSender('receiver_confirmed');
      script = newScript;
      await atTime(now() + MINUTE); await checkSender('receiver_confirmed');
      assert.equal(Object.keys((await state()).senderOutbox ?? {}).length, 0);
    }
    if (rollback === oldScript) assert.equal(count, 5, 'unsafe rollback loses Friday recoveries');
    if (version === 'head' && rollback === recoveryScript && rollback) {
      // Force cleanup on the older Worker *before* rolling forward. It
      // understands retention deadlines but has no sender outbox logic.
      await atTime(now() + 25 * HOUR);
      await tick(randomUUID());
      assert.equal(Object.keys((await state()).senderOutbox ?? {}).length, 10);
      script = newScript;
      await atTime(now() + MINUTE);
      await checkSender('receiver_confirmed');
      assert.ok(ids.every(id => handled.has(id)));
      const cleaned = await state();
      assert.equal(ids.filter(id => !cleaned.messages[id] && cleaned.messageIds?.[id]?.confirmation).length, 10);
      assert.equal(Object.keys((await state()).senderOutbox ?? {}).length, 0);
    }
  };
  // All swaps reopen one persisted Durable Object. Never import a clean
  // snapshot across a release/rollback boundary.
  const capacityRun = async (rollback: string, mode: 'live' | 'expire' | 'return' | 'urgent' | 'pressure' | 'legacy' | 'recovery' | 'reread' | 'retention' | 'mixed' | 'preoutbox' | 'proofs' | 'combined' | 'maintenance' | 'pruning' | 'superseded' | 'historical') => {
    reset();
    let dir = tempDir('bridge-capacity-');
    const swap = async (script: string, ms: number) => {
      await mf.dispose(); simulated = ms;
      mf = worker('Date.now = () => ' + ms + ';\n' + script, dir, outbound);
    };
    const start = N + MINUTE, boundary = nextFlushBoundary(start + 3 * HOUR);
    const pressure = mode === 'pressure' || mode === 'legacy';
    const urgent = mode === 'urgent' || pressure;
    const ids: string[] = [], drafts: Out[] = [];
    const count = mode === 'mixed' ? 102 : pressure ? 6 : urgent ? 105 : mode === 'retention' ? 100 : 101;
    const install = async (initial: BridgeState, free: number) => {
      initial.padding = '';
      initial.padding = 'x'.repeat(MAX_STATE_BYTES - free - Buffer.byteLength(JSON.stringify(initial)));
      const transfer = makeTransfer(JSON.stringify(initial), 1, randomUUID(), keyIdentity(storageKey), 'test:cloudflare');
      await admin({ operation: 'import', transfer });
      await admin({ operation: 'activate', handoff: transfer.handoff, revision: transfer.revision });
    };
    if (mode === 'historical') {
      // The historical a35763b build recovered a dead native attempt without
      // checking for a claim, and wrote no hold when it issued one. It left
      // the lapsed receipt on an original it superseded or requeued.
      const send = async (lane: 'sync' | 'wake') => {
        const id = randomUUID();
        const result = await call('friday', 'bridge_message_send', {
          protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'friday', to: 'jarvis',
          kind: 'status', route: 'inbox', class: lane, subject: 'status', text: 'Synthetic historical claim',
          sentAt: iso(now()), expiresAt: iso(now() + (lane === 'sync' ? 11 : 1) * HOUR) });
        assert.equal(result.messageId, id, result.error);
        return id;
      };
      const charge = (s: BridgeState) => Buffer.byteLength(JSON.stringify(s)) + completionReserve(s);
      await swap(newScript, start);
      await install(JSON.parse(cleanTransfer.document), MAX_STATE_BYTES - 8192);
      const old = await send('sync');
      await drain();
      const sent = await state(), native = sent.messages[old]!, key = native.sync!.key!;
      delete sent.syncQueues!.jarvis!.pending[key];
      native.sync = { state: 'delivered', via: 'native', key, queuedAt: native.storedAt, deliveredAt: native.storedAt };
      native.jobIds = appendDeliveryJobs(sent, native.envelope, native.storedAt);
      assert.equal(native.jobIds.length, 1);
      dir = tempDir('bridge-historical-');
      await swap(newScript, start + 1);
      await install(sent, MAX_STATE_BYTES - 65536);
      const claim = await call('jarvis', 'bridge_receipt_claim', { messageId: old });
      assert.ok(claim.claimId, claim.error);
      const requeued = await state();
      await swap(newScript, start + 1000);
      const newer = await send('wake');
      await drain();
      const superseded = await state(), lapsed = start + 62000;
      for (const s of [requeued, superseded]) {
        const item = s.messages[old]!;
        assert.equal(s.receipts[old]!.state, 'claimed');
        assert.ok(s.receipts[old]!.leaseUntil! < lapsed);
        for (const id of item.jobIds) s.jobs[id]!.state = 'dead';
        delete item.reconciliation;
        if (s === superseded) Object.assign(item.sync!, { state: 'superseded', supersededBy: newer, supersededAt: lapsed });
        else {
          item.sync = { state: 'pending', key, queuedAt: item.storedAt, redeliveries: 1, nativeFailed: true };
          s.syncQueues!.jarvis!.pending[key] = old;
        }
      }
      // An operator attests the exact expired claim on the superseded item.
      const grant = JSON.stringify({ outcome: 'handled', messageId: old, receiver: 'jarvis', claimId: claim.claimId,
        originalIds: [old], from: lapsed, until: lapsed + MINUTE });
      for (const first of [newScript, rollback]) {
        reset();
        dir = tempDir('bridge-historical-');
        await mf.dispose(); simulated = lapsed;
        mf = worker('Date.now = () => ' + lapsed + ';\n' + first, dir, outbound, grant);
        await install(structuredClone(superseded), completionReserve(superseded));
        const args = { messageId: old, claimId: claim.claimId, hostedEventId: 'e'.repeat(48), hostedTurnId: 't'.repeat(48) };
        const done = await call('jarvis', 'bridge_receipt_complete', args);
        assert.ok(done.ackMessageId, done.error);
        await drain();
        await swap(first === newScript ? rollback : newScript, now() + 1);
        const duplicate = await call('jarvis', 'bridge_receipt_complete', args);
        assert.equal(duplicate.duplicate, true);
        assert.equal(duplicate.ackMessageId, done.ackMessageId);
        assert.equal(notified.filter(m => m.messageId === done.ackMessageId).length, 1);
        const end = await state();
        assert.equal(end.receipts[old]?.state, 'complete');
        assert.ok(charge(end) <= MAX_STATE_BYTES);
      }
      // The requeued item still joins a batch. Its cut must be funded.
      for (const first of [newScript, rollback]) for (const action of ['tick', 'inbox']) {
        reset();
        dir = tempDir('bridge-historical-');
        await swap(first, boundary);
        await install(structuredClone(requeued), completionReserve(requeued));
        if (action === 'tick') await tick(randomUUID());
        else assert.ifError((await call('jarvis', 'bridge_inbox_read', {})).error);
        const cut = await state(), carrier = cut.messages[old]!.sync!.batchId!;
        assert.deepEqual(cut.messages[carrier]?.syncBatch?.itemIds, [old]);
        assert.equal(cut.receipts[old]?.state, 'claimed');
        assert.ok(charge(cut) <= MAX_STATE_BYTES);
        await swap(first === newScript ? rollback : newScript, now() + 1);
        await tick(randomUUID());
        assert.ifError((await call('jarvis', 'bridge_inbox_read', {})).error);
        const end = await state();
        assert.ok(end.messages[old] && end.senderOutbox?.[old] && end.receipts[old]?.state === 'claimed');
        assert.ok(charge(end) <= MAX_STATE_BYTES);
      }
      console.log('Worker historical claims: superseded completion and requeued batch cut funded on each build');
      return;
    }
    if (mode === 'superseded') {
      // A rollback re-sent a routine update natively and every job died
      // before dispatch. A newer urgent update for its subject is claimed.
      // Superseding the old item must release its whole recovery budget.
      const send = async (lane: 'sync' | 'wake') => {
        const id = randomUUID();
        const result = await call('friday', 'bridge_message_send', {
          protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'friday', to: 'jarvis',
          kind: 'status', route: 'inbox', class: lane, subject: 'status', text: 'Synthetic supersession',
          sentAt: iso(now()), expiresAt: iso(now() + (lane === 'sync' ? 11 : 1) * HOUR) });
        assert.equal(result.messageId, id, result.error);
        return id;
      };
      await swap(newScript, start);
      await install(JSON.parse(cleanTransfer.document), MAX_STATE_BYTES - 8192);
      const old = await send('sync');
      await swap(newScript, start + 1000);
      const messageId = await send('wake');
      await drain();
      const claim = await call('jarvis', 'bridge_receipt_claim', { messageId });
      assert.ok(claim.claimId, claim.error);
      const snapshot = await state(), item = snapshot.messages[old]!;
      assert.equal(item.sync!.supersededBy, messageId);
      item.sync = { state: 'delivered', via: 'native', key: item.sync!.key!, queuedAt: item.storedAt, deliveredAt: item.storedAt };
      item.jobIds = appendDeliveryJobs(snapshot, item.envelope, item.storedAt);
      assert.equal(item.jobIds.length, 1);
      for (const key of item.jobIds) snapshot.jobs[key]!.state = 'dead';
      const reserve = completionReserve(snapshot);
      for (const first of [newScript, rollback]) for (const action of ['direct', 'tick', 'inbox']) {
        reset();
        dir = tempDir('bridge-superseded-');
        await swap(first, start + 5000);
        await install(structuredClone(snapshot), reserve);
        if (action === 'direct') assert.ifError((await call('jarvis', 'bridge_read', { messageId })).error);
        if (action === 'tick') await tick(randomUUID());
        if (action === 'inbox') assert.ifError((await call('jarvis', 'bridge_inbox_read', {})).error);
        const released = await state(), plain = structuredClone(released);
        assert.equal(released.messages[old]!.sync!.state, 'superseded');
        assert.equal(released.messages[old]!.sync!.supersededBy, messageId);
        delete plain.messages[old]!.sync!.via;
        assert.equal(completionReserve(released), completionReserve(plain));
        assert.ok(completionReserve(released) < reserve);
        assert.ok(Buffer.byteLength(JSON.stringify(released)) + completionReserve(released) <= MAX_STATE_BYTES);
        await swap(first === newScript ? rollback : newScript, now() + 1);
        const args = { messageId, claimId: claim.claimId, hostedEventId: 'e'.repeat(48), hostedTurnId: 't'.repeat(48) };
        const done = await call('jarvis', 'bridge_receipt_complete', args);
        assert.ok(done.ackMessageId, done.error);
        await drain();
        await swap(first, now() + 1);
        const duplicate = await call('jarvis', 'bridge_receipt_complete', args);
        assert.equal(duplicate.duplicate, true);
        assert.equal(duplicate.ackMessageId, done.ackMessageId);
        assert.equal(notified.filter(m => m.messageId === done.ackMessageId).length, 1);
        const end = await state();
        assert.ok(end.messages[old] && end.senderOutbox?.[old] && !end.receipts[old]);
        assert.ok(Buffer.byteLength(JSON.stringify(end)) + completionReserve(end) <= MAX_STATE_BYTES);
      }
      console.log('Worker supersession: native reservation released before read, tick and inbox on each build');
      return;
    }
    if (mode === 'maintenance' || mode === 'pruning') {
      const pruning = mode === 'pruning', initial = pruning ? newScript : oldScript;
      const edge = start + 12 * HOUR;
      const send = async (lane: 'sync' | 'wake') => {
        const id = randomUUID();
        const result = await call('friday', 'bridge_message_send', {
          protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'friday', to: 'jarvis',
          kind: 'status', route: 'inbox', class: lane, text: 'Synthetic retention',
          ...(lane === 'sync' ? { subject: id } : {}),
          sentAt: iso(now()), expiresAt: iso(now() + (lane === 'sync' ? 12 : 1) * HOUR) });
        assert.equal(result.messageId, id, result.error);
        return id;
      };
      await swap(initial, pruning ? edge - 6 * 24 * HOUR : start);
      await install(JSON.parse(cleanTransfer.document), MAX_STATE_BYTES - 8192);
      if (pruning) {
        ids.push(await send('sync'));
        await swap(initial, edge - 13 * HOUR);
        for (let i = 0; i < 5; i++) ids.push(await send('sync'));
        assert.ifError((await call('jarvis', 'bridge_inbox_read', {})).error);
      } else {
        // Eight expired legacy claims leave just enough room for a live ACK.
        for (let i = 0; i < 8; i++) {
          const id = await send('sync');
          ids.push(id);
          assert.ifError((await call('jarvis', 'bridge_inbox_read', {})).error);
          const messageId = (await state()).messages[id]!.sync!.batchId!;
          // Distinct offer and claim times prevent lossless deduplication.
          await swap(initial, now() + 1);
          assert.ok((await call('jarvis', 'bridge_receipt_claim', { messageId })).claimId);
        }
      }
      await drain();
      await swap(initial, edge - 10000);
      const messageId = await send('wake');
      await drain();
      const claim = await call('jarvis', 'bridge_receipt_claim', { messageId });
      assert.ok(claim.claimId, claim.error);
      const snapshot = await state(), carrier = snapshot.messages[ids[0]!]!.sync!.batchId!;
      if (pruning) {
        assert.equal(snapshot.messages[carrier]!.syncBatch!.itemIds.length, 6);
        assert.ok(!snapshot.receipts[carrier]);
      }
      const free = pruning ? completionReserve(snapshot) + 1000 : 2451;
      for (const first of [newScript, rollback]) for (const action of pruning ? ['retain'] : ['direct', 'tick', 'inbox']) {
        reset();
        dir = tempDir('bridge-maintenance-');
        await swap(first, edge + 100);
        await install(structuredClone(snapshot), free);
        if (action === 'tick') await tick(randomUUID());
        if (action === 'inbox') assert.ifError((await call('jarvis', 'bridge_inbox_read', {})).error);
        if (pruning) {
          assert.ifError((await call('friday', 'bridge_status', { messageId })).error);
          const retained = await state();
          assert.ok(!retained.messages[ids[0]!] && retained.messages[carrier]);
          assert.ok(completionReserve(retained) <= completionReserve(snapshot));
          assert.ifError((await call('jarvis', 'bridge_read', { messageId })).error);
        } else assert.ok(Buffer.byteLength(JSON.stringify(await state())) <= MAX_STATE_BYTES - free);
        await swap(first === newScript ? rollback : newScript, now() + 1);
        const args = { messageId, claimId: claim.claimId, hostedEventId: 'e'.repeat(48), hostedTurnId: 't'.repeat(48) };
        const done = await call('jarvis', 'bridge_receipt_complete', args);
        assert.ok(done.ackMessageId, done.error);
        await drain();
        await swap(first, now() + 1);
        const duplicate = await call('jarvis', 'bridge_receipt_complete', args);
        assert.equal(duplicate.duplicate, true);
        assert.equal(duplicate.ackMessageId, done.ackMessageId);
        assert.equal(notified.filter(m => m.messageId === done.ackMessageId).length, 1);
        const end = await state();
        assert.ok(ids.every(id => !end.receipts[id] && !end.messageIds![id]?.confirmation));
      }
      return;
    }
    if (mode === 'combined') {
      // Compose an underfunded upgrade, a claim before read and an unrelated
      // expiry. Reclaiming the other carrier would spend the claim's space.
      const sendItem = async (i: number, lane: 'wake' | 'digest' | 'sync', end: number) => {
        const id = randomUUID();
        const sent = await call('jarvis', 'bridge_message_send', {
          protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'jarvis', to: 'friday',
          kind: 'status', route: 'inbox', class: lane, text: 'Synthetic transition ' + i,
          ...(lane === 'wake' ? {} : { subject: ['あ', '\u0958', '"', '\\'][i % 4]!.repeat(193) + String(i).padStart(4, '0') }),
          sentAt: iso(now()), expiresAt: iso(end) });
        assert.equal(sent.messageId, id, sent.error);
        return id;
      };
      await swap(oldScript, start);
      await install(JSON.parse(cleanTransfer.document), MAX_STATE_BYTES - 8192);
      for (let i = 0; i < 80; i++) {
        if (i && i % 10 === 0) await swap(oldScript, now() + MINUTE + 1);
        ids.push(await sendItem(i, 'wake', now() + HOUR));
      }
      await drain(); cursor = notified.length;
      const cutAt = nextFlushBoundary(start + 30 * MINUTE), expiry = cutAt + 12 * HOUR;
      const older: string[] = [], current: string[] = [];
      await swap(rollback, cutAt - 15 * MINUTE);
      for (let i = 0; i < 10; i++) older.push(await sendItem(i, 'digest', expiry + HOUR));
      await drain(); await swap(rollback, cutAt); await tick(randomUUID());
      const carrier = (await state()).messages[older[0]!]!.sync!.batchId!;
      assert.ok(carrier);
      await swap(newScript, expiry - 150 * MINUTE);
      for (let i = 0; i < 100; i++) {
        if (i && i % 10 === 0) await swap(newScript, now() + MINUTE + 1);
        current.push(await sendItem(200 + i, 'sync', expiry + 2 * HOUR));
      }
      await drain(); await swap(rollback, expiry - 120 * MINUTE); await tick(randomUUID());
      const target = (await state()).messages[current[0]!]!.sync!.batchId!;
      assert.ok(target);
      await swap(rollback, expiry - 10000);
      const claim = await call('friday', 'bridge_receipt_claim', { messageId: target });
      assert.ok(claim.claimId, claim.error);
      const seed = await state();
      assert.equal(seed.messages[target]!.syncBatch!.offeredAt, undefined);
      // Model a partial index with four prior holds. Every source remains.
      for (const id of ids.slice(4)) delete seed.legacyUnresolved![id];
      for (const [id, entry] of Object.entries(seed.senderOutbox!))
        Object.assign(entry, { envelope: undefined, envelopeRef: id });
      for (const first of [newScript, rollback]) {
        const second = first === newScript ? rollback : newScript;
        dir = tempDir('bridge-combined-');
        await swap(first, expiry + 1); await install(structuredClone(seed), 180000);
        // Check both deficits against the actual serialized row, including
        // across the two version changes. The protected reserve is a subset.
        let full = Infinity, protectedTotal = Infinity;
        const checkDebt = async () => {
          const s = await state(), used = Buffer.byteLength(JSON.stringify(s));
          const nextFull = used + completionReserve(s), nextProtected = used + completionReserve(s, true);
          assert.ok(used <= MAX_STATE_BYTES);
          assert.ok(nextFull <= Math.max(full, MAX_STATE_BYTES));
          assert.ok(nextProtected <= Math.max(protectedTotal, MAX_STATE_BYTES));
          full = nextFull; protectedTotal = nextProtected;
          return s;
        };
        await checkDebt();
        assert.ok(protectedTotal > MAX_STATE_BYTES);
        assert.ifError((await call('jarvis', 'bridge_status', { messageId: target })).error);
        assert.ifError((await call('friday', 'bridge_read', { messageId: target })).error);
        const isolated = await checkDebt();
        assert.ok(!isolated.messages[carrier]!.syncBatch!.reclaimedAt);
        assert.ok(older.every(id => isolated.messages[id]!.sync!.batchId === carrier));
        assert.ok(ids.slice(0, 4).every(id => isolated.legacyUnresolved![id]));
        await swap(second, now() + 1);
        assert.ifError((await call('friday', 'bridge_read', { messageId: target })).error);
        await checkDebt();
        const input = { messageId: target, claimId: claim.claimId, hostedEventId: 'e'.repeat(160), hostedTurnId: 't'.repeat(160) };
        const done = await call('friday', 'bridge_receipt_complete', input);
        assert.ok(done.ackMessageId, done.error);
        await checkDebt();
        assert.ok(protectedTotal <= MAX_STATE_BYTES);
        await swap(first, now() + 1);
        const replay = await call('friday', 'bridge_receipt_complete', input);
        assert.equal(replay.duplicate, true);
        assert.equal(replay.ackMessageId, done.ackMessageId);
        await drain(); await tick(randomUUID());
        const resumed = await checkDebt();
        assert.equal(Object.values(resumed.messages).filter(m => m.envelope.kind === 'ack').length, 1);
        assert.ok(current.every(id => resumed.receipts[id]?.batchAckMessageId === done.ackMessageId));
        assert.ok(resumed.messages[carrier]!.syncBatch!.reclaimedAt);
        const next = resumed.messages[older[0]!]!.sync!.batchId!;
        assert.ok(next && next !== carrier);
        assert.deepEqual([...resumed.messages[next]!.syncBatch!.itemIds].sort(), [...older].sort());
        assert.ok(older.every(id => !resumed.receipts[id] && !resumed.messageIds![id]?.confirmation));
        assert.ok(ids.every(id => resumed.legacyUnresolved![id] && !resumed.receipts[id]));
      }
      return;
    }
    if (mode === 'preoutbox' || mode === 'proofs') {
      const proofs = mode === 'proofs';
      // Real pre-outbox writer, with four completed effects awaiting ACKs.
      // Only padding changes between snapshots. Neither rollout order may
      // let the first inventory take the space needed for those receipts.
      const loaded = JSON.parse(cleanTransfer.document);
      for (const id of Object.keys(loaded.subscriptions).slice(1)) delete loaded.subscriptions[id];
      await swap(oldScript, start);
      await install(loaded, MAX_STATE_BYTES - 8192);
      for (let i = 0; i < (proofs ? 46 : 100); i++) {
        if (i && i % 10 === 0) await swap(oldScript, now() + MINUTE + 1);
        const id = randomUUID();
        const sent = await call('jarvis', 'bridge_message_send', {
          protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'jarvis', to: 'friday',
          kind: 'status', route: 'inbox', text: 'Synthetic prior ' + i, class: 'wake',
          sentAt: iso(now()), expiresAt: iso(now() + HOUR) });
        assert.equal(sent.messageId, id, sent.error);
        ids.push(id);
      }
      await drain(); cursor = notified.length;
      const confirmed = new Map<string, string>();
      if (proofs) {
        for (const messageId of ids.slice(4)) {
          const c = await call('friday', 'bridge_receipt_claim', { messageId });
          assert.ok(c.claimId, c.error);
          await work(messageId, 'friday');
          const ack = await call('friday', 'bridge_receipt_complete', {
            messageId, claimId: c.claimId, hostedEventId: null, hostedTurnId: null });
          assert.ok(ack.ackMessageId, ack.error);
          confirmed.set(messageId, ack.ackMessageId);
        }
        await drain(); cursor = notified.length;
      }
      const claims = [];
      for (const messageId of ids.slice(0, 4)) {
        const c = await call('friday', 'bridge_receipt_claim', { messageId });
        assert.ok(c.claimId, c.error);
        await work(messageId, 'friday');
        claims.push({ messageId, claimId: c.claimId, hostedEventId: 'e'.repeat(160), hostedTurnId: 't'.repeat(160) });
      }
      const prior = await state();
      assert.ok(!prior.senderOutbox && !prior.legacyUnresolved);
      const upgradeAt = now() + 1;
      for (const first of [newScript, rollback]) for (const free of proofs ? [12000] : [24000, 30000]) {
        dir = tempDir('bridge-prior-');
        await swap(first, upgradeAt);
        await install(structuredClone(prior), free);
        if (free === 30000) assert.ifError((await call('jarvis', 'bridge_status', { messageId: ids[0] })).error);
        let version = first;
        for (const input of claims) {
          const done = await call('friday', 'bridge_receipt_complete', input);
          assert.ok(done.ackMessageId, done.error);
          confirmed.set(input.messageId, done.ackMessageId);
          version = version === newScript ? rollback : newScript;
          await swap(version, now() + 1);
          const retry = await call('friday', 'bridge_receipt_complete', input);
          assert.equal(retry.ackMessageId, done.ackMessageId);
          assert.equal(retry.duplicate, true);
        }
        await drain();
        // Revisit the inventory once pending ACK return jobs have settled.
        assert.ifError((await call('jarvis', 'bridge_status', { messageId: ids[0] })).error);
        const s = await state();
        assert.equal(Object.values(s.messages).filter(m => m.envelope.kind === 'ack').length, confirmed.size);
        for (const [id, ack] of confirmed) assert.equal(s.receipts[id]?.ackMessageId, ack);
        assert.equal(handled.size, confirmed.size); assert.equal(duplicateEffects, 0);
        if (proofs) {
          await swap(first === newScript ? rollback : newScript, now() + 25 * HOUR);
          await tick(randomUUID());
          const expired = await state();
          for (const [id, ack] of confirmed) assert.equal(expired.messageIds?.[id]?.confirmation?.ackId, ack);
        } else {
          assert.ok(ids.slice(4).every(id => s.legacyUnresolved?.[id] && !s.messageIds?.[id]?.confirmation));
        }
        assert.ok(Buffer.byteLength(JSON.stringify(s)) <= MAX_STATE_BYTES);
      }
      console.log(proofs ? 'Pre-outbox both orders, 42 prior and 4 new ACKs preserved after 25 hours' :
        'Pre-outbox both orders, 24000/30000 free, 4/4 confirmed, 96 outstanding, 0 duplicate effects');
      return;
    }
    if (mode === 'recovery') {
      // Admit on the fallback, cut on the candidate. Lose the pointer and
      // fill all but 87 unreserved bytes before attempting any recovery.
      await swap(rollback, start);
      await install(JSON.parse(cleanTransfer.document), MAX_STATE_BYTES - 8192);
      const id = randomUUID();
      const send = await call('jarvis', 'bridge_message_send', {
        protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'jarvis', to: 'friday',
        kind: 'status', route: 'inbox', text: 'Synthetic timed digest', class: 'digest',
        sentAt: iso(start), expiresAt: iso(boundary + 13 * HOUR) });
      assert.equal(send.messageId, id, send.error);
      await drain();
      assert.equal(notified.length, 0);
      await swap(newScript, boundary);
      await tick(randomUUID());
      const cut = await state();
      const batch = cut.messages[id]!.sync!.batchId!;
      assert.deepEqual(notified, [{ to: 'friday', messageId: batch }]);
      dir = tempDir('bridge-recovery-pressure-');
      await swap(newScript, boundary);
      await install(cut, completionReserve(cut) + 87);
      for (let generation = 1; generation <= 4; generation++) {
        await swap(generation % 2 ? rollback : newScript, now() + 5 * MINUTE * 2 ** (generation - 1) + 1);
        await tick(randomUUID());
        const s = await state(), carrier = s.messages[batch]!;
        assert.equal(carrier.syncBatch!.recovery?.generation, generation);
        assert.equal(carrier.jobIds.length, generation + 1);
        assert.ok(carrier.jobIds.every(k => s.jobs[k]?.state === 'accepted'));
        assert.equal(notified.filter(n => n.messageId === batch).length, generation + 1);
        assert.ok(!s.receipts[batch] && !s.messageIds?.[id]?.confirmation);
        assert.ok(Buffer.byteLength(JSON.stringify(s)) + completionReserve(s) <= MAX_STATE_BYTES);
      }
      await swap(newScript, now() + 80 * MINUTE + 1);
      await tick(randomUUID());
      assert.equal(notified.length, 5);
      cursor = notified.length;
      await swap(rollback, boundary + 12 * HOUR + 1000);
      await tick(randomUUID());
      const requeued = await state(), replacement = requeued.messages[id]!.sync!.batchId!;
      assert.ok(requeued.messages[batch]!.syncBatch!.reclaimedAt);
      assert.notEqual(replacement, batch);
      assert.deepEqual(requeued.messages[replacement]!.syncBatch!.itemIds, [id]);
      assert.deepEqual(notified.slice(cursor), [{ to: 'friday', messageId: replacement }]);
      await swap(newScript, now() + 1000);
      await handleWakes('lost complete');
      const end = await state(), ack = end.receipts[replacement]?.ackMessageId;
      assert.ok(ack && !end.receipts[batch] && !end.senderOutbox?.[id]);
      assert.equal(end.messageIds?.[id]?.confirmation?.ackId, ack);
      assert.deepEqual([...handled], [id]);
      assert.equal(duplicateEffects, 0);
      console.log('Worker recovery: 4/4 attempts, one replacement, one effect and confirmed ACK');
      return;
    }
    await swap(newScript, start);
    await install(JSON.parse(cleanTransfer.document), pressure ? 86000 : MAX_STATE_BYTES - 8192);
    for (let i = 0; i < count; i++) {
      if (i && i % 10 === 0) await swap(newScript, now() + MINUTE + 5);
      const id = randomUUID();
      const draft = { protocol: MESSAGE_PROTOCOL, id, threadId: randomUUID(), from: 'jarvis', to: 'friday',
        kind: 'status', route: 'inbox', text: pressure && i ? 'a'.repeat(4096) : 'Qualification ' + i,
        ...(mode === 'retention' ? { subject: ['\u0958', 'あ', '"', '\\'][i % 4]!.repeat(197) + String(i).padStart(3, '0') } : {}),
        sentAt: iso(now()), expiresAt: iso(mode === 'mixed' ? boundary + (i < 98 ? 0 : 12 * HOUR) + 3 * MINUTE
          : urgent ? now() + HOUR : boundary + (mode === 'retention' ? 13 * HOUR : mode === 'live' ? 5 * HOUR : 30000)),
        class: urgent ? 'wake' : mode === 'retention' || mode === 'mixed' ? 'digest' : 'sync' };
      const send = await call('jarvis', 'bridge_message_send', draft);
      if (pressure && send.error) {
        assert.equal(send.error, 'bridge_store_capacity_reached');
        const failed = await state();
        assert.ok(!failed.messages[id] && !failed.messageIds?.[id] && !failed.senderOutbox?.[id]);
        assert.ok(!Object.values(failed.jobs).some(job => job.messageId === id));
        // A prearmed callback for a failed insertion retries without waking anyone.
        const index = publications.findIndex(p => p.dispatchMessageId === id);
        if (index >= 0) {
          await assert.rejects(frontend().consume(publications.splice(index, 1)[0]!, { topicName: TOPIC, region: 'iad1',
            deliveryCount: 1, messageId: 'q_' + randomUUID(), createdAt: new Date(now()), expiresAt: new Date(now() + HOUR) }),
          { code: 'backend_queue_retry' });
          assert.equal(notified.length, 0);
        }
        break;
      }
      assert.equal(send.messageId, id, send.error); assert.equal(send.duplicate, false);
      ids.push(id); drafts.push(draft);
    }
    const admitted = await state();
    assert.equal(Object.keys(admitted.senderOutbox!).length, ids.length);
    assert.ok(ids.every(id => admitted.messages[id] && !admitted.receipts[id]));
    if (mode === 'mixed') {
      // Project a pre-cut queue with 98 twice-expired originals followed by
      // two pairs of once-expired and fresh digests. Both younger windows
      // survive the full cut. Run each bundle first at zero spare bytes.
      await drain();
      ids.forEach((id, i) => {
        const m = admitted.messages[id]!;
        m.storedAt = boundary - (i < 98 ? 24 : 12) * HOUR - 1000 + i;
        Object.assign(m.sync!, { queuedAt: m.storedAt, nativeFailed: true, redeliveries: i < 98 ? 3 : i % 2 ? 1 : 2 });
      });
      for (const [first, second] of [[newScript, rollback], [rollback, newScript]] as const) {
        reset();
        dir = tempDir('bridge-mixed-pressure-');
        await swap(first, boundary);
        await install(structuredClone(admitted), completionReserve(admitted));
        await tick(randomUUID());
        const s = await state();
        assert.deepEqual(s.messages[notified[0]!.messageId]!.syncBatch!.itemIds, ids.slice(0, 100));
        assert.equal(Object.keys(s.syncQueues!.friday!.pending).length, 2);
        assert.ok(ids.every(id => !s.receipts[id] && s.senderOutbox?.[id]));
        await swap(second, boundary + 1); await handleWakes();
        await swap(first, boundary + 2 * HOUR); await tick(randomUUID()); await handleWakes();
        const end = await state();
        assert.equal(handled.size, ids.length); assert.equal(duplicateEffects, 0);
        assert.ok(ids.every(id => end.receipts[id]?.state === 'complete' && end.receipts[id]?.batchAckMessageId));
        console.log('Worker mixed', first === rollback ? 'fallback' : 'candidate', '102/102 confirmed, no duplicate work');
      }
      return;
    }
    if (mode === 'retention') {
      await drain(); await swap(newScript, boundary); await tick(randomUUID());
      const carrier = notified[0]!.messageId;
      for (let attempt = 0; attempt < 4; attempt++) {
        await swap(attempt % 2 ? newScript : rollback, now() + 5 * MINUTE * 2 ** attempt + 1);
        await tick(randomUUID());
      }
      assert.equal((await state()).messages[carrier]!.syncBatch!.recovery?.generation, 4);
      await swap(newScript, boundary + 12 * HOUR - 30000);
      const id = randomUUID();
      const sent = await call('friday', 'bridge_message_send', { ...drafts[0], id, from: 'friday', to: 'jarvis',
        class: 'wake', sentAt: iso(now()), expiresAt: iso(now() + HOUR) });
      assert.equal(sent.messageId, id, sent.error);
      await drain(); await handleOne('jarvis', id, '');
      const messageId = (await state()).receipts[id]!.ackMessageId!;
      const claim = await call('friday', 'bridge_receipt_claim', { messageId });
      assert.ok(claim.claimId, claim.error);
      const s = await state();
      assert.equal(Object.keys(s.messages[carrier]!.syncBatch!.rollbackRetention!).length, 101);
      dir = tempDir('bridge-retention-pressure-');
      await swap(newScript, now()); await install(s, completionReserve(s));
      await swap(rollback, now() + 31000);
      const args = { messageId, claimId: claim.claimId, hostedEventId: 'e'.repeat(160), hostedTurnId: 't'.repeat(160) };
      const done = await call('friday', 'bridge_receipt_complete', args);
      assert.equal(done.ackMessageId, null, done.error);
      await swap(newScript, now() + 1);
      assert.equal((await call('friday', 'bridge_receipt_complete', args)).duplicate, true);
      const end = await state();
      assert.ok(!end.messages[carrier]!.syncBatch!.rollbackRetention);
      assert.ok(ids.every(key => !end.receipts[key] && end.senderOutbox?.[key]));
      assert.equal(handled.size, 1); assert.equal(duplicateEffects, 0);
      // A standalone read must be able to restore all 100 normalized
      // subject keys before a later cut can release any of their space.
      for (const script of [newScript, rollback]) {
        dir = tempDir('bridge-slot-pressure-');
        await swap(script, now()); await install(structuredClone(end), completionReserve(end));
        const read = await call('friday', 'bridge_read', { messageId: ids[0] });
        assert.ifError(read.error);
        const restored = await state();
        assert.deepEqual(Object.values(restored.syncQueues!.friday!.pending).sort(), [...ids].sort());
        assert.ok(ids.every(key => !restored.receipts[key] && restored.senderOutbox?.[key]));
      }
      // Repeat from the instant before expiry. Race a real scheduler tick,
      // terminal ACK and item read under the same writer lock. The old
      // carrier cannot acquire a receipt or lose an original to the race.
      for (const script of [newScript, rollback]) {
        dir = tempDir('bridge-expiry-race-');
        await swap(script, boundary + 12 * HOUR + 1000);
        await install(structuredClone(s), completionReserve(s));
        const [ack, item] = await Promise.all([call('friday', 'bridge_receipt_complete', args),
          call('friday', 'bridge_read', { messageId: ids[0] }), tick(randomUUID())]);
        assert.equal(ack.ackMessageId, null, ack.error);
        assert.ifError(item.error);
        await swap(script === newScript ? rollback : newScript, now() + 1);
        assert.equal((await call('friday', 'bridge_receipt_complete', args)).duplicate, true);
        const raced = await state();
        assert.equal(raced.receipts[messageId]?.state, 'complete');
        assert.ok(!raced.receipts[carrier] && raced.messages[carrier]!.syncBatch!.reclaimedAt);
        assert.ok(ids.every(key => !raced.receipts[key] && raced.senderOutbox?.[key]));
        assert.ok(Buffer.byteLength(JSON.stringify(raced)) + completionReserve(raced) <= MAX_STATE_BYTES);
      }
      console.log('Worker retention: terminal ACK committed, 100 Unicode slots restored on each build');
      return;
    }
    if (urgent) {
      const messageId = ids[0]!;
      const payload = publications.find(p => p.dispatchMessageId === messageId);
      assert.ok(payload);
      await frontend().consume(payload, { topicName: TOPIC, region: 'iad1', deliveryCount: 1, messageId: 'q_' + randomUUID(),
        createdAt: new Date(now()), expiresAt: new Date(now() + HOUR) });
      const c = await call('friday', 'bridge_receipt_claim', { messageId });
      assert.ok(c.claimId, c.error);
      await work(messageId, 'friday'); cursor = 1;
      if (pressure) {
        assert.ok(ids.length >= 3 && ids.length < count);
        if (mode === 'legacy') {
          // Reconstruct the old writer's post-claim debt on a fresh fixture.
          // From this point both builds must share the same persisted row.
          const previous = await state();
          await mf.dispose();
          dir = tempDir('legacy-debt-');
          mf = worker('Date.now = () => ' + now() + ';\n' + newScript, dir, outbound);
          await install(previous, 655);
        }
        await swap(rollback, now() + 1000);
        const args = { messageId, claimId: c.claimId, hostedEventId: 'a'.repeat(160), hostedTurnId: 'b'.repeat(160) };
        const done = await call('friday', 'bridge_receipt_complete', args);
        assert.ok(done.ackMessageId, done.error);
        await swap(newScript, now() + 1000);
        const retry = await call('friday', 'bridge_receipt_complete', args);
        assert.equal(retry.duplicate, true); assert.equal(retry.ackMessageId, done.ackMessageId);
        const end = await state();
        assert.ok(ids.slice(1).every(id => end.messages[id] && end.senderOutbox?.[id] && !end.receipts[id]));
        assert.equal(end.messageIds?.[messageId]?.confirmation?.ackId, done.ackMessageId);
        assert.equal(Object.values(end.messages).filter(m => m.envelope.kind === 'ack').length, 1);
        assert.equal(handled.size, 1); assert.equal(duplicateEffects, 0);
        await drain();
        console.log('Worker', mode, ids.length, 'admitted, overflow refused, one committed ACK across rollback');
        return;
      }
      await swap(rollback, now() + MINUTE + 1);
      assert.equal((await call('friday', 'bridge_receipt_claim', { messageId })).error, 'receipt_reconciliation_required');
      assert.equal((await call('jarvis', 'bridge_message_send', drafts[0])).duplicate, true);
      // Retained history must not block an urgent arrival during rollback.
      const extra = randomUUID();
      const arrival = await call('jarvis', 'bridge_message_send', { ...drafts[0], id: extra,
        sentAt: iso(now()), expiresAt: iso(now() + HOUR) });
      assert.equal(arrival.messageId, extra, arrival.error);
      await drain(); await handleWakes();
      await swap(newScript, now() + MINUTE); await tick(randomUUID()); await handleWakes();
      assert.equal((await call('jarvis', 'bridge_status', { messageId })).deliveryState, 'uncertain');
      const end = await state();
      assert.ok(ids.slice(1).every(id => end.receipts[id]?.state === 'complete'));
      assert.equal(end.receipts[messageId]?.state, 'claimed');
      assert.equal(end.receipts[extra]?.state, 'complete');
      assert.equal(handled.size, count + 1); assert.equal(duplicateEffects, 0);
      assert.equal(notified.filter(n => n.messageId === messageId).length, 1);
      console.log('Worker urgent rollback, 106 effects, 105 confirmed, 1 uncertain');
      return;
    }
    await drain();
    await swap(rollback, boundary); await tick(randomUUID());
    const cut = await state(), batches = Object.values(cut.messages).filter(m => m.syncBatch);
    assert.equal(batches.length, 1);
    const batch = batches[0]!, messageId = batch.envelope.id;
    assert.equal(batch.syncBatch!.itemIds.length, 100);
    assert.equal(Object.keys(cut.syncQueues!.friday!.pending).length, 1);
    assert.equal(cut.messages[ids[100]!]!.sync?.state, 'pending');
    if (mode === 'live') {
      await handleWakes(); await swap(newScript, boundary + 2 * HOUR); await tick(randomUUID()); await handleWakes();
      const end = await state();
      assert.equal(handled.size, count); assert.equal(duplicateEffects, 0);
      assert.ok(ids.every(id => end.receipts[id]?.state === 'complete' && end.receipts[id]?.batchAckMessageId));
      console.log('Worker batch rollback, 101/101 confirmed across two windows');
      return;
    }
    const read = await call('friday', 'bridge_read', { messageId });
    assert.ifError(read.error);
    const c = await call('friday', 'bridge_receipt_claim', { messageId });
    assert.ok(c.claimId, c.error);
    const items: Out[] = read.syncBatches.flatMap((b: Out) => b.items);
    assert.equal(items.length, 100); assert.ok(items.every(i => !i.expired));
    if (mode === 'reread') {
      // The fallback offers and claims without writing rollbackRetention.
      // Fill the remaining unreserved bytes on that version, then reopen
      // the same SQLite file on the candidate while the lease is live.
      const claimed = await state(), b = claimed.messages[messageId]!.syncBatch!;
      assert.ok(b.offeredAt && b.presentedAt && !b.rollbackRetention);
      dir = tempDir('bridge-claimed-pressure-');
      await swap(rollback, boundary);
      await install(claimed, completionReserve(claimed));
      await swap(newScript, boundary + 1);
      const again = await call('friday', 'bridge_read', { messageId });
      assert.ifError(again.error);
      const resumed = await state();
      assert.equal(resumed.receipts[messageId]?.claimId, c.claimId);
      assert.equal(Object.keys(resumed.messages[messageId]!.syncBatch!.rollbackRetention!).length, 101);
      assert.ok(!resumed.receipts[messageId]?.ackMessageId);
    }
    await work(items[0]!.messageId, 'friday');
    const handledAt = iso(now());
    await swap(mode === 'expire' ? rollback : newScript, boundary + 31000);
    const args = { messageId, claimId: c.claimId, hostedEventId: null, hostedTurnId: null,
      syncItemDispositions: items.map((i, idx) => ({ batchMessageId: messageId, messageId: i.messageId,
        ...(idx === 0 ? { disposition: 'handled', handledAt } : { disposition: 'skipped_expired' }) })) };
    const done = await call('friday', 'bridge_receipt_complete', args);
    assert.ok(done.ackMessageId, done.error);
    await drain(); await swap(newScript, now() + MINUTE);
    assert.equal((await call('friday', 'bridge_receipt_complete', args)).ackMessageId, done.ackMessageId);
    const end = await state();
    assert.equal(end.receipts[messageId]?.state, 'complete');
    assert.equal(ids.filter(id => end.receipts[id]?.state === 'complete').length, 0);
    assert.equal(end.messageIds?.[items[0]!.messageId]?.confirmation?.ackId, done.ackMessageId);
    assert.ok(ids.filter(id => id !== items[0]!.messageId).every(id => !end.messageIds?.[id]?.confirmation && end.senderOutbox?.[id]));
    assert.equal(handled.size, 1); assert.equal(duplicateEffects, 0);
    console.log('Worker', mode, '1 attested live effect, 99 explicit skips, 1 unconfirmed remainder');
  };
  const template = tempDir('bridge-acceptance-template-');
  try {
    await mf.dispose(); mf = worker(oldScript, template, outbound);
    const transfer = source.store.freeze(source.store.status().revision!, 'test:cloudflare');
    await admin({ operation: 'import', transfer }); await admin({ operation: 'activate', handoff: transfer.handoff, revision: transfer.revision });
    const s0 = await state(); for (const role of ['jarvis', 'friday']) assert.equal(live[role]!.length, 5, 'L_D, three B_H items and F are live');
    assert.ok(Object.values(s0.messages).some(m => m.syncBatch && !m.syncBatch.itemIds.every(i => s0.messages[i])), 'a damaged batch is outstanding');
    assert.equal(await run('live-only reference', [oldScript, oldScript], false), 8);
    for (const [label, script] of [['main', mainScript], ['head', newScript]] as const) {
      if (!script) continue;
      await run(label + ' only', [script, script], label === 'head');
      await run(label + ' then live', [script, oldScript], label === 'head');
      for (const fault of ['lost read', 'crash', 'duplicate claim', 'boundary', 'instant', 'reverse instant', 'urgent after work', 'urgent rollback cleanup', 'lost urgent claim', 'lost urgent dispatch', 'lost transit', 'after work', 'rebatched work', 'sender state']) {
        await scenario(script, label, fault);
      }
      await scenario(script, label, 'claim rollback live', oldScript);
      if (recoveryScript) await scenario(script, label, 'claim rollback a35763b', recoveryScript);
    }
    if (guarded) {
      for (const mode of ['superseded', 'historical', 'maintenance', 'pruning', 'combined', 'preoutbox', 'proofs', 'mixed', 'retention', 'recovery', 'pressure', 'legacy', 'expire', 'return', 'reread', 'live', 'urgent'] as const) await capacityRun(guarded, mode);
      await run('head lost read then guarded fallback then head', [newScript, guarded], true);
      for (const fault of ['claim rollback guarded', 'after work', 'urgent after work', 'lost urgent dispatch'])
        await scenario(newScript, 'head', fault, guarded);
    }
    assert.equal(unexpected, 0);
  } finally { await mf.dispose(); source.db.close(); }
});
