// Friday SYNC receipt-recovery identity, qualified against the exact live
// Worker source. Needs BRIDGE_BASELINE_DIR: a checkout of 0e2dfb0 with its own
// dependencies and built bundle (CI builds it; see .github/workflows/ci.yml):
//   git worktree add --detach <dir> 0e2dfb0 && cd <dir> && npm ci --ignore-scripts && node scripts/build-cloudflare.ts
// Skipped when unset. Synthetic identities, state and traffic only.
//
// The defect: a recovery job's event ID is derived per generation
// (appendDeliveryJobs), but the live Friday sender accepted only the first
// wake's ID, so every Friday recovery died as invalid_friday_job after its
// daily slot was spent, and no POST was made.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import { join } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { mkdtemp, readFile, cp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { Webhook } from 'standardwebhooks';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions, Response as MFResponse } from 'miniflare';
import { createAccessVerifier, authorizationPolicyId, SCOPES } from '../src/policy.ts';
import { resourceFor } from '../src/resource.ts';
import { createCloudflareFrontend } from '../cloudflare/frontend.ts';
import { createEffectHandler } from '../cloudflare/effects.ts';
import { QSTASH_TICK_BODY } from '../src/qstash.ts';
import { TOPIC } from '../src/queue.ts';
import { SQLiteStore, keyIdentity } from '../cloudflare/sqlite-store.ts';
import { emptyState } from '../src/store.ts';
import { MESSAGE_PROTOCOL } from '../src/messages.ts';
import type { TransactionStorage } from '../cloudflare/sqlite-store.ts';
import type { QueuePayload, QueueMetadata } from '../src/queue.ts';
import type { Fetcher } from '../cloudflare/protocol.ts';
import type { BridgeState, VerifiedPrincipal } from '../src/types.ts';

const baseline = process.env.BRIDGE_BASELINE_DIR;
const skip = { skip: baseline ? false : 'BRIDGE_BASELINE_DIR not set (CI builds the live baseline)' };
const load = async (root: string) => {
  const at = (f: string) => import(pathToFileURL(join(root, 'src', f + '.ts')).href);
  return { bridge: await at('bridge'), store: await at('store'), policy: await at('policy'), worker: await at('worker'),
    sender: await at('webhook-sender'), events: await at('events'), webhook: await at('webhook'), resource: await at('resource') };
};
const V: Record<string, any> = baseline ? { baseline: await load(baseline), candidate: await load(fileURLToPath(new URL('..', import.meta.url))) } : {};
type Version = 'baseline' | 'candidate';
const MINUTE = 60000, HOUR = 60 * MINUTE, DAY = 24 * HOUR, POLICY = 'c'.repeat(64);
const START = Date.UTC(2026, 9, 19, 15, 30);
const iso = (ms: number) => new Date(ms).toISOString();
const ENDPOINT = 'https://receiver.example.test/events';

// ---- Controlled clock: the real Bridge, DeliveryWorker and Friday sender of
// either checkout on ONE JSON state document, switching versions between calls. ----
class World {
  now = START; state: any; posts: { url: string; body: string; headers: Record<string, string> }[] = [];
  constructor() {
    this.state = V.baseline.store.emptyState();
    // The events peer's return path for ACKs, valid for the whole test.
    const id = 'sub_' + 'd'.repeat(64), owner = 'a'.repeat(64), until = START + 60 * DAY;
    this.state.subscriptions[id] = { id, owner, recipient: 'jarvis', name: 'bridge.message.received', arguments: { recipient: 'jarvis' },
      status: 'active', active: true, expiresAt: until, authorization: { owner, recipient: 'jarvis', resource: V.baseline.resource.resourceFor('jarvis'),
        scope: V.baseline.policy.SCOPES.jarvis.ack, policyId: POLICY, tokenExpiresAt: until } };
  }
  who(role: string) {
    const p: any = { role, scopes: Object.values(V.baseline.policy.SCOPES[role]), principalKey: (role === 'jarvis' ? 'a' : 'b').repeat(64) };
    for (const v of Object.values(V)) Object.defineProperty(p, v.policy.VERIFIED_AUTHORIZATION, { value: { policyId: POLICY, expiresAt: this.now + 30 * DAY } });
    return p;
  }
  async on(version: Version, fn: (m: any, store: any) => Promise<any>) {
    const m = V[version], store = new m.store.MemoryStore(JSON.parse(JSON.stringify(this.state)));
    try { return await fn(m, store); } finally { this.state = store.snapshot(); }
  }
  bridge(version: Version, fn: (b: any) => Promise<any>) {
    return this.on(version, (m, store) => fn(new m.bridge.Bridge({ store, clock: () => this.now, dailyEnabled: true,
      messagePolicyIds: { jarvis: POLICY, friday: POLICY }, wakeSync: () => ['friday'] })));
  }
  // One queue delivery of one job through the real worker and real Friday sender.
  run(version: Version, jobId: string, auth = 'bearer') {
    return this.on(version, (m, store) => new m.worker.DeliveryWorker({ store, clock: () => this.now, enabled: true, policyId: POLICY,
      messagePolicyIds: { jarvis: POLICY, friday: POLICY }, accessAllowed: async () => true,
      webhookSender: m.sender.createWebhookSender({ enabled: true, contractVerified: true, endpoint: ENDPOINT, auth,
        ...(auth === 'bearer' ? { secret: 'fixture-webhook-key' } : { secret: 'whsec_' + Buffer.alloc(32, 7).toString('base64') }),
        transport: async (url: string, request: any) => { this.posts.push({ url, ...request }); return { status: 202 }; } }) }).run(jobId));
  }
  async flush(version: Version) {
    const r = await this.bridge(version, b => b.flushSync()); await this.bridge(version, b => b.markSyncDispatched(r.dispatch)); return r;
  }
  jobsOf(id: string) { return this.state.messages[id].jobIds.map((j: string) => this.state.jobs[j]); }
  at(ms: number) { this.now = ms; return this; }
}

// A SYNC item for Friday, flushed and accepted on `first`; its batch is then
// left unacknowledged until receipt recovery is due.
async function delivered(first: Version, auth = 'bearer') {
  const w = new World(), X = randomUUID();
  await w.bridge('baseline', b => b.sendMessage(w.who('jarvis'), { protocol: MESSAGE_PROTOCOL, id: X, from: 'jarvis', to: 'friday', kind: 'status',
    class: 'sync', subject: 'item', sentAt: iso(w.now), expiresAt: iso(w.now + 12 * HOUR), threadId: randomUUID(), route: 'inbox', text: 'synthetic' }));
  w.at(START + 2 * HOUR + 10 * MINUTE); const f = await w.flush(first);
  assert.deepEqual(f.results.map((r: any) => [r.recipient, r.outcome]).filter((r: any) => r[0] === 'friday'), [['friday', 'flushed']]);
  const B = w.state.messages[X].sync.batchId as string, [wake] = w.jobsOf(B);
  assert.equal(wake.syncRecoveryGeneration, undefined);
  assert.equal((await w.run(first, wake.id, auth)).transportAccepted, true); assert.equal(w.posts.length, 1);
  assert.equal(JSON.parse(w.posts[0]!.body).data.messageId, B);
  return { w, X, B, firstBody: w.posts.splice(0)[0]!.body };
}

test('R1 controlled clock: the same reserved Friday recovery dies unsent on the baseline and is delivered once on the candidate', skip, async () => {
  for (const auth of ['bearer', 'standard-webhooks']) {
    const seen: Record<string, any> = {};
    for (const v of ['baseline', 'candidate'] as const) {
      const { w, X, B, firstBody } = await delivered('baseline', auth);
      w.at(w.now + 40 * MINUTE); const slots = w.state.syncQueues?.friday?.flushCount;
      // Reserved by the baseline itself: the job format is the live one.
      const r = await w.flush('baseline');
      assert.deepEqual(r.results.filter((x: any) => x.recipient === 'friday').map((x: any) => x.outcome), ['receipt_recovery']);
      const job = w.jobsOf(B)[1];
      assert.equal(job.syncRecoveryGeneration, 1); assert.equal(job.maxAttempts, 1);
      assert.equal(job.eventId, 'evt_' + V.baseline.events.digest(JSON.stringify([B, 'friday', 'sync_receipt_recovery', 1])));
      assert.equal(w.state.syncQueues.friday.flushCount, (slots ?? 0) + 1, 'one daily slot spent');
      // Queue at-least-once: the same job is consumed twice.
      const first = await w.run(v, job.id, auth), second = await w.run(v, job.id, auth);
      assert.equal(second.attempted, false, 'a settled job is never resent');
      const saved = w.state.jobs[job.id];
      seen[v] = { posts: w.posts.length, state: saved.state, lastError: saved.lastError, accepted: first.transportAccepted };
      if (v === 'candidate') {
        assert.equal(w.posts[0]!.body, firstBody, 'the recovery carries the same content-free body as the first wake');
        if (auth === 'standard-webhooks') assert.equal(w.posts[0]!.headers['webhook-id'], job.eventId, 'stable per-generation identity');
      }
      // No receipt is created by a recovery send: only Friday's completion makes one.
      assert.equal(w.state.receipts[B], undefined); assert.equal(w.state.receipts[X], undefined);
      assert.equal(w.state.messages[B].syncBatch.ackedAt, undefined);
      // Not due again: the next tick reserves nothing and sends nothing.
      w.at(w.now + MINUTE); const again = await w.flush(v);
      assert.deepEqual(again.results.filter((x: any) => x.recipient === 'friday' && x.outcome === 'receipt_recovery'), []);
      assert.equal(w.jobsOf(B).length, 2);
      // Friday then handles the batch on either version; exactly one ACK.
      const read = await w.bridge(v, b => b.read(w.who('friday'), { messageId: B })); assert.equal(read.syncBatches[0].items[0].messageId, X);
      const { claimId } = await w.bridge(v, b => b.claim(w.who('friday'), { messageId: B }));
      const done = await w.bridge(v, b => b.complete(w.who('friday'), { messageId: B, claimId, hostedEventId: null, hostedTurnId: null }));
      assert.ok(done.ackMessageId); assert.equal(w.state.receipts[X]!.state, 'complete');
    }
    assert.deepEqual(seen.baseline, { posts: 0, state: 'dead', lastError: 'delivery_configuration_required', accepted: false }, 'baseline defect reproduced');
    assert.deepEqual(seen.candidate, { posts: 1, state: 'accepted', lastError: null, accepted: true }, 'candidate delivers the recovery once');
  }
});

test('R2 controlled clock: reservations cross versions unchanged; later generations, the cap and rollback behave as the baseline', skip, async () => {
  // Reserved on the candidate, run on the baseline (rollback before the send): dies unsent, exactly as the baseline alone.
  { const { w, B } = await delivered('candidate'); w.at(w.now + 40 * MINUTE);
    await w.flush('candidate'); const job = w.jobsOf(B)[1];
    assert.equal(job.eventId, 'evt_' + V.baseline.events.digest(JSON.stringify([B, 'friday', 'sync_receipt_recovery', 1])));
    await w.run('baseline', job.id); assert.equal(w.posts.length, 0); assert.equal(w.state.jobs[job.id].state, 'dead');
    // The candidate never resends a job the baseline settled.
    assert.equal((await w.run('candidate', job.id)).attempted, false); assert.equal(w.posts.length, 0); }
  // Every generation up to the cap is delivered once on the candidate, each with its own ID; none after it.
  { const { w, B } = await delivered('baseline'), ids = new Set<string>();
    for (let g = 1; g <= 6; g++) {
      w.at(w.now + 5 * MINUTE * 2 ** g + MINUTE); await w.flush(g % 2 ? 'baseline' : 'candidate');
      const jobs = w.jobsOf(B); if (jobs.length === g) break;
      const job = jobs[g]; assert.equal(job.syncRecoveryGeneration, g); ids.add(job.eventId);
      await w.run('candidate', job.id); await w.run('candidate', job.id);
    }
    assert.equal(ids.size, 4); assert.equal(w.jobsOf(B).length, 5, 'MAX_SYNC_RECEIPT_RECOVERIES unchanged');
    assert.equal(w.posts.length, 4); assert.deepEqual(new Set(w.posts.map(p => p.body)).size, 1);
    assert.ok(w.jobsOf(B).every((j: any) => j.state === 'accepted')); assert.equal(w.state.receipts[B], undefined); }
});

test('R3 controlled clock: concurrent consumers send one recovery; a crash after the POST never resends it', skip, async () => {
  const reserved = async () => { const { w, B } = await delivered('baseline'); w.at(w.now + 40 * MINUTE); await w.flush('baseline'); return { w, job: w.jobsOf(B)[1] }; };
  // One shared store; five queue consumers race on the same job.
  const worker = (w: World, store: any, transport: (u: string, r: any) => Promise<any>) => new V.candidate.worker.DeliveryWorker({ store, clock: () => w.now,
    enabled: true, policyId: POLICY, messagePolicyIds: { jarvis: POLICY, friday: POLICY }, accessAllowed: async () => true,
    webhookSender: V.candidate.sender.createWebhookSender({ enabled: true, contractVerified: true, endpoint: ENDPOINT, auth: 'bearer', secret: 'fixture-webhook-key', transport }) });
  { const { w, job } = await reserved(), store = new V.candidate.store.MemoryStore(w.state); let posts = 0;
    const post = async () => { posts++; await new Promise(r => setTimeout(r, 5)); return { status: 202 }; };
    const results = await Promise.all(Array.from({ length: 5 }, () => worker(w, store, post).run(job.id)));
    assert.equal(posts, 1); assert.equal(results.filter((r: any) => r.attempted).length, 1);
    assert.equal(store.snapshot().jobs[job.id].state, 'accepted'); }
  // The worker dies after Friday received the POST, before the outcome is saved: the lease lapses and the one-attempt job is never resent.
  { const { w, job } = await reserved(), store = new V.candidate.store.MemoryStore(w.state); let posts = 0;
    const crashing = { transaction: (fn: any) => { if (posts) throw new Error('crash'); return store.transaction(fn); } };
    await assert.rejects(worker(w, crashing, async () => { posts++; return { status: 202 }; }).run(job.id), /crash/);
    assert.equal(posts, 1); assert.equal(store.snapshot().jobs[job.id].state, 'leased');
    w.at(w.now + 31000);
    for (const v of ['candidate', 'baseline'] as const) {
      const copy = new V[v].store.MemoryStore(store.snapshot());
      const r = await new V[v].worker.DeliveryWorker({ store: copy, clock: () => w.now, enabled: true, policyId: POLICY, messagePolicyIds: { jarvis: POLICY, friday: POLICY },
        accessAllowed: async () => true, webhookSender: V[v].sender.createWebhookSender({ enabled: true, contractVerified: true, endpoint: ENDPOINT, auth: 'bearer',
          secret: 'fixture-webhook-key', transport: async () => { posts++; return { status: 202 }; } }) }).run(job.id);
      assert.equal(r.attempted, false); assert.deepEqual([copy.snapshot().jobs[job.id].state, copy.snapshot().jobs[job.id].lastError], ['dead', 'attempt_limit'], v);
    }
    assert.equal(posts, 1, 'no resend on either version'); }
});

// ---- Real workerd: the exact live bundle, then the candidate, then the live
// bundle again (rollback), on ONE persisted SQLite Durable Object, through the
// unchanged Vercel frontend and effects adapter. ----
const BASELINE_SHA256 = 'de54023ad676e0859a202ca36e61688d50db538b2b9d818ae670c6f3f4677931';
const gatewayKey = '1'.repeat(64), migrationKey = '2'.repeat(64), effectKey = '3'.repeat(64), storageKey = randomBytes(32);
const environment = { BRIDGE_SUBSCRIPTION_STORAGE_KEY: storageKey.toString('base64'), BRIDGE_OAUTH_ISSUER: 'https://identity.jarvis-friday-bridge.aravhawk.com',
  BRIDGE_ALLOWED_SUBJECT: 'fixture', BRIDGE_OAUTH_CONTRACT_VERIFIED: 'true', BRIDGE_DELIVERY_ENABLED: 'true', BRIDGE_SUBSCRIPTIONS_ENABLED: 'true',
  FRIDAY_WEBHOOK_URL: ENDPOINT, FRIDAY_WEBHOOK_KEY: 'fixture-webhook-key', FRIDAY_WEBHOOK_CONTRACT_VERIFIED: 'true',
  FRIDAY_RECEIVER_ID: 'jarvis-friday-bridge-inbox', BRIDGE_RECEIVER_POLICY: 'inbox-v1', BRIDGE_WAKE_SYNC_RECIPIENTS: 'jarvis,friday',
  QSTASH_CURRENT_SIGNING_KEY: 'sig_SYNTHETIC_CURRENT_123456', QSTASH_NEXT_SIGNING_KEY: 'sig_SYNTHETIC_NEXT_123456',
  BRIDGE_QSTASH_DESTINATION_URL: 'https://jarvis-friday-bridge.aravhawk.com/api/cron' };
const RUNTIME_ENV = JSON.stringify(environment);
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');
type Out = Record<string, any>;
function sqlite() {
  const db = new DatabaseSync(':memory:');
  const storage: TransactionStorage = { sql: { exec(sql, ...values) {
    const statement = db.prepare(sql);
    if (/^\s*(SELECT|PRAGMA)/i.test(sql)) return { toArray: () => statement.all(...values) };
    statement.run(...values); return { toArray: () => [] };
  } }, transactionSync(fn) { db.exec('BEGIN IMMEDIATE'); try { const out = fn(); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; } } };
  return { db, store: new SQLiteStore(storage, 'test:postgres') };
}
async function candidateBundle() {
  // The options of scripts/build-cloudflare.ts.
  const out = await build({ entryPoints: ['cloudflare/worker.ts'], bundle: true, write: false, format: 'esm', platform: 'node', target: 'es2024',
    external: ['cloudflare:workers', 'node:*'], alias: { pg: './cloudflare/no-postgres.ts' },
    banner: { js: "import { createRequire } from 'node:module'; const require = createRequire('/worker.js');" }, logLevel: 'warning' });
  return out.outputFiles[0]!.text;
}
function worker(script: string, persist: string, outbound: Fetcher) {
  const options = convertV4MiniflareOptions({ modules: true, script, compatibilityDate: '2026-11-16', compatibilityFlags: ['nodejs_compat', 'enable_nodejs_http_modules'],
    cf: false, host: '127.0.0.1', inspectorHost: '127.0.0.1', durableObjects: { BRIDGE: { className: 'BridgeObject', useSQLite: true } }, durableObjectsPersist: persist,
    bindings: { GATEWAY_KEY: gatewayKey, MIGRATION_KEY: migrationKey, EFFECT_KEY: effectKey, EFFECT_ENDPOINT: 'https://effects.example.test/api/bridge-effects',
      STORE_IDENTITY: 'test:cloudflare', RUNTIME_ENV },
    outboundService: async request => { const r = await outbound(request as unknown as Request);
      return new MFResponse(await r.text(), { status: r.status, headers: Object.fromEntries(r.headers) }); } });
  return new Miniflare({ ...options, resourcePersistencePath: join(persist, 'shared'), isolatedResourcePersistencePath: join(persist, 'isolated'),
    enableDevRegistry: false, telemetry: { enabled: false } });
}

test('W2 real workerd: a due Friday receipt recovery dies unsent on the live bundle, is delivered once on the candidate, and rollback neither resends nor strands it', skip, async () => {
  const oldScript = await readFile(join(baseline!, 'dist-cloudflare/worker.js'), 'utf8'), newScript = await candidateBundle();
  assert.equal(sha256(oldScript), BASELINE_SHA256, 'exact live baseline bundle');
  console.log('candidate bundle sha256', sha256(newScript));
  const Old = V.baseline;

  // Synthetic identities.
  const { publicKey, privateKey } = await generateKeyPair('RS256'); const jwk = await exportJWK(publicKey); jwk.kid = 'synthetic'; jwk.alg = 'RS256';
  const issuer = environment.BRIDGE_OAUTH_ISSUER, N = Date.now(), tokens: Record<string, string> = {}, real: Record<string, VerifiedPrincipal> = {};
  for (const role of ['jarvis', 'friday']) {
    tokens[role] = await new SignJWT({ scope: Object.values(SCOPES[role]!).join(' ') }).setProtectedHeader({ alg: 'RS256', kid: 'synthetic' })
      .setIssuer(issuer).setSubject('fixture').setAudience(resourceFor(role)).setIssuedAt().setExpirationTime(Math.floor(N / 1000) + 86400).sign(privateKey);
    real[role] = await createAccessVerifier({ issuer, audience: resourceFor(role), role, subject: 'fixture', keyResolver: () => Promise.resolve(publicKey) })(
      new Request(resourceFor(role), { headers: { authorization: 'Bearer ' + tokens[role] } }));
  }
  const policies = Object.fromEntries(['jarvis', 'friday'].map(role => [role, authorizationPolicyId({ issuer, audience: resourceFor(role), role, subject: 'fixture' })]));

  // ---- State written by the BASELINE source on a controlled clock: a SYNC
  // batch for Friday flushed and accepted 40 minutes ago, never acknowledged. ----
  let clock = N - 3 * HOUR; const source = sqlite(); source.store.seedForTest(emptyState(), 1, keyIdentity(storageKey));
  const oldWho = (role: string) => Object.defineProperty({ role, scopes: Object.values(Old.policy.SCOPES[role]), principalKey: real[role]!.principalKey },
    Old.policy.VERIFIED_AUTHORIZATION, { value: { policyId: policies[role], expiresAt: N + DAY } });
  const secret = 'whsec_' + randomBytes(32).toString('base64');
  await new Old.events.NativeEvents({ store: source.store, protector: Old.webhook.createProtector(storageKey), policyId: policies.jarvis, clock: () => clock, enabled: true,
    transport: async (_u: string, r: { body: string }) => ({ status: 200, body: JSON.stringify({ challenge: JSON.parse(r.body).challenge }) }) })
    .subscribe(oldWho('jarvis'), { name: Old.events.EVENT_NAME, arguments: { recipient: 'jarvis' }, ttlMs: null,
      delivery: { mode: 'webhook', url: 'https://callback.example.test/events', secret } });
  const seed = new Old.bridge.Bridge({ store: source.store, clock: () => clock, messagePolicyIds: policies, dailyEnabled: true, wakeSync: () => ['jarvis', 'friday'] });
  const X = randomUUID();
  await seed.sendMessage(oldWho('jarvis'), { protocol: MESSAGE_PROTOCOL, id: X, from: 'jarvis', to: 'friday', kind: 'status', route: 'inbox', class: 'sync',
    subject: 'recovery', threadId: randomUUID(), text: 'Synthetic ' + randomUUID(), sentAt: iso(clock), expiresAt: iso(clock + 12 * HOUR) });
  clock = N - 45 * MINUTE; const flushed = await seed.flushSync(); await seed.markSyncDispatched(flushed.dispatch);
  const firstPosts: string[] = [];
  clock = N - 40 * MINUTE;
  for (const id of Object.keys(JSON.parse(source.store.inspect(source.store.status().revision!).document).jobs)) {
    const r = await new Old.worker.DeliveryWorker({ store: source.store, clock: () => clock, enabled: true, policyId: policies.jarvis, messagePolicyIds: policies,
      accessAllowed: async () => true, webhookSender: Old.sender.createWebhookSender({ enabled: true, contractVerified: true, endpoint: ENDPOINT, secret: 'fixture-webhook-key',
        auth: 'bearer', transport: async (_u: string, r: { body: string }) => { firstPosts.push(r.body); return { status: 202 }; } }) }).run(id);
    assert.equal(r.transportAccepted, true);
  }
  const s0 = JSON.parse(source.store.inspect(source.store.status().revision!).document) as BridgeState, B = s0.messages[X]!.sync!.batchId!;
  assert.equal(firstPosts.length, 1); assert.equal(JSON.parse(firstPosts[0]!).data.messageId, B);
  assert.deepEqual(s0.messages[B]!.jobIds.map(j => s0.jobs[j]!.state), ['accepted']); assert.equal(s0.messages[B]!.syncBatch!.recovery, undefined);

  // ---- Synthetic Vercel side: effects adapter, queue and receivers ----
  const publications: QueuePayload[] = [], notified: { to: string; messageId: string; eventId: string | null }[] = [], effectErrors: string[] = []; let unexpected = 0;
  const effects = createEffectHandler({ key: effectKey, env: environment, queue: { send: async (_topic, payload) => { publications.push(payload); } },
    transport: async (url, r) => { const body = JSON.parse(r.body), headers = new Headers(r.headers);
      if (url === 'https://callback.example.test/events') { new Webhook(secret).verify(r.body, r.headers); notified.push({ to: 'jarvis', messageId: body.data?.messageId, eventId: headers.get('webhook-id') }); }
      else { assert.equal(url, ENDPOINT); assert.equal(headers.get('authorization'), 'Bearer fixture-webhook-key'); assert.equal(r.body, firstPosts[0]);
        notified.push({ to: 'friday', messageId: body.data?.messageId, eventId: headers.get('webhook-id') }); }
      return { status: 200, body: '' }; } });
  const outbound: Fetcher = async request => { const u = new URL(request.url);
    if (u.origin === issuer && u.pathname === '/.well-known/jwks.json') return Response.json({ keys: [jwk] });
    if (u.origin === 'https://effects.example.test') { const r = await effects(request); if (!r.ok) effectErrors.push(await r.clone().text()); return r; }
    unexpected++; return new Response(null, { status: 503 }); };
  const dir = await mkdtemp(join(tmpdir(), 'bridge-worker-recovery-'));
  let mf = worker(oldScript, dir, outbound);
  const frontend = () => createCloudflareFrontend({ endpoint: 'https://gateway.example.test', key: gatewayKey, fetcher: async request => {
    const r = await mf.dispatchFetch(request.url, { method: request.method, headers: Object.fromEntries(request.headers), body: await request.text() });
    return new Response(await r.text(), { status: r.status, headers: Object.fromEntries(r.headers) }); } });
  const admin = async (command: unknown): Promise<Out> => (await mf.dispatchFetch('https://gateway.example.test/migration',
    { method: 'POST', headers: { authorization: 'Bearer ' + migrationKey }, body: JSON.stringify(command) })).json() as Promise<Out>;
  const state = async (): Promise<BridgeState> => { const { revision } = await admin({ operation: 'status' });
    return JSON.parse((await admin({ operation: 'inspect', revision })).document as string) as BridgeState; };
  const rpc = async (role: string, name: string, args: unknown): Promise<Out> => {
    const r = await frontend().fetch(new Request(resourceFor(role), { method: 'POST', headers: { authorization: 'Bearer ' + tokens[role], 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) }));
    assert.equal(r.status, 200); const body = await r.json() as Out; assert.equal(body.error, undefined);
    assert.equal(body.result.isError, false, name + ' ' + JSON.stringify(body.result.structuredContent)); return body.result.structuredContent as Out; };
  // Every publication is consumed twice (at-least-once).
  const drain = async () => { let n = 0; while (publications.length) { assert.ok(++n < 100); const payload = publications.shift()!;
    if (Object.hasOwn(payload, 'cleanupMessageId')) continue;
    const md: QueueMetadata = { topicName: TOPIC, region: 'iad1', deliveryCount: 1, messageId: 'q_' + randomUUID(), createdAt: new Date(), expiresAt: new Date(Date.now() + HOUR) };
    await frontend().consume(payload, md); await frontend().consume(payload, md); } };
  const signedTick = async (jti: string) => { const secs = Math.floor(Date.now() / 1000);
    const signature = await new SignJWT({ iss: 'Upstash', sub: environment.BRIDGE_QSTASH_DESTINATION_URL, iat: secs, nbf: -1, exp: secs + 300, jti,
      body: createHash('sha256').update(QSTASH_TICK_BODY).digest('base64url') }).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode(environment.QSTASH_CURRENT_SIGNING_KEY));
    return async () => { const r = await frontend().fetch(new Request(environment.BRIDGE_QSTASH_DESTINATION_URL, { method: 'POST', headers: { 'upstash-signature': signature }, body: QSTASH_TICK_BODY }));
      assert.equal(r.status, 200); const out = await r.json() as Out; await drain(); return out; }; };
  const toFriday = () => notified.filter(n => n.to === 'friday' && n.messageId === B);
  const jobsOf = (s: BridgeState) => s.messages[B]!.jobIds.map(j => s.jobs[j]!);
  const recoveryId = 'evt_' + Old.events.digest(JSON.stringify([B, 'friday', 'sync_receipt_recovery', 1]));

  try {
    // ======== Live bundle: activates the document ========
    const transfer = source.store.freeze(source.store.status().revision!, 'test:cloudflare');
    assert.ok((await admin({ operation: 'import', transfer })).mode); await admin({ operation: 'activate', handoff: transfer.handoff, revision: transfer.revision });
    const revBaseline = (await admin({ operation: 'status' })).revision as number;
    await mf.dispose();

    // ======== Control: the live bundle alone on a copy of the same state ========
    const control = await mkdtemp(join(tmpdir(), 'bridge-worker-recovery-control-')); await cp(dir, control, { recursive: true });
    mf = worker(oldScript, control, outbound);
    { await (await signedTick('tick_A'))(); const s = await state(), jobs = jobsOf(s);
      assert.equal(jobs.length, 2); assert.equal(jobs[1]!.eventId, recoveryId);
      assert.deepEqual([jobs[1]!.state, jobs[1]!.lastError, jobs[1]!.transportAttempts], ['dead', 'delivery_configuration_required', undefined]);
      assert.equal(s.messages[B]!.syncBatch!.recovery!.generation, 1, 'the live bundle spends the reservation');
      assert.equal(toFriday().length, 0, 'baseline defect: the recovery never reaches Friday'); }
    await mf.dispose();

    // ======== Candidate, same directory ========
    mf = worker(newScript, dir, outbound);
    assert.equal((await admin({ operation: 'status' })).revision, revBaseline, 'same document after the code swap');
    const before = await state(), slots = before.syncQueues?.friday?.flushCount ?? 0;
    const tickA = await signedTick('tick_A'); await tickA(); assert.equal((await tickA()).status, 'duplicate_tick');
    let s = await state(), jobs = jobsOf(s);
    assert.equal(jobs.length, 2); assert.equal(jobs[1]!.eventId, recoveryId); assert.equal(jobs[1]!.syncRecoveryGeneration, 1);
    assert.deepEqual([jobs[1]!.state, jobs[1]!.attempts, jobs[1]!.transportAttempts], ['accepted', 1, 1]);
    // The same one daily slot as the baseline (the count restarts if Chicago's day turned since the first flush).
    assert.equal(s.syncQueues!.friday!.flushCount, s.syncQueues!.friday!.flushDay === before.syncQueues?.friday?.flushDay ? slots + 1 : 1);
    assert.equal(toFriday().length, 1, 'exactly one recovery POST to Friday (queue delivered twice)');
    assert.equal(s.receipts[B], undefined); assert.equal(s.receipts[X], undefined); assert.equal(s.messages[B]!.syncBatch!.ackedAt, undefined);
    // Not due again: another tick reserves and sends nothing.
    await (await signedTick('tick_B'))(); s = await state(); assert.equal(jobsOf(s).length, 2); assert.equal(toFriday().length, 1);
    const revCandidate = (await admin({ operation: 'status' })).revision as number;
    await mf.dispose();

    // ======== Live bundle again (rollback), same directory ========
    mf = worker(oldScript, dir, outbound);
    assert.equal((await admin({ operation: 'status' })).revision, revCandidate);
    assert.equal((await (await signedTick('tick_A'))()).status, 'duplicate_tick', 'candidate-recorded tick honored after rollback');
    await (await signedTick('tick_C'))(); s = await state();
    assert.equal(jobsOf(s).length, 2, 'no new reservation after rollback'); assert.equal(jobsOf(s)[1]!.state, 'accepted');
    assert.equal(toFriday().length, 1, 'no resend after rollback');
    // Friday handles the recovered batch on the live bundle; the ACK reaches Jarvis and names it.
    const read = await rpc('friday', 'bridge_read', { messageId: B }); assert.equal(read.syncBatches[0].items[0].messageId, X);
    const claim = await rpc('friday', 'bridge_receipt_claim', { messageId: B });
    const args = { messageId: B, claimId: claim.claimId, hostedEventId: null, hostedTurnId: null };
    const done = await rpc('friday', 'bridge_receipt_complete', args), again = await rpc('friday', 'bridge_receipt_complete', args);
    assert.ok(done.ackMessageId); assert.equal(again.duplicate, true); assert.equal(again.ackMessageId, done.ackMessageId);
    await drain(); assert.ok(notified.some(n => n.to === 'jarvis' && n.messageId === done.ackMessageId), 'ACK delivered to Jarvis');
    const st = await rpc('jarvis', 'bridge_status', { messageId: B }); assert.equal(st.receiptCompleted, true); assert.equal(st.ackMessageId, done.ackMessageId);
    s = await state(); assert.equal(s.receipts[X]!.state, 'complete');
    const count = Object.keys(s.jobs).length; await (await signedTick('tick_D'))(); assert.equal(Object.keys((await state()).jobs).length, count, 'nothing further after the ACK');
    assert.equal(toFriday().length, 1);
    assert.equal(unexpected, 0, 'no traffic leaves the synthetic harness'); assert.deepEqual(effectErrors, []);
  } finally { await mf.dispose(); source.db.close(); }
});
