import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { attachmentConfig } from '../src/blob.ts';
import { NativeEvents, EVENT_NAME } from '../src/events.ts';
import { createProtector } from '../src/webhook.ts';
import { createCloudflareFrontend } from '../adapters/frontend.ts';
import { routeStateRequest } from '../adapters/vercel.ts';
import { remoteEffects } from '../adapters/effects.ts';
import { TOPIC } from '../src/queue.ts';
import { SQLiteStore, keyIdentity, MAX_STATE_BYTES } from '../adapters/sqlite-store.ts';
import type { TransactionStorage } from '../adapters/sqlite-store.ts';
import { emptyState, MemoryStore } from '../src/store.ts';
import { Bridge } from '../src/bridge.ts';
import { VERIFIED_AUTHORIZATION, SCOPES } from '../src/policy.ts';
import { MESSAGE_PROTOCOL } from '../src/messages.ts';
import type { VerifiedPrincipal, Store, StoredMessage } from '../src/types.ts';
import { tempDir } from './fixtures/temp.ts';

test('Vercel routes paused and unavailable Cloudflare deployments without a Postgres fallback', async () => {
  const original = 'https://bridge.example.test/api/cron';
  const request = () => new Request(original, { method: 'POST', body: '{"synthetic":true}',
    headers: { 'upstash-signature': 'fixture-signature' } });
  let postgresCalls = 0;
  const postgres = async () => { postgresCalls++; return new Response('postgres'); };
  const disabledFetch = async () => { assert.fail('this mode must not invoke Cloudflare'); };
  assert.equal(await (await routeStateRequest(request(), postgres, {}, disabledFetch)).text(), 'postgres');
  for (const backend of ['paused', 'unknown']) {
    assert.equal((await routeStateRequest(request(), postgres, { BRIDGE_STATE_BACKEND: backend }, disabledFetch)).status, 503);
  }
  const key = 'a'.repeat(64);
  const env = { BRIDGE_STATE_BACKEND: 'cloudflare', BRIDGE_CLOUDFLARE_ORIGIN: 'https://worker.example.test',
    BRIDGE_CLOUDFLARE_GATEWAY_KEY: key };
  const reply = await routeStateRequest(request(), postgres, env, async forwarded => {
    assert.equal(forwarded.url, 'https://worker.example.test/invoke');
    assert.equal(forwarded.headers.get('authorization'), 'Bearer ' + key);
    assert.equal(forwarded.headers.get('x-bridge-url'), original);
    assert.equal(forwarded.headers.get('x-bridge-original-upstash-signature'), 'fixture-signature');
    assert.equal(await forwarded.text(), '{"synthetic":true}');
    assert.equal(forwarded.headers.get('accept-encoding'), 'identity');
    return new Response('unavailable', { status: 503, headers: { 'content-encoding': 'br', 'content-length': '42',
      'retry-after': '10', 'upstash-nonretryable-error': 'true' } });
  });
  assert.equal(reply.status, 503);
  assert.equal(await reply.text(), 'unavailable');
  assert.equal(reply.headers.has('content-encoding'), false);
  assert.equal(reply.headers.has('content-length'), false);
  assert.equal(reply.headers.get('retry-after'), '10');
  assert.equal(reply.headers.get('upstash-nonretryable-error'), 'true');
  assert.equal(postgresCalls, 1);
});

function sqlite(file = ':memory:') {
  const db = new DatabaseSync(file);
  const storage: TransactionStorage = { sql: { exec(sql, ...values) {
    const statement = db.prepare(sql);
    if (/^\s*(SELECT|PRAGMA)/i.test(sql)) return { toArray: () => statement.all(...values) };
    statement.run(...values); return { toArray: () => [] };
  } }, transactionSync(fn) { db.exec('BEGIN IMMEDIATE');try { const out = fn(); db.exec('COMMIT');return out; } catch (e) { db.exec('ROLLBACK');throw e; } } };
  return { db, store: new SQLiteStore(storage, 'test:postgres') };
}
const keyId = keyIdentity(randomBytes(32));
test('Cloudflare SQLite: atomic revisions, rollback, async/poison/size refusal, concurrent writes and restart', async () => {
  const path = join(tempDir('bridge-cf-sqlite-'), 'state.sqlite');
  let { db, store } = sqlite(path); store.seedForTest(emptyState(), 33731, keyId);
  await Promise.all(Array.from({length:100}, () => store.transaction(s => { s.schedulerTicks ??= {}; (s.schedulerTicks as Record<string, number>).counter = ((s.schedulerTicks as Record<string, number>).counter || 0) + 1; })));
  assert.equal(await store.transaction(s => (s.schedulerTicks as Record<string, number> | undefined)?.counter), 100);
  assert.equal(store.status().revision, 33832);
  await assert.rejects(store.transaction(s => { s.messages = {}; throw Error('rollback'); }));
  await assert.rejects(store.transaction(s => { s.schedulerTicks = { bad: 1 }; return Promise.resolve() as never; }));
  await assert.rejects(store.transaction(s => { s.version = 2 as never; }));
  await assert.rejects(store.transaction(s => { s.schedulerTicks = { [ 'x'.repeat(MAX_STATE_BYTES) ]: 1 }; }));
  assert.equal(store.status().revision, 33832);
  db.close(); ({db, store} = sqlite(path));
  assert.equal(await store.transaction(s => (s.schedulerTicks as Record<string, number> | undefined)?.counter), 100); db.close();
});
test('Cloudflare transfer: frozen source cannot resume; checksum/key/target/revision fences, reverse rollback preserves all objects', async () => {
  const a = sqlite(), b = sqlite();
  // Two independent SQLite databases represent the two physical backends.
  const target = new SQLiteStore({ sql: { exec(sql,...v) { const s=b.db.prepare(sql); if (/^SELECT/i.test(sql)) return {toArray:()=>s.all(...v)};s.run(...v);return {toArray:()=>[]}; } },
    transactionSync(fn) { b.db.exec('BEGIN');try {const r=fn();b.db.exec('COMMIT');return r;}catch(e){b.db.exec('ROLLBACK');throw e;} } }, 'test:cloudflare');
  const state = emptyState(); state.schedulerTicks = { marker: 42 };
  a.store.seedForTest(state, 33731, keyId);
  const transfer=a.store.freeze(33731,'test:cloudflare');
  assert.deepEqual(a.store.freeze(33731,'test:cloudflare'),transfer);
  assert.throws(()=>a.store.freeze(33731,'wrong:target'));
  await assert.rejects(a.store.transaction(s=>s));
  assert.throws(()=>a.store.activate(transfer.handoff,33731));
  assert.throws(()=>target.importFrozen({...transfer,document:transfer.document+' '},keyId));
  assert.throws(()=>target.importFrozen(transfer,'0'.repeat(64)));
  assert.throws(()=>a.store.importFrozen(transfer,keyId));
  target.importFrozen(transfer,keyId);target.importFrozen(transfer,keyId);await assert.rejects(target.transaction(s=>s));
  target.activate(transfer.handoff,33731);assert.equal(target.status().revision,33732);
  assert.throws(()=>target.importFrozen(transfer,keyId));
  await target.transaction(s=>{(s.schedulerTicks as Record<string, number>).marker=43;});
  const back=target.freeze(33733,'test:postgres');a.store.importFrozen(back,keyId);a.store.activate(back.handoff,33733);
  assert.equal(await a.store.transaction(s=>(s.schedulerTicks as Record<string, number> | undefined)?.marker),43);
  await assert.rejects(target.transaction(s=>s));a.db.close();b.db.close();
});

const gatewayKey = '1'.repeat(64), effectKey = '3'.repeat(64);
test('queue consumer requires a complete positive Worker acknowledgement before releasing the delivery', async () => {
  const consume = (response: Response) => createCloudflareFrontend({ endpoint: 'https://worker.example.test',
    key: gatewayKey, fetcher: async () => response }).consume({ dispatchMessageId: randomUUID() }, { deliveryCount: 1 });
  for (const body of ['{"ok":tru', '{"ok":false}', '{}', '', 'x'.repeat(2048)]) {
    await assert.rejects(consume(new Response(body)), { code: 'backend_queue_retry' });
  }
  const stream = new ReadableStream({ start(controller) {
    for (const part of ['{"ok":', 'true}']) controller.enqueue(Buffer.from(part));
    controller.close();
  } });
  await consume(new Response(stream));
  assert.equal(stream.locked, false);
});

test('queue retry releases the rejected response stream and preserves the Worker delay', async () => {
  let cancelled = false;
  const response = new Response(new ReadableStream({ cancel() { cancelled = true; } }),
    { status: 503, headers: { 'retry-after': '17' } });
  const frontend = createCloudflareFrontend({ endpoint: 'https://worker.example.test', key: gatewayKey, fetcher: async () => response });
  await assert.rejects(frontend.consume({ dispatchMessageId: randomUUID() }, { deliveryCount: 1 }),
    { code: 'backend_queue_retry', details: { retryAfterSeconds: 17 } });
  assert.equal(cancelled, true);
});

test('a declared oversized queue reply is cancelled without waiting for the stream', async () => {
  let cancelled = false;
  const response = new Response(new ReadableStream({ cancel() { cancelled = true; } }),
    { headers: { 'content-length': '2048' } });
  const frontend = createCloudflareFrontend({ endpoint: 'https://worker.example.test', key: gatewayKey, fetcher: async () => response });
  await assert.rejects(frontend.consume({ dispatchMessageId: randomUUID() }, { deliveryCount: 1 }), { code: 'backend_queue_retry' });
  assert.equal(cancelled, true);
});

test('failed Blob effects cancel the unread response even when cancellation rejects', async () => {
  let cancelled = false;
  const response = new Response(new ReadableStream({ cancel() { cancelled = true; throw Error('fixture disconnect'); } }),
    { status: 503 });
  const remote = remoteEffects('https://effects.example.test/api/bridge-effects', effectKey, async () => response);
  const config = attachmentConfig({ BRIDGE_ATTACHMENTS_ENABLED: 'true', BLOB_STORE_ID: 'store_FakeStore00000001' });
  assert.ok(config.valid);
  await assert.rejects(remote.blob(config).head('att/' + randomUUID()), { code: 'backend_effect_unavailable' });
  assert.equal(cancelled, true);
});

test('queue publication requires a positive effects acknowledgement before handoff', async () => {
  const publish = (response: Response) => remoteEffects('https://effects.example.test/api/bridge-effects',
    effectKey, async () => response).queue.send(TOPIC, { dispatchMessageId: randomUUID() },
    { region: 'iad1', delaySeconds: 60, retentionSeconds: 3600, idempotencyKey: 'fixture' });
  for (const body of ['{"ok":false}', 'null', '{}', '{"ok":tr']) {
    await assert.rejects(publish(new Response(body)), { code: 'backend_effect_unavailable' });
  }
  await publish(Response.json({ ok: true }));
});

test('lost and truncated effects replies report a transient callback failure without exposing the reply', async () => {
  for (const fetcher of [
    async () => { throw Error('fixture disconnect'); },
    async () => new Response('{"status":20'),
    async () => Response.json({ status: '202', body: '' }),
    async () => Response.json({ error: 'fixture upstream failure' }, { status: 502 }),
  ]) {
    const remote = remoteEffects('https://effects.example.test/api/bridge-effects', effectKey, fetcher);
    await assert.rejects(remote.transport('https://callback.example.test', { body: '{}', headers: {} }),
      { code: 'callback_transport_failed', message: 'callback_transport_failed' });
  }
});

test('slot inventory is a pure SELECT even before initialization and with overdue cleanup', () => {
  const { db, store } = sqlite();
  try {
    assert.throws(() => store.slots(), /migration_revision_conflict/);
    assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='bridge_state'").get()!.n, 0);
    const state = emptyState(), now = Date.now(), marker = randomUUID();
    for (const kind of ['acked', 'claimed', 'uncertain', 'pending', 'delivered', 'terminal', 'failed', 'ack', 'probe']) {
      const id = randomUUID();
      state.messages[id] = { envelope: { protocol: MESSAGE_PROTOCOL, id, from: 'relay', to: 'atlas', text: marker,
        kind: kind === 'ack' || kind === 'probe' ? kind : 'status', ...(kind === 'probe' ? { protocol: undefined } : {}) },
        storedAt: now - 10000, retainUntil: now - 1, jobIds: [], authorization: { expiresAt: now + 60000 } } as unknown as StoredMessage;
      const m = state.messages[id]!;
      if (kind === 'acked') (state.messageIds ??= {})[id] = { hash: marker, kind: 'status', until: now + 60000,
        confirmation: { sender: 'relay', ackId: randomUUID(), batch: false, at: now } };
      if (kind === 'claimed') state.receipts[id] = { state: 'claimed', leaseUntil: now + 60000 };
      if (kind === 'uncertain') m.reconciliation = 'urgent';
      if (kind === 'terminal') m.authorization.expiresAt = now - 1;
      if (kind === 'pending') m.sync = { state: kind };
      if (kind === 'delivered') {
        m.syncBatch = { recipient: 'atlas', reason: 'flush', createdAt: now, itemIds: [] };
        m.jobIds.push(id); state.jobs[id] = { state: 'accepted' } as typeof state.jobs[string];
      }
      if (kind === 'failed') { m.jobIds.push(id); state.jobs[id] = { state: 'failed', body: marker } as typeof state.jobs[string]; }
    }
    store.seedForTest(state, 7, keyId);
    db.exec('PRAGMA query_only=ON');
    const result = store.slots(7);
    assert.deepEqual(result.counts, { pending: 1, delivered: 1, claimed: 1, acked: 1, terminal: 1, failed: 1, uncertain: 1 });
    assert.equal(result.total, 7);
    assert.equal(JSON.stringify(result).includes(marker), false);
    assert.throws(() => store.slots(6), /migration_revision_conflict/);
    assert.equal(db.prepare('SELECT revision FROM bridge_state').get()!.revision, 7);
    assert.ok(db.prepare('SELECT document FROM bridge_state').get()!.document === JSON.stringify(state));
  } finally { db.close(); }
});

test('slot inventory distinguishes skipped and uncertain batch items from delivery without reconciling them', () => {
  const { db, store } = sqlite(), state = emptyState(), now = Date.now();
  const add = () => {
    const id = randomUUID();
    state.messages[id] = { envelope: { protocol: MESSAGE_PROTOCOL, id, kind: 'status', from: 'relay', to: 'atlas' },
      storedAt: now, retainUntil: now + 60000, authorization: { expiresAt: now + 60000 }, jobIds: [] } as unknown as StoredMessage;
    return id;
  };
  try {
    const batch = add(), item = add(), missing = add(), reclaimed = add(), retired = add();
    state.messages[missing]!.sync = { state: 'delivered', batchId: randomUUID() };
    state.messages[reclaimed]!.sync = { state: 'delivered', batchId: retired };
    state.messages[retired]!.syncBatch = { itemIds: [reclaimed], recipient: 'atlas', reason: 'flush', createdAt: now, reclaimedAt: now };
    state.messages[item]!.sync = { state: 'delivered', batchId: batch };
    state.messages[batch]!.syncBatch = { itemIds: [item], recipient: 'atlas', reason: 'flush', createdAt: now };
    state.receipts[batch] = { state: 'claimed', leaseUntil: now - 1 };
    store.seedForTest(state, 1, keyId);
    assert.equal(store.slots().counts.uncertain, 2);
    assert.equal(store.slots().counts.terminal, 3);
    const next = sqlite();
    try {
      state.receipts[batch] = { state: 'complete' };
      state.messages[batch]!.syncBatch!.outcome = { batchMessageId: batch, handledCount: 0, skippedExpiredCount: 1,
        items: [{ messageId: item, disposition: 'skipped_expired' }] };
      next.store.seedForTest(state, 2, keyId);
      assert.equal(next.store.slots().slots.find(slot => slot.id === item)?.state, 'terminal');
    } finally { next.db.close(); }
  } finally { db.close(); }
});

test('Cloudflare SQLite/reference parity: expired claims, truthful batch outcomes, ACKs and immutable replay',async()=>{
 const at=Date.UTC(2026,10,16,15,30), policy='c'.repeat(64);
 const who=(role:string):VerifiedPrincipal=>({role,scopes:Object.values(SCOPES[role]!),principalKey:(role==='atlas'?'a':'b').repeat(64),[VERIFIED_AUTHORIZATION]:{policyId:policy,expiresAt:at+86400000}});
 async function story(store:Store){
  let now=at,grant:string|undefined;const bridge=new Bridge({store,clock:()=>now,dailyEnabled:true,messagePolicyIds:{atlas:policy,relay:policy},wakeSync:()=>['atlas','relay'],receiptReconciliation:()=>grant});
  const events=new NativeEvents({store,clock:()=>now,policyId:policy,enabled:true,protector:createProtector(randomBytes(32)),transport:async(_u,r)=>({status:200,body:JSON.stringify({challenge:JSON.parse(r.body).challenge})})});
  await events.subscribe(who('atlas'),{name:EVENT_NAME,arguments:{recipient:'atlas'},delivery:{mode:'webhook',url:'https://callback.example.test/events',secret:'whsec_'+randomBytes(32).toString('base64')},ttlMs:null});
  const id=randomUUID(),wake=randomUUID(),thread=randomUUID();
  const send=(messageId:string,kind:'wake'|'sync')=>bridge.sendMessage(who('atlas'),{protocol:MESSAGE_PROTOCOL,id:messageId,from:'atlas',to:'relay',kind:'status',class:kind,route:'inbox',threadId:thread,text:'Synthetic FYI',sentAt:new Date(now).toISOString(),expiresAt:new Date(now+(kind==='sync'?6:1)*3600000).toISOString()});
  const queued=await send(id,'sync');const immediate=await send(wake,'wake');assert.equal(queued.delivery,'batched');assert.equal(immediate.delivery,'immediate');
  const wc=await bridge.claim(who('relay'),{messageId:wake});now+=60001;
  await assert.rejects(bridge.complete(who('relay'),{messageId:wake,claimId:wc.claimId,hostedEventId:null,hostedTurnId:null}));
  await assert.rejects(bridge.claim(who('relay'),{messageId:wake}),/receipt_reconciliation_required/);
  grant=JSON.stringify({outcome:'handled',messageId:wake,receiver:'relay',claimId:wc.claimId,originalIds:[wake],from:now,until:now+60000});
  const done=await bridge.complete(who('relay'),{messageId:wake,claimId:wc.claimId,hostedEventId:null,hostedTurnId:null});
  const replay=await bridge.complete(who('relay'),{messageId:wake,claimId:wc.claimId,hostedEventId:null,hostedTurnId:null});assert.equal(replay.ackMessageId,done.ackMessageId);
  const ac=await bridge.claim(who('atlas'),{messageId:done.ackMessageId});const ack=await bridge.complete(who('atlas'),{messageId:done.ackMessageId,claimId:ac.claimId,hostedEventId:null,hostedTurnId:null});assert.equal(ack.ackMessageId,null);
  now=at+2*3600000;await bridge.flushSync();
  const state=await store.transaction(s=>s);
  return {messages:Object.keys(state.messages).length,jobs:Object.keys(state.jobs).length,receipts:Object.values(state.receipts).map(r=>r.state).sort(),ackTerminal:ack.ackMessageId,duplicate:replay.duplicate};
 }
 const local=sqlite();local.store.seedForTest(emptyState(),0,keyId);
 assert.deepEqual(await story(local.store),await story(new MemoryStore()));local.db.close();
});
test('Cloudflare state capacity and transfer: exact 4MiB, escaping, unknown sections, active-lease freeze refusal',async()=>{
 const a=sqlite(),b=sqlite();const s=emptyState();s.opaque={nested:['data',{'unicode':'✓'}]};s.padding='';
 s.padding='x'.repeat(MAX_STATE_BYTES-Buffer.byteLength(JSON.stringify(s)));a.store.seedForTest(s,0,keyId);
 assert.equal(Buffer.byteLength(JSON.stringify(s)),MAX_STATE_BYTES);
 const target=new SQLiteStore(b.store.storage,'test:target');const transfer=a.store.freeze(0,'test:target');target.importFrozen(transfer,keyId);target.activate(transfer.handoff,0);
 assert.deepEqual(await target.transaction(v=>v),s);
 await target.transaction(v=>{delete v.padding;v.receipts[randomUUID()]={state:'claimed',leaseUntil:Date.now()+60000};});
 assert.throws(()=>target.freeze(target.status().revision!,'test:postgres'),/migration_active_leases/);a.db.close();b.db.close();
});

// These are SQLite protocol failure-window tests, not PostgreSQL qualification.
test('Cloudflare handoff outage windows: no automatic source fallback, late writes fenced, restart and lost activation reconcile', async () => {
  const directory = tempDir('bridge-cf-handoff-');
  let source = sqlite(join(directory, 'source.sqlite'));
  let destination = sqlite(join(directory, 'destination.sqlite'));
  const target = () => new SQLiteStore(destination.store.storage, 'test:target');
  try {
    const state = emptyState(); state.schedulerTicks = { checkpoint: 7 };
    source.store.seedForTest(state, 70, keyId);
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    const lateWrite = (async () => { await pending; return source.store.transaction(s => { s.schedulerTicks = { checkpoint: 999 }; }); })();
    const rejectedLateWrite = assert.rejects(lateWrite, /storage_writer_frozen/);
    const transfer = source.store.freeze(70, 'test:target');
    release(); await rejectedLateWrite;
    assert.throws(() => source.store.activate(transfer.handoff, 70), /migration_activation_conflict/);
    assert.throws(() => target().importFrozen({ ...transfer, checksum: '0'.repeat(64) }, keyId), /migration_checksum_mismatch/);
    assert.deepEqual(target().status(), { mode: 'dormant' });
    source.db.close(); source = sqlite(join(directory, 'source.sqlite'));
    assert.deepEqual(source.store.freeze(70, 'test:target'), transfer, 'lost freeze response survives source restart');
    await assert.rejects(source.store.transaction(s => s), /storage_writer_frozen/);
    target().importFrozen(transfer, keyId);
    destination.db.close(); destination = sqlite(join(directory, 'destination.sqlite'));
    await assert.rejects(target().transaction(s => s), /storage_writer_frozen/);
    assert.equal(target().status().mode, 'frozen');
    target().importFrozen(transfer, keyId); // Lost import response; no extra activation.
    target().activate(transfer.handoff, 70); // Simulate losing the returned status.
    destination.db.close(); destination = sqlite(join(directory, 'destination.sqlite'));
    assert.equal(target().status().mode, 'active'); assert.equal(target().status().revision, 71);
    assert.throws(() => target().activate(transfer.handoff, 70), /migration_activation_conflict/);
    assert.equal(target().status().revision, 71, 'activation retry cannot advance revision twice');
    await assert.rejects(source.store.transaction(s => s), /storage_writer_frozen/);
    await target().transaction(s => { s.schedulerTicks = { checkpoint: 8 }; });
    const reverse = target().freeze(72, 'test:postgres');
    source.store.importFrozen(reverse, keyId); source.store.activate(reverse.handoff, 72);
    assert.deepEqual(await source.store.transaction(s => s.schedulerTicks), { checkpoint: 8 });
    await assert.rejects(target().transaction(s => s), /storage_writer_frozen/);
    assert.throws(() => target().importFrozen(transfer, keyId), /migration_destination_not_frozen/);
  } finally { source.db.close(); destination.db.close(); }
});

test('Cloudflare handoff drain: live job lease blocks freeze and pending outbox evidence survives transfer', async () => {
  const source = sqlite(), destination = sqlite();
  const target = new SQLiteStore(destination.store.storage, 'test:target');
  try {
    const state = emptyState(), id = 'job_' + 'a'.repeat(64), messageId = randomUUID();
    state.jobs[id] = { id, messageId, recipient: 'relay', subscriptionId: null, eventId: randomUUID(), body: '{}',
      state: 'leased', attempts: 1, dueAt: Date.now() - 1000, leaseId: randomUUID(), leaseUntil: Date.now() + 60000,
      firstTransportOutcome: { at: Date.now() - 1000, workerAttempt: 1, status: 503, error: null, terminal: false }, transportAttempts: 1 };
    source.store.seedForTest(state, 0, keyId);
    assert.throws(() => source.store.freeze(0, 'test:target'), /migration_active_leases/);
    assert.equal(source.store.status().mode, 'active'); assert.equal(source.store.status().revision, 0);
    const expected = await source.store.transaction(s => {
      const job = s.jobs[id]!; job.state = 'pending'; job.leaseId = null; job.leaseUntil = null; return job;
    });
    const transfer = source.store.freeze(1, 'test:target'); target.importFrozen(transfer, keyId); target.activate(transfer.handoff, 1);
    assert.deepEqual(await target.transaction(s => s.jobs[id]), expected);
    await assert.rejects(source.store.transaction(s => s), /storage_writer_frozen/);
  } finally { source.db.close(); destination.db.close(); }
});
