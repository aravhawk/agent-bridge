import test from 'node:test';
import assert from 'node:assert/strict';
import { routeStateRequest } from '../cloudflare/vercel.ts';
import { handoff } from '../cloudflare/handoff.ts';
import pg from 'pg';
import { randomBytes, randomUUID } from 'node:crypto';
import { bindingDigest } from '../cloudflare/handoff.ts';
import { keyIdentity } from '../cloudflare/sqlite-store.ts';
import { pausedBinding } from '../cloudflare/vercel.ts';
import { bridgeEffects } from '../api/bridge-effects.ts';
import { QUEUE_REGION, QUEUE_TOPIC } from '../src/release.ts';

test('a named writer never routes from previews or without an explicit backend', async () => {
  const request = new Request('https://example.invalid/health');
  const postgres = () => new Response('postgres');
  const production = { VERCEL: '1', VERCEL_ENV: 'production' };
  const named = { ...production, BRIDGE_STATE_BACKEND: 'postgres', BRIDGE_POSTGRES_IDENTITY: 'local:pg' };
  for (const env of [{ ...named, BRIDGE_STATE_BACKEND: undefined }, { ...named, VERCEL_ENV: 'preview' },
    { ...named, BRIDGE_STATE_BACKEND: 'paused' }])
    assert.equal((await routeStateRequest(request, postgres, env)).status, 503);
  // Deployments that never named a writer keep their existing database.
  for (const env of [production, { ...production, BRIDGE_STATE_BACKEND: 'postgres' }])
    assert.equal(await (await routeStateRequest(request, postgres, env)).text(), 'postgres');
  assert.equal(await (await routeStateRequest(request, postgres, named)).text(), 'postgres');
});
test('a mismatched encryption key blocks transfer before freezing the live writer', async () => {
  let froze = false;
  const writer = {
    identity: 'source', status: () => ({ mode: 'active', revision: 5, keyId: 'source' }),
    inspect: () => ({ document: '{}', revision: 5 }), validateCapacity: async () => {},
    freeze: (): never => { froze = true; throw Error('unexpected freeze'); },
    activate: () => {}, importFrozen: () => {},
  };
  const target = { ...writer, identity: 'target', status: () => ({ mode: 'exported', revision: 4, keyId: 'wrong' }) };
  await assert.rejects(handoff(writer, target, 5), /migration_identity_invalid/);
  const missing = { ...target, status: () => ({ mode: 'exported', revision: 4 }) };
  await assert.rejects(handoff(writer, missing, 5), /migration_identity_invalid/);
  await assert.rejects(handoff({ ...writer, status: () => ({ mode: 'active', revision: 5 }) }, target, 5), /migration_identity_invalid/);
  assert.equal(froze, false);
});

test('paused binding requires the runtime key and the same authority epoch and revision', async () => {
  const key = randomBytes(32), identity = 'local:test', nonce = randomUUID(), epoch = randomUUID();
  const env = { VERCEL_ENV:'production', BRIDGE_STATE_BACKEND:'paused', BRIDGE_POSTGRES_IDENTITY:identity,
    BRIDGE_SUBSCRIPTION_STORAGE_KEY:key.toString('base64'), DATABASE_URL:'postgresql://test.neon.tech/db?sslmode=verify-full' };
  const id = keyIdentity(key);
  const request = new Request('https://example.invalid/health', {headers:{
    'x-bridge-nonce':nonce, 'x-bridge-binding':bindingDigest(identity,id,nonce),
  }});
  let opened = 0, closed = 0;
  class Pool {
    constructor({connectionString}: pg.PoolConfig) {
      const db = new URL(connectionString!);
      assert.equal(db.searchParams.get('sslmode'), 'verify-full');
      assert.equal(db.searchParams.has('uselibpqcompat'), false);
    }
    async connect() {
      opened++;
      return {release() {}, async query(sql:string) {
        if (sql.startsWith('SELECT document')) return {rows:[{revision:'12',document:{}}]};
        if (sql.startsWith('SELECT * FROM bridge_authority')) return {rows:[{identity,key_id:id,epoch,mode:'exported'}]};
        assert.match(sql,/^(BEGIN|SET LOCAL|COMMIT|ROLLBACK)/);
        return {rows:[]};
      }};
    }
    async end() { closed++; }
  }
  const check = (changes:Record<string,string>) => pausedBinding(request,{...env,...changes},Pool as unknown as typeof pg.Pool);
  assert.equal(await check({VERCEL_ENV:'preview'}),undefined);
  assert.equal(await check({BRIDGE_STATE_BACKEND:'postgres'}),undefined);
  assert.equal(await check({BRIDGE_SUBSCRIPTION_STORAGE_KEY:randomBytes(32).toString('base64')}),undefined);
  assert.equal(await check({DATABASE_URL:'postgresql://test.neon.tech/db?sslmode=disable'}),undefined);
  for (const extra of ['sslmode=disable', 'sslcert=client', 'host=other.invalid']) {
    assert.equal(await check({DATABASE_URL:env.DATABASE_URL + '&' + extra}),undefined);
  }
  assert.equal(opened,0);
  const result = await check({});
  assert.equal(result,bindingDigest(identity,id,nonce,epoch,12));
  assert.notEqual(result,bindingDigest(identity,id,nonce,epoch,13));
  assert.notEqual(result,bindingDigest(identity,id,randomUUID(),epoch,12));
  for (const protocol of ['postgresql:', 'postgres:']) {
    const DATABASE_URL = protocol + '//test.neon.tech/db?sslmode=require&uselibpqcompat=true&channel_binding=require';
    assert.equal(await check({DATABASE_URL}),result);
  }
  assert.equal(opened,3);
  assert.equal(closed,3);
});

test('a failed binding probe reports paused without proof or fallback', async () => {
  const request = new Request('https://example.invalid/health');
  const response = await routeStateRequest(request, () => assert.fail('unexpected fallback'),
    {VERCEL_ENV:'production', BRIDGE_STATE_BACKEND:'paused'});
  assert.equal(response.status,503);
  assert.deepEqual(await response.json(), {error:'bridge_migration_paused'});
  assert.equal(response.headers.has('x-bridge-binding'), false);
});

test('forwarding admits only authenticated queue work on production PostgreSQL', async () => {
  const key=randomBytes(32).toString('hex');
  const env={VERCEL_ENV:'production',BRIDGE_STATE_BACKEND:'postgres',
    BRIDGE_POSTGRES_IDENTITY:'local:pg',BRIDGE_CLOUDFLARE_EFFECT_KEY:key};
  let calls=0;
  const queue={async send(){calls++;}};
  const options={region:QUEUE_REGION,delaySeconds:1,retentionSeconds:3601,idempotencyKey:'forward:'+randomBytes(32).toString('hex')};
  const req=(operation='queue.move',auth=key,opts=options)=>new Request('https://example.invalid/api/bridge-effects',{
    method:'POST',headers:{authorization:'Bearer '+auth},
    body:JSON.stringify({operation,args:[QUEUE_TOPIC,{cleanupMessageId:randomUUID()},opts]})});
  const handle=bridgeEffects(env,queue);
  assert.equal((await handle(req('queue.move','bad'))).status,401);
  for (const op of ['queue.send','webhook.post','blob.head','blob.presignGet']) assert.equal((await handle(req(op))).status,403);
  assert.equal((await handle(req('queue.move',key,{...options,idempotencyKey:'ordinary'}))).status,403);
  assert.equal((await bridgeEffects({...env,BRIDGE_POSTGRES_IDENTITY:undefined},queue)(req())).status,404);
  assert.equal((await bridgeEffects({...env,VERCEL_ENV:'preview'},queue)(req())).status,404);
  assert.equal((await bridgeEffects({...env,BRIDGE_STATE_BACKEND:'paused'},queue)(req())).status,404);
  assert.ok((await bridgeEffects({...env,BRIDGE_STATE_BACKEND:'cloudflare'},queue)(req())).status >= 400);
  assert.equal(calls,0);
  assert.equal((await handle(req())).status,200);
  assert.equal(calls,1);
});
