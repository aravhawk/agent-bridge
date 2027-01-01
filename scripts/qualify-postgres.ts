// Explicit local qualification only; never imports a production connection URL.
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import pg from 'pg';
import { generateKeyPair, SignJWT } from 'jose';
import { sqlite } from '../test/fixtures/sqlite.ts';
import { QUEUE_TOPIC, QUEUE_REGION } from '../src/release.ts';
import { createRuntime } from '../src/runtime.ts';
import { createEmbeddedBridge } from '../src/embed.ts';
import { FencedPostgresStore, writerFenceCheck } from '../adapters/postgres-migration.ts';
import { handoff } from '../adapters/handoff.ts';
import type { MigrationControl } from '../adapters/handoff.ts';
import { keyIdentity } from '../adapters/sqlite-store.ts';
import type { Transfer } from '../adapters/sqlite-store.ts';
import { PostgresStore } from '../src/store.ts';
import { SCOPES } from '../src/policy.ts';
import { resourceFor } from '../src/resource.ts';
import { createProtector } from '../src/webhook.ts';
import type { StorePool, StoreClient } from '../src/store.ts';

const root=resolve(process.argv[2]||'');
assert.match(root,/\/bridge-pg17-[A-Za-z0-9_-]+$/);
// Any supported 17.x patch release; the major version is what the schema is qualified on.
assert.match(JSON.parse(readFileSync(join(root,'provenance.json'),'utf8')).version,/^17\.(?:1[2-9]|[2-9][0-9])$/);
assert.equal(statSync(join(root,'socket')).mode&0o777,0o700);
const db='bridge_pg_'+randomUUID().replaceAll('-','');
const connect=(database=db)=>new pg.Pool({host:join(root,'socket'),database,max:2,connectionTimeoutMillis:3000,query_timeout:10000});
const admin=connect('postgres');await admin.query('CREATE DATABASE '+db);await admin.end();
let a=connect(),b=connect();a.on('error',()=>{});b.on('error',()=>{});
const aes=randomBytes(32),keyId=keyIdentity(aes),checks:string[]=[];
let source=new FencedPostgresStore(a,'local:postgres',keyId);
function poolFault(pool:pg.Pool):StorePool {
 let remaining=true;
 return {async connect(){const client=await pool.connect();return new Proxy(client,{get(target,property){
  if(property==='query')return async(...args:Parameters<StoreClient['query']>)=>{
   const result=await Reflect.apply(target.query,target,args);
   if(args[0]==='COMMIT'&&remaining){remaining=false;throw Error('synthetic_reply_loss');}return result;
  };
  const value=Reflect.get(target,property);return typeof value==='function'?value.bind(target):value;
 }}) as StoreClient;}};
}
const {db: local, store}=sqlite(':memory:', 'local:sqlite');
const target: MigrationControl = {
 identity: store.identity, status: () => store.status(), inspect: r => store.inspect(r),
 validateCapacity: d => store.validateCapacity(d), freeze: (r,t) => store.freeze(r,t),
 importFrozen: t => store.importFrozen(t,keyId), activate: (h,r) => store.activate(h,r),
};
try {
 await a.query(readFileSync('schema.sql','utf8'));await a.query(readFileSync('adapters/authority-schema.sql','utf8'));
 assert.equal((await a.query(writerFenceCheck)).rows[0].installed,true);
 await a.query('ALTER TABLE bridge_runtime_v1 DISABLE TRIGGER bridge_writer_fence');
 assert.equal((await a.query(writerFenceCheck)).rows[0].installed,false);
 await a.query('ALTER TABLE bridge_runtime_v1 ENABLE TRIGGER bridge_writer_fence');
 checks.push('writer_fence_catalog_check');
 await a.query("INSERT INTO bridge_authority(id,identity,mode,epoch,key_id) VALUES(1,$1,'active',$2,$3)",['local:postgres',randomUUID(),keyId]);
 for(const name of ['fsync','synchronous_commit','full_page_writes'])assert.equal((await a.query('SHOW '+name)).rows[0][name],'on');
 assert.equal((await a.query('SHOW listen_addresses')).rows[0].listen_addresses,'');checks.push('durable_socket_only_server');
 const sealed=createProtector(aes).seal({url:'https://fixture.example.test/events',secret:'synthetic'},'fixture-subscription');
 await source.transaction(s=>{s.schedulerTicks={counter:0};s.subscriptions.fixture={id:'fixture',owner:'synthetic',recipient:'atlas',status:'active',active:false,sealed};s.opaque={tasks:['preserve'],pendingJobIdentity:randomUUID()};s.jobs['job_'+'a'.repeat(64)]={id:'job_'+'a'.repeat(64),messageId:randomUUID(),recipient:'relay',subscriptionId:null,eventId:randomUUID(),body:'{}',state:'pending',attempts:1,dueAt:Date.now(),leaseId:null,leaseUntil:null,firstTransportOutcome:{at:Date.now(),workerAttempt:1,status:503,error:null,terminal:false}};});
 const peer=new FencedPostgresStore(b,'local:postgres',keyId);
 await Promise.all(Array.from({length:40},(_,i)=>(i%2?source:peer).transaction(s=>{const ticks=s.schedulerTicks as {counter:number};ticks.counter++;})));
 assert.equal(await source.transaction(s=>(s.schedulerTicks as {counter:number}).counter),40);checks.push('two_pool_no_lost_updates');
 const wrongKey = new FencedPostgresStore(b, 'local:postgres', keyIdentity(randomBytes(32)));
 await assert.rejects(wrongKey.transaction(() => true), /migration_identity_invalid/);
 const wrongIdentity = new FencedPostgresStore(b, 'local:other', keyId);
 await assert.rejects(wrongIdentity.transaction(() => true), /migration_identity_invalid/);
 checks.push('wrong_key_and_identity_blocked');
 const saved=(await source.status()).revision;
 await assert.rejects(source.transaction(s=>{s.messages={};throw Error('synthetic_rollback');}));assert.equal((await source.status()).revision,saved);checks.push('transaction_rollback');
 const holder=await a.connect();await holder.query('BEGIN');await holder.query('SELECT * FROM bridge_runtime_v1 WHERE id=1 FOR UPDATE');
 let finished=false;const waiting=peer.transaction(s=>{s.schedulerTicks={counter:41};}).then(()=>{finished=true;});
 await new Promise(r=>setTimeout(r,50));assert.equal(finished,false);await holder.query('COMMIT');holder.release();await waiting;checks.push('actual_row_lock_serialization');
 const env={BRIDGE_OAUTH_ISSUER:'https://identity.bridge.example.test',BRIDGE_ALLOWED_SUBJECT:'fixture',BRIDGE_OAUTH_CONTRACT_VERIFIED:'true',BRIDGE_SUBSCRIPTION_STORAGE_KEY:aes.toString('base64'),BRIDGE_DELIVERY_ENABLED:'false'};
 const pair=await generateKeyPair('RS256');
 const receipt=randomUUID();await source.transaction(s=>{s.receipts[receipt]={state:'claimed',leaseUntil:Date.now()+60000};});
 await assert.rejects(source.freeze((await source.status()).revision,target.identity),/migration_active_leases/);
 await source.transaction(s=>{delete s.receipts[receipt];});checks.push('postgres_active_receipt_blocks_export');
 await source.transaction(s=>{const job=s.jobs['job_'+'a'.repeat(64)]!;job.state='leased';job.leaseId=randomUUID();job.leaseUntil=Date.now()+60000;});
 await assert.rejects(source.freeze((await source.status()).revision,target.identity),/migration_active_leases/);
 await source.transaction(s=>{const job=s.jobs['job_'+'a'.repeat(64)]!;job.state='pending';job.leaseId=null;job.leaseUntil=null;});checks.push('postgres_job_lease_blocks_export');
 const old=await b.connect();await old.query('BEGIN');await old.query('SELECT * FROM bridge_runtime_v1 WHERE id=1 FOR UPDATE');
 const prior=(await a.query('SELECT revision FROM bridge_runtime_v1 WHERE id=1')).rows[0].revision;
 const racing=source.freeze(Number(prior),target.identity);const rejectedRace=assert.rejects(racing,/migration_revision_conflict/);
 await new Promise(r=>setTimeout(r,30));await old.query('UPDATE bridge_runtime_v1 SET revision=revision+1 WHERE id=1');await old.query('COMMIT');old.release();await rejectedRace;
 assert.equal((await source.status()).mode,'active');checks.push('legacy_inflight_commit_invalidates_stale_freeze');
 const revision=(await source.status()).revision;
 let releaseEffect!:()=>void;let externalAccepted=0;
 const effectWait=new Promise<void>(r=>{releaseEffect=r;});
 const lateEffect=(async()=>{await effectWait;externalAccepted++;await source.transaction(s=>{s.opaque={late:true};});})();
 const lateRejected=assert.rejects(lateEffect,/storage_writer_frozen/);
 const uncertain=new FencedPostgresStore(poolFault(a),'local:postgres',keyId);await assert.rejects(uncertain.freeze(revision,target.identity));
 releaseEffect();await lateRejected;assert.equal(externalAccepted,1);checks.push('synthetic_inflight_effect_not_cancelled_but_late_pg_write_fenced');
 assert.equal((await source.status()).mode,'exported');assert.equal((await source.freeze(revision,target.identity)).revision, revision);
 await assert.rejects(new PostgresStore(b).transaction(s=>{s.schedulerTicks={counter:999};}));checks.push('ambiguous_commit_and_legacy_writer_fenced');
 let dropImport=true,dropActivation=true;
 const lossy={...target,importFrozen:async(t:Transfer)=>{await target.importFrozen(t);if(dropImport){dropImport=false;throw Error('lost_import_reply');}},activate:async(h:string,r:number)=>{await target.activate(h,r);if(dropActivation){dropActivation=false;throw Error('lost_activation_reply');}}};
 await handoff(source,lossy,revision);await handoff(source,target,revision);checks.push('real_pg_to_sqlite_lost_reply_reconciliation');
 const token=await new SignJWT({scope:Object.values(SCOPES.atlas!).join(' ')}).setProtectedHeader({alg:'RS256',kid:'fixture'}).setIssuer(env.BRIDGE_OAUTH_ISSUER).setSubject('fixture').setAudience(resourceFor('atlas')).setIssuedAt().setExpirationTime('5m').sign(pair.privateKey);
 const preview=await target.inspect((await target.status()).revision!);const reverseRevision=preview.revision;
 let reverseLost=true;
 const reverseUncertain=new FencedPostgresStore(poolFault(a),'local:postgres',keyId);
 await handoff(target,{identity:source.identity,status:()=>source.status(),inspect:r=>source.inspect(r),validateCapacity:d=>source.validateCapacity(d),freeze:(r,t)=>source.freeze(r,t),importFrozen:t=>reverseUncertain.importFrozen(t),activate:async(h,r)=>{await source.activate(h,r);if(reverseLost){reverseLost=false;throw Error('lost_reverse_activation');}}},reverseRevision);
 assert.equal((await target.status()).mode,'exported');assert.equal((await source.status()).mode,'active');
 const result=await source.transaction(s=>s);assert.deepEqual(result,JSON.parse(preview.document));assert.deepEqual(createProtector(aes).open(result.subscriptions.fixture!.sealed!,'fixture-subscription'),{url:'https://fixture.example.test/events',secret:'synthetic'});checks.push('real_sqlite_to_pg_exact_state_key_identity');
 // Run the actual Vercel adapter against the restored database. Override only
 // the network transport for Postgres and use the local verification key.
 class SocketPool extends pg.Pool {
   constructor() { super({host:join(root,'socket'),database:db,max:1}); }
 }
 // The embedded entry must see the same authority and refuse a wrong key.
 {
   const token=await new SignJWT({scope:Object.values(SCOPES.atlas!).join(' ')}).setProtectedHeader({alg:'RS256',kid:'fixture'}).setIssuer(env.BRIDGE_OAUTH_ISSUER).setAudience(resourceFor('atlas')).setSubject('fixture').setIssuedAt().setExpirationTime('5m').sign(pair.privateKey);
   const probe=async(storageKey:Buffer)=>{
     const embedded=createEmbeddedBridge({env:{...env,BRIDGE_SUBSCRIPTION_STORAGE_KEY:storageKey.toString('base64')},pool:a,
       identity:source.identity,keyResolver:pair.publicKey});
     return embedded.peerFetch(resourceFor('atlas'),{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},
       body:JSON.stringify({jsonrpc:'2.0',id:randomUUID(),method:'tools/call',params:{name:'bridge_subscription_status',arguments:{}}})});
   };
   const good=await probe(aes);assert.equal(good.status,200);
   assert.ok(Array.isArray((await good.json() as {result:{structuredContent:{subscriptions:unknown[]}}}).result.structuredContent.subscriptions));
   assert.match(await (await probe(randomBytes(32))).text(),/migration_identity_invalid/);
   checks.push('embedded_entry_shares_fenced_authority');
 }
 const runtime = createRuntime({ env: {...env, VERCEL:'1', VERCEL_ENV:'production',
   BRIDGE_STATE_BACKEND:'postgres', BRIDGE_POSTGRES_IDENTITY:source.identity,
   DATABASE_URL:'postgresql://fixture.example.invalid/bridge?sslmode=require'},
   Pool:SocketPool, keyResolver:pair.publicKey });
 try {
     const payload={cleanupMessageId:randomUUID()};
     const metadata={topicName:QUEUE_TOPIC,region:QUEUE_REGION,messageId:randomUUID(),deliveryCount:20};
     const queueRevision=(await source.status()).revision;
     await runtime.consumeQueue(payload,metadata);
     assert.equal((await source.status()).revision,queueRevision+1);
   const before = await source.status();
   const response = await runtime.handler('atlas')(new Request(resourceFor('atlas'),{
     method:'POST', headers:{authorization:'Bearer '+token,'content-type':'application/json'},
     body:JSON.stringify({jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'bridge_subscription_status',arguments:{}}})
   }));
   assert.equal(response.status,200);
   assert.equal((await response.json() as {result:{isError:boolean}}).result.isError,false);
   assert.ok((await source.status()).revision>before.revision);
   checks.push('atlas_oauth_on_restored_vercel_runtime');
 } finally {await runtime.close();}
 const tooBig={version:1,messages:{},subscriptions:{},jobs:{},receipts:{},padding:'',many:Array.from({length:10000},()=>0)};tooBig.padding='x'.repeat(4194304-Buffer.byteLength(JSON.stringify(tooBig)));assert.equal(Buffer.byteLength(JSON.stringify(tooBig)),4194304);await assert.rejects(source.validateCapacity(JSON.stringify(tooBig)));checks.push('actual_jsonb_capacity_rejected');
 let froze=false;await assert.rejects(handoff({...target,status:()=>({mode:'active',revision:0}),inspect:()=>({document:JSON.stringify(tooBig),revision:0}),freeze:()=>{froze=true;throw Error('must_not_freeze');}},
 {identity:source.identity,status:()=>source.status(),inspect:r=>source.inspect(r),validateCapacity:d=>source.validateCapacity(d),freeze:(r,t)=>source.freeze(r,t),importFrozen:t=>source.importFrozen(t),activate:(h,r)=>source.activate(h,r)},0));assert.equal(froze,false);checks.push('destination_preflight_precedes_source_freeze');
 const status=await source.status();await a.end();await b.end();
 execFileSync(join(root,'prefix/bin/pg_ctl'),['-D',join(root,'data'),'-m','fast','-w','restart'],{stdio:'ignore'});
 a=connect();b=connect();a.on('error',()=>{});b.on('error',()=>{});source=new FencedPostgresStore(a,'local:postgres',keyId);assert.deepEqual(await source.status(),status);checks.push('postgres_durable_restart');
 // Exercise the production rollback direction after the Vercel adapter
 // has committed a newer revision. The SQLite store must already be exported.
 assert.equal((await target.status()).mode,'exported');
 const latest=await source.inspect(status.revision);
 await handoff(source,target,latest.revision);
 assert.equal((await source.status()).mode,'exported');
 const restored=await target.status();
 assert.equal(restored.mode,'active');
 assert.deepEqual(JSON.parse((await target.inspect(restored.revision!)).document),JSON.parse(latest.document));
 await assert.rejects(source.transaction(()=>true),/storage_writer_frozen/);
 const freshName='fresh_'+randomUUID().replaceAll('-','');
 await a.query('CREATE DATABASE '+freshName);
 const freshPool=connect(freshName);
 try {
   const fresh=new FencedPostgresStore(freshPool,'local:fresh',keyId);
   const schema=readFileSync('schema.sql','utf8'),fence=readFileSync('adapters/authority-schema.sql','utf8');
   const seed=()=>fresh.baseline(preview,target.identity,schema,fence);
   const leased=JSON.parse(preview.document);
   leased.receipts[receipt]={state:'claimed',leaseUntil:Date.now()+60000};
   await assert.rejects(fresh.baseline({...preview,document:JSON.stringify(leased)},target.identity,schema,fence),/migration_active_leases/);
   assert.equal((await freshPool.query("SELECT to_regclass('bridge_runtime_v1') AS t")).rows[0].t,null);
   const base=await seed();
   assert.deepEqual(JSON.parse(base.document),JSON.parse(preview.document));
   assert.equal((await fresh.status()).mode,'exported');
   await assert.rejects(seed());
   await assert.rejects(fresh.transaction(()=>true),/storage_writer_frozen/);
   const current=await target.inspect((await target.status()).revision!);
   await handoff(target,fresh,current.revision);
   assert.equal((await target.status()).mode,'exported');
   assert.deepEqual(JSON.parse((await fresh.inspect(current.revision+1)).document),JSON.parse(current.document));
   await fresh.transaction(s=>{s.opaque={afterSwitch:randomUUID()};});
   const updated=await fresh.inspect((await fresh.status()).revision);
   await handoff(fresh,target,updated.revision);
   assert.equal((await fresh.status()).mode,'exported');
   assert.deepEqual(JSON.parse((await target.inspect(updated.revision+1)).document),JSON.parse(updated.document));
   checks.push('fresh_target_atomic_export_and_return_with_new_write');
 } finally {await freshPool.end();}
 console.log(JSON.stringify({postgres:JSON.parse(readFileSync(join(root,'provenance.json'),'utf8')).version,checks,passed:checks.length,syntheticDatabase:db,neonTLSQualified:false},null,2));
} finally {local.close();await a.end();await b.end();}
