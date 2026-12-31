import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { SignJWT, generateKeyPair } from 'jose';
import { createEmbeddedBridge, metadataFor, resourceFor, runtimeDatabaseUrl, HANDOVER_PATH, PUBLIC_ORIGIN, QUEUE_REGION, QUEUE_TOPIC } from '../src/embed.ts';
import { keyIdentity } from '../cloudflare/sqlite-store.ts';
import { EVENTS_PEER as role, PEER_IDS } from '../src/config.ts';
import { SCOPES } from '../src/policy.ts';
import { emptyState, type StorePool } from '../src/store.ts';
import type { BridgeState } from '../src/types.ts';
import { ISSUER } from './fixtures/provider.ts';

const key = randomBytes(32), identity = 'local:embed', secret = randomBytes(24).toString('hex');
const pair = await generateKeyPair('RS256');
const env = { BRIDGE_OAUTH_ISSUER: ISSUER, BRIDGE_ALLOWED_SUBJECT: 'fixture', BRIDGE_OAUTH_CONTRACT_VERIFIED: 'true',
  BRIDGE_SUBSCRIPTION_STORAGE_KEY: key.toString('base64'), BRIDGE_DELIVERY_ENABLED: 'false', CRON_SECRET: secret };
// One row and one authority, matching the statements FencedPostgresStore issues.
function database(authority: Record<string, unknown> = {}) {
  const row = { document: emptyState() as BridgeState, revision: '0' };
  const stats = { connects: 0, writes: 0 };
  const pool = { async connect() {
    stats.connects++;
    return { release() {}, async query(sql: string, values: unknown[] = []) {
      if (sql.startsWith('SELECT document')) return { rows: [structuredClone(row)] };
      if (sql.startsWith('SELECT * FROM bridge_authority'))
        return { rows: [{ identity, key_id: keyIdentity(key), mode: 'active', epoch: randomUUID(), ...authority }] };
      if (sql.startsWith('UPDATE')) { stats.writes++; row.document = JSON.parse(values[0] as string); row.revision = String(Number(row.revision) + 1); }
      return { rows: [] };
    } };
  } } as unknown as StorePool;
  return { pool, stats };
}
const token = () => new SignJWT({ scope: Object.values(SCOPES[role]!).join(' ') }).setProtectedHeader({ alg: 'RS256', kid: 'fixture' })
  .setIssuer(ISSUER).setAudience(resourceFor(role)).setSubject('fixture').setIssuedAt().setExpirationTime('5m').sign(pair.privateKey);
const rpc = async (name: string, bearer = token()) => ({ method: 'POST', headers: { authorization: 'Bearer ' + await bearer,
  'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: randomUUID(), method: 'tools/call', params: { name, arguments: {} } }) });
const mount = (pool: StorePool, overrides = {}) => createEmbeddedBridge({ env: { ...env, ...overrides }, pool, identity, keyResolver: pair.publicKey });

test('an embedded bridge serves discovery and refuses anonymous calls before storage', async () => {
  const { pool, stats } = database(), bridge = mount(pool);
  assert.equal((await bridge.fetch(new Request(PUBLIC_ORIGIN + '/health'))).status, 200);
  for (const peer of PEER_IDS) {
    const metadata = await (await bridge.fetch(new Request(metadataFor(peer)))).json() as Record<string, unknown>;
    assert.equal(metadata.resource, resourceFor(peer));
    assert.deepEqual(metadata.authorization_servers, [ISSUER]);
    const refused = await bridge.peerFetch(resourceFor(peer), { method: 'POST' });
    assert.equal(refused.status, 401);
    assert.equal(refused.headers.get('www-authenticate'), `Bearer resource_metadata="${metadataFor(peer)}"`);
  }
  assert.equal((await bridge.peerFetch(resourceFor(role), await rpc('bridge_health', Promise.resolve('forged')))).status, 401);
  assert.equal((await bridge.fetch(new Request('https://other.example/health'))).status, 404);
  assert.equal(stats.connects, 0);
});

test('peerFetch reaches only this bridge and still verifies the caller', async () => {
  const { pool, stats } = database(), bridge = mount(pool);
  for (const url of ['https://other.example/bridge/' + role + '/mcp', PUBLIC_ORIGIN + '/health', PUBLIC_ORIGIN + '/api/cron',
    resourceFor(role) + '?x=1', PUBLIC_ORIGIN + '/bridge/unknown/mcp'])
    await assert.rejects(bridge.peerFetch(url, { method: 'POST' }), /unexpected_bridge_resource/);
  assert.equal(stats.connects, 0);
  assert.equal((await bridge.peerFetch(resourceFor(role), await rpc('bridge_subscription_status'))).status, 200);
  assert.equal(stats.connects, 1);
  await assert.rejects(bridge.peerFetch(resourceFor(role), { ...await rpc('bridge_health'), signal: AbortSignal.abort(new Error('stopped')) }), /stopped/);
});

test('a frozen, renamed or differently keyed writer refuses embedded calls', async () => {
  const other = randomBytes(32).toString('base64');
  for (const [authority, overrides] of [[{ mode: 'exported' }, {}], [{ identity: 'local:other' }, {}],
    [{}, { BRIDGE_SUBSCRIPTION_STORAGE_KEY: other }]] as const) {
    const { pool, stats } = database(authority);
    const response = await mount(pool, overrides).peerFetch(resourceFor(role), await rpc('bridge_subscription_status'));
    const { result } = await response.json() as { result: { isError?: boolean; structuredContent: { error?: string } } };
    assert.equal(result.isError, true);
    assert.match(result.structuredContent.error!, 'mode' in authority ? /^storage_writer_frozen$/ : /^migration_identity_invalid$/);
    assert.equal(stats.writes, 0);
  }
  assert.throws(() => mount(database().pool, { BRIDGE_SUBSCRIPTION_STORAGE_KEY: undefined }), { code: 'storage_key_required' });
});

test('the scheduler route stays authenticated and closed without a configured trigger', async () => {
  const { pool, stats } = database(), url = PUBLIC_ORIGIN + '/api/cron';
  assert.equal((await mount(pool).fetch(new Request(url))).status, 401);
  assert.equal((await mount(pool, { CRON_SECRET: undefined }).fetch(new Request(url, { headers: { authorization: 'Bearer undefined' } }))).status, 503);
  assert.equal(stats.connects, 0);
  const ok = await mount(pool).fetch(new Request(url, { headers: { authorization: 'Bearer ' + secret } }));
  assert.deepEqual(await ok.json(), { status: 'skipped', reason: 'delivery_not_enabled' });
});

test('a frozen Worker hands stored callbacks over once per key, and nothing else', async () => {
  const effectKey = randomBytes(32).toString('hex'), sent: unknown[][] = [];
  const queueClient = { async send(...args: unknown[]) { sent.push(args); } };
  const embedded = (overrides = {}) => createEmbeddedBridge({ env: { ...env, ...overrides }, pool: database().pool, identity,
    keyResolver: pair.publicKey, queueClient });
  const payload = { cleanupMessageId: randomUUID() };
  const options = { region: QUEUE_REGION, delaySeconds: 1, retentionSeconds: 3601, idempotencyKey: 'forward:' + randomBytes(32).toString('hex') };
  const request = (operation = 'queue.move', bearer = effectKey, opts = options) => new Request(PUBLIC_ORIGIN + HANDOVER_PATH, {
    method: 'POST', headers: { authorization: 'Bearer ' + bearer }, body: JSON.stringify({ operation, args: [QUEUE_TOPIC, payload, opts] }) });
  assert.equal((await embedded().fetch(request())).status, 404);
  assert.equal((await embedded({ BRIDGE_CLOUDFLARE_EFFECT_KEY: 'short' }).fetch(request())).status, 404);
  const bridge = embedded({ BRIDGE_CLOUDFLARE_EFFECT_KEY: effectKey });
  assert.equal((await bridge.fetch(request('queue.move', randomBytes(32).toString('hex')))).status, 401);
  for (const operation of ['queue.send', 'webhook.post', 'blob.head'])
    assert.equal((await bridge.fetch(request(operation))).status, 403);
  assert.equal((await bridge.fetch(request('queue.move', effectKey, { ...options, idempotencyKey: 'other' }))).status, 403);
  assert.equal(sent.length, 0);
  const accepted = await bridge.fetch(request());
  assert.deepEqual(await accepted.json(), { ok: true });
  assert.deepEqual(sent, [[QUEUE_TOPIC, payload, options]]);
});

test('database URLs require verified TLS and no unreviewed parameters', () => {
  const base = 'postgresql://db.neon.tech/bridge?sslmode=';
  assert.equal(runtimeDatabaseUrl(base + 'require&uselibpqcompat=true')?.search, '?sslmode=verify-full');
  for (const value of ['', 'https://db.neon.tech/?sslmode=require', base + 'disable', base + 'require&sslmode=disable',
    base + 'require&host=other.example', base + 'require&sslrootcert=x']) assert.equal(runtimeDatabaseUrl(value), undefined);
});
