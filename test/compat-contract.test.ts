import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { generateKeyPair, SignJWT } from 'jose';
import { CONFIG, webhookPeerSettings } from '../src/config.ts';
import { SCOPES } from '../src/policy.ts';
import { MESSAGE_PROTOCOL, validateMessage } from '../src/messages.ts';
import { createResourceRouter, providerConfiguration, resourceFor, ORIGIN } from '../src/resource.ts';
import { createRuntime } from '../src/runtime.ts';
import { createWebhookSender } from '../src/webhook-sender.ts';
import { digest } from '../src/events.ts';
import { CANARY_TEXT } from '../src/canary.ts';
import { QUEUE_REGION, QUEUE_TOPIC, RECEIVER_ID, SERVER_NAME, SERVICE_NAME } from '../src/release.ts';
import { VERIFIED_AUTHORIZATION } from '../src/policy.ts';
import { ISSUER } from './fixtures/provider.ts';
import type { RuntimePoolConstructor, RuntimeQueueClient } from '../src/runtime.ts';
import type { TransportRequest, TransportResponse } from '../src/webhook.ts';
import type { Principal, VerifiedPrincipal } from '../src/types.ts';
import type { ToolResponse } from './types.ts';

// Pin the wire contract for a custom integration configured by the test preload.
const FIXTURE_ORIGIN = 'https://bridge.example.test';

test('explicit settings preserve deployment identity', () => {
  assert.equal(CONFIG.webhookAlias, 'RELAY_');
  assert.equal(ORIGIN, FIXTURE_ORIGIN);
  assert.deepEqual(CONFIG.peerIds, ['atlas', 'relay']);
  assert.deepEqual(SCOPES, {
    atlas: { probe: 'bridge:send:relay', ack: 'bridge:ack:atlas' },
    relay: { probe: 'bridge:send:atlas', ack: 'bridge:ack:relay' },
  });
  assert.equal(MESSAGE_PROTOCOL, 'atlas-relay/1');
  assert.equal(SERVICE_NAME, 'Atlas Relay Bridge'); assert.equal(SERVER_NAME, 'atlas-relay-bridge');
  assert.equal(RECEIVER_ID, 'atlas-relay-bridge-inbox');
  assert.equal(QUEUE_TOPIC, 'agent-inbox-v1'); assert.equal(QUEUE_REGION, 'iad1');
  const vercel = JSON.parse(readFileSync(new URL('../vercel.json', import.meta.url)) as unknown as string); // Buffer text
  assert.deepEqual(vercel.regions, [QUEUE_REGION]);
  assert.equal(vercel.functions['api/queue.ts'].experimentalTriggers[0].topic, QUEUE_TOPIC);
  assert.equal(CONFIG.requireIssuerUnderOrigin, true); assert.equal(CONFIG.databaseHostSuffix, '.neon.tech');
  assert.deepEqual(CONFIG.names, { prefix: 'relay', diagnosticTool: 'bridge_relay_webhook_diagnostic',
    senderConfigured: 'relaySenderConfigured', contractVerified: 'relayContractVerified',
    diagnosticArmed: 'relayWebhookDiagnosticArmed', diagnosticState: 'relayWebhookDiagnostic', canaryState: 'relayCanary' });
  assert.equal(CANARY_TEXT, 'Atlas Relay Bridge canary: one-time status data only. No action is requested.');
});

test('public health, metadata and challenges match the configured contract byte for byte', async () => {
  const router = createResourceRouter({ getHandler: () => () => Response.json({}), getProvider: () => providerConfiguration(ISSUER) });
  assert.equal(await (await router(new Request(ORIGIN + '/health'))).text(),
    '{"status":"ok","service":"Atlas Relay Bridge","version":"1.0.0","authenticationRequired":true}');
  for (const [role, scopes] of [['atlas', '["bridge:send:relay","bridge:ack:atlas"]'], ['relay', '["bridge:send:atlas","bridge:ack:relay"]']]) {
    const path = `/bridge/${role}/mcp`, metadata = `/.well-known/oauth-protected-resource${path}`;
    assert.equal(await (await router(new Request(ORIGIN + metadata))).text(),
      `{"resource":"${FIXTURE_ORIGIN}${path}","authorization_servers":["${ISSUER}"],"bearer_methods_supported":["header"],` +
      `"scopes_supported":${scopes},"resource_name":"Atlas Relay Bridge — ${role}"}`);
    const challenge = await router(new Request(ORIGIN + path, { method: 'POST' }));
    assert.equal(challenge.status, 401);
    assert.equal(challenge.headers.get('www-authenticate'), `Bearer resource_metadata="${FIXTURE_ORIGIN}${metadata}"`);
  }
});

test('the fixture requires the issuer beneath the origin and pins Neon storage', async () => {
  assert.equal(providerConfiguration('https://clerk.' + new URL(FIXTURE_ORIGIN).hostname)!.issuer,
    'https://clerk.' + new URL(FIXTURE_ORIGIN).hostname);
  assert.equal(providerConfiguration('https://auth.identity-provider.example'), null);
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const rt = createRuntime({ env: { BRIDGE_OAUTH_ISSUER: ISSUER, BRIDGE_OAUTH_CONTRACT_VERIFIED: 'true', BRIDGE_ALLOWED_SUBJECT: 'fixture-subject',
    DATABASE_URL: 'postgresql:' + '//fixture:fixture@db.postgres-provider.example/app?sslmode=require' },
    // Fakes: the pool constructor throws before any member is used; the queue is never reached.
    Pool: class { constructor() { assert.fail('a non-Neon host must be rejected before a pool exists'); } } as unknown as RuntimePoolConstructor,
    keyResolver: publicKey, queueClient: {} as RuntimeQueueClient });
  const token = await new SignJWT({ scope: 'bridge:ack:relay bridge:send:atlas' }).setProtectedHeader({ alg: 'RS256' })
    .setIssuer(ISSUER).setSubject('fixture-subject').setAudience(resourceFor('relay')).setIssuedAt().setExpirationTime('5m').sign(privateKey);
  const response = await rt.handler('relay')(new Request(resourceFor('relay'), { method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'bridge_status', arguments: { messageId: '00000000-0000-4000-8000-000000000001' } } }) }));
  assert.deepEqual((await response.json() as ToolResponse).result.structuredContent, { error: 'storage_tls_configuration_required' });
});

test('existing RELAY_* variables keep driving the webhook peer with bearer authentication', async () => {
  const legacy = { RELAY_WEBHOOK_URL: 'https://receiver.example.test/hook', RELAY_WEBHOOK_KEY: 'legacy-shared-key',
    RELAY_RECEIVER_ID: 'atlas-relay-bridge-inbox', RELAY_WEBHOOK_CONTRACT_VERIFIED: 'true',
    RELAY_WEBHOOK_DIAGNOSTIC_FROM: 'a', RELAY_WEBHOOK_DIAGNOSTIC_UNTIL: 'b', RELAY_CANARY_MESSAGE_ID: 'c',
    RELAY_CANARY_RETURN_SUBSCRIPTION_ID: 'd', RELAY_CANARY_FROM: 'e', RELAY_CANARY_UNTIL: 'f' };
  assert.equal(CONFIG.webhookEnvPrefix, 'BRIDGE_PEER_RELAY_');
  assert.deepEqual({ ...webhookPeerSettings(legacy) }, { url: legacy.RELAY_WEBHOOK_URL, receiverId: legacy.RELAY_RECEIVER_ID,
    contractVerified: 'true', diagnosticFrom: 'a', diagnosticUntil: 'b', canaryMessageId: 'c',
    canaryReturnSubscriptionId: 'd', canaryFrom: 'e', canaryUntil: 'f', secret: 'legacy-shared-key', auth: 'bearer' });
  // Per-peer names take precedence and select Standard Webhooks signing.
  const override = webhookPeerSettings({ ...legacy, BRIDGE_PEER_RELAY_WEBHOOK_URL: 'https://new.example.test/hook',
    BRIDGE_PEER_RELAY_WEBHOOK_SECRET: 'whsec_x' });
  assert.equal(override.url, 'https://new.example.test/hook'); assert.equal(override.secret, 'whsec_x');
  assert.equal(override.auth, 'standard-webhooks'); assert.equal(override.receiverId, legacy.RELAY_RECEIVER_ID);
  const routine = webhookPeerSettings({ BRIDGE_PEER_RELAY_WEBHOOK_URL: 'https://routine.example.test/hook',
    BRIDGE_PEER_RELAY_WEBHOOK_SECRET: 'routine-shared-key', BRIDGE_PEER_RELAY_WEBHOOK_AUTH: 'bearer' });
  assert.equal(routine.auth, 'bearer'); assert.equal(routine.secret, 'routine-shared-key');

  const posts: ({ url: string } & TransportRequest)[] = [], messageId = randomUUID(), eventId = 'evt_' + digest(JSON.stringify([messageId, 'relay']));
  const settings = webhookPeerSettings(legacy);
  const send = createWebhookSender({ enabled: true, contractVerified: true, endpoint: settings.url, secret: settings.secret,
    auth: settings.auth, transport: async (url, request) => { posts.push({ url, ...request }); return { status: 200 } as TransportResponse; } });
  await send({ id: 'job_' + eventId.slice(4), eventId, messageId, recipient: 'relay', attempts: 1,
    body: JSON.stringify({ event: 'bridge.message.received', data: { messageId } }) });
  assert.deepEqual(posts, [{ url: legacy.RELAY_WEBHOOK_URL, body: `{"event":"bridge.message.received","data":{"messageId":"${messageId}"}}`,
    headers: { 'content-type': 'application/json', authorization: 'Bearer legacy-shared-key' } }]);
});

test('the generic protocol ID is accepted as an alias and stored under the legacy ID', () => {
  const now = Date.now();
  const atlas = Object.defineProperty<Principal>({ role: 'atlas', scopes: Object.values(SCOPES.atlas!), principalKey: 'a'.repeat(64) },
    VERIFIED_AUTHORIZATION, { value: { policyId: 'c'.repeat(64), expiresAt: now + 60000 } }) as VerifiedPrincipal;
  const input = { id: randomUUID(), from: 'atlas', to: 'relay', kind: 'message', sentAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 60000).toISOString(), threadId: randomUUID(), route: 'inbox', text: 'data' };
  const legacy = validateMessage({ ...input, protocol: 'atlas-relay/1' }, atlas, now);
  const alias = validateMessage({ ...input, protocol: 'agent-inbox/1' }, atlas, now);
  assert.equal(alias.envelope.protocol, 'atlas-relay/1');
  assert.deepEqual(alias, legacy);
  assert.throws(() => validateMessage({ ...input, protocol: 'other/1' }, atlas, now), /invalid_message/);
});
