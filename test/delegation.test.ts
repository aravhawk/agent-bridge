import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { generateKeyPair, SignJWT } from 'jose';
import { createAccessVerifier, createDelegatedVerifier, SCOPES, VERIFIED_AUTHORIZATION } from '../src/policy.ts';
import { verifiedMessageAuthorization } from '../src/access.ts';
import { EVENTS_PEER as role, WEBHOOK_PEER as to } from '../src/config.ts';
import { MESSAGE_PROTOCOL } from '../src/messages.ts';
import { resourceFor } from '../src/resource.ts';
import { createTaskAccess } from '../src/task-access.ts';
import { emptyState } from '../src/store.ts';

const gateway = await generateKeyPair('RS256'), provider = await generateKeyPair('RS256');
const subject = 'account', issuer = 'https://issuer.example', destination = 'https://service.example/mcp';
const policy = { subject, issuer, audience: resourceFor(role), role };
const gatewayIssuer = 'https://gateway.example', scopes = Object.values(SCOPES[role]!);
const now = Math.floor(Date.now() / 1000), grantExp = now + 7200;
const operation = 'bridge_message_send', jti = randomUUID();
const body = JSON.stringify({ jsonrpc: '2.0', id: jti, method: 'tools/call', params: { name: operation, arguments: {} } });
const request = (token: string) => new Request(destination, { method: 'POST', body, headers: { authorization: 'Bearer ' + token } });
async function delegated(extra = {}) {
  return request(await new SignJWT({ iss: gatewayIssuer, aud: destination, iat: now, exp: now + 55, sub: subject,
    jti, scopes, principal: role, grantExp, operation, bodySha256: createHash('sha256').update(body).digest('hex'), ...extra })
    .setProtectedHeader({ alg: 'RS256', typ: 'bridge-delegation+jwt' }).sign(gateway.privateKey));
}
const standalone = createAccessVerifier({ ...policy, keyResolver: provider.publicKey });
function adapter() {
  const seen = new Set<string>();
  return createDelegatedVerifier({ gatewayIssuer, destination, policy, principal: role, scopes,
    operations: [operation, 'bridge_read'], keyResolver: gateway.publicKey, consume: async id => {
      if (seen.has(id)) return false;
      seen.add(id);
      return true;
    } });
}

test('standalone OAuth does not enable delegation', async () => {
  await assert.rejects(standalone(await delegated()), { status: 401 });
});
for (const [name, extra] of Object.entries({
  audience: { aud: 'other' }, multipleAudiences: { aud: [destination, 'other'] }, expired: { exp: now - 1 },
  longAssertion: { exp: now + 300 }, digest: { bodySha256: 'wrong' }, operation: { operation: 'bridge_read' },
  requestId: { jti: randomUUID() }, principal: { principal: to }, subject: { sub: 'other' },
  scopes: { scopes: [...scopes, 'extra'] }, grant: { grantExp: now - 1 },
})) test('delegation rejects invalid ' + name, async () => {
  await assert.rejects(adapter()(await delegated(extra)), { status: 401 });
});

test('delegation preserves durable OAuth owner, revocation key and original SYNC ceiling', async () => {
  const verify = adapter(), req = await delegated(), actor = await verify(req);
  assert.equal(await req.text(), body);
  await assert.rejects(verify(await delegated()), { status: 401 });
  const oauth = await standalone(request(await new SignJWT({ iss: issuer, sub: subject, aud: policy.audience,
    iat: now, exp: grantExp, scope: scopes.join(' ') }).setProtectedHeader({ alg: 'RS256' }).sign(provider.privateKey)));
  assert.deepEqual(actor, oauth);
  assert.deepEqual(actor[VERIFIED_AUTHORIZATION], oauth[VERIFIED_AUTHORIZATION]);
  const access = createTaskAccess(policy);
  assert.equal(access(actor, { operation: 'claim' }, Date.now(), emptyState()).dataAllowed, true);
  const envelope = { protocol: MESSAGE_PROTOCOL, id: randomUUID(), from: role, to, threadId: randomUUID(),
    kind: 'message', route: 'inbox', class: 'sync', text: 'fixture', sentAt: new Date().toISOString(),
    expiresAt: new Date((now + 10800) * 1000).toISOString() } as const;
  assert.equal(verifiedMessageAuthorization(actor, envelope, Date.now()).expiresAt, grantExp * 1000);
  const short = await adapter()(await delegated({ grantExp: now + 30 }));
  assert.equal(verifiedMessageAuthorization(short, envelope, Date.now()).expiresAt, (now + 30) * 1000);
  assert.throws(() => verifiedMessageAuthorization(short, envelope, (now + 30) * 1000));
});

test('standalone principal key matches the pre-delegation storage format', async () => {
  const verify = createAccessVerifier({ issuer, subject, audience: destination, role: 'jarvis', keyResolver: provider.publicKey });
  const token = await new SignJWT({ iss: issuer, sub: subject, aud: destination, iat: now, exp: grantExp, scope: 'fixture' })
    .setProtectedHeader({ alg: 'RS256' }).sign(provider.privateKey);
  const actor = await verify(request(token));
  assert.equal(actor.principalKey, '6a2f903e5adaabdea24efd0df01ce695b648a8880b5f8a7f8fc939aba47282f4');
});
