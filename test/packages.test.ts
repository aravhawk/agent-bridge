import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { tools, EVENT_NAME, messageEvent, taskCommand } from '@aravhawk/agent-bridge-contracts';
import { createBridgeClient } from '@aravhawk/agent-bridge-client';
import { createMcpHandler } from '../src/mcp.ts';
import { EVENT_NAME as serverEvent } from '../src/events.ts';
import { SCOPES, VERIFIED_AUTHORIZATION } from '../src/policy.ts';
import { EVENTS_PEER as role } from '../src/config.ts';
import type { VerifiedPrincipal } from '../src/types.ts';

const endpoint = 'https://bridge.example/mcp', instanceId = randomUUID(), messageId = randomUUID();
const credential = async () => 'fixture';
const actor = { role, scopes: Object.values(SCOPES[role]!), principalKey: '0'.repeat(64),
  [VERIFIED_AUTHORIZATION]: { expiresAt: Date.now() + 60000, policyId: '1'.repeat(64) } } satisfies VerifiedPrincipal;
const noop = async () => ({});
const taskId = randomUUID(), commandId = randomUUID(), time = new Date().toISOString();
const args = { command: { operation: 'claim' as const, taskId, commandId, sequence: 1, expectedRevision: 1 },
  notice: { messageId, sentAt: time, expiresAt: time } };

test('public catalog matches all enabled ordinary MCP tools and event wire format', async () => {
  const handler = createMcpHandler({ enabled: true, verify: async () => actor, scheduleJobs: noop,
    bridge: { read: noop, sendMessage: noop, inboxRead: noop, claim: noop, complete: noop, status: noop },
    events: { list: noop, subscribe: noop, unsubscribe: noop, status: noop }, health: noop,
    tasks: { enabled: true, get: noop, apply: noop, getByMessageId: noop }, wakeSync: () => [role],
    attachments: { enabled: () => true, begin: noop, finalize: noop, download: noop } });
  const res = await handler(new Request(endpoint, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'tools/list', id: 1 }) }));
  const names = (await res.json() as { result: { tools: { name: string }[] } }).result.tools.map(t => t.name);
  assert.deepEqual(names.sort(), Object.keys(tools).sort());
  assert.equal(names.length, 14);
  assert.ok(names.length + 4 + 5 + 2 <= 25);
  for (const name of names) assert.match(name, /^[a-z][a-z0-9_]{0,47}$/);
  assert.equal(EVENT_NAME, serverEvent);
  messageEvent.parse({ name: serverEvent, eventId: 'evt_fixture', timestamp: time, data: { messageId }, cursor: null });
  assert.throws(() => taskCommand.parse({ ...args.command, expectedRevision: undefined }));
});

test('package client exercises Workspace through MCP and fences a wrong-instance mutation', async () => {
  let calls = 0;
  const task = { id: taskId, revision: 1, epoch: 0, phase: 'queued', description: 'fixture', deadline: 3,
    createdAt: 1, updatedAt: 1, coordinator: role, assignee: role, lease: null, result: null, caller: { role, nextSequence: 1 } };
  const transport = createMcpHandler({ enabled: true, verify: async () => actor, instanceId, scheduleJobs: noop,
    health: () => ({ instanceId, authenticated: true, status: 'ok' }),
    bridge: { read: async () => ({ envelope: { id: messageId, threadId: taskId, route: 'inbox', protocol: 'v1',
      sentAt: time, expiresAt: time, kind: 'status', from: 'sender', to: role } }),
      sendMessage: noop, inboxRead: noop, claim: noop, complete: noop, status: noop },
    events: { list: noop, subscribe: noop, unsubscribe: noop, status: noop },
    tasks: { enabled: true, get: async () => task, getByMessageId: async () => ({ messageId, noticeRevision: 1, task }),
      apply: async (_, input) => {
        calls++;
        assert.deepEqual(input, args);
        return { taskId, revision: 2, epoch: 1, phase: 'running', noticeMessageId: messageId };
      } } });
  const call = createBridgeClient({ endpoint, instanceId, credential, transport });
  assert.equal((await call('bridge_health', {})).caller.role, role);
  assert.equal((await call('bridge_read', { messageId })).envelope.id, messageId);
  assert.equal((await call('bridge_task_get', { taskId })).revision, 1);
  assert.equal((await call('bridge_task_from_notice', { messageId })).task.id, taskId);
  assert.equal((await call('bridge_task_command', args)).epoch, 1);
  const wrong = createBridgeClient({ endpoint, instanceId: randomUUID(), credential, transport });
  await assert.rejects(wrong('bridge_task_command', args), { code: 'bridge_instance_mismatch' });
  await assert.rejects(wrong('bridge_health', {}), { code: 'bridge_instance_mismatch' });
  assert.equal(calls, 1);
});

test('malformed replies and transport failures cannot cause mutation retries', async () => {
  let calls = 0;
  const call = createBridgeClient({ endpoint, instanceId, credential, transport: async request => {
    assert.equal(request.redirect, 'error');
    if (++calls === 1) throw new Error('private');
    return Response.json({ jsonrpc: '2.0', id: randomUUID(), result: { structuredContent: {} } });
  } });
  await assert.rejects(call('bridge_task_command', args), { code: 'transport_uncertain' });
  await assert.rejects(call('bridge_task_get', { taskId }), { code: 'invalid_response' });
  await assert.rejects(call('bridge_read', { messageId: '' }), { code: 'invalid_arguments' });
  assert.equal(calls, 2);
});

test('client cancels an unread HTTP error body without waiting for transport cleanup', async () => {
  let cancelled = false;
  const body = new ReadableStream({ cancel() { cancelled = true; return new Promise<void>(() => {}); } });
  const call = createBridgeClient({ endpoint, instanceId, credential,
    transport: async () => new Response(body, { status: 503 }) });
  await assert.rejects(call('bridge_health', {}), { code: 'http_error', status: 503 });
  assert.equal(cancelled, true);
});

test('a valid RPC ID cannot substitute an unrelated task notice', async () => {
  const call = createBridgeClient({ endpoint, instanceId, credential, transport: async request => {
    const { id } = JSON.parse(await request.text());
    return Response.json({ jsonrpc: '2.0', id, result: { structuredContent: {
      taskId, noticeMessageId: randomUUID(), revision: 2, phase: 'running', epoch: 1 } } });
  } });
  await assert.rejects(call('bridge_task_command', args), { code: 'response_mismatch' });
});

test('only a complete expired duplicate can report an unqueued send', () => {
  const reply = tools.bridge_message_send[1], expired = { messageId, queued: false, duplicate: true, expired: true };
  assert.equal(reply.safeParse({ ...expired, expired: undefined }).success, false);
  assert.equal(reply.safeParse({ ...expired, duplicate: false }).success, false);
  assert.equal(reply.safeParse({ ...expired, expired: false }).success, false);
});

test('message and task inputs require an explicit zone and at most millisecond precision', () => {
  for (const sentAt of ['2026-10-19T00:00:00', '2026-10-19T00:00:00.1234Z', '2026-10-19T00:00:00.1234+02:00']) {
    assert.equal(tools.bridge_message_send[0].shape.sentAt.safeParse(sentAt).success, false);
    assert.equal(tools.bridge_task_command[0].safeParse({ ...args, notice: { ...args.notice, sentAt } }).success, false);
  }
});

test('canonicalization still rejects different attachment and message IDs', async () => {
  const attachmentId = 'abcdef01-2345-4678-9abc-def012345678';
  const input = { messageId: messageId.toUpperCase(), attachmentId: attachmentId.toUpperCase() };
  for (const wrong of [{ messageId: taskId }, { attachmentId: taskId }]) {
    const call = createBridgeClient({ endpoint, instanceId, credential, transport: async request => {
      const { id } = JSON.parse(await request.text());
      return Response.json({ jsonrpc: '2.0', id, result: { structuredContent: { attachmentId, messageId, ...wrong,
        state: 'available', size: 1, sha256: 'a'.repeat(64), download: { url: 'https://blob.example/file' } } } });
    } });
    await assert.rejects(call('bridge_attachment_download', input), { code: 'response_mismatch' });
  }
});

test('one renewal reuses the refused request and never repeats its admission', async () => {
  const seen: { id: string; token: string | null }[] = [];
  let admitted = 0, status = 401;
  const transport = async (request: Request) => {
    const { id } = JSON.parse(await request.text());
    seen.push({ id, token: request.headers.get('authorization') });
    // Required of every Streamable HTTP client request, including the renewal.
    assert.equal(request.headers.get('accept'), 'application/json, text/event-stream');
    assert.equal(request.headers.get('mcp-protocol-version'), '2025-11-25');
    if (seen.length === 1) return new Response(null, { status });
    return Response.json({ jsonrpc: '2.0', id, result: { structuredContent: { messageId, deliveryState: 'queued' } } });
  };
  const options = { endpoint, instanceId, credential, transport };
  const admit = async () => { admitted++; };
  assert.equal((await createBridgeClient({ ...options, renew: async old => old + '-next' })('bridge_status', { messageId }, { admit })).messageId, messageId);
  assert.equal(admitted, 1);
  assert.equal(seen[0]!.id, seen[1]!.id);
  assert.deepEqual(seen.map(r => r.token), ['Bearer fixture', 'Bearer fixture-next']);
  for (const [code, renew] of [[401, async (old: string) => old], [503, async () => 'next']] as const) {
    seen.length = 0; status = code;
    await assert.rejects(createBridgeClient({ ...options, renew })('bridge_status', { messageId }), { code: 'http_error', status: code });
    assert.equal(seen.length, 1);
  }
});

test('a refused admission reaches the caller and nothing is dispatched', async () => {
  const refused = new Error('duplicate');
  const call = createBridgeClient({ endpoint, instanceId, credential, transport: async () => assert.fail('dispatched') });
  await assert.rejects(call('bridge_task_command', args, { admit: async () => { throw refused; } }), refused);
});

test('native methods use the server wire format', async () => {
  const params = { name: EVENT_NAME as typeof EVENT_NAME, arguments: { recipient: role }, delivery: { mode: 'webhook' as const, url: 'https://receiver.example/hook' } };
  const calls: unknown[] = [];
  const events = { list: () => ({ events: [{ name: EVENT_NAME }] }), status: noop,
    subscribe: async (_: unknown, input: unknown) => { calls.push(input); return { id: 'sub_fixture' }; },
    unsubscribe: async (_: unknown, input: unknown) => { calls.push(input); return {}; } };
  const transport = createMcpHandler({ enabled: true, verify: async () => actor, instanceId, scheduleJobs: noop,
    bridge: { read: noop, sendMessage: noop, inboxRead: noop, claim: noop, complete: noop, status: noop }, events });
  const { request } = createBridgeClient({ endpoint, instanceId, credential, transport });
  assert.equal((await request('events/list', {})).events[0]!.name, EVENT_NAME);
  assert.deepEqual((await request('server/discover', {})).supportedVersions, ['2026-07-28']);
  const subscribe = { ...params, delivery: { ...params.delivery, secret: 'fixture' }, cursor: null, ttlMs: null };
  assert.equal((await request('events/subscribe', subscribe)).id, 'sub_fixture');
  await request('events/unsubscribe', params);
  assert.deepEqual(calls, [subscribe, params]);
  await assert.rejects(request('events/subscribe', params as never), { code: 'invalid_arguments' });
  await assert.rejects(request('tools/list' as never, {} as never), { code: 'unknown_method' });
});

test('fields added by a newer server survive output validation', () => {
  const caller = { role, sendScope: true, ackScope: true, tools: [], added: 1 };
  const health = { status: 'ok', authenticated: true, instanceId, caller, added: 1 };
  assert.deepEqual(tools.bridge_health[1].parse(health), health);
  const at = Date.now(), task = { id: taskId, revision: 1, epoch: 1, phase: 'running', description: 'fixture', deadline: at,
    coordinator: role, assignee: role, createdAt: at, updatedAt: at, result: null, added: 1,
    lease: { id: commandId, epoch: 1, role, until: at, added: 1 },
    caller: { role, nextSequence: 2, added: 1, command: { commandId, status: 'committed', added: 1 } } };
  assert.deepEqual(tools.bridge_task_get[1].parse(task), task);
  const notice = { messageId, noticeRevision: 1, task, added: 1 };
  assert.deepEqual(tools.bridge_task_from_notice[1].parse(notice), notice);
});
