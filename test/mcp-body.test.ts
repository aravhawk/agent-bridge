import test from 'node:test';
import assert from 'node:assert/strict';
import { createMcpHandler } from '../src/mcp.ts';
import type { McpBridge, McpEvents } from '../src/mcp.ts';
import { EVENTS_PEER } from '../src/config.ts';
import { VERIFIED_AUTHORIZATION } from '../src/policy.ts';
import type { RpcResponse } from './types.ts';

test('MCP keeps the 413 response when cancelling an oversized request fails', async () => {
  const handler = createMcpHandler({ enabled: true, bridge: {} as McpBridge, events: {} as McpEvents,
    verify: async () => ({ role: EVENTS_PEER, principalKey: 'a'.repeat(64), scopes: [],
      [VERIFIED_AUTHORIZATION]: { policyId: 'b'.repeat(64), expiresAt: Date.now() + 60000 } }),
    scheduleJobs: async () => assert.fail('unexpected scheduling') });
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(new Uint8Array(32768)); controller.enqueue(new Uint8Array(1)); },
    cancel() { cancelled = true; throw new Error('stream disconnected'); },
  });
  const response = await handler(new Request('https://bridge.example.test/mcp', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body, duplex: 'half',
  }));
  assert.equal(cancelled, true);
  assert.equal(response.status, 413);
  assert.equal((await response.json() as RpcResponse).error.message, 'request_too_large');
});
