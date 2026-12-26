import { createBridgeClient } from '@aravhawk/agent-bridge-client';
import { createMcpHandler, type McpAttachments, type McpBridge, type McpEvents } from '../../src/mcp.ts';
import type { VerifiedPrincipal } from '../../src/types.ts';

export function packageClient(principal: VerifiedPrincipal, bridge: McpBridge, events: McpEvents, attachments?: McpAttachments) {
  const instanceId = '10000000-0000-4000-8000-000000000001';
  const transport = createMcpHandler({ enabled: true, instanceId, verify: async () => principal, bridge, events,
    attachments: attachments && { ...attachments, enabled: () => true }, scheduleJobs: async () => {} });
  return createBridgeClient({ endpoint: 'https://bridge.example/mcp', instanceId, credential: async () => 'fixture', transport });
}
