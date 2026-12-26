import { tools, rpcResponse, type Input, type Output, type Tool } from '@aravhawk/agent-bridge-contracts';
import { BridgeClientError, type ClientOptions } from './transport.js';

// An RPC ID alone cannot establish that a reply belongs to the requested record.
const matches: { [K in Tool]?: (input: Input<K>, output: Output<K>) => boolean } = {
  bridge_read: (i, o) => o.envelope.id === i.messageId,
  bridge_task_get: (i, o) => o.id === i.taskId && (!i.commandId || o.caller.command?.commandId === i.commandId),
  bridge_task_from_notice: (i, o) => o.messageId === i.messageId && o.task.revision >= o.noticeRevision &&
    (!i.commandId || o.task.caller.command?.commandId === i.commandId),
  bridge_task_command: (i, o) => o.taskId === i.command.taskId && o.noticeMessageId === i.notice.messageId &&
    o.revision === ('expectedRevision' in i.command ? i.command.expectedRevision : 0) + 1,
  // Message sends and attachment operations return canonical lowercase UUIDs.
  bridge_message_send: (i, o) => i.id.toLowerCase() === o.messageId,
  bridge_status: (i, o) => i.messageId === o.messageId,
  bridge_attachment_begin: (i, o) => !i.id || i.id.toLowerCase() === o.attachmentId,
  bridge_attachment_finalize: (i, o) => i.id.toLowerCase() === o.attachmentId,
  bridge_attachment_download: (i, o) => i.attachmentId.toLowerCase() === o.attachmentId && i.messageId.toLowerCase() === o.messageId,
};

export function createBridgeClient({ endpoint, instanceId, credential, transport }: ClientOptions) {
  const url = new URL(endpoint);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
      !tools.bridge_health[1].shape.instanceId.safeParse(instanceId).success) throw new TypeError('invalid_bridge_configuration');

  return async function call<K extends Tool>(name: K, input: Input<K>): Promise<Output<K>> {
    const id = crypto.randomUUID();
    if (!Object.hasOwn(tools, name)) throw new BridgeClientError('unknown_tool', id);
    const args = tools[name][0].safeParse(input);
    if (!args.success) throw new BridgeClientError('invalid_arguments', id);
    const body = JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name,
      arguments: name === 'bridge_health' ? {} : { ...args.data, expectedInstanceId: instanceId } } });
    let request: Request;
    try {
      const token = await credential(body);
      if (!token) throw new Error();
      request = new Request(url, { method: 'POST', redirect: 'error', body,
        headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' } });
    } catch { throw new BridgeClientError('credential_unavailable', id); }
    let response: Response;
    try { response = await transport(request); }
    catch { throw new BridgeClientError('transport_uncertain', id); }
    if (!response.ok) {
      // Release the unread body even if transport cleanup never settles.
      void response.body?.cancel().catch(() => {});
      throw new BridgeClientError('http_error', id, response.status);
    }
    const rpc = rpcResponse.safeParse(await response.json().catch(() => null));
    if (!rpc.success || rpc.data.id !== id) throw new BridgeClientError('invalid_response', id);
    const { result, error } = rpc.data;
    if (error || result.isError) {
      const code = error?.message ?? result?.structuredContent.error;
      throw new BridgeClientError(typeof code === 'string' && /^[a-z][a-z0-9_]{0,79}$/.test(code) ? code : 'tool_error', id);
    }
    const output = tools[name][1].safeParse(result.structuredContent);
    if (!output.success) throw new BridgeClientError('invalid_response', id);
    if (name === 'bridge_health' && result.structuredContent.instanceId !== instanceId)
      throw new BridgeClientError('bridge_instance_mismatch', id);
    // The same generic key selected both schemas.
    const value = output.data as Output<K>;
    if (matches[name]?.(args.data as Input<K>, value) === false)
      throw new BridgeClientError('response_mismatch', id);
    return value;
  };
}
