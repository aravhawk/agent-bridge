import { methodResponse, methods, rpcResponse, tools, type Input, type Method, type Output, type Params, type Result,
  type Tool } from '@aravhawk/agent-bridge-contracts';
import { BridgeClientError, type CallOptions, type ClientOptions } from './transport.ts';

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

const known = (code: unknown, fallback: string) =>
  typeof code === 'string' && /^[a-z][a-z0-9_]{0,79}$/.test(code) ? code : fallback;

export function createBridgeClient({ endpoint, instanceId, credential, renew, transport }: ClientOptions) {
  const url = new URL(endpoint);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
      !tools.bridge_health[1].shape.instanceId.safeParse(instanceId).success) throw new TypeError('invalid_bridge_configuration');

  async function send(id: string, method: string, params: object, { admit, signal }: CallOptions): Promise<unknown> {
    const body = JSON.stringify({ jsonrpc: '2.0', id, method, params });
    const prepare = (token: string) => {
      if (!token) throw new TypeError();
      return new Request(url, { method: 'POST', redirect: 'error', body, ...(signal ? { signal } : {}),
        // Streamable HTTP servers may refuse a request without the last two.
        headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json',
          accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-11-25' } });
    };
    const attempt = async (request: Request) => {
      try { return await transport(request); }
      catch { throw new BridgeClientError('transport_uncertain', id); }
    };
    // Release an unread body even if transport cleanup never settles.
    const discard = (response: Response) => { void response.body?.cancel().catch(() => {}); };
    let token: string, request: Request;
    try { request = prepare(token = await credential(body)); }
    catch { throw new BridgeClientError('credential_unavailable', id); }
    await admit?.();
    let response = await attempt(request);
    if (response.status === 401 && renew) {
      // Authentication failed before dispatch, so the same request ID and
      // body can be sent once more, but only with a different credential.
      discard(response);
      let next: string;
      try { next = await renew(token); }
      catch { throw new BridgeClientError('credential_unavailable', id); }
      if (next !== token) {
        try { request = prepare(next); } catch { throw new BridgeClientError('credential_unavailable', id); }
        response = await attempt(request);
      }
    }
    if (!response.ok) {
      discard(response);
      throw new BridgeClientError('http_error', id, response.status);
    }
    return response.json().catch(() => null);
  }

  async function call<K extends Tool>(name: K, input: Input<K>, options: CallOptions = {}): Promise<Output<K>> {
    const id = crypto.randomUUID();
    if (!Object.hasOwn(tools, name)) throw new BridgeClientError('unknown_tool', id);
    const args = tools[name][0].safeParse(input);
    if (!args.success) throw new BridgeClientError('invalid_arguments', id);
    const rpc = rpcResponse.safeParse(await send(id, 'tools/call', { name,
      arguments: name === 'bridge_health' ? {} : { ...args.data, expectedInstanceId: instanceId } }, options));
    if (!rpc.success || rpc.data.id !== id) throw new BridgeClientError('invalid_response', id);
    const { result, error } = rpc.data;
    if (error || result.isError)
      throw new BridgeClientError(known(error?.message ?? result?.structuredContent.error, 'tool_error'), id);
    const output = tools[name][1].safeParse(result.structuredContent);
    if (!output.success) throw new BridgeClientError('invalid_response', id);
    if (name === 'bridge_health' && result.structuredContent.instanceId !== instanceId)
      throw new BridgeClientError('bridge_instance_mismatch', id);
    // The same generic key selected both schemas.
    const value = output.data as Output<K>;
    if (matches[name]?.(args.data as Input<K>, value) === false)
      throw new BridgeClientError('response_mismatch', id);
    return value;
  }

  // Native methods have no instance argument. Check bridge_health first when
  // the endpoint alone does not establish which instance will answer.
  async function request<M extends Method>(method: M, params: Params<M>, options: CallOptions = {}): Promise<Result<M>> {
    const id = crypto.randomUUID();
    if (!Object.hasOwn(methods, method)) throw new BridgeClientError('unknown_method', id);
    const input = methods[method][0].safeParse(params);
    if (!input.success) throw new BridgeClientError('invalid_arguments', id);
    const rpc = methodResponse.safeParse(await send(id, method, input.data, options));
    if (!rpc.success || rpc.data.id !== id) throw new BridgeClientError('invalid_response', id);
    if (rpc.data.error) throw new BridgeClientError(known(rpc.data.error.message, 'method_error'), id);
    const output = methods[method][1].safeParse(rpc.data.result);
    if (!output.success) throw new BridgeClientError('invalid_response', id);
    return output.data as Result<M>;
  }
  return Object.assign(call, { request });
}
export type BridgeClient = ReturnType<typeof createBridgeClient>;
