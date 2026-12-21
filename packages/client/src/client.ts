import { tools, rpcResponse, type Input, type Output, type Tool } from '@aravhawk/agent-bridge-contracts';
import { BridgeClientError, type ClientOptions } from './transport.ts';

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
    if (!response.ok) throw new BridgeClientError('http_error', id, response.status);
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
    return output.data as Output<K>;
  };
}
