import { authorized, bounded } from '../cloudflare/protocol.ts';
import { createEffectHandler } from '../cloudflare/effects.ts';
import { createVercelQueueClient } from '../cloudflare/vercel.ts';

const denied = (status: number) => new Response(null, { status });
export function bridgeEffects(env: NodeJS.ProcessEnv, queue: Parameters<typeof createEffectHandler>[0]['queue']) {
  let handler: ReturnType<typeof createEffectHandler> | undefined;
  return async (request: Request): Promise<Response> => {
    const key = env.BRIDGE_CLOUDFLARE_EFFECT_KEY ?? '', backend = env.BRIDGE_STATE_BACKEND;
    // While Postgres is the writer, only a named production deployment
    // accepts work, and only queue items a frozen Worker is handing over.
    const forwarding = backend === 'postgres' && env.VERCEL_ENV === 'production' && !!env.BRIDGE_POSTGRES_IDENTITY;
    if ((backend !== 'cloudflare' && !forwarding) || !/^[a-f0-9]{64}$/.test(key))
      return Response.json({ error: 'not_found' }, { status: 404 });
    handler ||= createEffectHandler({ key, queue, env });
    if (!forwarding) return handler(request);
    if (request.method !== 'POST' || !authorized(request, key)) return denied(401);
    let body: { operation?: unknown; args?: unknown[] } | null;
    try { body = JSON.parse(await bounded(request, 4096)); } catch { return denied(400); }
    const options = body?.args?.[2] as Record<string, unknown> | undefined;
    if (body?.operation !== 'queue.move' || typeof options?.idempotencyKey !== 'string' ||
        !/^forward:[a-f0-9]{64}$/.test(options.idempotencyKey) ||
        options.delaySeconds !== 1 || options.retentionSeconds !== 3601) return denied(403);
    return handler(new Request(request.url, { method: 'POST', headers: request.headers,
      body: JSON.stringify({ ...body, operation: 'queue.send' }) }));
  };
}

let handler: ReturnType<typeof bridgeEffects> | undefined;
export default { fetch(request: Request) {
  handler ||= bridgeEffects(process.env, createVercelQueueClient());
  return handler(request);
} };
