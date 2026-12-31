import { createEffectHandler, createHandoverHandler } from '../cloudflare/effects.ts';
import { createVercelQueueClient } from '../cloudflare/vercel.ts';

export function bridgeEffects(env: NodeJS.ProcessEnv, queue: Parameters<typeof createEffectHandler>[0]['queue']) {
  let handler: ReturnType<typeof createEffectHandler> | undefined;
  return async (request: Request): Promise<Response> => {
    const key = env.BRIDGE_CLOUDFLARE_EFFECT_KEY ?? '', backend = env.BRIDGE_STATE_BACKEND;
    // While Postgres is the writer, only a named production deployment
    // accepts work, and only queue items a frozen Worker is handing over.
    const forwarding = backend === 'postgres' && env.VERCEL_ENV === 'production' && !!env.BRIDGE_POSTGRES_IDENTITY;
    if ((backend !== 'cloudflare' && !forwarding) || !/^[a-f0-9]{64}$/.test(key))
      return Response.json({ error: 'not_found' }, { status: 404 });
    handler ||= (forwarding ? createHandoverHandler : createEffectHandler)({ key, queue, env });
    return handler(request);
  };
}

let handler: ReturnType<typeof bridgeEffects> | undefined;
export default { fetch(request: Request) {
  handler ||= bridgeEffects(process.env, createVercelQueueClient());
  return handler(request);
} };
