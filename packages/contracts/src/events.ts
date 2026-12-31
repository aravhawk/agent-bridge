import { z } from 'zod';

export const EVENT_NAME = 'bridge.message.received';
export const eventData = z.strictObject({ messageId: z.uuid() });
export const messageEvent = z.strictObject({ eventId: z.string(), name: z.literal(EVENT_NAME),
  timestamp: z.iso.datetime(), data: eventData, cursor: z.null() });
export const webhookEvent = z.strictObject({ event: z.literal(EVENT_NAME), data: eventData });
export type MessageEvent = z.infer<typeof messageEvent>;

// Native MCP event methods. Only the events peer may call them.
const binding = { name: z.literal(EVENT_NAME), arguments: z.strictObject({ recipient: z.string().min(1) }) };
const webhook = { mode: z.literal('webhook'), url: z.url({ protocol: /^https$/ }).max(2048) };
export const methods = {
  'server/discover': [z.strictObject({}), z.looseObject({ resultType: z.literal('complete'),
    supportedVersions: z.array(z.string()), capabilities: z.looseObject({}) })],
  'events/list': [z.strictObject({ cursor: z.string().nullable().optional() }),
    z.looseObject({ events: z.array(z.looseObject({ name: z.string() })) })],
  'events/subscribe': [z.strictObject({ ...binding, delivery: z.strictObject({ ...webhook, secret: z.string().min(1) }),
    cursor: z.null().optional(), ttlMs: z.int().positive().nullable().optional(), maxAgeMs: z.int().nonnegative().optional() }),
    z.looseObject({ id: z.string() })],
  'events/unsubscribe': [z.strictObject({ ...binding, delivery: z.strictObject(webhook) }), z.looseObject({})],
} as const;
export type Method = keyof typeof methods;
export type Params<M extends Method> = z.input<typeof methods[M][0]>;
export type Result<M extends Method> = z.output<typeof methods[M][1]>;
