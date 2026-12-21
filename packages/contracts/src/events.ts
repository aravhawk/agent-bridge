import { z } from 'zod';

export const EVENT_NAME = 'bridge.message.received';
export const eventData = z.strictObject({ messageId: z.uuid() });
export const messageEvent = z.strictObject({ eventId: z.string(), name: z.literal(EVENT_NAME),
  timestamp: z.iso.datetime(), data: eventData, cursor: z.null() });
export const webhookEvent = z.strictObject({ event: z.literal(EVENT_NAME), data: eventData });
export type MessageEvent = z.infer<typeof messageEvent>;
