import { z } from 'zod';

const peer = z.string().min(1);
const base = { id: z.uuid(), from: peer, to: peer, sentAt: z.iso.datetime() };
export const dailyEnvelope = z.strictObject({
  ...base, protocol: peer, route: z.literal('inbox'), threadId: z.uuid(), expiresAt: z.iso.datetime(),
  kind: z.enum(['message', 'status', 'handoff_request', 'ack']), text: z.string().max(4096).optional(),
  correlationId: z.uuid().optional(), class: z.enum(['wake', 'sync', 'digest']).optional(),
  subject: z.string().min(1).max(200).optional(), effectiveAt: z.iso.datetime().optional(),
  dueAt: z.iso.datetime().optional(), attachmentIds: z.array(z.uuid()).max(4).optional(),
});
export const probeEnvelope = z.strictObject({ ...base, testId: peer, kind: z.enum(['probe', 'ack']),
  correlationId: z.uuid().optional(), marker: peer });
export const envelope = z.union([dailyEnvelope, probeEnvelope]);
export type DailyEnvelope = z.infer<typeof dailyEnvelope>;
export type ProbeEnvelope = z.infer<typeof probeEnvelope>;
export type Envelope = z.infer<typeof envelope>;

export const batch = z.looseObject({ messageId: z.uuid(), acknowledged: z.boolean(),
  items: z.array(z.looseObject({ messageId: z.uuid(), text: z.string(), expired: z.boolean(),
    disposition: z.string(), sentAt: z.iso.datetime(), expiresAt: z.iso.datetime() })) });
