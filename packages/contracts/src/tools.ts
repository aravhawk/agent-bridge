import { z } from 'zod';
import { batch, dailyEnvelope, envelope } from './messages.js';
import { taskCommand, taskOutput, taskView } from './tasks.js';

const id = z.uuid(), empty = z.strictObject({}), message = z.strictObject({ messageId: id });
const attachment = z.looseObject({ attachmentId: id, state: z.string(), size: z.int(), sha256: z.string() });
const capability = z.looseObject({ url: z.string() });
const batches = z.array(batch);
export const tools = {
  bridge_health: [empty, z.looseObject({ status: z.literal('ok'), authenticated: z.literal(true), instanceId: id,
    readiness: z.looseObject({ deliveryEnabled: z.boolean() }).optional(),
    caller: z.object({ role: z.string(), sendScope: z.boolean(), ackScope: z.boolean(), tools: z.array(z.string()) }) })],
  bridge_read: [message, z.looseObject({ envelope, expired: z.boolean().optional(), syncBatches: batches.optional() })],
  bridge_task_get: [z.strictObject({ taskId: id, commandId: id.optional() }), taskView],
  bridge_task_from_notice: [message.extend({ commandId: id.optional() }),
    z.object({ messageId: id, noticeRevision: z.int().positive(), task: taskView })],
  bridge_task_command: [z.strictObject({ command: taskCommand, notice: message.extend({
    sentAt: z.iso.datetime(), expiresAt: z.iso.datetime() }) }), taskOutput.extend({ noticeMessageId: id })],
  bridge_message_send: [dailyEnvelope.omit({ correlationId: true }).extend({
    kind: z.enum(['message','status','handoff_request']), text: z.string().min(1).max(4096) }),
    z.looseObject({ messageId: id, queued: z.literal(true), duplicate: z.boolean() })],
  bridge_inbox_read: [empty, z.looseObject({ syncBatches: batches })],
  bridge_receipt_claim: [message, z.union([z.looseObject({ completed: z.literal(false), claimId: id,
    leaseUntil: z.iso.datetime(), syncBatchIds: z.array(id).optional() }), z.looseObject({ completed: z.literal(true) })])],
  bridge_receipt_complete: [message.extend({ claimId: id, hostedEventId: z.string().max(160).nullable(),
    hostedTurnId: z.string().max(160).nullable(), syncBatchIds: z.array(id).optional(),
    syncItemDispositions: z.array(z.strictObject({ batchMessageId: id, messageId: id,
      disposition: z.enum(['handled','skipped_expired']), handledAt: z.iso.datetime().optional() })).optional() }),
    z.looseObject({ completed: z.literal(true), duplicate: z.boolean(), ackMessageId: id.nullable().optional() })],
  bridge_status: [message, z.looseObject({ messageId: id, deliveryState: z.string().optional() })],
  bridge_subscription_status: [empty, z.object({ subscriptions: z.array(z.looseObject({
    id: z.string(), active: z.boolean(), refreshBefore: z.iso.datetime().nullable() })) })],
  bridge_attachment_begin: [z.strictObject({ id: id.optional(), name: z.string().min(1).max(200),
    size: z.int().positive(), sha256: z.string().regex(/^[a-f0-9]{64}$/i),
    kind: z.enum(['file','text','code']).optional(), mode: z.enum(['single','multipart']).optional() }),
    attachment.extend({ upload: capability.optional() })],
  bridge_attachment_finalize: [z.strictObject({ id, etag: z.string().optional() }), attachment],
  bridge_attachment_download: [message.extend({ attachmentId: id, rangeStart: z.int().nonnegative().optional(),
    rangeEnd: z.int().nonnegative().optional() }), attachment.extend({ download: capability })],
} as const;
export type Tool = keyof typeof tools;
export type Input<K extends Tool> = z.input<typeof tools[K][0]>;
export type Output<K extends Tool> = z.output<typeof tools[K][1]>;
export type ReadResult = Output<'bridge_read'>;

export const rpcResponse = z.union([
  z.object({ jsonrpc: z.literal('2.0'), id, error: z.object({ message: z.string() }), result: z.never().optional() }),
  z.object({ jsonrpc: z.literal('2.0'), id, error: z.never().optional(),
    result: z.object({ isError: z.boolean().optional(), structuredContent: z.looseObject({}) }) }),
]);
