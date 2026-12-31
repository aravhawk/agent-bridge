import { z } from 'zod';

const id = z.uuid(), positive = z.int().positive(), role = z.string().min(1);
const text = (max: number) => z.string().min(1).max(max);
const base = { taskId: id, commandId: id, sequence: positive };
const update = { ...base, expectedRevision: positive };
const held = { ...update, attemptId: id, epoch: positive };
export const taskCommand = z.discriminatedUnion('operation', [
  z.strictObject({ ...base, operation: z.literal('create'), assignee: role, description: text(4096), deadline: positive }),
  z.strictObject({ ...update, operation: z.literal('assign'), assignee: role }),
  z.strictObject({ ...update, operation: z.literal('claim') }),
  z.strictObject({ ...update, operation: z.literal('cancel') }),
  z.strictObject({ ...held, operation: z.literal('progress'), checkpoint: text(2048) }),
  z.strictObject({ ...held, operation: z.literal('start'), operationId: id }),
  z.strictObject({ ...held, operation: z.literal('finish'), outcome: z.enum(['succeeded','failed']), result: text(2048) }),
  z.strictObject({ ...held, operation: z.literal('block'),
    reason: z.enum(['waiting_dependency','outcome_unknown','capability_missing']) }),
  z.strictObject({ ...update, operation: z.literal('reconcile'), operationId: id, runRef: text(256).nullable(),
    outcome: z.enum(['running','unknown','succeeded','failed']), evidence: text(1024), result: text(2048) }),
]);
const version = { revision: positive, epoch: z.int().nonnegative(),
  phase: z.enum(['queued','running','blocked','reconciliation_required','succeeded','failed','cancelled','expired']) };
export const taskOutput = z.looseObject({ ...version, taskId: id, operationId: id.optional(),
  attemptId: id.optional(), leaseUntil: positive.optional(), operationRecorded: z.boolean().optional() });
export const taskView = z.looseObject({ ...version, id, description: text(4096), deadline: positive,
  coordinator: role, assignee: role, createdAt: positive, updatedAt: positive,
  lease: z.looseObject({ id, epoch: positive, role, until: positive }).nullable(),
  externalOperation: z.looseObject({ id }).optional(),
  result: z.looseObject({ text: z.string(), at: positive, commandId: id }).nullable(),
  caller: z.looseObject({ role, nextSequence: positive.nullable(), command: z.looseObject({
    commandId: id, status: z.enum(['committed','unknown']), sequence: positive.optional(),
    noticeMessageId: id.optional(), result: taskOutput.optional() }).optional() }) });
export type TaskCommand = z.infer<typeof taskCommand>;
export type TaskOutput = z.infer<typeof taskOutput>;
export type TaskView = z.infer<typeof taskView>;
export type TaskPhase = TaskView['phase'];
