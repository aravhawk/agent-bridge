import { restoreBatchProofs } from './completion-capacity.ts';
import { held } from './reconciliation.ts';
import { messageAccessAllowed } from './access.ts';
import { appendDeliveryJobs } from './events.ts';
import type { BridgeState, Millis, PolicyIds, StoredMessage } from './types.ts';

export const URGENT_RETRY_MS = 60_000;

// The source copy is sender-owned and never served by bridge_read. Neither
// transport acceptance nor a lease is a receipt. The correlated ACK and the
// receipt are committed in the same transaction, even for quiet ACKs.
export function confirmed(state: BridgeState, id: string): boolean {
  if (state.messageIds?.[id]?.confirmation) return true;
  const r = state.receipts[id];
  if (r?.state !== 'complete') return false;
  const ackId = r.batchAckMessageId ?? r.ackMessageId;
  if (!ackId) return false;
  const ack = state.messages[ackId];
  return !!ack && ack.envelope.kind === 'ack' && ack.envelope.correlationId === (r.viaBatch ?? id) &&
    (!r.viaBatch || !!ack.syncBatchOutcome?.items.some(i => i.messageId === id && i.disposition === 'handled'));
}
export function settleOutbox(state: BridgeState): void {
  // Also preserve verified confirmations from pre-outbox Workers before
  // the batch ACK ages out earlier than a longer-lived digest item.
  restoreBatchProofs(state);
  for (const [id, r] of Object.entries(state.receipts)) {
    const entry = state.messageIds?.[id], m = state.messages[id];
    if (!entry || entry.confirmation || !m || state.senderOutbox?.[id] || !confirmed(state, id)) continue;
    entry.confirmation = { sender: m.envelope.from, ackId: (r.batchAckMessageId ?? r.ackMessageId)!,
      batch: !!r.batchAckMessageId, at: r.completedAt! };
  }
  for (const id of Object.keys(state.senderOutbox ?? {})) {
    const pending = state.senderOutbox![id]!, entry = state.messageIds?.[id];
    if (!entry || entry.hash !== pending.hash) continue;
    const receipt = state.receipts[id], batchId = state.messages[id]?.sync?.batchId;
    const batch = batchId && state.receipts[batchId];
    // A receiver can explicitly report handling before expiry while the
    // matching batch ACK commits just after expiry. Keep that sender proof
    // separate from v1, where the expired item cannot acquire a new receipt.
    const late = batch && batch.state === 'complete' && batch.ackMessageId && state.messages[batch.ackMessageId];
    const reported = late && late.envelope.kind === 'ack' && late.envelope.correlationId === batchId &&
      late.syncBatchOutcome?.items.some(i => i.messageId === id && i.disposition === 'handled' && i.handledAt);
    if (reported && batch && batch.ackMessageId) {
      entry.confirmation = { sender: pending.envelope.from, ackId: batch.ackMessageId, batch: true, at: batch.completedAt! };
    } else if (receipt && confirmed(state, id)) {
      entry.confirmation = { sender: pending.envelope.from, ackId: (receipt.batchAckMessageId ?? receipt.ackMessageId)!,
        batch: !!receipt.batchAckMessageId, at: receipt.completedAt! };
    } else continue;
    if (pending.urgent) {
      const source = state.messages[id], ack = state.messages[entry.confirmation.ackId];
      if (source) source.retainUntil = pending.urgent.retainUntil;
      if (ack) ack.retainUntil = pending.urgent.retainUntil;
    }
    delete state.senderOutbox![id];
  }
}

export function urgentAllowed(state: BridgeState, m: StoredMessage, now: Millis): boolean {
  const id = m.envelope.id, entry = state.senderOutbox?.[id], receipt = state.receipts[id];
  return !!entry?.urgent && !held(state, m) && entry.hash === m.hash && !m.sync && !m.syncBatch && m.envelope.kind !== 'ack' &&
    receipt?.state !== 'complete' && !(receipt?.state === 'claimed' && (receipt.leaseUntil ?? 0) > now);
}

// Both the delayed queue callback and the scheduler use this locked transition.
// A stale callback can never reset an accepted job or mint two generations.
export function retryUrgent(state: BridgeState, id: string, now: Millis, policyIds: PolicyIds | null | undefined): boolean {
  const entry = state.senderOutbox?.[id], m = state.messages[id];
  if (!entry?.urgent || now < entry.urgent.nextAt || !m || !urgentAllowed(state, m, now) ||
      !messageAccessAllowed(state, m, policyIds, now)) return false;
  const prior = m.jobIds.map(key => state.jobs[key]);
  if (!prior.length || prior.some(j => !j || j.state === 'pending' || j.state === 'leased' ||
    (!j.urgentRecovery && j.maxAttempts === 1))) return false;
  const generation = entry.urgent.generation + 1;
  const jobs = appendDeliveryJobs(state, m.envelope, now, { syncRecoveryGeneration: generation, urgentRecovery: true, maxAttempts: 1 });
  if (!jobs.length) return false;
  // Bound storage even if a receiver stays offline. Preserve the first
  // transport evidence and the latest generation. Old queue IDs become no-ops.
  m.jobIds = m.jobIds.filter(key => {
    if (!state.jobs[key]?.urgentRecovery) return true;
    delete state.jobs[key]; return false;
  });
  m.jobIds.push(...jobs);
  entry.urgent = { ...entry.urgent, generation, nextAt: now + URGENT_RETRY_MS };
  return true;
}
