import { messageAccessAllowed } from './access.ts';
import { appendDeliveryJobs } from './events.ts';
import type { BridgeState, Millis, PolicyIds, StoredMessage } from './types.ts';

export const URGENT_RETRY_MS = 60_000;

// The source copy is sender-owned and never served by bridge_read. Neither
// transport acceptance nor a lease is a receipt. The correlated ACK and the
// receipt are committed in the same transaction, even for quiet ACKs.
export function confirmed(state: BridgeState, id: string): boolean {
  const r = state.receipts[id];
  if (r?.state !== 'complete') return false;
  const ackId = r.batchAckMessageId ?? r.ackMessageId;
  if (!ackId) return false;
  if (r.confirmedAckId === ackId) return true;
  const ack = state.messages[ackId];
  return !!ack && ack.envelope.kind === 'ack' && ack.envelope.correlationId === (r.viaBatch ?? id) &&
    (!r.viaBatch || !!ack.syncBatchOutcome?.items.some(i => i.messageId === id && i.disposition === 'handled'));
}
export function settleOutbox(state: BridgeState): void {
  for (const id of Object.keys(state.senderOutbox ?? {})) {
    if (!confirmed(state, id)) continue;
    const receipt = state.receipts[id]!;
    receipt.confirmedAckId = (receipt.batchAckMessageId ?? receipt.ackMessageId)!;
    delete state.senderOutbox![id];
  }
}

export function urgentAllowed(state: BridgeState, m: StoredMessage, now: Millis): boolean {
  const id = m.envelope.id, entry = state.senderOutbox?.[id], receipt = state.receipts[id];
  return !!entry?.urgent && entry.hash === m.hash && !m.sync && !m.syncBatch && m.envelope.kind !== 'ack' &&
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
  entry.urgent = { generation, nextAt: now + URGENT_RETRY_MS };
  return true;
}
