import { NAMES, PEER_IDS } from '../src/config.ts';
import { dailyMessage, heldForSync, SYNC_HOLD_MS } from '../src/messages.ts';
import { confirmed } from '../src/outbox.ts';
import { held } from '../src/reconciliation.ts';
import type { BridgeState, StoredMessage } from '../src/types.ts';

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;

function lifecycle(state: BridgeState, m: StoredMessage, now: number) {
  const id = m.envelope.id, receipt = state.receipts[id];
  if (confirmed(state, id)) return 'acked';
  if (receipt?.state === 'claimed' && (receipt.leaseUntil ?? 0) > now) return 'claimed';
  const parent = m.sync?.batchId ? state.messages[m.sync.batchId] : undefined;
  const parentReceipt = parent && state.receipts[parent.envelope.id];
  if (parentReceipt?.state === 'claimed' && (parentReceipt.leaseUntil ?? 0) > now) return 'claimed';
  if (parent?.syncBatch?.outcome?.items.some(item => item.messageId === id && item.disposition === 'skipped_expired')) return 'terminal';
  if (held(state, m) || parentReceipt?.state === 'claimed') return 'uncertain';
  if (m.sync?.state === 'pending') return 'pending'; // Late SYNC can still be batched.
  if (m.syncBatch?.reclaimedAt || (m.sync && m.sync.state !== 'delivered')) return 'terminal';
  if (m.sync?.state === 'delivered' && m.sync.via !== 'native') {
    const batch = parent?.syncBatch;
    return !batch || batch.ackedAt || batch.reclaimedAt ? 'terminal' : 'delivered';
  }
  if (m.authorization.expiresAt <= now) return 'terminal';
  if (m.jobIds.some(key => state.jobs[key]?.state === 'accepted')) return 'delivered';
  if (m.jobIds.length && m.jobIds.every(key => ['dead', 'failed'].includes(state.jobs[key]?.state ?? ''))) return 'failed';
  return 'pending';
}

// Project only validated scalars. Legacy provenance is independent of the
// lifecycle, so an unresolved legacy dispatch remains visibly uncertain.
export function slotSnapshot(state: BridgeState, revision: number, now: number) {
  const counts = { pending: 0, delivered: 0, claimed: 0, acked: 0, terminal: 0, failed: 0, uncertain: 0 };
  const slots = [];
  const canary = (state[NAMES.canaryState] as { messageId?: string } | undefined)?.messageId;
  for (const [id, m] of Object.entries(state.messages)) {
    const e = m.envelope;
    if (!dailyMessage(e) || e.kind === 'ack') continue;
    if (!uuid.test(id) || id !== e.id || !PEER_IDS.includes(e.from) || !PEER_IDS.includes(e.to) || e.from === e.to ||
        !Number.isSafeInteger(m.storedAt) || !Number.isSafeInteger(m.retainUntil)) throw Error('invalid_slot');
    const status = lifecycle(state, m, now);
    counts[status]++;
    const legacy = !!state.legacyUnresolved?.[id] || (id !== canary && !m.sync && !m.syncBatch &&
      !state.senderOutbox?.[id] && status !== 'acked');
    slots.push({ id, from: e.from, to: e.to, state: status, legacy, batch: !!m.syncBatch,
      ageMs: Math.max(0, now - m.storedAt), retainUntil: m.retainUntil,
      ...(heldForSync(state, m, now) ? { syncHoldUntil: m.storedAt + SYNC_HOLD_MS } : {}) });
  }
  return { revision, asOf: now, total: slots.length, counts, slots };
}
