import type { BridgeState, StoredMessage } from './types.ts';

// A callback can be the first operation after cutover. Recognize legacy
// direct work even before the retention pass records the unresolved IDs.
export function directWork(m: StoredMessage): boolean {
  return !!m.envelope.protocol && m.envelope.kind !== 'ack' && !m.syncBatch &&
    (!m.sync || m.sync.via === 'native');
}

// The receiver can act on a direct wake as soon as it leaves the Worker.
// A batch wake is only a pointer. Work on its items requires a claim.
export function held(state: BridgeState, m: StoredMessage): boolean {
  const id = m.envelope.id;
  if (m.reconciliation) return true;
  if (m.syncBatch) return state.receipts[id]?.state === 'claimed' ||
    m.syncBatch.itemIds.some(key => state.messages[key]?.reconciliation || state.receipts[key]?.state === 'claimed');
  if (!directWork(m)) return false;
  // Older builds did not persist a pre-dispatch fence. A prior attempt
  // without affirmative evidence of non-dispatch must not be repeated.
  return state.receipts[id]?.state === 'claimed' || m.jobIds.some(key => {
    const job = state.jobs[key];
    return !job || job.state === 'accepted' || job.acceptedAt !== undefined ||
      (!!job.attempts && !job.beforeDispatch);
  });
}

// Store evidence on the original items, even when a carrier owns the lease.
// A missing reply, lease expiry or destruction of the batch cannot clear it.
export function holdClaim(state: BridgeState, m: StoredMessage): void {
  if (m.syncBatch) {
    for (const id of m.syncBatch.itemIds) {
      const item = state.messages[id];
      if (item && state.receipts[id]?.state !== 'complete') item.reconciliation = 'batch';
    }
  } else if (directWork(m)) {
    m.reconciliation = 'urgent';
  }
}
