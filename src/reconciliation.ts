import type { BridgeState, Job, StoredMessage } from './types.ts';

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

// An event send creates one initial pointer per subscription. A sibling's
// dispatch must not consume this destination's first attempt. The exception
// ends at the first claim and never authorizes another recovery generation.
export function dispatchHeld(state: BridgeState, m: StoredMessage, job: Job): boolean {
  if (!held(state, m)) return false;
  if (!directWork(m) || m.reconciliation !== 'urgent' || state.receipts[m.envelope.id] ||
      !job.subscriptionId || job.syncRecoveryGeneration !== undefined ||
      (job.attempts > 0 && !job.beforeDispatch)) return true;
  return m.jobIds.length < 2 || m.jobIds.some(id => {
    const other = state.jobs[id];
    return !other || !other.subscriptionId || other.syncRecoveryGeneration !== undefined ||
      (id !== job.id && other.subscriptionId === job.subscriptionId);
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

// HTTP acceptance alone must not prevent the first receiver claim. An
// expired execution lease, however, says nothing about the effect's outcome.
// Check original items as well as the batch receipt (including released holds).
export function claimUncertain(state: BridgeState, m: StoredMessage): boolean {
  if (m.syncBatch) return held(state, m);
  return directWork(m) && state.receipts[m.envelope.id]?.state === 'claimed';
}

// An operator can attest completed work for one exact, expired claim. This
// is trusted server configuration, never an MCP argument. It grants no lease,
// no additional batches and no authority over expired or replaced items.
export function reconciledCompletion(state: BridgeState, m: StoredMessage, configured: string | undefined,
  ackIds: readonly string[], now: number): boolean {
  const id = m.envelope.id, r = state.receipts[id], b = m.syncBatch;
  if (!configured || configured.length > 16384 || !r?.claimId || r.state !== 'claimed' ||
      !Number.isSafeInteger(r.leaseUntil) || r.leaseUntil! > now || r.viaMessage ||
      !claimUncertain(state, m) || ackIds.some(key => !b || key !== id)) return false;
  const originals = b?.itemIds ?? [id];
  if (!originals.length || b?.reclaimedAt || b?.ackedAt || (b && !b.presentedAt) ||
      originals.some(key => {
        const item = state.messages[key];
        return !item || item.envelope.attachmentIds?.length || !(Date.parse(item.envelope.expiresAt!) > now) ||
          (b && (item.sync?.batchId !== id || state.receipts[key] !== undefined));
      })) return false;
  try {
    const grant = JSON.parse(configured);
    return grant?.outcome === 'handled' && grant.messageId === id && grant.claimId === r.claimId &&
      grant.receiver === m.envelope.to && Array.isArray(grant.originalIds) &&
      grant.originalIds.length === originals.length && originals.every((key, i) => grant.originalIds[i] === key) &&
      Number.isSafeInteger(grant.from) && Number.isSafeInteger(grant.until) &&
      grant.from >= r.leaseUntil! && grant.from <= now && now < grant.until && grant.until - grant.from <= 300_000;
  } catch { return false; }
}
