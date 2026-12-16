import { EVENTS_PEER, NAMES } from './config.ts';
import { BridgeError } from './policy.ts';
import { MAX_SYNC_ITEMS, MAX_SYNC_RECEIPT_RECOVERIES, SYNC_BATCH_TTL_MS } from './sync.ts';
import type { BridgeState, Millis, Store, SyncInfo } from './types.ts';

export const MAX_STATE_BYTES = 4 * 1024 * 1024;
const bytes = (x: unknown) => Buffer.byteLength(JSON.stringify(x));
// A JSON field including its separator (also an upper bound for the first
// field). Always charge the encoded key, including Unicode and JSON escapes.
const field = (key: string, value: unknown) => bytes(key) + bytes(value) + 2;

// On requeue the slot is the stored normalized key or an ID slot. Count
// the largest representation, crediting only a slot already in the row.
function slotGrowth(id: string, sync: SyncInfo, pending: boolean): number {
  const byId = 'id:' + id, key = sync.key ?? byId;
  const largest = Math.max(field(key, id), field(byId, id));
  return pending ? Math.max(0, largest - field(sync.slot ?? key, id)) : largest;
}

// Byte budgets for the bounded protocol records, including JSON keys and
// punctuation. Receipts can contain two 160-byte host IDs. An ACK can be
// claimed in turn (a terminal receipt), and each destination gets its own
// job. Job IDs and the signed event data are fixed size. Charge every
// subscription, even inactive ones, so reactivation cannot eat a reservation.
const JOB = 1536;
const JOB_WITH_KEYS = JOB + 160; // job map key and carrier jobIds entry
const RECOVERY_METADATA = 512; // timestamps, undispatched ID, day and wake counters
const RECEIPT = 1024;
const CLAIM = 512;
const ACK = 2048; // envelope, authorization, hash, replay ID and confirmation
// An item can appear in the batch, ACK, batch receipt and carrier receipt.
// Include four disposition copies, the item's receipt and sender confirmation.
const ITEM = 2048;
const BATCH = 3072; // fixed carrier metadata, attached evidence and wake counters
const PRESENT = 256; // per item, presentation, retention and reconciliation

// Each replacement may straddle a partial and a full cut. A 24h digest
// with five minutes of sender skew can cross two 12h expiries. A native
// attempt returning to the queue did not consume a batch lifetime.
const cuts = (remaining: number) => 2 ** (remaining + 1) - 1;
const REQUEUE = 1024; // redelivery count and batch links, excluding the variable slot
// A full cut need not empty ANY window. It pays for its carrier plus
// both possible survivor groups after expiry (one or zero lapses left).
// Every original spends one equal share, regardless of its age. Carry
// the unused shares with survivors, including while they are batched.
const fullCutCarriers = 1 + cuts(1) + cuts(0);
const queueBudget = (carrier: number, remaining: number) =>
  (remaining + 1) * (REQUEUE + Math.ceil(fullCutCarriers * carrier / MAX_SYNC_ITEMS));
const lapsesOf = (s: SyncInfo) => Math.max(0, (s.redeliveries ?? 0) - Number(!!s.nativeFailed));

// Both builds must be able to reconstruct a deferred proof from the same
// immutable sources. An expired item may have only a dated handled outcome.
function priorBatchProof(state: BridgeState, id: string) {
  const m = state.messages[id], batchId = m?.sync?.batchId;
  if (!m || !batchId || m.hash !== state.messageIds?.[id]?.hash) return;
  const carrier = state.messages[batchId], parent = state.receipts[batchId];
  if (!carrier?.syncBatch?.itemIds.includes(id) || parent?.state !== 'complete' ||
      !parent.ackMessageId || !parent.completedAt) return;
  const ack = state.messages[parent.ackMessageId], e = ack?.envelope;
  if (e?.kind !== 'ack' || e.id !== parent.ackMessageId || e.correlationId !== batchId ||
      e.from !== carrier.envelope.to || e.to !== carrier.envelope.from || e.threadId !== carrier.envelope.threadId ||
      m.envelope.from !== e.to || m.envelope.to !== e.from || ack?.syncBatchOutcome?.batchMessageId !== batchId) return;
  const item = ack.syncBatchOutcome.items.find(i => i.messageId === id);
  const receipt = state.receipts[id];
  if (item?.disposition !== 'handled' || !(item.handledAt ||
      (receipt?.state === 'complete' && receipt.viaBatch === batchId && receipt.batchAckMessageId === e.id))) return;
  return { sender: m.envelope.from, ackId: e.id, batch: true, at: parent.completedAt };
}

export function restoreBatchProofs(state: BridgeState): void {
  for (const [id, m] of Object.entries(state.messages)) {
    const entry = state.messageIds?.[id];
    if (!m.sync?.batchId || !entry || entry.confirmation || state.senderOutbox?.[id]) continue;
    const proof = priorBatchProof(state, id);
    if (proof) entry.confirmation = proof;
  }
}

// Recompute under the existing writer lock, including work admitted by older
// versions. No counters to migrate, double-release on retry, or lose on restart.
export function completionReserve(state: BridgeState, claimsOnly = false, converting?: ReadonlySet<string>): number {
  const { work, prerequisites } = obligations(state, claimsOnly, converting);
  return work + prerequisites;
}

// Both budgets include mandatory bookkeeping and delivery steps. Keep its cost
// separate so backfilling an index can never masquerade as draining a claim.
function obligations(state: BridgeState, claimsOnly: boolean, converting?: ReadonlySet<string>) {
  let prerequisites = 0;
  const subscriptions = Math.max(1, Object.keys(state.subscriptions).length);
  const paths = (role: string) => role === EVENTS_PEER ? subscriptions : 1;
  // A lost notification may require all four offers. Each committed
  // generation replaces one allowance with real jobs (including their
  // lease/result budget below). Never borrow from the final ACK.
  const retries = (to: string, spent = 0) => Math.max(0, MAX_SYNC_RECEIPT_RECOVERIES - spent) *
    (RECOVERY_METADATA + JOB_WITH_KEYS * paths(to));
  // Every full cut consumes 100 shares. A shorter cut consumes the
  // remainder of at least one owner/window, even on a delayed tick.
  // An expired batch returns as one already-due group, never N singletons.
  const windows = new Set<string>();
  let reserve = 0;
  const canary = (state[NAMES.canaryState] as { messageId?: string } | undefined)?.messageId;
  let needsRegister = false;
  for (const job of Object.values(state.jobs)) {
    if (job.state !== 'pending' && job.state !== 'leased') continue;
    // An existing claim pays for its ACK's return jobs. Keep that budget
    // protected through the lease and result writes after completion too.
    if (state.messages[job.messageId]?.envelope.kind === 'ack') prerequisites += Math.max(0, JOB - bytes(job));
    else if (!claimsOnly) reserve += Math.max(0, JOB - bytes(job));
  }
  for (const [id, m] of Object.entries(state.messages)) {
    const e = m.envelope, r = state.receipts[id];
    if (!e.protocol) continue;
    // A pre-outbox row may already be in debt. The first retention pass
    // must be able to record the unresolved IDs and backfill old ACK proof
    // without increasing the debt. Price the longer, expired state too.
    if (e.kind !== 'ack' && !state.senderOutbox?.[id] && !state.messageIds?.[id]?.confirmation) {
      if (!m.sync && !m.syncBatch && id !== canary) {
        const saved = state.legacyUnresolved?.[id];
        const limit = field(id, { expiresAt: e.expiresAt, recoveryState: 'expired_unacknowledged' });
        prerequisites += Math.max(0, limit - (saved ? field(id, saved) : 0));
        needsRegister = true;
      }
      const ackId = r?.batchAckMessageId ?? r?.ackMessageId;
      const prior = priorBatchProof(state, id);
      if (prior) prerequisites += field('confirmation', prior);
      else if (r?.state === 'complete' && ackId && state.messageIds?.[id])
        prerequisites += field('confirmation', { sender: e.from, ackId, batch: false, at: r.completedAt });
    }
    if (r?.state === 'complete' || (claimsOnly && !r)) continue;
    const claim = r?.state === 'claimed' ? 0 : CLAIM;
    if (e.kind === 'ack') {
      reserve += RECEIPT + claim;
      continue;
    }
    // Include the terminal ACK receipt and the ACK's return jobs. Budget
    // a subscription's ID in both the job map and the ACK's jobIds list.
    const completion = RECEIPT + ACK + CLAIM + RECEIPT + JOB_WITH_KEYS * paths(e.from);
    const dispatch = RECOVERY_METADATA + JOB_WITH_KEYS * paths(e.to);
    const carrier = completion + BATCH + CLAIM + 6144 + dispatch + retries(e.to);
    const native = completion + CLAIM + dispatch + 512;
    if (m.syncBatch) {
      const b = m.syncBatch;
      // Retention fences originals even for a previously reclaimed carrier
      // whose old writer left its claim behind. Never skip that liability.
      if (r?.state === 'claimed') for (const key of b.itemIds) {
        const item = state.messages[key];
        if (item && !item.reconciliation && state.receipts[key]?.state !== 'complete')
          prerequisites += field('reconciliation', 'batch');
      }
      if (b.ackedAt || b.reclaimedAt) continue;
      // Retirement of an expired claim must not depend on a new lease.
      if (r?.state === 'claimed') prerequisites += field('reclaimedAt', Number.MAX_SAFE_INTEGER);
      // Reading a claimed batch is a prerequisite to completing it. Spend
      // its existing allowance on presentation without requiring a new lease.
      if (b.offeredAt === undefined) prerequisites += 384 + 128 * b.itemIds.length;
      // A fallback can offer and claim without protecting retention. A
      // later read on the candidate writes one deadline per item plus the
      // carrier, even for an existing lease in the claims-only budget.
      // Retention may be restored before this recipient's next reclaim.
      // Credit only the actual bytes already in the document so deleting
      // the field at expiry cannot increase the combined charge.
      if (b.itemIds.some(key => state.senderOutbox?.[key])) {
        const paid = b.rollbackRetention ? bytes({ rollbackRetention: b.rollbackRetention }) - 1 : 0;
        prerequisites += Math.max(0, 128 + 64 * b.itemIds.length - paid);
      }
      const unclaimed = claim && !b.itemIds.some(key => state.messages[key]?.reconciliation);
      if (unclaimed) {
        reserve += retries(e.to, b.recovery?.generation);
        if (!m.jobIds.length) reserve += dispatch;
        if (!b.rehomedTo) reserve += 256;
      }
      // Fence work per original. A single held item prevents a new claim
      // on the whole carrier, but does not prevent its peers requeueing.
      if (claim) {
        // Damage can retire a carrier before its deadline. Every surviving
        // original may then requeue, even one due to expire before the carrier.
        const end = b.prunedAfterExpiry || b.itemIds.every(key => state.messages[key]) ? Date.parse(e.expiresAt as string) : -Infinity;
        const groups = new Set<number>();
        for (const key of b.itemIds) {
          const original = state.messages[key];
          if (!original?.sync || original.reconciliation || state.receipts[key] ||
              !(Date.parse(original.envelope.expiresAt as string) > end)) continue;
          const remaining = Math.max(0, 1 - lapsesOf(original.sync));
          const budget = cuts(remaining) * carrier;
          if (!groups.has(remaining)) { groups.add(remaining); reserve += budget; }
          // Requeue preserves nativeFailed. Like the pending queue below,
          // never charge a second native dispatch for these originals.
          if (!original.sync.nativeFailed) reserve += native;
          reserve += queueBudget(carrier, remaining) + slotGrowth(key, original.sync, false) + 384;
        }
      }
      reserve += completion + BATCH + (unclaimed ? CLAIM : 0) +
        b.itemIds.length * (ITEM + (unclaimed ? PRESENT : 0));
      continue;
    }
    const sync = m.sync;
    // Supersession keeps the native marker as history. Only a live native
    // attempt can still be claimed, recovered or returned to the queue. An
    // older build could supersede one under a claim, which an operator may
    // still complete. Keep that receipt's completion budget.
    const viaNative = sync?.via === 'native' && (sync.state === 'delivered' || !!r);
    if (sync && !viaNative && sync.state !== 'pending') continue;
    // The same build could requeue a claimed original without a hold. Its
    // lapsed receipt is not claim work, but the item still joins a batch.
    const requeued = !!r && sync?.state === 'pending';
    if (requeued && claimsOnly) continue;
    if (sync && (!r || requeued) && !m.reconciliation) {
      // A native rollback can fail before dispatch and return to the
      // same queue. Its native jobs and the future batch are independent.
      const lapses = lapsesOf(sync);
      const hour = lapses ? 'due' : Math.floor((sync.queuedAt ?? m.storedAt) / 3600000);
      // Native jobs can die on different ticks. An original that cannot
      // outlive its first carrier needs just one independent cut. Keep
      // that allowance through requeue, including in mixed windows.
      const nativePath = viaNative || converting?.has(id);
      reserve += slotGrowth(id, sync, !viaNative);
      if ((nativePath || sync.nativeFailed) && Date.parse(e.expiresAt) <= m.storedAt + SYNC_BATCH_TTL_MS) {
        reserve += carrier + ITEM + PRESENT + REQUEUE;
      } else {
        // Longer-lived jobs need their own full recovery budget until
        // all destinations are dead and recoverNative regroups them.
        const dead = viaNative && m.jobIds.length > 0 && m.jobIds.every(k => state.jobs[k]?.state === 'dead');
        const key = nativePath && !dead ? id : JSON.stringify([e.to, m.authorization.owner, hour, lapses]);
        const remaining = Math.max(0, 2 - lapses);
        const budget = carrier * cuts(remaining);
        if (!windows.has(key)) { windows.add(key); reserve += budget; }
        reserve += ITEM + PRESENT + queueBudget(carrier, remaining);
      }
      if (!viaNative && !sync.nativeFailed) reserve += native;
    }
    if (sync && !viaNative) continue;
    reserve += completion + claim + (m.reconciliation ? 0 : 256);
    const timer = state.senderOutbox?.[id]?.urgent;
    if (timer && !r && !m.reconciliation) {
      // Urgent retries replace the last generation. Keep its full job
      // budget even when a pre-dispatch attempt dies and can be retried.
      let paid = 0, jobs = 0;
      for (const key of m.jobIds) {
        const job = state.jobs[key];
        if (!job?.urgentRecovery) continue;
        jobs++;
        paid += job.state === 'pending' || job.state === 'leased' ? JOB : Math.min(JOB, bytes(job));
      }
      // Each retry advances the deadline by at least a minute. Pay for
      // the queue pointer and date/counter growth even on later attempts.
      const attempts = Math.max(0, Math.ceil((m.authorization.expiresAt - timer.nextAt) / 60000));
      reserve += Math.max(0, JOB * paths(e.to) - paid) + Math.max(0, paths(e.to) - jobs) * 160 +
        (timer.generation ? 0 : RECOVERY_METADATA) + 128 * attempts;
    }
  }
  if (needsRegister && !state.legacyUnresolved) prerequisites += field('legacyUnresolved', {});
  return { work: reserve, prerequisites };
}

// Check before pruning. Until the entire protected budget (including
// outstanding ACK jobs) fits, a queue pass may only clean up old work.
export function completionUnderfunded(state: BridgeState): boolean {
  const reserve = completionReserve(state, true);
  return reserve > 0 && Buffer.byteLength(compactDocument(state)) + reserve > MAX_STATE_BYTES;
}

// A non-claim read may not spend newly pruned bytes on an offer.
const retainedBytes = new WeakMap<BridgeState, number>();

// Only the full admission budget funds recipient-wide queue maintenance.
// An earlier writer may have issued a claim without that budget. Its exact
// read must be able to spend just the protected presentation allowance.
export function claimRecoveryOnly(state: BridgeState, id: string, now: Millis): boolean {
  const receipt = state.receipts[id];
  // A lapsed lease still fences the original, but reading it is no
  // longer a prerequisite for completion.
  const live = receipt?.state === 'claimed' && (receipt.leaseUntil ?? 0) > now;
  if (!live) retainedBytes.set(state, Buffer.byteLength(compactDocument(state)));
  return bytes(state) + completionReserve(state, !live) > MAX_STATE_BYTES;
}

// Queue maintenance is speculative until the writer accepts its whole
// post-image. If an older row is short of space, retry only the protected
// work under a fresh lock. No network calls, publications or leases may
// escape the first transaction. Never mask a funded writer's invariant error.
export async function queueMaintenance<T>(store: Store, run: (state: BridgeState, protectedOnly: boolean) => T): Promise<T> {
  try { return await store.transaction(state => run(state, false), 'maintenance'); }
  catch (error) {
    if (!(error instanceof BridgeError && error.code === 'bridge_store_capacity_reached')) throw error;
    return store.transaction(state => {
      if (bytes(state) + completionReserve(state) <= MAX_STATE_BYTES) throw error;
      return run(state, true);
    }, 'maintenance');
  }
}

// The pending native allowance already includes each new job, queue
// pointer and direct receipt. Price independent recovery before splitting
// the window. If it cannot fit, use the already-funded rollback batch.
export function nativeDispatchFits(state: BridgeState, ids: ReadonlySet<string>): boolean {
  return ids.size > 0 && bytes(state) + completionReserve(state, false, ids) <= MAX_STATE_BYTES;
}

// A pre-reservation version can have committed a claim with only a few
// hundred bytes left. In that case a duplicate outbox envelope can point to
// its identical, same-ID source in this same atomic document. Expand it
// before every operation, including retention, so deleting a source always
// materializes the still-unconfirmed sender copy. Never fold archive data.
export function expandOutbox(state: BridgeState): void {
  for (const [id, entry] of Object.entries(state.senderOutbox ?? {})) {
    if (!('envelopeRef' in entry)) continue;
    const source = state.messages[id];
    if (entry.envelopeRef !== id || entry.envelope || source?.envelope.id !== id || source.hash !== entry.hash)
      throw new BridgeError('storage_version_mismatch', 503);
    entry.envelope = structuredClone(source.envelope) as typeof entry.envelope;
    Reflect.deleteProperty(entry, 'envelopeRef');
  }
}

function compactDocument(state: BridgeState): string {
  if (!state.senderOutbox) return JSON.stringify(state);
  const senderOutbox = Object.fromEntries(Object.entries(state.senderOutbox ?? {}).map(([id, entry]) => {
    const source = state.messages[id];
    if (source?.envelope.id !== id || source.hash !== entry.hash ||
        JSON.stringify(source.envelope) !== JSON.stringify(entry.envelope)) return [id, entry];
    return [id, { ...entry, envelope: undefined, envelopeRef: id }];
  }));
  return JSON.stringify({ ...state, senderOutbox });
}

// In an underfunded upgrade the original itself is the durable inventory
// until we can afford a second copy of its ID. Never omit an existing hold,
// or an entry whose source is leaving the row. Retention rebuilds this
// derived index before every prune. Its full cost stays in both budgets.
function deferInventory(old: BridgeState, state: BridgeState): BridgeState {
  const entries = Object.entries(state.legacyUnresolved ?? {}).filter(([id, entry]) => {
    const m = state.messages[id];
    return old.legacyUnresolved?.[id] || !m || m.sync || m.syncBatch || state.senderOutbox?.[id] ||
      m.envelope.kind === 'ack' || m.envelope.id !== id || m.envelope.expiresAt !== entry.expiresAt;
  });
  const projection = { ...state };
  if (entries.length || (old.legacyUnresolved && state.legacyUnresolved))
    projection.legacyUnresolved = Object.fromEntries(entries);
  else delete projection.legacyUnresolved;
  // Defer only a second copy. The original proof must predate this
  // transaction and remain recoverable on both builds after retention.
  for (const [id, entry] of Object.entries(state.messageIds ?? {})) {
    const proof = entry.confirmation;
    if (!proof || old.messageIds?.[id]?.confirmation || old.senderOutbox?.[id] || old.legacyUnresolved?.[id]) continue;
    if (proof.batch) {
      const before = priorBatchProof(old, id), after = priorBatchProof(state, id);
      if (!before || !after || before.ackId !== proof.ackId || after.ackId !== proof.ackId ||
          before.sender !== proof.sender || after.sender !== proof.sender ||
          before.at !== proof.at || after.at !== proof.at) continue;
    } else {
      const prior = old.receipts[id], receipt = state.receipts[id], m = state.messages[id];
      const ack = state.messages[proof.ackId]?.envelope;
      if (prior?.state !== 'complete' || prior.ackMessageId !== proof.ackId || !old.messages[proof.ackId] ||
          !m || m.sync || receipt?.state !== 'complete' || receipt.ackMessageId !== proof.ackId ||
          ack?.kind !== 'ack' || ack.id !== proof.ackId || ack.correlationId !== id ||
          ack.from !== m.envelope.to || ack.to !== m.envelope.from || ack.threadId !== m.envelope.threadId) continue;
    }
    if (projection.messageIds === state.messageIds) projection.messageIds = { ...state.messageIds };
    const copy = { ...entry };
    delete copy.confirmation;
    projection.messageIds![id] = copy;
  }
  return projection;
}

function recoveryBudget(state: BridgeState, reserve = completionReserve(state)) {
  const document = compactDocument(state);
  const used = Buffer.byteLength(document);
  const { work, prerequisites } = obligations(state, true);
  const base = used + prerequisites;
  return { document, used, base, claims: work, protectedBytes: base + work, total: used + reserve };
}

export function commitDocument(state: BridgeState, previous: string, mode?: 'maintenance'): string {
  const document = JSON.stringify(state);
  const reserve = completionReserve(state);
  if (Buffer.byteLength(document) + reserve <= MAX_STATE_BYTES) return document;

  // Backpressure before admitting anything new. Never use the emergency
  // representation to extend the admission limit on a healthy writer.
  const old = JSON.parse(previous) as BridgeState;
  const oldReserve = completionReserve(old);
  const folded = Object.values(old.senderOutbox ?? {}).some(entry => 'envelopeRef' in entry);
  const added = (before: object = {}, after: object = {}) =>
    Object.keys(after).some(key => !Object.hasOwn(before, key));
  if ((folded || Buffer.byteLength(previous) + oldReserve > MAX_STATE_BYTES) &&
      !added(old.messagePreparations, state.messagePreparations) &&
      !added(old.subscriptions, state.subscriptions) &&
      !added(old.attachments?.records, state.attachments?.records) &&
      !added(old.collaboration?.tasks, state.collaboration?.tasks) &&
      !Object.keys(state.messages).some(id =>
        !old.messages[id] && !state.messages[id]!.syncBatch && state.messages[id]!.envelope.kind !== 'ack')) {
    // Compare the same representation on both sides of the transaction.
    // No new work may deepen debt. If even the protected obligations are
    // underfunded, defer redundant inventory before spending actual bytes.
    const before = recoveryBudget(old, oldReserve);
    let after = recoveryBudget(state, reserve);
    // Deferring a redundant index must not disguise optional growth either.
    const retained = retainedBytes.get(state);
    const optionalGrowth = retained !== undefined && after.used > retained;
    if (after.protectedBytes > MAX_STATE_BYTES)
      after = recoveryBudget(deferInventory(old, state));
    if (after.used > MAX_STATE_BYTES || after.total > Math.max(MAX_STATE_BYTES, before.total))
      throw new BridgeError('bridge_store_capacity_reached', 503);
    if (after.protectedBytes <= MAX_STATE_BYTES) return after.document;
    // Underfunded legacy claims have no spare physical bytes. Retiring an
    // obsolete carrier can release a large estimate without freeing a single
    // byte. Maintenance may shrink the row or fully fund recovery, but never
    // consume space that a live completion could use. Retry with a read-only
    // view under the next writer lock.
    if (optionalGrowth || (mode === 'maintenance' && after.used > before.used))
      throw new BridgeError('bridge_store_capacity_reached', 503);
    const newLease = Object.entries(state.receipts).some(([id, r]) =>
      r.state === 'claimed' && old.receipts[id]?.claimId !== r.claimId);
    if (!newLease && after.base <= before.base && after.claims <= before.claims) return after.document;
    if (!newLease && after.claims < before.claims && after.protectedBytes < before.protectedBytes &&
        Object.entries(old.receipts).some(([id, r]) => r.state === 'claimed' && state.receipts[id]?.state === 'complete'))
      return after.document;
  }
  throw new BridgeError('bridge_store_capacity_reached', 503);
}
