import { EVENTS_PEER } from './config.ts';
import { BridgeError } from './policy.ts';
import type { BridgeState } from './types.ts';

export const MAX_STATE_BYTES = 4 * 1024 * 1024;
const bytes = (x: unknown) => Buffer.byteLength(JSON.stringify(x));

// Byte budgets for the bounded protocol records, including JSON keys and
// punctuation. Receipts can contain two 160-byte host IDs. An ACK can be
// claimed in turn (a terminal receipt), and each destination gets its own
// job. Job IDs and the signed event data are fixed size. Charge every
// subscription, even inactive ones, so reactivation cannot eat a reservation.
const JOB = 1536;
const RECEIPT = 1024;
const CLAIM = 512;
const ACK = 2048; // envelope, authorization, hash, replay ID and confirmation
// An item can appear in the batch, ACK, batch receipt and carrier receipt.
// Include four disposition copies, the item's receipt and sender confirmation.
const ITEM = 2048;
const BATCH = 3072; // fixed carrier metadata, attached evidence and wake counters
const PRESENT = 256; // per item, presentation, retention and reconciliation

// Recompute under the existing writer lock, including work admitted by older
// versions. No counters to migrate, double-release on retry, or lose on restart.
export function completionReserve(state: BridgeState, claimsOnly = false): number {
  const subscriptions = Math.max(1, Object.keys(state.subscriptions).length);
  const paths = (role: string) => role === EVENTS_PEER ? subscriptions : 1;
  let reserve = 0;
  if (!claimsOnly) for (const job of Object.values(state.jobs)) {
    // Lease and transport result growth spends the same job budget.
    if (job.state === 'pending' || job.state === 'leased') reserve += Math.max(0, JOB - bytes(job));
  }
  for (const [id, m] of Object.entries(state.messages)) {
    const e = m.envelope, r = state.receipts[id];
    if (!e.protocol || r?.state === 'complete' || (claimsOnly && !r)) continue;
    const claim = r?.state === 'claimed' ? 0 : CLAIM;
    if (e.kind === 'ack') {
      reserve += RECEIPT + claim;
      continue;
    }
    // Include the terminal ACK receipt and the ACK's return jobs. Budget
    // a subscription's ID in both the job map and the ACK's jobIds list.
    const completion = RECEIPT + ACK + CLAIM + RECEIPT + (JOB + 160) * paths(e.from);
    if (m.syncBatch) {
      const b = m.syncBatch;
      if (b.ackedAt || b.reclaimedAt) continue;
      // Reading and claiming are separate writes in either order.
      if (b.offeredAt === undefined) reserve += 512 + 128 * b.itemIds.length;
      // A carrier may release a held batch without clearing its original
      // item fences. That does not make the batch claimable a second time.
      const unclaimed = claim && !b.itemIds.some(key => state.messages[key]?.reconciliation);
      reserve += completion + BATCH + (unclaimed ? CLAIM : 0) +
        b.itemIds.length * (ITEM + (unclaimed ? PRESENT : 0));
    } else if (m.sync && m.sync.via !== 'native') {
      // Once cut, the carrier pays for ALL originals. A pending item may
      // need a carrier of its own, including both directions of fan-out.
      if (m.sync.state === 'pending') reserve += completion + BATCH + CLAIM + ITEM + PRESENT +
        5120 + (JOB + 160) * paths(e.to);
    } else {
      reserve += completion + claim + (m.reconciliation ? 0 : 256);
    }
  }
  return reserve;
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

export function commitDocument(state: BridgeState, previous: string): string {
  const document = JSON.stringify(state);
  const reserve = completionReserve(state);
  if (Buffer.byteLength(document) + reserve <= MAX_STATE_BYTES) return document;

  // Backpressure before admitting anything new. Never use the emergency
  // representation to extend the admission limit on a healthy writer.
  const old = JSON.parse(previous) as BridgeState;
  const prior = Buffer.byteLength(previous) + completionReserve(old);
  const folded = Object.values(old.senderOutbox ?? {}).some(entry => 'envelopeRef' in entry);
  if ((folded || prior > MAX_STATE_BYTES) && !Object.keys(state.messages).some(id =>
      !old.messages[id] && !state.messages[id]!.syncBatch && state.messages[id]!.envelope.kind !== 'ack')) {
    const compact = compactDocument(state);
    const used = Buffer.byteLength(compact);
    // Debt can only decrease. An old backlog drains in place, and a new
    // lease must leave space to finish every currently outstanding lease.
    const claiming = Object.entries(state.receipts).some(([id, r]) =>
      r.state === 'claimed' && r.claimId !== old.receipts[id]?.claimId);
    if (used <= MAX_STATE_BYTES && used + reserve <= Math.max(MAX_STATE_BYTES, prior) &&
        (!claiming || used + completionReserve(state, true) <= MAX_STATE_BYTES)) return compact;
  }
  throw new BridgeError('bridge_store_capacity_reached', 503);
}
