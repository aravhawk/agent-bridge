// Operator library only. No environment, database connection or runtime registration.
import { createHash } from 'node:crypto';
import { expandOutbox } from '../src/completion-capacity.ts';
import type { BridgeState, Store, Task } from '../src/types.ts';

export interface Mapping { oldOwner: string; newOwner: string }
interface Marker {
  revision: number;
  action: 'transfer' | 'rollback';
  before: string;
  after: string;
}
const hash = (s: string) => createHash('sha256').update(s).digest('hex');
const key = (s: unknown) => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
function check(state: BridgeState) {
  if (state?.version !== 1 || [state.messages, state.jobs, state.receipts, state.subscriptions]
    .some(v => !v || typeof v !== 'object' || Array.isArray(v)) ||
    (state.collaboration && state.collaboration.version !== 1)) throw new Error('invalid_snapshot');
}
function marker(state: BridgeState) {
  const m = state.identityMigration as Marker | undefined;
  if (m !== undefined && (!m || !Number.isSafeInteger(m.revision) || m.revision < 1 ||
      !['transfer', 'rollback'].includes(m.action) || !key(m.before) || !key(m.after))) throw new Error('invalid_marker');
  return m;
}
// Compare logical documents across JSONB key ordering and outbox compaction.
export function fingerprint(snapshot: BridgeState) {
  check(snapshot);
  const state = structuredClone(snapshot);
  expandOutbox(state);
  return hash(JSON.stringify(state, (_, v) => v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v));
}
function content(state: BridgeState) {
  const { identityMigration, ...rest } = state;
  return fingerprint(rest);
}
function eligible(t: Task, mapping: Mapping) {
  return t.ownerKey === mapping.oldOwner && !t.lease && ['queued','blocked','reconciliation_required'].includes(t.phase);
}
export function inventory(state: BridgeState, mapping: Mapping) {
  check(state);
  const { oldOwner, newOwner } = mapping;
  if (!key(oldOwner) || !key(newOwner) || oldOwner === newOwner) throw new Error('invalid_mapping');
  const c = state.collaboration;
  const tasks = Object.values(c?.tasks ?? {}).map(t => ({
    id: t.id, revision: t.revision, epoch: t.epoch, phase: t.phase, owner: t.ownerKey,
    proposedOwner: eligible(t, mapping) ? newOwner : t.ownerKey,
    commands: Object.values(t.commands).map(h => ({ through: h.through,
      recent: h.recent.map(r => ({ id: r.id, sequence: r.sequence, hash: r.hash })) })),
  }));
  const pending = (table: Record<string, { hash: string }> | undefined) =>
    Object.entries(table ?? {}).map(([id, e]) => ({ id, hash: e.hash }));
  return {
    revision: marker(state)?.revision ?? 0, checkpoint: fingerprint(state), mapping: { oldOwner, newOwner }, tasks,
    noticeLinks: Object.entries(c?.noticeLinks ?? {}).map(([messageId, link]) => ({
      messageId, taskId: link.taskId, owner: link.ownerKey,
    })),
    retired: Object.entries(c?.retiredTasks ?? {}).map(([id, t]) => ({ id, revision: t.revision, epoch: t.epoch })),
    messages: Object.entries(state.messages).map(([id, m]) => ({ id, hash: m.hash, kind: m.envelope.kind,
      correlationId: m.envelope.correlationId, expiresAt: m.authorization.expiresAt,
      reconciliation: m.reconciliation, sync: m.sync?.state, batchId: m.sync?.batchId, items: m.syncBatch?.itemIds })),
    retained: Object.entries(state.messageIds ?? {}).map(([id, e]) => ({ id, hash: e.hash, ack: e.confirmation?.ackId })),
    preparations: pending(state.messagePreparations),
    receipts: Object.entries(state.receipts).map(([id, r]) => ({ id, state: r.state, leaseUntil: r.leaseUntil,
      completedAt: r.completedAt, ack: r.ackMessageId, batchAck: r.batchAckMessageId, viaBatch: r.viaBatch,
      viaMessage: r.viaMessage, batchAcks: r.syncBatchAcks?.map(a => [a.batchMessageId, a.ackMessageId]) })),
    deliveries: Object.values(state.jobs).map(j => ({ id: j.id, messageId: j.messageId, state: j.state,
      attempts: j.attempts, acceptedAt: j.acceptedAt, firstStatus: j.firstTransportOutcome?.status })),
    attachments: Object.values(state.attachments?.records ?? {}).map(a => ({ id: a.id, owner: a.owner,
      policyId: a.policyId, pathHash: hash(a.key), expiresAt: a.expiresAt, state: a.state })),
    subscriptions: Object.values(state.subscriptions).map(s => ({ id: s.id, owner: s.owner, active: s.active,
      status: s.status, expiresAt: s.expiresAt })),
    revocations: Object.entries(state.resourceDenials ?? {}).map(([owner, d]) => ({ owner, deniedAt: d.deniedAt })),
    unresolved: { outbox: pending(state.senderOutbox), archive: pending(state.senderArchive),
      legacy: Object.entries(state.legacyUnresolved ?? {}).map(([id, e]) => ({ id, state: e.recoveryState })),
      reconciliation: Object.keys(state.messages).filter(id => state.messages[id]!.reconciliation),
      claims: Object.keys(state.receipts).filter(id => state.receipts[id]!.state === 'claimed') },
  };
}

// A reviewed digest must come from a separate read-back of the retained checkpoint.
// The store's exclusive transaction spans verification, transfer and marker commit.
export interface Checkpoint { snapshot: BridgeState; digest: string }
function verify({ snapshot, digest }: Checkpoint) {
  const copy = structuredClone(snapshot);
  if (fingerprint(copy) !== digest) throw new Error('unverified_snapshot');
  expandOutbox(copy);
  return copy;
}
export async function transfer(store: Store, checkpoint: Checkpoint, mapping: Mapping) {
  const snapshot = verify(checkpoint);
  const plan = inventory(snapshot, mapping);
  const ids = new Set(plan.tasks.filter(t => t.owner !== t.proposedOwner).map(t => t.id));
  if (!ids.size) throw new Error('no_eligible_tasks');
  return store.transaction(state => {
    if (fingerprint(state) !== plan.checkpoint) throw new Error('stale_checkpoint');
    const c = state.collaboration!;
    for (const id of ids) c.tasks[id]!.ownerKey = plan.mapping.newOwner;
    for (const link of Object.values(c.noticeLinks ?? {})) {
      if (!ids.has(link.taskId)) continue;
      if (link.ownerKey !== plan.mapping.oldOwner) throw new Error('notice_owner_mismatch');
      link.ownerKey = plan.mapping.newOwner;
    }
    const next: Marker = { revision: plan.revision + 1, action: 'transfer', before: plan.checkpoint, after: content(state) };
    state.identityMigration = next;
    return next;
  });
}
export async function rollback(store: Store, checkpoint: Checkpoint) {
  const snapshot = verify(checkpoint), digest = fingerprint(snapshot);
  return store.transaction(state => {
    const m = marker(state);
    if (m?.action !== 'transfer' || m.before !== digest || m.after !== content(state) ||
        m.revision !== (marker(snapshot)?.revision ?? 0) + 1) throw new Error('rollback_conflict');
    // Transfer only touches collaboration. Never replace a live document.
    state.collaboration = snapshot.collaboration!;
    const next: Marker = { revision: m.revision + 1, action: 'rollback', before: m.after, after: content(state) };
    state.identityMigration = next;
    return next;
  });
}
