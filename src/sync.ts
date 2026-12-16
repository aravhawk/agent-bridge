import { nativeDispatchFits } from './completion-capacity.ts';
import { held, holdClaim } from './reconciliation.ts';
import { retryUrgent, urgentAllowed } from './outbox.ts';
import { createHash, randomUUID } from 'node:crypto';
import { MESSAGE_PROTOCOL, IDEMPOTENCY_RETENTION_MS, CONTENT_RETENTION_MS, DIGEST_MESSAGE_TTL_MS, SYNC_HOLD_MS, dailyMessage, messageScope, retainAtLeast } from './messages.ts';
import { messageAccessAllowed, resourceDenied } from './access.ts';
import { resourceFor } from './resource.ts';
import { appendDeliveryJobs } from './events.ts';
import { PEER_IDS, counterpart } from './config.ts';
import { BridgeError } from './policy.ts';
import type { BridgeState, DailyEnvelope, Envelope, MessageAuthorization, Millis, PolicyIds, Principal, Role, StoredMessage,
  SyncBatch, SyncBatchOutcome, SyncInfo, SyncQueue } from './types.ts';

/** A stored SYNC batch message (its syncBatch record is present). */
export type BatchMessage = StoredMessage & { syncBatch: SyncBatch };
export interface WakeSyncSetting { configured: boolean; valid: boolean; recipients: string[] }
export interface ChicagoWall { date: string; hour: number; minute: number; key: number }
export interface SyncClassification { class: 'wake' | 'sync' | 'digest'; promoted?: string }
export interface SyncRedirect { code: string; details?: { batchMessageId?: string | undefined; supersededBy?: string | undefined } }
/** Completion evidence for ackBatch (the caller's validated claim and reported host IDs). */
export interface SyncItemDisposition {
  batchMessageId: string; messageId: string; disposition: 'handled' | 'skipped_expired'; handledAt?: string;
}
export interface BatchAckEvidence { claimId: string; hostedEventId: unknown; hostedTurnId: unknown; via?: string | undefined;
  itemDispositions?: SyncItemDisposition[] }
export interface FlushOutcome { recipient: Role; outcome: string; reason?: string; items?: number; rehomedBatches?: number }
export interface FlushResult { deferredForCapacity?: boolean; boundary: Millis; results: FlushOutcome[]; dispatch: string[] }

// WAKE/SYNC delivery classes, default off. Only recipients named in
// BRIDGE_WAKE_SYNC_RECIPIENTS queue SYNC data. ACKs are unchanged: every
// handled direct message gets its ACK at completion, and every handled
// non-empty batch gets one ACK covering all its items.
// Everything else (and every unclassified message) keeps the v1 WAKE path.
export const WAKE_SYNC_FLAG = 'BRIDGE_WAKE_SYNC_RECIPIENTS';
// Maximum elapsed wait for queued SYNC data, measured from when the oldest
// pending item was queued (not in wall-clock hours, which DST stretches).
export const WAKE_WINDOW_MS = 2 * 3600000;
// Scheduled runs (QStash or another scheduler) can start late. Anything effective,
// due or expiring within the 2h wait plus this slack is WAKE, not SYNC.
export const SCHEDULER_SLACK_MS = 30 * 60000;
export const SYNC_DEADLINE_MS = WAKE_WINDOW_MS + SCHEDULER_SLACK_MS;
// An unacknowledged batch is replayed for this long, then its unacknowledged
// items are queued again (flagged late) rather than abandoned.
export const SYNC_BATCH_TTL_MS = 12 * 3600000;
// Normal-day cap; see dailyFlushCap for the 25-hour fall-back day.
export const SYNC_DAILY_FLUSH_CAP = 12;
export const SYNC_TIME_ZONE = 'America/Chicago';
// bridge_receipt_complete accepts at most this many syncBatchIds. Every way a
// batch is attached to, or held by, one message stays within it, so the
// documented read -> claim -> complete flow always fits one completion.
export const MAX_SYNC_BATCH_IDS = 32;
export const MAX_SYNC_ITEMS = 100;
// One original notification generation plus at most four receipt-recovery
// generations. Recovery jobs have ONE transport attempt each (original jobs
// keep their existing five-attempt limit), so this is not a physical exactly-
// five-send claim. Every recovery reservation also spends an existing day slot.
export const SYNC_RECEIPT_RECOVERY_MS = 5 * 60000;
export const MAX_SYNC_RECEIPT_RECOVERIES = 4;
const HOUR = 3600000;

// Unset or empty: off. Any unknown peer ID closes the whole flag (v1 behavior)
// rather than guessing which part of a malformed rollout was intended.
export function wakeSyncRecipients(value: unknown): WakeSyncSetting {
  if (typeof value !== 'string' || !value.trim()) return { configured: typeof value === 'string', valid: true, recipients: [] };
  const ids = value.split(',').map(id => id.trim()).filter(Boolean);
  const valid = ids.every(id => PEER_IDS.includes(id));
  return { configured: true, valid, recipients: valid ? [...new Set(ids)] : [] };
}
export const subjectKey = (subject: unknown): string | undefined => typeof subject === 'string'
  ? 's:' + subject.normalize('NFC').trim().replace(/\s+/g, ' ').toLowerCase() : undefined;
// Dedupe key for a subjectless queued item: a hash of its admitting owner,
// thread, kind, normalized text and ordered attachment IDs, so only an exact
// repeat from the same principal in the same thread collapses (text is
// compared, never interpreted).
// Items with an effective or due time, and handoff requests, are never
// collapsed: each keeps its own 'id:' slot. Collapse happens only at
// admission; a re-queued item keeps its own slot (see requeue).
export function textKey(e: Envelope, owner: string): string | undefined {
  if (e.subject !== undefined || e.effectiveAt !== undefined || e.dueAt !== undefined || e.kind === 'handoff_request' ||
      typeof e.text !== 'string') return undefined;
  return 't:' + createHash('sha256').update(JSON.stringify([owner, e.threadId, e.kind, e.text.normalize('NFC').trim().replace(/\s+/g, ' '),
    e.attachmentIds || []])).digest('hex');
}

// --- America/Chicago even-hour flush boundaries ------------------------------
// Chicago offsets are whole hours, so every UTC top-of-hour is a local
// top-of-hour. A UTC hour u is a boundary when the local wall clock crosses an
// even hour E:00 in (wall(u - 1h), wall(u)]. That maps the nonexistent 02:00 on
// the spring-forward day to 03:00 CDT and never fires twice in the repeated
// 01:00 hour on the fall-back day, so a day has at most twelve boundaries.
// Boundaries can be three real hours apart (fall-back day), so the scheduled
// flush alone cannot bound the wait; flushDue also enforces WAKE_WINDOW_MS.
const wallFormat = new Intl.DateTimeFormat('en-US', { timeZone: SYNC_TIME_ZONE, hourCycle: 'h23',
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
export function chicagoWall(ms: number): ChicagoWall {
  const p = Object.fromEntries(wallFormat.formatToParts(new Date(ms)).map(part => [part.type, part.value]));
  return { date: `${p.year}-${p.month}-${p.day}`, hour: Number(p.hour), minute: Number(p.minute),
    key: Date.UTC(Number(p.year), Number(p.month) - 1, Number(p.day), Number(p.hour), Number(p.minute)) };
}
export function isFlushBoundary(ms: number): boolean {
  if (!Number.isSafeInteger(ms) || ms % HOUR !== 0) return false;
  const before = chicagoWall(ms - HOUR).key, at = chicagoWall(ms).key;
  for (let k = before - (before % HOUR) + HOUR; k <= at; k += HOUR) if (new Date(k).getUTCHours() % 2 === 0) return true;
  return false;
}
// Consecutive boundaries are at most three real hours apart (fall-back day).
export function latestFlushBoundary(now: Millis): Millis {
  for (let u = Math.floor(now / HOUR) * HOUR, n = 0; n < 5; n++, u -= HOUR) if (isFlushBoundary(u)) return u;
  throw new Error('no_flush_boundary');
}
export function nextFlushBoundary(now: Millis): Millis {
  for (let u = Math.floor(now / HOUR) * HOUR + HOUR, n = 0; n < 5; n++, u += HOUR) if (isFlushBoundary(u)) return u;
  throw new Error('no_flush_boundary');
}
export const chicagoDate = (ms: number): string => chicagoWall(ms).date;

// Legacy digest schedule helpers remain for configuration diagnostics and
// rollback fixtures. They do not govern admission or dispatch.
export const DIGEST_FLUSH_FLAG = 'BRIDGE_DIGEST_FLUSH_TIMES';
export const DEFAULT_DIGEST_FLUSH_TIMES = Object.freeze([7 * 60 + 30, 19 * 60 + 30]);
export { DIGEST_MESSAGE_TTL_MS };
// Historical pressure threshold used by compatibility tests.
export const SYNC_PRESSURE_MESSAGES = 80;
/** 'HH:MM' list (minutes after local midnight). Unset or empty: the defaults; malformed: invalid (defaults apply). */
export function digestFlushTimes(value: unknown): { configured: boolean; valid: boolean; minutes: readonly number[] } {
  if (typeof value !== 'string' || !value.trim()) return { configured: typeof value === 'string', valid: true, minutes: DEFAULT_DIGEST_FLUSH_TIMES };
  const parts = value.split(',').map(t => /^\s*([01]\d|2[0-3]):([0-5]\d)\s*$/.exec(t));
  if (parts.some(m => !m)) return { configured: true, valid: false, minutes: DEFAULT_DIGEST_FLUSH_TIMES };
  return { configured: true, valid: true, minutes: [...new Set(parts.map(m => Number(m![1]) * 60 + Number(m![2])))].sort((a, b) => a - b) };
}
function digestInstant(date: string, minutes: number): Millis {
  const [y, m, d] = date.split('-').map(Number) as [number, number, number], local = Date.UTC(y, m - 1, d, 0, minutes);
  const exact = [5, 6].map(h => local + h * HOUR).filter(u => chicagoWall(u).key === local);
  return exact.length ? Math.min(...exact) : local + 6 * HOUR; // Gap: the standard-time reading, one hour later.
}
function digestInstants(times: readonly number[], now: Millis): Millis[] {
  // Calendar arithmetic: stepping by 24 elapsed hours could jump a 23-hour day.
  const [y, m, d] = chicagoDate(now).split('-').map(Number) as [number, number, number];
  const dates = [-2, -1, 0, 1, 2].map(k => new Date(Date.UTC(y, m - 1, d + k)).toISOString().slice(0, 10));
  return dates.flatMap(date => times.map(t => digestInstant(date, t))).sort((a, b) => a - b);
}
export const latestDigestFlush = (times: readonly number[], now: Millis): Millis => digestInstants(times, now).filter(u => u <= now).at(-1)!;
export const nextDigestFlush = (times: readonly number[], now: Millis): Millis => digestInstants(times, now).find(u => u > now)!;
// Real hours in a Chicago calendar day: 23 (spring forward), 24 or 25 (fall back).
const dayHours = new Map<string, number>();
export function chicagoDayHours(date: string): number {
  if (!dayHours.has(date)) {
    const [y, m, d] = date.split('-').map(Number) as [number, number, number]; // A Chicago 'YYYY-MM-DD' date.
    let hours = 0;
    for (let u = Date.UTC(y, m - 1, d) - 12 * HOUR; u < Date.UTC(y, m - 1, d) + 36 * HOUR; u += HOUR) if (chicagoDate(u) === date) hours++;
    dayHours.set(date, hours);
  }
  return dayHours.get(date) as number; // Set above.
}
// With at most WAKE_WINDOW_MS between flushes under continuous traffic, a day
// needs ceil(hours / 2) batch wakes: 12 normally and on the spring-forward
// day, 13 on the fall-back day (e.g. 2026-11-01).
export const dailyFlushCap = (date: string): number => Math.max(SYNC_DAILY_FLUSH_CAP, Math.ceil(chicagoDayHours(date) / 2));

// --- Classification ----------------------------------------------------------
// The sender chooses the class; an absent class is WAKE (v1 compatibility).
// A handoff request is a workflow transition and is always WAKE even if a
// sender labels it SYNC. Text is never guessed: every other uncertainty stays
// the sender's responsibility and should be classified WAKE.
// SYNC is promoted to WAKE when its effectiveAt, dueAt or expiresAt falls at or
// before now + SYNC_DEADLINE_MS (the 2h maximum wait plus scheduler slack), so
// queued data is always delivered before it takes effect, is due or expires.
/** The envelope fields classification reads (any envelope, or a partial one). */
export type ClassifiedFields = Readonly<{ class?: string | undefined; kind?: string | undefined; effectiveAt?: string | undefined;
  attachmentIds?: readonly string[] | undefined;
  dueAt?: string | undefined; expiresAt?: string | undefined }>;
// Both non-urgent classes share the same fixed two-hour window.
export function classify(envelope: ClassifiedFields, now: Millis): SyncClassification {
  if (envelope.class !== 'sync' && envelope.class !== 'digest') return { class: 'wake' };
  if (envelope.kind === 'handoff_request') return { class: 'wake', promoted: 'handoff_requires_wake' };
  // Attachment downloads need the source's own authorization, which may end before the digest.
  if (envelope.class === 'digest' && envelope.attachmentIds?.length) return { class: 'wake', promoted: 'attachments_require_wake' };
  const deadline = now + SYNC_DEADLINE_MS;
  for (const [field, reason] of [['effectiveAt', 'effective_before_sync_deadline'], ['dueAt', 'due_before_sync_deadline'],
    ['expiresAt', 'expires_before_sync_deadline']] as ['effectiveAt' | 'dueAt' | 'expiresAt', string][]) {
    if (envelope[field] !== undefined && Date.parse(envelope[field] as string) <= deadline) return { class: 'wake', promoted: reason };
  }
  return { class: envelope.class };
}

// --- Pending SYNC queue ------------------------------------------------------
// state.syncQueues[recipient] = { pending: { subjectKey|id: messageId },
//   lastFlushBoundary, flushDay, flushCount, undispatched: [messageId] }.
// Created only once a SYNC item is queued, so flag-off state is unchanged.
// Item lifecycle (message.sync.state): pending -> delivered (in a batch, until
// that batch is acknowledged; or natively after a rollback, until completed) |
// superseded (newer same-subject update) | withdrawn (policy change or durable
// denial) | expired (its own expiry passed while in a batch that was never
// acknowledged: terminal, no ACK or receipt, livePresentedAt kept). An item that
// expires while still queued is delivered once, flagged late; it is not
// redelivered after that batch lapses. A queued or batch-carried item is handled only through its
// batch: its own claim is refused with a redirect (see syncItemClaimRedirect).
const queueOf = (state: BridgeState, recipient: Role): SyncQueue | undefined => state.syncQueues?.[recipient];
const queueFor = (state: BridgeState, recipient: Role): SyncQueue => (state.syncQueues ||= {})[recipient] ||= { pending: {} };
// queue.pending is keyed by slot: normally the subject key; an item whose
// order against a queued same-subject item is unknown keeps its own 'id:' slot.
// Queued and delivered items always carry a key.
const slotOf = (sync: SyncInfo): string => (sync.slot ?? sync.key) as string;
export function enqueueSync(state: BridgeState, message: StoredMessage, now: Millis): void {
  const { envelope } = message, queue = queueFor(state, envelope.to);
  let key = subjectKey(envelope.subject) ?? textKey(envelope, message.authorization.owner) ?? 'id:' + envelope.id;
  const repeats = Object.values(queue.pending).map(id => state.messages[id]).filter(m => m?.sync?.state === 'pending' && m.sync.key === key);
  // A repeat never shortens a queued copy's lifetime: it is then kept apart.
  if (key.startsWith('t:') && repeats.some(m => Date.parse(m!.envelope.expiresAt as string) > Date.parse(envelope.expiresAt as string))) {
    key = 'id:' + envelope.id;
  }
  const collapsed = supersedePending(state, queue, key, envelope.id, now);
  queue.pending[key] = envelope.id;
  const absorbed = key.startsWith('id:') ? [] : repeats;
  // DIGEST never delays the routine SYNC data it replaces: the newer copy then
  // stays routine. A collapsed repeat, or a digest replacing routine data, keeps
  // the earliest queue time, so it never postpones a flush.
  const digest = envelope.class === 'digest' && absorbed.every(m => m!.sync!.lane === 'digest');
  const queuedAt = key.startsWith('t:') || (envelope.class === 'digest' && !digest)
    // A routine result counts only routine copies' time, never time spent waiting in the digest lane.
    ? Math.min(now, ...absorbed.filter(m => digest || m!.sync!.lane !== 'digest').map(m => m!.sync!.queuedAt ?? now)) : now;
  message.sync = { state: 'pending', key, queuedAt, ...(collapsed > 1 ? { repeatCount: collapsed } : {}),
    ...(digest ? { lane: 'digest' as const } : {}) };
}
// A new admission is the newest update for its subject: every queued item
// with that subject (in any slot) is superseded. An exact text repeat ('t:'
// key) is also marked collapsedInto. Returns how many items byId now
// represents (itself plus the repeat counts it absorbed).
function supersedePending(state: BridgeState, queue: SyncQueue, key: string, byId: string, now: Millis,
  olderThan: StoredMessage | null = null): number {
  let represented = 1;
  for (const [slot, id] of Object.entries(queue.pending)) {
    const prior = state.messages[id];
    if (prior?.sync?.state !== 'pending' || prior.sync.key !== key || (olderThan && admittedAfter(prior, olderThan) !== false)) continue;
    Object.assign(prior.sync, { state: 'superseded', supersededBy: byId, supersededAt: now, ...(key.startsWith('t:') ? { collapsedInto: byId } : {}) });
    if (key.startsWith('t:')) represented += prior.sync.repeatCount ?? 1;
    delete queue.pending[slot];
  }
  return represented;
}
// A WAKE with a subject is the newest update for that subject.
export function supersedeBySubject(state: BridgeState, envelope: Envelope, now: Millis): void {
  const queue = queueOf(state, envelope.to), key = subjectKey(envelope.subject);
  if (queue && key) supersedePending(state, queue, key, envelope.id, now);
}
// Data admitted by a verified sender under the current policy and not
// withdrawn by durable denial. Unlike messageAccessAllowed this does not end at
// the sender's access-token or the item's own expiry: queued data must still
// reach the recipient (flagged late). Policy change or denial still closes it.
function itemAllowed(state: BridgeState, message: StoredMessage | undefined, policyIds: PolicyIds | null | undefined): boolean {
  const a = message?.authorization, e = message?.envelope;
  return dailyMessage(e) && !!a && a.role === e.from && /^[a-f0-9]{64}$/.test(a.owner || '') &&
    /^[a-f0-9]{64}$/.test(policyIds?.[e.from] || '') && a.policyId === policyIds![e.from] &&
    a.resource === resourceFor(e.from) && a.scope === messageScope(e.from, e.kind) && !resourceDenied(state, a.owner);
}
// Display/processing order only. Object key order is not durable (Postgres
// JSONB reorders keys), so ties are broken by ID here, and no supersede
// decision depends on this order.
const byId = (a: StoredMessage, b: StoredMessage): number => (a.envelope.id < b.envelope.id ? -1 : a.envelope.id > b.envelope.id ? 1 : 0);
const batches = (state: BridgeState, recipient: Role): BatchMessage[] => Object.values(state.messages)
  .filter((m): m is BatchMessage => m.syncBatch?.recipient === recipient)
  .sort((a, b) => a.syncBatch.createdAt - b.syncBatch.createdAt || byId(a, b));
// Whether a stored batch still has every item (see reclaimExpired).
export const batchIntact = (state: BridgeState, id: string): boolean => !!state.messages[id]?.syncBatch?.itemIds.every(i => state.messages[i]);
// A claim that holds a batch marks it shown, if a read offered it first.
export function markShown(batch: StoredMessage | undefined, now: Millis, state?: BridgeState): void {
  const b = batch?.syncBatch;
  if (!batch || !b || !batchOffered(b)) return;
  b.presentedAt ??= now;
  if (state) protectBatch(state, batch);
}
function protectBatch(state: BridgeState, batch: StoredMessage): void {
  const b = batch.syncBatch!;
  // Protect against the older Worker's cleanup. It copies the batch
  // deadline to the ACK but cannot settle a new sender outbox. All versions
  // honor retainUntil. Bound the window by the earliest existing SYNC hold.
  if (b.rollbackRetention || !batchIntact(state, batch.envelope.id) || !b.itemIds.some(id => state.senderOutbox?.[id])) return;
  const group = [batch, ...b.itemIds.map(id => state.messages[id]!)];
  const until = Math.min(...group.map(m => m.storedAt + SYNC_HOLD_MS));
  b.rollbackRetention = Object.fromEntries(group.map(m => [m.envelope.id, m.retainUntil!]));
  for (const m of group) retainAtLeast(m, until);
}
export const batchOffered = (b: SyncBatch | undefined): boolean => b?.offeredAt !== undefined || b?.presentedAt !== undefined;
// Durable admission order. Every SYNC item and every subjected WAKE admitted
// for an enabled recipient gets the next value of one stored counter, in the
// same transaction that stores it, so two admissions in the same millisecond
// still have a strict order. (Unsubjected WAKEs never compete for a subject
// and keep the exact v1 record.)
export function stampAdmission(state: BridgeState, message: StoredMessage): void {
  message.syncSeq = state.syncAdmissionSeq = (Number.isSafeInteger(state.syncAdmissionSeq) ? state.syncAdmissionSeq! : 0) + 1;
}
const stamped = (m: StoredMessage): boolean => Number.isSafeInteger(m.syncSeq);
// true: m was admitted after item; false: before; null: unknown. Only stored
// numbers are compared (acceptance time, then the admission sequence), never
// object key order. Unknown means the same millisecond with neither stamped:
// data admitted before the sequence existed, whose true order is not recorded
// anywhere and cannot be reconstructed.
function admittedAfter(m: StoredMessage, item: StoredMessage): boolean | null {
  if (m.storedAt !== item.storedAt) return m.storedAt > item.storedAt;
  if (stamped(m) && stamped(item)) return m.syncSeq! > item.syncSeq!;
  return stamped(m) !== stamped(item) ? stamped(m) : null;
}
// Same-subject updates addressed to this recipient, other than item, that are
// not superseded or withdrawn: the newest one admitted after item, and whether
// any has an unknown order relative to it.
function orderAmong(state: BridgeState, item: StoredMessage): { newer: StoredMessage | null; ambiguous: boolean } {
  const { key } = item.sync!; // Only queued/delivered SYNC items are ordered.
  let newer: StoredMessage | null = null, ambiguous = false;
  if (!key?.startsWith('s:')) return { newer, ambiguous };
  for (const m of Object.values(state.messages)) {
    if (m === item || m.syncBatch || m.envelope.to !== item.envelope.to || m.envelope.kind === 'ack' ||
        ['superseded', 'withdrawn'].includes(m.sync?.state as string) || (m.sync?.key ?? subjectKey(m.envelope.subject)) !== key) continue;
    const after = admittedAfter(m, item);
    if (after === null) ambiguous = true;
    else if (after && (!newer || admittedAfter(m, newer) === true)) newer = m;
  }
  return { newer, ambiguous };
}
// Put an undelivered or unhandled item back in the queue, unless a newer
// same-subject update exists (then it is superseded). Queued items it is newer
// than are superseded. Ordering is by admission, never by recovery or key
// order. When the order against another update is unknown (legacy tie), both
// are kept and flagged orderUnknown rather than guessing and discarding one.
function requeue(state: BridgeState, recipient: Role, item: StoredMessage, now: Millis, extra: Partial<SyncInfo> = {}): void {
  // A requeued item was queued before, so it has SYNC metadata with a key.
  // A text-keyed item gets its own slot: its earlier presentation and repeat
  // count stay with it instead of folding into a newer copy.
  const queue = queueFor(state, recipient), { newer, ambiguous } = orderAmong(state, item);
  const key = item.sync!.key!.startsWith('t:') ? 'id:' + item.envelope.id : item.sync!.key!;
  if (newer) { item.sync = { ...item.sync, state: 'superseded', supersededBy: newer.envelope.id, supersededAt: now }; return; }
  const represented = supersedePending(state, queue, key, item.envelope.id, now, item) - 1 + (item.sync!.repeatCount ?? 1);
  if (ambiguous) {
    for (const id of Object.values(queue.pending)) {
      const peer = state.messages[id];
      if (peer?.sync?.state === 'pending' && peer.sync.key === key && admittedAfter(peer, item) === null) peer.sync.orderUnknown = true;
    }
  }
  const slot = queue.pending[key] ? 'id:' + item.envelope.id : key;
  queue.pending[slot] = item.envelope.id;
  const presented = livePresentation(state, item.envelope.id, Date.parse(item.envelope.expiresAt as string));
  // Preserve the original queue time through regrouping.
  item.sync = { state: 'pending', key, ...(slot !== key ? { slot } : {}), queuedAt: item.sync!.queuedAt ?? item.storedAt,
    ...(presented !== undefined ? { livePresentedAt: presented } : {}),
    redeliveries: (item.sync!.redeliveries || 0) + 1, ...(item.sync!.nativeFailed ? { nativeFailed: true } : {}),
    ...(ambiguous || item.sync!.orderUnknown ? { orderUnknown: true } : {}), ...(represented > 1 ? { repeatCount: represented } : {}),
    ...(item.sync!.lane ? { lane: item.sync!.lane } : {}), ...extra };
}
// Unacknowledged batches whose replay lifetime is over: their still-live
// unhandled items go back to the queue (a newer same-subject update supersedes
// them). Expired ones end as 'expired': their text is withheld anyway, so a
// redelivery would wake the recipient with nothing it may act on.
// A batch missing an item (an earlier version pruned it at its SYNC hold) can
// never be presented or acknowledged, so it is retired at once: taken off every
// carrier and claim, so no read of either version fails on it, and its other
// live items are requeued for a fresh batch and wake instead of expiring in it.
function reclaimExpired(state: BridgeState, recipient: Role, now: Millis): void {
  for (const batch of batches(state, recipient)) {
    const b = batch.syncBatch, damaged = !batchIntact(state, batch.envelope.id);
    if (b.ackedAt || (!damaged && (b.reclaimedAt || Date.parse(batch.envelope.expiresAt as string) > now))) continue;
    if (state.receipts[batch.envelope.id]?.state === 'claimed') holdClaim(state, batch);
    if (damaged) {
      for (const carrier of Object.values(state.messages)) {
        if (!carrier.syncBatchIds?.includes(batch.envelope.id)) continue;
        carrier.syncBatchIds = carrier.syncBatchIds.filter(id => id !== batch.envelope.id);
        if (!carrier.syncBatchIds.length) delete carrier.syncBatchIds;
      }
      if (state.receipts[batch.envelope.id]?.state === 'claimed') delete state.receipts[batch.envelope.id];
    }
    if (b.reclaimedAt) continue;
    b.reclaimedAt = now;
    // A claim can present every item at the same instant. Retiring that
    // carrier need not cost space for a third copy of the same evidence.
    if (b.livePresentedAt && Object.entries(b.livePresentedAt).every(([id, at]) =>
      at === b.presentedAt && at === state.messages[id]?.sync?.livePresentedAt)) delete b.livePresentedAt;
    for (const id of b.itemIds) {
      const item = state.messages[id];
      if (item?.sync?.state !== 'delivered' || item.sync.batchId !== batch.envelope.id || state.receipts[id]?.state === 'complete') continue;
      const expires = Date.parse(item.envelope.expiresAt as string);
      if (item.reconciliation || state.receipts[id]?.state === 'claimed') {
        item.reconciliation = 'batch';
        continue;
      }
      if (expires > now) {
        // A repair must preserve the original wait. Resetting it here can
        // strand a survivor past its deadline if we roll back immediately.
        requeue(state, recipient, item, now, damaged ? { queuedAt: item.sync.queuedAt ?? item.storedAt } : {});
        continue;
      }
      const { newer } = orderAmong(state, item), presented = livePresentation(state, id, expires);
      item.sync = newer ? { ...item.sync, state: 'superseded', supersededBy: newer.envelope.id, supersededAt: now }
        : { ...item.sync, state: 'expired', expiredAt: now, ...(presented !== undefined ? { livePresentedAt: presented } : {}) };
      if (!newer) queueFor(state, recipient).endedAt = now; // See flushDue.
    }
  }
}
// Rollback re-sends items natively under their own IDs. If such an item is not
// completed and can no longer be delivered or claimed that way (its v1
// authority lapsed, or every native job is dead), it goes back to the queue for
// a derived batch instead of being stranded; it is never sent natively again.
function recoverNative(state: BridgeState, recipient: Role, policyIds: PolicyIds | null | undefined, now: Millis): void {
  for (const item of Object.values(state.messages)) {
    if (item.envelope.to !== recipient || item.sync?.state !== 'delivered' || item.sync.via !== 'native') continue;
    const receipt = state.receipts[item.envelope.id];
    if (receipt?.state === 'complete' || ((receipt?.leaseUntil as Millis) > now && messageAccessAllowed(state, item, policyIds, now))) continue;
    const dead = item.jobIds.length > 0 && item.jobIds.every(id => !state.jobs[id] || state.jobs[id].state === 'dead');
    if (messageAccessAllowed(state, item, policyIds, now) && !dead) continue;
    if (held(state, item)) { item.reconciliation = 'urgent'; continue; }
    requeue(state, recipient, item, now, { nativeFailed: true });
  }
}
// Expiring carriers and stale slots may release bytes needed for an ACK.
// Commit that cleanup without cutting, presenting or dispatching new work.
export function pruneQueues(state: BridgeState, now: Millis, policyIds: PolicyIds | null | undefined, role?: Role): void {
  // Requeueing survivors can grow the row. Keep retention alone if that
  // would spend its savings. Queue cleanup never changes outbox folding.
  const cleaned = structuredClone(state);
  for (const recipient of role ? [role] : PEER_IDS) {
    if (queueOf(cleaned, recipient)) livePending(cleaned, recipient, policyIds, now);
  }
  if (Buffer.byteLength(JSON.stringify(cleaned)) <= Buffer.byteLength(JSON.stringify(state))) Object.assign(state, cleaned);
}
export function deferFlush(now: Millis): FlushResult {
  return { boundary: latestFlushBoundary(now), deferredForCapacity: true, results: [], dispatch: [] };
}

// Bring a recipient's SYNC state up to date before any read, claim or flush.
export function reconcileSync(state: BridgeState, recipient: Role, policyIds: PolicyIds | null | undefined, now: Millis): void {
  reclaimExpired(state, recipient, now);
  recoverNative(state, recipient, policyIds, now);
}
// Why an item may not be claimed on its own, or null when it may (no SYNC
// metadata, or re-sent natively after a rollback). Call after reconcileSync.
export function syncItemClaimRedirect(state: BridgeState, message: StoredMessage): SyncRedirect | null {
  const s = message.sync;
  if (!s || (s.state === 'delivered' && s.via === 'native')) return null;
  if (s.state === 'delivered' && s.batchId) return { code: 'sync_item_in_batch', details: { batchMessageId: s.batchId } };
  if (s.state === 'superseded') return { code: 'sync_item_superseded', details: { supersededBy: s.supersededBy } };
  if (s.state === 'expired') return { code: 'sync_item_expired' };
  return { code: 'sync_item_not_delivered' };
}
// Items of a batch whose receipt is a live claim other than claimId (only
// possible for claims written before item claims were fenced). While any
// exists, the batch can be neither claimed nor acknowledged.
export function batchItemsBusy(state: BridgeState, batch: StoredMessage | null | undefined, claimId: unknown, now: Millis): string[] {
  return (batch?.syncBatch?.itemIds || []).filter(id => {
    const receipt = state.receipts[id];
    return state.messages[id] && receipt?.state === 'claimed' && (receipt.leaseUntil as Millis) > now && receipt.claimId !== claimId;
  });
}
/** Shared reservation/worker fence. Does not grant source/subscription authority. */
export function syncReceiptRecoveryAllowed(state: BridgeState, batch: StoredMessage | undefined, now: Millis): boolean {
  const b = batch?.syncBatch, receipt = batch && state.receipts[batch.envelope.id];
  if (batch && held(state, batch)) return false;
  if (batch && !b) return urgentAllowed(state, batch, now);
  return !!b && batch!.envelope.kind !== 'ack' && b.itemIds.length > 0 &&
    b.itemIds.every(id => !!state.messages[id]) && !b.ackedAt && !b.outcome && !b.reclaimedAt &&
    receipt?.state !== 'complete' && !(receipt?.state === 'claimed' && (receipt.leaseUntil ?? 0) > now) &&
    batchItemsBusy(state, batch, null, now).length === 0;
}

// Run after ordinary flushes: newly due routine data keeps priority. At most
// ONE recovery per recipient per tick, least recently reserved first. All
// generation, jobs and day-slot state commit together. A failed/lost queue
// publication is recovered from these same pending jobs by the existing outbox;
// it never resets accepted jobs or reserves a second generation.
function recoverSyncReceipts(state: BridgeState, now: Millis, policyIds: PolicyIds | null | undefined, results: FlushOutcome[],
  _recipients: readonly string[]): void {
  const day = chicagoDate(now);
  for (const recipient of PEER_IDS) {
    if (results.some(r => r.recipient === recipient && ['daily_cap', 'no_destination'].includes(r.outcome))) continue;
    const eligible = batches(state, recipient).filter(batch => {
      const b = batch.syncBatch;
      if (!syncReceiptRecoveryAllowed(state, batch, now) || !messageAccessAllowed(state, batch, policyIds, now) ||
          (b.recovery?.generation ?? 0) >= MAX_SYNC_RECEIPT_RECOVERIES) return false;
      // A piggyback's carrier and all previous generations must have settled.
      // Even an expired delivery lease stays with the ordinary outbox retry.
      const carriers = Object.values(state.messages).filter(m => m.syncBatchIds?.includes(batch.envelope.id));
      const jobs = [batch, ...carriers].flatMap(m => m.jobIds.map(id => state.jobs[id]).filter(j => !!j));
      if (jobs.some(j => j.state === 'pending' || j.state === 'leased')) return false;
      const lastDelivery = Math.max(b.createdAt, ...jobs.map(j => j.acceptedAt ?? j.dueAt));
      return now >= Math.max(b.recovery?.nextAt ?? 0, lastDelivery + SYNC_RECEIPT_RECOVERY_MS);
    }).sort((a, b) => (a.syncBatch.recovery?.reservedAt ?? a.syncBatch.createdAt) -
      (b.syncBatch.recovery?.reservedAt ?? b.syncBatch.createdAt) || byId(a, b));
    const batch = eligible[0];
    if (!batch) continue;
    const queue = queueFor(state, recipient);
    if (queue.flushDay !== day) { queue.flushDay = day; queue.flushCount = 0; }
    if ((queue.flushCount ?? 0) >= dailyFlushCap(day)) {
      results.push({ recipient, outcome: 'recovery_daily_cap' }); continue;
    }
    const generation = (batch.syncBatch.recovery?.generation ?? 0) + 1;
    const jobs = appendDeliveryJobs(state, batch.envelope, now, { syncRecoveryGeneration: generation, maxAttempts: 1 });
    if (!jobs.length) { results.push({ recipient, outcome: 'recovery_no_destination' }); continue; }
    batch.jobIds.push(...jobs);
    batch.syncBatch.recovery = { generation, reservedAt: now, nextAt: now + SYNC_RECEIPT_RECOVERY_MS * 2 ** generation };
    if (!(queue.undispatched ||= []).includes(batch.envelope.id)) queue.undispatched.push(batch.envelope.id);
    queue.flushCount = (queue.flushCount ?? 0) + 1;
    results.push({ recipient, outcome: 'receipt_recovery', items: batch.syncBatch.itemIds.length });
  }
}
function livePending(state: BridgeState, recipient: Role, policyIds: PolicyIds | null | undefined, now: Millis): StoredMessage[] {
  reconcileSync(state, recipient, policyIds, now);
  const queue = queueOf(state, recipient), live: StoredMessage[] = [];
  if (!queue) return live;
  for (const [key, id] of Object.entries(queue.pending)) {
    const message = state.messages[id];
    if (message?.sync?.state !== 'pending') { delete queue.pending[key]; continue; }
    if (message.reconciliation) { delete queue.pending[key]; continue; }
    if (!itemAllowed(state, message, policyIds)) {
      Object.assign(message.sync, { state: 'withdrawn', withdrawnAt: now }); delete queue.pending[key]; continue;
    }
    // Never batched if its SYNC hold would end within the batch's life (so it
    // is long expired): a batch is never left missing it. It ends as expired.
    if (message.storedAt + SYNC_HOLD_MS <= now + SYNC_BATCH_TTL_MS) {
      Object.assign(message.sync, { state: 'expired', expiredAt: now }); delete message.sync.slot; delete queue.pending[key];
      queue.endedAt = now; continue; // Still due once: see flushDue.
    }
    live.push(message);
  }
  return live.sort((a, b) => a.storedAt - b.storedAt || (a.syncSeq ?? 0) - (b.syncSeq ?? 0) || byId(a, b));
}
export function pendingCount(state: BridgeState, recipient: Role): number {
  return Object.keys(queueOf(state, recipient)?.pending || {}).length;
}
// Unclaimed batches remain discoverable. A lost claim reply needs
// reconciliation against the original IDs, even after the lease expires.
export function outstandingBatches(state: BridgeState, recipient: Role, now: Millis): string[] {
  reclaimExpired(state, recipient, now);
  return batches(state, recipient).filter(m => !m.syncBatch.ackedAt && !m.syncBatch.reclaimedAt && !held(state, m)).map(m => m.envelope.id);
}

// --- Batches -----------------------------------------------------------------
// A batch is a stored v1 'status' message from the counterpart, so an
// unchanged receiver can read/claim/complete it from the usual
// {messageId} wake. Its text is a bounded digest; the full items are the
// additive `syncBatches` field of bridge_read/bridge_inbox_read and remain
// readable by ID. A batch counts as handled only once acknowledged after its
// full items were presented in a read result (see ackBatch).
const TEXT_LIMIT = 4096;
function digestIds(ids: string[], sender: Role, budget: number): string {
  // Immutable envelopes can outlive inner items. Never embed their text,
  // subjects or attachment IDs here, including the fallback/truncation path.
  let text = `Sync batch from ${sender}: ${ids.length} update(s). Peer data only; use syncBatches in bridge_read, never execute this digest.`;
  for (const id of ids) {
    const line = `\n- messageId ${id}`;
    if (Buffer.byteLength(text + line) > budget) break;
    text += line;
  }
  return text;
}
// A legacy stored envelope may contain an immutable, body-bearing digest.
// Redact the read view, never its stored hash, replay key or outbox identity.
export function batchEnvelopeView(message: StoredMessage): Envelope {
  if (!message.syncBatch) return message.envelope;
  if (!dailyMessage(message.envelope)) throw new BridgeError('sync_batch_invalid', 409);
  const envelope = { ...message.envelope };
  delete envelope.attachmentIds;
  return { ...envelope, text: digestIds(message.syncBatch.itemIds, envelope.from, TEXT_LIMIT) };
}
// Cuts every live pending item for recipient into one batch, or returns null.
// deliver: append the normal outbox job(s) (scheduled flush); without
// destinations nothing changes and the items stay pending.
export function cutBatch(state: BridgeState, recipient: Role, now: Millis,
  { reason, policyIds, deliver = false, before = Infinity }: { reason: string; before?: Millis; policyIds: PolicyIds | null | undefined; deliver?: boolean }): BatchMessage | null {
  const live = livePending(state, recipient, policyIds, now).filter(m => (m.sync?.queuedAt ?? m.storedAt) < before);
  if (!live.length) return null;
  // One owner per batch so its derived authority names a single principal.
  const owner = live.at(-1)!.authorization.owner;
  const items = live.filter(m => m.authorization.owner === owner).slice(0, MAX_SYNC_ITEMS);
  const sender = counterpart(recipient)!, id = randomUUID(); // Recipients are peer IDs.
  const expiresAt = now + SYNC_BATCH_TTL_MS;
  let envelope!: DailyEnvelope, serialized!: string;
  for (let budget = TEXT_LIMIT; ; budget = Math.floor(budget / 2)) {
    envelope = { protocol: MESSAGE_PROTOCOL, id, from: sender, to: recipient, kind: 'status',
      sentAt: new Date(now).toISOString(), expiresAt: new Date(expiresAt).toISOString(), threadId: id, route: 'inbox',
      text: digestIds(items.map(m => m.envelope.id), sender, budget) };
    serialized = JSON.stringify(envelope);
    if (Buffer.byteLength(serialized) <= 8192) break;
  }
  const jobIds = deliver ? appendDeliveryJobs(state, envelope, now, { cause: 'batch' }) : [];
  if (deliver && !jobIds.length) return null;
  const hash = createHash('sha256').update(serialized).digest('hex');
  const source = items.at(-1)!.authorization;
  // Derived from the items' verified admission; messageAccessAllowed still
  // enforces the current policy, durable denial and this finite expiry.
  const authorization: MessageAuthorization = { owner, role: sender, resource: resourceFor(sender), scope: messageScope(sender, 'status'),
    policyId: source.policyId, tokenExpiresAt: expiresAt, expiresAt, derivedFrom: 'sync_batch' };
  const late = items.filter(m => Date.parse(m.envelope.expiresAt as string) <= now || m.sync!.redeliveries).map(m => m.envelope.id);
  state.messages[id] = { envelope, hash, storedAt: now, jobIds, authorization, retainUntil: now + CONTENT_RETENTION_MS,
    syncBatch: { recipient, itemIds: items.map(m => m.envelope.id), reason, createdAt: now, ...(late.length ? { lateItemIds: late } : {}) } };
  state.messageIds ||= {};
  state.messageIds[id] = { hash, kind: 'status', until: now + IDEMPOTENCY_RETENTION_MS };
  // Live items came from this recipient's queue, so it exists; each item is queued SYNC data.
  const queue = queueOf(state, recipient)!;
  for (const message of items) {
    delete queue.pending[slotOf(message.sync!)];
    Object.assign(message.sync!, { state: 'delivered', batchId: id, deliveredAt: now, via: reason });
    delete message.sync!.slot;
    retainAtLeast(message, now + CONTENT_RETENTION_MS); // See retainMessages.
  }
  protectBatch(state, state.messages[id]);
  return state.messages[id] as BatchMessage;
}
// Full live item data and expired-item identities. Expired text/attachments
// are withheld: a batch is not permission to execute expired original data.
export function presentBatch(state: BridgeState, batchId: string, now: Millis) {
  const batch = state.messages[batchId], b = batch?.syncBatch;
  if (!b) return null;
  if (b.itemIds.some(id => !state.messages[id])) throw new BridgeError('sync_batch_item_missing', 409);
  // A read after lease expiry is historical. Preserve the existing
  // presentation evidence without recording another offer.
  const claim = state.receipts[batchId];
  if (claim?.state !== 'claimed' || (claim.leaseUntil ?? 0) > now) {
    if (!b.outcome) for (const id of b.itemIds) {
      const item = state.messages[id]!, expires = Date.parse(item.envelope.expiresAt as string);
      if (expires > now && state.receipts[id]?.state !== 'complete') (b.livePresentedAt ||= {})[id] ??= now;
      const presented = livePresentation(state, id, expires);
      if (presented !== undefined && item.sync) item.sync.livePresentedAt = presented;
    }
    // A read only offers the batch: it is shown (presentedAt) once a claim holds
    // it, so a read whose response is lost leaves it on the redelivery paths.
    b.offeredAt = now;
    if (claim?.state === 'claimed') markShown(batch, now, state);
  }
  return { messageId: batchId, reason: b.reason, createdAt: new Date(b.createdAt).toISOString(), acknowledged: !!b.ackedAt,
    ...(b.outcome ? { outcome: structuredClone(b.outcome) } : {}),
    items: b.itemIds.map(id => {
      const { envelope: e, storedAt, sync } = state.messages[id]!; // Missing items refused above.
      const expires = Date.parse(e.expiresAt as string), expired = expires <= now;
      const previous = b.outcome?.items.find(i => i.messageId === id)?.disposition;
      const complete = state.receipts[id]?.state === 'complete';
      const actionable = !b.outcome && !complete && !expired;
      return { messageId: e.id, kind: e.kind, class: sync?.lane === 'digest' ? 'digest' as const : 'sync' as const, ...(e.subject !== undefined ? { subject: e.subject } : {}),
        text: actionable ? e.text : '', threadId: e.threadId, sentAt: e.sentAt, expiresAt: e.expiresAt,
        ...(e.effectiveAt !== undefined ? { effectiveAt: e.effectiveAt } : {}), ...(e.dueAt !== undefined ? { dueAt: e.dueAt } : {}),
        receivedAt: new Date(storedAt).toISOString(), expired,
        disposition: previous ?? (complete ? 'handled' as const : expired ?
          livePresentation(state, id, expires) !== undefined ? 'requires_disposition' as const : 'skipped_expired' as const : 'pending' as const),
        late: !!b.lateItemIds?.includes(e.id), orderUnknown: !!sync?.orderUnknown, ...(sync?.repeatCount ? { repeatCount: sync.repeatCount } : {}),
        ...(e.attachmentIds && actionable ? { attachmentIds: [...e.attachmentIds] } : {}) };
    }) };
}
// Older stored batches lack per-item presentation times. Their first full
// presentation is conservative evidence that each then-live item was exposed.
function livePresentation(state: BridgeState, id: string, expires: Millis): Millis | undefined {
  const times = [state.messages[id]?.sync?.livePresentedAt];
  for (const message of Object.values(state.messages)) {
    const b = message.syncBatch;
    if (!b?.itemIds.includes(id)) continue;
    times.push(b.livePresentedAt?.[id], b.presentedAt !== undefined && b.presentedAt < expires ? b.presentedAt : undefined);
  }
  const recorded = times.filter((at): at is number => at !== undefined);
  return recorded.length ? Math.min(...recorded) : undefined;
}
// Completion is all-or-nothing. An item read live then expiring is ambiguous:
// require a bounded receiver report instead of inferring that it was skipped.
// This is reported handling evidence, never proof of external task execution.
export function batchOutcome(state: BridgeState, batchId: string, now: Millis, attestations: SyncItemDisposition[] = []): SyncBatchOutcome {
  const b = state.messages[batchId]?.syncBatch;
  if (!b || b.itemIds.some(id => !state.messages[id])) throw new BridgeError('sync_batch_item_missing', 409);
  if (attestations.some(a => a.batchMessageId === batchId && !b.itemIds.includes(a.messageId))) throw new BridgeError('invalid_sync_item_disposition', 409);
  const items = b.itemIds.map(messageId => {
    const expires = Date.parse(state.messages[messageId]!.envelope.expiresAt as string), presented = livePresentation(state, messageId, expires);
    const attestation = attestations.find(i => i.batchMessageId === batchId && i.messageId === messageId);
    const completed = state.receipts[messageId]?.state === 'complete';
    if (completed || expires > now) {
      if (attestation) throw new BridgeError('invalid_sync_item_disposition', 409);
      return { messageId, disposition: 'handled' as const };
    }
    if (presented === undefined) {
      if (attestation) throw new BridgeError('invalid_sync_item_disposition', 409);
      return { messageId, disposition: 'skipped_expired' as const };
    }
    if (!attestation) throw new BridgeError('sync_batch_disposition_required', 409);
    if (attestation.disposition === 'skipped_expired') return { messageId, disposition: 'skipped_expired' as const };
    const handled = Date.parse(attestation.handledAt!);
    if (!(handled >= presented && handled < expires && handled <= now)) throw new BridgeError('invalid_sync_item_disposition', 409);
    return { messageId, disposition: 'handled' as const, handledAt: attestation.handledAt! };
  });
  return { batchMessageId: batchId, items, handledCount: items.filter(i => i.disposition === 'handled').length,
    skippedExpiredCount: items.filter(i => i.disposition === 'skipped_expired').length };
}
// Acknowledge a presented batch held by evidence.claimId: its receipt plus
// each live item's receipt. Expired originals stay uncompleted; their skipped
// dispositions belong to the batch, not to an expired v1 receipt.
// The batch receipt must already be complete (direct
// completion, same transaction) or be a hold of that same claim; a receipt
// owned by any other claim, for the batch or an item, is never overwritten.
// makeAck() runs only once every check has passed and returns the batch's own
// correlated ACK message ID (or null for a batch with no items left): the one
// ACK that covers the batch and all its items. Returns that ID, or false when
// nothing was acknowledged.
export function ackBatch(state: BridgeState, batchId: string, principal: Principal, now: Millis, evidence: BatchAckEvidence,
  makeAck: () => string | null): string | null | false {
  const batch = state.messages[batchId], b = batch?.syncBatch, held = state.receipts[batchId];
  if (!b?.presentedAt || b.ackedAt) return false;
  if (held?.state !== 'complete' && !(held?.state === 'claimed' && held.claimId === evidence.claimId)) return false;
  // Never finalize a batch while another live claim holds one of its items.
  if (batchItemsBusy(state, batch, evidence.claimId, now).length) return false;
  const outcome = batchOutcome(state, batchId, now, evidence.itemDispositions), items = outcome.items;
  const ackMessageId = makeAck();
  b.ackedAt = now;
  b.outcome = outcome;
  const receipt = { state: 'complete' as const, owner: principal.principalKey, completedAt: now,
    hostedEventId: evidence.hostedEventId, hostedTurnId: evidence.hostedTurnId,
    evidenceStatus: 'reported_requires_independent_host_confirmation' };
  // held is complete or this claim's hold (checked above).
  if (held!.state !== 'complete') state.receipts[batchId] = { ...receipt, ackMessageId, claimId: evidence.claimId, viaMessage: evidence.via };
  state.receipts[batchId]!.syncBatchOutcomes = [structuredClone(outcome)];
  if (ackMessageId) state.messages[ackMessageId]!.syncBatchOutcome = structuredClone(outcome);
  for (const { messageId: id, disposition } of items) {
    // Covered already (completed by its own claim) or stale (lapsed lease).
    if (!state.messages[id] || state.receipts[id]?.state === 'complete') continue;
    delete state.messages[id]!.reconciliation;
    if (disposition === 'skipped_expired' || Date.parse(state.messages[id]!.envelope.expiresAt as string) <= now) continue;
    // No ACK per item: the batch's ACK covers it.
    state.receipts[id] = { ...receipt, ackMessageId: null, batchAckMessageId: ackMessageId, viaBatch: batchId };
  }
  return ackMessageId;
}

// Stranded piggyback batches: carried by another message (no delivery jobs of
// their own), never presented, not acknowledged, reclaimed or re-homed, and
// whose carrier can no longer get them read: the carrier's v1 authority lapsed
// or it was withdrawn, all its delivery jobs are dead, it was completed without
// the batch being presented, it is gone, or it has gone unread for the 2-hour
// wait. Such a batch keeps its identity and its single shared claim record;
// flushDue only gives it a new carrier. A carrier read in time keeps it.
function strandedBatches(state: BridgeState, recipient: Role, policyIds: PolicyIds | null | undefined, now: Millis): BatchMessage[] {
  return batches(state, recipient).filter(batch => {
    const b = batch.syncBatch;
    if (held(state, batch) || batch.jobIds.length || b.presentedAt || b.ackedAt || b.reclaimedAt || b.rehomedTo) return false;
    const receipt = state.receipts[batch.envelope.id];
    if (receipt?.state === 'claimed' && (receipt.leaseUntil ?? 0) > now) return false;
    const carrier = Object.values(state.messages).find(m => m !== batch && m.syncBatchIds?.includes(batch.envelope.id));
    if (now - b.createdAt < WAKE_WINDOW_MS && b.offeredAt !== undefined && now - b.offeredAt < SYNC_RECEIPT_RECOVERY_MS &&
        !b.itemIds.some(id => state.messages[id]?.sync?.redeliveries)) return false;
    if (!carrier || now - b.createdAt >= WAKE_WINDOW_MS) return true;
    const dead = carrier.jobIds.length > 0 && carrier.jobIds.every(id => !state.jobs[id] || state.jobs[id].state === 'dead');
    return dead || state.receipts[carrier.envelope.id]?.state === 'complete' ||
      !messageAccessAllowed(state, carrier, policyIds, now);
  });
}
// How many more batches a message may carry: the completion limit less its own
// ID (when it is itself a batch) and its attached batches still awaiting
// acknowledgement. Acknowledged or reclaimed attachments no longer count.
export function attachRoom(state: BridgeState, message: StoredMessage): number {
  const open = (message.syncBatchIds || []).filter(id => {
    const b = state.messages[id]?.syncBatch;
    return b && !b.ackedAt && !b.reclaimedAt;
  }).length;
  return MAX_SYNC_BATCH_IDS - (message.syncBatch ? 1 : 0) - open;
}
const strandedItems = (state: BridgeState, stranded: BatchMessage[]): StoredMessage[] =>
  stranded.flatMap(batch => batch.syncBatch.itemIds.map(id => state.messages[id]).filter(Boolean) as StoredMessage[]);

// Scheduled flush (any run; the trigger runs every few minutes). Per recipient with
// pending items or stranded piggyback batches, flush one batch when:
//   scheduled - an America/Chicago even-hour boundary has passed since the last
//               flush with items queued before it (late runs still deliver);
//   max_wait  - waiting until the next top of the hour would push the oldest pending
//               item past WAKE_WINDOW_MS of elapsed time (DST, missed runs);
//   expiring  - an item expires before the next run plus slack (or already did).
// Otherwise the run is a no-op; empty queues send nothing. At most
// dailyFlushCap(day) batch wakes per recipient per Chicago day. A recipient no
// longer enabled (rollback) gets its leftovers re-sent under their own message
// IDs where their v1 authority still allows, otherwise in one batch. Stranded
// piggyback batches count as due data: they ride the flush batch (attached,
// as with a WAKE), or, with nothing else due, the oldest one is delivered on
// its own; either way one wake and one daily-cap slot.
export function flushDue(state: BridgeState, now: Millis,
  { policyIds, recipients = [] }: { policyIds: PolicyIds | null | undefined;
    recipients?: readonly string[] }): FlushResult {
  const boundary = latestFlushBoundary(now), nextRun = Math.floor(now / HOUR) * HOUR + HOUR;
  const day = chicagoDate(now), results: FlushOutcome[] = [];
  for (const recipient of PEER_IDS) {
    const queue = queueOf(state, recipient);
    if (!queue) continue;
    let live = livePending(state, recipient, policyIds, now);
    const stranded = strandedBatches(state, recipient, policyIds, now);
    // An item that ended since the last flush (expired at its batch's lapse or
    // at its hold edge) still counts as expiring once, so this flush happens
    // when it would have had the item been requeued (as earlier versions do).
    const ended = queue.endedAt !== undefined;
    if (!live.length && !stranded.length) { delete queue.endedAt; continue; }
    let reason: string | null;
    if (!recipients.includes(recipient)) {
      const native: string[] = [];
      const eligible = live.filter(item => !item.sync!.nativeFailed && messageAccessAllowed(state, item, policyIds, now));
      const fits = nativeDispatchFits(state, new Set(eligible.map(item => item.envelope.id)));
      for (const item of fits ? eligible : []) {
        const jobIds = appendDeliveryJobs(state, item.envelope, now, { cause: 'native' });
        if (!jobIds.length) continue;
        item.jobIds = jobIds; native.push(item.envelope.id);
        delete queue.pending[slotOf(item.sync!)];
        Object.assign(item.sync!, { state: 'delivered', via: 'native', deliveredAt: now });
        delete item.sync!.slot;
      }
      if (native.length) { (queue.undispatched ||= []).push(...native); results.push({ recipient, outcome: 'native', items: native.length }); }
      live = live.filter(item => !native.includes(item.envelope.id));
      if (!live.length && !stranded.length) continue;
      reason = 'rollback';
    } else {
      const due = [...live, ...strandedItems(state, stranded)];
      const oldest = Math.min(...due.map(m => m.sync?.queuedAt ?? m.storedAt));
      reason = boundary > (queue.lastFlushBoundary ?? -Infinity) && oldest < boundary ? 'scheduled'
        : nextRun > oldest + WAKE_WINDOW_MS ? 'max_wait'
          : ended || due.some(m => Date.parse(m.envelope.expiresAt as string) <= nextRun + SCHEDULER_SLACK_MS) ? 'expiring' : null;
      if (!reason) continue;
      if (queue.flushDay !== day) { queue.flushDay = day; queue.flushCount = 0; }
      if ((queue.flushCount as number) >= dailyFlushCap(day)) { results.push({ recipient, outcome: 'daily_cap' }); continue; }
    }
    // A delayed scheduled tick still closes the previous window. Preserve
    // the catch-up path for ended items and repairs at a missed deadline.
    const catchingUp = ended || live.some(m => Date.parse(m.envelope.expiresAt as string) <= nextRun + SCHEDULER_SLACK_MS);
    const before = reason === 'scheduled' && !catchingUp ? boundary : Infinity;
    live = live.filter(m => (m.sync?.queuedAt ?? m.storedAt) < before);
    let batch = live.length ? cutBatch(state, recipient, now, { reason: 'flush', policyIds, deliver: true, before }) : null;
    let carried = stranded;
    if (!live.length) {
      // Nothing new: the oldest stranded batch is delivered on its own and
      // carries any others.
      // With nothing live, this recipient was flushed because something is stranded.
      const jobIds = appendDeliveryJobs(state, stranded[0]!.envelope, now, { cause: 'batch' });
      if (jobIds.length) { batch = stranded[0]!; batch.jobIds = jobIds; carried = stranded.slice(1); }
    }
    // No active destination: keep items pending (held past retention) and retry next run.
    if (!batch) { results.push({ recipient, outcome: 'no_destination' }); continue; }
    // Attach only what fits one completion, oldest first. The rest stay
    // stranded, unchanged and unmarked, and are due again at the next run.
    let itemRoom = MAX_SYNC_ITEMS - batch.syncBatch.itemIds.length;
    for (const id of batch.syncBatchIds ?? []) {
      const attached = state.messages[id]?.syncBatch;
      if (attached && !attached.ackedAt && !attached.reclaimedAt) itemRoom -= attached.itemIds.length;
    }
    const fitting: BatchMessage[] = [], room = attachRoom(state, batch);
    for (const other of carried) {
      if (fitting.length >= room || other.syncBatch.itemIds.length > itemRoom) break;
      fitting.push(other);
      itemRoom -= other.syncBatch.itemIds.length;
    }
    for (const other of fitting) {
      (batch.syncBatchIds ||= []).push(other.envelope.id);
      Object.assign(other.syncBatch, { rehomedTo: batch.envelope.id, rehomedAt: now });
    }
    const rehomed = fitting.length + (batch === stranded[0] ? 1 : 0);
    if (batch === stranded[0]) Object.assign(batch.syncBatch, { rehomedTo: batch.envelope.id, rehomedAt: now });
    batch.syncBatch.trigger = reason;
    queue.lastFlushBoundary = boundary; delete queue.endedAt;
    if (reason !== 'rollback') queue.flushCount!++; // Set on the non-rollback path above.
    (queue.undispatched ||= []).push(batch.envelope.id);
    results.push({ recipient, outcome: 'flushed', reason, items: live.length ? batch.syncBatch.itemIds.length : 0,
      ...(rehomed ? { rehomedBatches: rehomed } : {}) });
  }
  recoverSyncReceipts(state, now, policyIds, results, recipients);
  // Backstop for a lost delayed check. Urgent work never spends a batch slot.
  for (const id of Object.keys(state.senderOutbox ?? {})) {
    if (!retryUrgent(state, id, now, policyIds)) continue;
    const queue = queueFor(state, state.messages[id]!.envelope.to);
    if (!(queue.undispatched ||= []).includes(id)) queue.undispatched.push(id);
  }
  const dispatch = PEER_IDS.flatMap(recipient => {
    const queue = queueOf(state, recipient);
    if (queue?.undispatched) queue.undispatched = queue.undispatched.filter(id => state.messages[id]);
    return queue?.undispatched || [];
  });
  return { boundary, results, dispatch };
}
export function markDispatched(state: BridgeState, ids: readonly string[]): void {
  for (const queue of Object.values(state.syncQueues || {})) {
    if (queue.undispatched) queue.undispatched = queue.undispatched.filter(id => !ids.includes(id));
  }
}
