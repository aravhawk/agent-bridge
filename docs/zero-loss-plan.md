# Zero-loss delivery plan (PR #50)

Goal: every message the bridge accepts is delivered and handled. Urgent (WAKE)
messages go out at once; routine (SYNC) data is batched on the fixed 2-hour
window. Nothing is marked "shown" until the receiver has claimed it, so a lost
response is simply delivered again. Redelivery reuses the same message and
batch IDs, so it never causes a second effect.

## Every loss path we know of, and its root cause

1. **A damaged batch blocks the inbox. This is why the live Worker gets 8/10.**
   The live Worker deletes a SYNC item when its 6-day hold ends, even if an
   unacknowledged batch still lists it. After that, every read that touches the
   batch fails with `sync_batch_item_missing`. That includes the recipient's
   whole `bridge_inbox_read`, any carrier the batch rides on, and its receipt
   recovery. The batch's other live items sit unread until they expire.
2. **A read counts as "shown".** `bridge_inbox_read` and `bridge_read` stamp
   `presentedAt` when they return a batch. That takes the batch off the stranded
   batch redelivery path. If the response never reaches the receiver, only
   receipt recovery can bring the batch back. Receipt recovery is broken for
   Friday (path 3) and skips all-digest batches. After a rollback it runs the
   live code.
3. **Friday's recovery wakes are never sent.** The Friday sender accepts only a
   message's first-wake event ID. Every recovery generation dies with
   `delivery_configuration_required` and is never posted. The fix is a35763b,
   already qualified on the live source.
4. **The hold-edge flush cancels a due flush (#50 fix 1).** Ending an old
   pending item at its hold edge also removed it from the flush decision. A
   fresh item queued just before could then wait past its own expiry.
5. **Ending an expired item shifts the flush schedule (Astra B1).** When a
   batch lapses, the candidate ends its expired items. The live Worker requeues
   them and flushes at that tick. The candidate skips that flush. After a
   rollback, this shifts the live Worker's 12-hour recut loop so it can cut a
   batch across an item's 6-day hold. That damages the batch (path 1).
6. **The receiver crashes before it ACKs.** The claim lease is 60 s. After it
   lapses, only receipt recovery re-wakes the batch, and that is broken for
   Friday (path 3).
7. **An urgent message's read response is lost.** The bridge never wakes a
   WAKE message again once the receiver has accepted the webhook, even if the
   receiver never claims the message.
8. **#50's inbox skip (fix 2).** It made a lost inbox read succeed and commit
   presentation. It is removed (see "Damaged-batch repair").

## The design: shown means claimed

- **Reads only offer.** A read records `offeredAt`, a new field the live Worker
  ignores. It also records the per-item exposure times it already kept as
  evidence for dispositions. It no longer writes `presentedAt`.
- **A claim marks a batch shown.** `presentedAt` is set only when a claim holds
  the batch: a direct claim of the batch, or a carrier claim that holds it. A
  claim still requires that a read returned the batch. Completion still
  requires `presentedAt`. So an ACK still means "the receiver read the full
  items, claimed them, and reported handling them".
- **Unclaimed batches are redelivered.** A batch nobody has claimed stays on
  the stranded path. The next tick re-homes it onto a fresh flush wake once one
  of these holds:
  - 5 minutes have passed since its last read;
  - it has no live carrier;
  - its carrier went unread for 2 hours.

  A batch that was claimed but not ACKed (a crash, or a lost complete) gets
  receipt recovery once its claim lapses: after 5 minutes, then doubling, up to
  4 times. After that, its live items are requeued when the batch lapses.
- **Unclaimed urgent messages get the same receipt recovery.** This covers a
  WAKE message that was accepted but not claimed within 5 minutes. ACKs and
  single-attempt (canary) messages are never re-woken.
- **The live Worker after a rollback.** It no longer sees `presentedAt` on
  batches that were offered but never claimed. It treats them as unpresented
  and re-homes them under first-wake IDs, which it can send. This does not
  depend on its broken Friday recovery.
- **Damaged-batch repair (replaces #50's inbox skip).** Any reconcile retires
  an unacknowledged batch that is missing an item. It does so by setting
  `reclaimedAt` and taking the batch off every carrier and claim. The batch's
  surviving live items go back to the queue for the next flush and a fresh
  wake. Its expired items end. Neither version presents the batch again, so no
  read fails on it.
- **Ended items still count in the flush decision.** Some items end during a
  pass: at the hold edge, or expired when their batch lapses. They still count
  as "expiring" when deciding whether to flush. So the candidate flushes at the
  same tick the live Worker would (paths 4 and 5). Hold-edge items are still
  never batched, so the candidate never cuts a batch the live Worker can damage.
- **Port of the Friday sender fix.** a35763b is ported byte-identical. The
  sender accepts exactly the event ID `appendDeliveryJobs` derives for
  recovery generations 1 to 4.

## Why redelivery causes no duplicates

- A redelivered batch keeps its ID. Re-homing attaches the same batch to a new
  carrier, and recovery wakes the same batch ID. Each wake has a deterministic
  event ID per message, peer and generation, so the receiver can drop a repeat
  delivery.
- A batch has only one live claim. A second claim while the first holds gets
  `receipt_busy`. A carrier never holds a batch that another claim holds.
- Completion is idempotent. A retry returns the recorded ACK with
  `duplicate: true`, and `ackBatch` refuses once `ackedAt` is set. So a batch
  gets at most one ACK.
- An item inside a batch cannot be claimed on its own (`sync_item_in_batch`).
  Items in a retired, damaged batch move to a new batch. The old batch can
  never be acknowledged, so no item is ACKed twice. Items that are already
  complete keep their receipt and are never requeued.
- One limit is outside the bridge's control. If a receiver did the work and
  crashed before completing, redelivering is the only safe choice. The message
  ID is the same each time, so the receiver can dedupe on it.

## Test matrix

All tests run in real workerd on one persisted SQLite Durable Object, through
the real Vercel frontend and effects adapter, with synthetic keys and traffic
only. Each scenario has 5 messages in each direction, 10 in total. Simulated
time is a test-only prelude that shifts `Date` forward, in the Worker and in
the harness alike. The Worker bundle bytes are otherwise unchanged.

| Scenario | Before | After |
|---|---|---|
| Live-only (complex history and a lost inbox read) | live bundle | live bundle (reference: changes only once deployed) |
| Candidate-only (same history) | main → main | head → head |
| Rollback mix (same history) | main → live | head → live |
| Lost response (lost wake read, lost inbox read, lost complete then retry) | main | head |
| Receiver crash before ACK (claim, no complete, lease lapses) | main | head |
| Duplicate claim (claim twice, complete twice) | main | head |
| 2 h window boundary (no wake before the window, one flush at it) | main | head |
| Urgent instant path (WAKE delivered on send; one lost read re-woken) | main | head |

Each scenario reports:

- delivered X/10: a completed receipt for each message;
- duplicate ACKs: two ACKs for one message or batch;
- false ACKs: an ACK for a batch missing an item, or for an item never shown;
- duplicate wakes: the same event ID delivered twice.

Every "after" must show 10/10, with 0 duplicate ACKs and 0 false ACKs.
