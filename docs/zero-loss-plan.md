# Zero-loss delivery plan for PR #50

A successful send means the bridge saved the message. The sender sees it as
unacknowledged until the receiver completes its claim and the bridge records
the matching ACK. An HTTP success, a read and a claim each fall short of that
test. An ACK reports handling of the message, never completion of an outside task.

## Where messages went missing

- A lost read counted as shown. That took healthy batches out of grouped
  recovery. Friday's sender also rejected the event IDs used for retries.
- A missing item blocked an entire inbox. Skipping that batch stranded its
  surviving items. Dropping an expired item could also cancel a due flush,
  delay a fresh item past expiry or shift later flushes after rollback.
- An accepted urgent notification had no receipt retry. A crash, a dropped
  notification or a lost ACK response could leave the sender without proof.
  Ordinary cleanup could eventually erase the only record.

## How delivery works

- Save the sender's outbox entry, message ID and delivery work in one durable
  transaction before returning success. A failed commit cannot report success.
  A lost response can be retried with the same ID. Keep the sender's copy until
  the matching ACK is recorded. If storage fills, reject new sends explicitly.
- Send urgent messages immediately. A delayed queue check retries outstanding
  urgent work every minute while authorized. Scheduled ticks back it up. It
  has its own retry path so a busy batch window cannot delay it. Surface a
  missing ACK in sender status, including when retries are blocked or overdue.
- Group routine and digest messages on Chicago's fixed two-hour boundaries.
  Urgent sends leave that window alone. For a lost batch, try an earlier
  catch-up after five minutes and carry outstanding work forward. Waiting
  another full window could let a live item expire. Retire damaged batches,
  keep the original wait and IDs of surviving items, and preserve a due flush
  when dropping an expired item.
- Reads only offer data. Only a claim marks a batch shown. Until completion,
  the same work can be offered again after a lost response or an expired
  claim. The receiver deduplicates work by original message ID, even after
  regrouping. A single claim holds each batch. Completing twice returns the
  same ACK. Recovery uses a fresh event ID with the same source ID.
- Expiry and withdrawal still stop delivery. Keep unacknowledged failures
  visible to the sender for intervention. Never process expired content,
  silently count a skipped item as handled, or extend authorization.

## What must pass

Run the same synthetic schedules on main and the candidate in real workerd.
Check ten individual receipts per schedule, five each way, and count duplicate
effects, duplicate ACKs and false ACKs. Include the unchanged live reference,
candidate alone, rollback, damaged and late items, a lost inbox or wake read,
a crash before ACK, duplicate claims, a lost completion response, the window
boundary and instant urgent delivery. Also test a failed save, lost transport,
prolonged missing ACKs, cleanup, restart and redelivery. Every candidate run
must deliver all ten live messages exactly once with no false ACKs.

## Release checks added after review

- Check all ten sender records after save, HTTP acceptance, claim and ACK.
  Fork the outstanding state and let it expire. All ten must then be flagged
  expired and unacknowledged with no invented receipts.
- Crash after the receiver commits its work and before it completes the claim.
  Reopen its SQLite database and run the same command using the original
  item ID. Repeat after regrouping. The local task handler stores its result
  and command record together. Jarvis and Friday must independently enforce
  this at their own work boundaries before rollout.
- Lose the claim reply immediately after commit. The original live Worker
  recovers only five of ten here. For this case use the tested Friday
  recovery build `a35763b92566173cf67b6e6b150cd68e581f88de`, which recovers
  all ten. That build predates urgent retries. It is only qualified here for
  the batch claim case.

## Operating limits

The sender sees `queued`, `receiver_confirmed` or `expired_unacknowledged`.
The ACK for a batch names the handled items. A receiver that handled an item
before expiry can report that time after expiry. The sender gets confirmation
without reopening the expired item. Skipped items never count.

Protect outstanding urgent and batched sends through their six-day hold
or the earliest hold in the batch. Older Workers honor that deadline. This preserves
the ACK if the Friday rollback build cleans up after 25 hours. On return,
settle the outbox before restoring the ordinary cleanup deadlines. Return
before that hold ends. No retention change extends permission to deliver.
The sender can inspect a confirmed ID for the seven-day replay period.

Missing authorizations, an exhausted daily wake allowance or a prolonged
outage can still delay a batch past expiry. The four early checks back off
from five to forty minutes. Unconfirmed items remain visible, even after
expiry, withdrawal or replacement by a newer update. When ordinary
cleanup runs, move terminal copies to a sender archive. They no longer
occupy the 100 live slots. Keep replacement links for collapsed updates.
The archive shares the existing 4 MiB store limit. Storage exhaustion rejects
writes explicitly. This change adds no automatic deletion of unconfirmed data.
