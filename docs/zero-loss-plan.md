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
- Send urgent messages immediately. Retry work that definitely never left
  the Worker using the one-minute check and scheduler backup. Before calling
  either transport, durably flag the original ID. A crash between this write
  and the call can require manual review even when nothing was sent.
  No current receiver proves non-execution through an HTTP response alone.
  A reset, timeout, missing response, HTTP error or accepted wake without an
  ACK leaves the sender with `uncertain`, `unacknowledged: true`,
  `needsAttention: true` and `reconciliation: urgent`. No timer can clear it.
  Each subscribed destination can receive its initial event pointer until
  the first claim. All callbacks share one claim for the original work.
- Group routine and digest messages on Chicago's fixed two-hour boundaries.
  Urgent sends leave that window alone. For a lost batch, try an earlier
  catch-up after five minutes and carry outstanding work forward. Waiting
  another full window could let a live item expire. Retire damaged batches,
  keep the original wait and IDs of surviving items, and preserve a due flush
  when dropping an expired item.
- Batch notifications point to data. Receivers must claim before working.
  A lost read remains eligible for recovery. A claim records a hold on each
  original ID, including attached batches. These items show `reconciliation:
  batch`. Lease expiry, damage, a new carrier or a new batch cannot clear a
  hold. Fresh items can still progress. Completing twice returns the same ACK.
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
prolonged missing ACKs, cleanup, restart and redelivery. Report automatic confirmations separately from explicit reconciliation.
An unknown outcome must remain visible without a second effect or false ACK.

## Release checks added after review

- Interrupt a non-idempotent receiver after the effect, including loss of
  the HTTP reply and a crash after acceptance. Check each ID again after the
  retry period, restart and cleanup. Verify no second invocation or false ACK.
- Check the original task command ID and its mandatory notice. A durable
  command record allows re-entry for the same inputs. A local journal alone
  cannot establish the outcome of an external effect.
- Run the candidate, guarded fallback and candidate again on the same store.
  The historical live build and unmodified Friday build are controls only.

## Reconciliation and rollback

HTTP acceptance permits the first claim. Once a claim has committed, a lost
reply or an expired lease cannot give a later callback permission to run the
work again. This applies to direct urgent messages and direct batches too.

Look up the receiver's durable result by original ID, including each item of
a batch. If it proves the exact work happened, an operator may authorize the
original claimant to finish that receipt without repeating any work. See
[configuration](configuration.md#reconciling-a-completed-effect). This grants
no execution lease. A lost claim ID, an unverified result or expired message
authority leaves the work unresolved and visible to the sender.

Each retention transaction checks for retained direct messages admitted by
older code before pruning. It records unresolved original IDs, expiry and
recovery state in `legacyUnresolved`. This includes arrivals after an initial
inventory. While older claims are underfunded, a retained original can
stand in for a new index entry as described below. Matching confirmations
clear entries. The register grants no access and schedules no work. It
cannot reconstruct data already pruned by an old writer. No public enumeration
or live reconciliation is enabled.

Use the historical dependencies prepared by the Worker qualification step in
`.github/workflows/ci.yml`. Run `sh scripts/rollback/build.sh "$recovery" "$output"`
from the repository root with the rebuilt a35763b directory and an unused
absolute output path. This applies the shared-state and recovery patch to an
archive of that exact revision and verifies the pinned Worker digest. Set
`BRIDGE_FALLBACK_DIR` to the output alongside the three existing reference
directories to exercise the guarded transitions. A settings change alone
cannot supply this guard.

## Operating limits

The sender sees `queued`, `uncertain`, `receiver_confirmed` or `expired_unacknowledged`.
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
occupy dispatch slots. Keep replacement links for collapsed updates.
The archive shares the existing 4 MiB store limit. Storage exhaustion rejects
writes explicitly. This change adds no automatic deletion of unconfirmed data.

## Space for receipts during a rollout

Both replacement builds count the bytes in the durable document and reserve
room for each outstanding claim, its completion, the correlated ACK, the
return jobs and the ACK's terminal receipt. The writer recomputes the total
under the same lock as a send, flush or completion. It includes work that
arrived under the previous version. If a new message would exceed 4 MiB, the
write fails explicitly before admission. An early queue callback for that ID
cannot find work to dispatch. A retry of a committed completion returns its
existing ACK.

The batch limit is 100 original items across the carrier and all attached
batches, with at most 32 batch IDs. Both builds leave excess work in its
existing queue or batch for the next eligible window. They keep uncertain
work fenced by original ID. Each skipped item stays unconfirmed.

A previous writer could leave less than one ACK's worth of free space. If
that happens the writer can store an identical outbox envelope as a reference
to its original in the same row. It checks the ID, hash and exact envelope
before folding. Every write expands references first, so normal retention
still preserves the sender's copy. While over budget, new admissions stop,
and a new claim must leave enough space to complete all claims. If even
lossless sharing cannot fit a write, it fails explicitly and requires operator
reconciliation. Never discard items to make space.

The storage invariant is `stored bytes + prerequisites + outstanding work
≤ 4,194,304`. Count UTF-8 bytes of the serialized row, including normalized
and JSON-escaped queue keys. Prerequisites include recording
old IDs and ACKs, updating expired holds, presenting claimed batches,
restoring retention deadlines and sending return ACKs. Writing those fields
spends the allowance already reserved for them. An expired batch that
still has a claim must retain the hold on each original item.

An older row may start above that budget. Compare the same compact form
before and after each write. The stored row itself must always fit, and
the excess over the budget cannot increase. Protect prerequisites and
already claimed work first. If those alone exceed available space, take
no new receiver leases. A write that increases stored bytes plus prerequisites
must complete an existing claim and strictly reduce both outstanding claim
cost and the protected shortfall.

During that shortage, a retained original with the same ID and expiry can
stand in for a new inventory entry. A previously completed receipt
and its matching ACK can stand in for a new copy of their proof. Keep both
costs reserved. Existing holds, new completions and previously saved proofs
stay recorded. The next retention pass scans the originals again and
must save the entry in the same transaction that removes an unresolved
source. If the write cannot fit, the whole transaction fails. Checking a
status or replaying a completion never authorizes a second effect.

Build the fallback from the same reviewed revision as the candidate.
The rollback recipe applies both patches to a35763b and includes the shared
reservation code. Only the matching rebuilt fallback understands this storage
format and enforces the 100-item limit. Do not revert to the old guarded
bundle or the earlier capacity candidate. Check the pinned bundle digest,
run the persistent Worker tests and coordinate both artifacts before cutover.

### Reading a claim when space is short

An exact read of an existing claim must be able to spend its own presentation
allowance. When the expanded document and its obligations exceed the bound,
both builds restrict that read to the requested work. They still check the
recipient, authority, batch contents and prior holds. They leave unrelated
expiry, native recovery and additional offers to independent queue operations.
The scheduler can reclaim those originals once completion releases space.
Lease expiry alone cannot authorize a second attempt at an uncertain effect.

Both builds try queue maintenance under the writer lock. If the storage
check rolls it back on an already overcommitted row, the retry takes a
fresh lock and leaves the queue unchanged. While claims are underfunded,
maintenance may retire a carrier only if the compact row does not grow
or the result fully funds protected work. Pruning after carrier expiry
preserves that expiry as the earliest possible requeue time. Earlier
damage still reserves immediate recovery for every eligible survivor. A deferred inbox
read or scheduled flush returns `deferredForCapacity`. An empty result with
that flag means work may still be waiting. The scheduler normally commits
rotation before publishing. The read-only retry offers only ACKs, one
page per five-minute interval, and reports skipped jobs in `outboxDeferred`.
The next tick considers those same jobs again. If even protected work
cannot fit, the write still fails explicitly and needs reconciliation.

For an older batch, a matching parent receipt and ACK must identify the
same carrier, item and handled disposition. A live item has its own receipt.
A late report carries the time it was handled. Keep the original evidence
and charge the cost of a separate confirmation until the copy fits. The
transaction that removes the original evidence must preserve the proof.
A skipped item never acquires one. A missing item can retire a damaged
carrier immediately, so budget every eligible survivor for requeue even
when it expires before the old carrier.

The combined Worker test starts with 180,000 physical bytes free, a partial
legacy index (4 of 80 IDs), a 100-item claim before its first read and an
unclaimed 10-item carrier expiring at the same time. It checks the physical
limit and both deficits on the stored JSON in each rollout order. Completion
must pay down the protected deficit. The next tick must recover exactly the
ten other IDs, with no ACK for any of them.

These are example byte changes measured on local synthetic Workers and a
three-subscription retry fixture. Positive values consume space. The reserve
column includes the protected portion, so add it only once. The rows cover
separate fixtures and are not cumulative. IDs, timestamps and input keys
can change the counts.

| Transition | Stored bytes | Reserve bytes | Required behavior under pressure |
| --- | ---: | ---: | --- |
| Initialize ten missing holds on an expired or previously reclaimed claim | +250 | −250 | Record every hold, including on reclaimed originals |
| Initialize with 76 missing index entries and their sources intact | 0 | 0 | Keep existing entries and defer only redundant copies |
| Admit one urgent message with room | +2,267 | +17,915 | Refuse unfunded intake atomically (0, 0) |
| Claim a single-item carrier before reading | +234 | −9,825 | Grant a new lease only when protected work fits |
| Retire an expired claimed batch with its originals already fenced | +28 | −31 for the timestamp alone | Release the expired carrier allowance and keep every hold |
| Defer an overdue non-ACK job with no room for rotation | 0 | 0 | Leave the job pending and report it before publishing anything |
| Defer a redundant legacy batch confirmation | 0 | 0 | Keep its cost reserved and preserve the source ACK |
| Repeat an urgent or batch claim after the lease expires | 0 | 0 | Leave uncertain work fenced |
| Read 100 claimed items on candidate, then switch to fallback | +13,949 | −18,559 | Present the claim, defer unrelated requeue. Fallback reread costs zero |
| Read the same claim first on fallback | +8,574 | −13,184 | Preserve the remaining retention allowance |
| Reread on candidate after fallback | +5,375 | −5,375 | Apply retention without increasing debt |
| Complete on fallback after candidate read | +98,715 | −222,031 | Persist one ACK and all 100 dispositions |
| Complete on candidate after fallback read | +98,879 | −222,146 | Reduce the protected deficit in this order too |
| Repeat completion on candidate | −5,260 | −115 | Restore retention and return the same ACK |
| Deliver the return ACK | +190 | −874 | Spend the reserved job allowance |
| First pre-dispatch urgent retry | +2,718 | −3,301 | Retry only when safe. Later replacement releases 160 and reserves 70 |
| Reclaim the ten unrelated originals after completion on fallback | +4,148 | −233,608 | Put each original in one replacement batch |
| Retention after 25 hours in that rollout order | −168,116 | −611,139 | Keep confirmation proof and unresolved inventory |
