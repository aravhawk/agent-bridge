# Delivery guarantees and recovery

## Current guarantees

The bridge saves each accepted source before reporting success. WAKE uses
immediate dispatch. QStash drives two-hour SYNC batching and retries pending
publication. Transport acceptance alone cannot confirm handling. Completion
records the receipt and correlated ACK atomically. Batch items share one ACK.
An ACK is terminal.

A receiver must save its result or handoff by original ID. External effects
cannot commit atomically with the receipt. A lost reply or expired lease never
authorizes a second execution. Storage and retention are bounded. A full store
can reject new work and outages can delay delivery.

## Recovery

1. Inspect `bridge_status` by original ID. Check `needsAttention`, delivery
   state, and the batch ACK for grouped items. Retain unresolved evidence.
2. Restore [scheduled ticks](scheduler.md) and queue publication. Use
   `bridge_inbox_read` only for explicit recovery. Follow the [inbox rules](inbox-policy.md)
   for outstanding batches. Skip expired or withdrawn work.
3. Retry a lost completion with the same claim. If the outcome is uncertain,
   verify each original result before [operator reconciliation](configuration.md#reconciling-a-completed-effect).
   Leave missing evidence, expired authority or a lost claim unresolved.
4. Before rollback, verify compatibility with retained receipts, claims and
   capacity reservations. Keep one writer and preserve unresolved IDs.

## Acceptance criteria

Run the same synthetic schedules on main and the candidate in real workerd.
Check ten individual receipts per schedule, five each way, and count duplicate
effects, duplicate ACKs and false ACKs. Include the unchanged live reference,
candidate alone, rollback, damaged and late items, a lost inbox or wake read,
a crash before ACK, duplicate claims, a lost completion response, the window
boundary and instant urgent delivery. Also test a failed save, lost transport,
prolonged missing ACKs, cleanup, restart and redelivery. Report automatic confirmations separately from explicit reconciliation.
An unknown outcome must remain visible without a second effect or false ACK.
