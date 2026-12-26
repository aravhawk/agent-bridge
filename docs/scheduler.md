# Scheduled tick (Upstash QStash)

The bridge needs one external, periodic trigger: `POST /api/cron`. Each run
flushes SYNC batches that are due (America/Chicago even hours, the 2-hour
maximum wait, expiry), re-offers committed but unpublished batches, re-offers
overdue outbox jobs, and reports attachment status. Every run is idempotent:
extra, late or overlapping runs are no-ops or repeat harmless work.

Configure QStash to POST every five minutes. An alternate scheduler can use
GET or POST with the configured CRON_SECRET bearer. Signed requests must
pass signature verification even when a bearer is present.

## How a signed delivery is verified

QStash signs each delivery with a JWT in the `Upstash-Signature` header
(HS256, keyed by your current signing key; the next key is used during
rotation). The bridge verifies it with the existing `jose` dependency,
following the official receiver (`@upstash/qstash` `Receiver.verify`: current
key, then next key; issuer `Upstash`; `sub` equal to the destination; `body`
equal to the unpadded base64url SHA-256 of the raw body), with stricter rules:

| Check | Rule |
|---|---|
| Method | `POST` only for signed deliveries (`405` otherwise) |
| Body | Raw bytes, at most 1,024 (declared and streamed); must be exactly `{"kind":"bridge.scheduled-tick","v":1}`: static control metadata, never content |
| Algorithm | `HS256` only (no `none`, no other HMAC) |
| Keys | `QSTASH_CURRENT_SIGNING_KEY`, then `QSTASH_NEXT_SIGNING_KEY`; both required; no development keys, no key chosen by any header |
| Destination | `sub` must equal `BRIDGE_QSTASH_DESTINATION_URL` exactly (trusted configuration; the request URL is never used, since a proxy can change it) |
| Claims | `iss`, `sub`, `exp`, `nbf`, `iat`, `jti`, `body` all required; 5 s clock tolerance; lifetime at most 15 minutes; `iat` not in the future; bounded `jti` and `body` formats |
| Body binding | SHA-256 of the raw bytes, compared with `body` (trailing `=` ignored) |
| Withdrawal | After the awaits, the verifying key and destination must still be configured |
| Replay | An accepted `jti` is remembered until its token expires; a replay is `200 {"status":"duplicate_tick"}` and does nothing |
| Storage | Every check above happens before any database access |

`Upstash-Message-Id`, `Upstash-Schedule-Id` and `Upstash-Retried` are
unsigned and are never used for any decision or echoed. QStash's 10-minute
publish deduplication and the `jti` record are not business identity: the
database outbox, receipt leases and source message IDs remain the durable
truth, and every flush, publication and job is idempotent on those IDs.

Responses:

| Status | Meaning | QStash |
|---|---|---|
| `200` | Ran (or nothing due, or a duplicate tick) | done |
| `489` + `Upstash-NonRetryable-Error: true` | Bad signature, destination, body or size for this delivery | not retried (not billed again) |
| `503 scheduler_not_configured` | Keys or destination missing, or withdrawn mid-request | retried (bounded) |
| `503` with `status` `dispatch_pending`, `dispatch_unconfirmed`, `outbox_pending`, `attachment_cleanup_pending`, or `error` `flush_unavailable` | Work committed but not fully published or recorded | retried (bounded); the next tick also retries |
| `408 scheduler_body_timeout` | The 1 KiB body did not arrive within 5 s (cancelled before storage) | retried (bounded) |
| `408 scheduler_body_aborted` | The request was aborted while reading the body, before storage access | retried (bounded) |
| `405` | Wrong method | retried as a failure; a schedule is always POST |

## Schedule and retries

```sh
node scripts/qstash-schedule-plan.ts --dry-run --destination https://<host>/api/cron
```

| Setting | Value | Why |
|---|---|---|
| `Upstash-Cron` | `*/5 * * * *` (UTC) | Catch-up within 5 minutes; Chicago boundaries are computed by the bridge |
| `Upstash-Schedule-Id` | `bridge-tick-5m` | Re-creating updates the same schedule |
| `Upstash-Method` | `POST` | |
| Body | `{"kind":"bridge.scheduled-tick","v":1}` | Static control metadata |
| `Upstash-Retries` | `2` | At most 3 attempts per tick |
| `Upstash-Retry-Delay` | `min(60000, pow(2, retried) * 15000)` ms | 15 s, then 30 s: inside the 5-minute interval |
| `Upstash-Timeout` | `60s` | Matches the function's 60 s maximum |
| `Upstash-Label` | `bridge-tick` | Filtering in QStash logs and the DLQ |

## Outages and recovery

Overlapping ticks serialize. The next successful tick catches up missed
boundaries, republishes outstanding batches and recovers stranded work within
the daily cap. SYNC and digest share the two-hour schedule. Scheduler or queue
outages can delay delivery past two hours. Check failed deliveries and the
backlog after service resumes. WAKE and immediate ACK dispatch run independently.

- **Outbox backstop: bounded fairness.** Each run re-offers overdue outbox
  jobs to the native queue: pending jobs more than 10 minutes past due, and
  jobs whose lease has expired (at once). At most 100 per run, least recently
  offered first (a durable per-job rotation), so a larger backlog is worked
  through and every overdue job is offered within ceil(n / 100) runs; within
  a rotation round ACKs go first, then direct messages, then batch
  deliveries. This is fairness, not strict priority: a job offered in an
  earlier round waits behind jobs not yet offered. One job's publication
  failure does not stop the others; it is counted (`outboxFailed`) and makes
  the run a `503`; jobs left for later runs are counted (`outboxDeferred`).
- **Observability.** Responses carry counts only (`flushed`, `capped`,
  `dispatched`, `dispatchPending`, `outboxRescheduled`, `outboxFailed`,
  `outboxDeferred`, attachment counts),
  plus the Chicago boundary time. No token, key, URL or message content is
  returned or logged.
