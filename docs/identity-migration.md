# Offline identity migration

The server does not load these scripts. They contain no connection or deployment configuration.
Use only an isolated, access-controlled copy for rehearsal. Keep the full snapshot encrypted at rest.
The report contains identifiers and hashes and should also stay private.

## Review

1. Verify both owner identities out of band. Derive each task owner key using the same calculation
   as createTaskAccess in src/task-access.ts (SHA-256 of the JSON array containing
   "bridge-task-owner/v1", the exact issuer, and the lowercase SHA-256 subject pin).
   These keys differ from the resource principal hashes used for attachment and subscription ownership.
2. Export the v1 BridgeState document. Run
   `node scripts/identity-dry-run.ts snapshot.json OLD_OWNER_KEY NEW_OWNER_KEY`.
   The CLI only reads a local file. It accepts no connection string or credentials.
3. Compare retained hashes, receipts, ACK links, active claims, jobs, batches, open commands,
   unresolved sources, notice ownership, revocations and tombstones. Reconcile conflicts and
   external decision intents first. Only queued, blocked or reconciliation-required tasks without
   a lease matching the old owner are candidates. Review the entire proposed set.
4. Retain the checkpoint digest independently. Read back and decrypt the protected snapshot
   and verify its fingerprint before authorizing any transfer.

## Transaction and rollback

A future operator must separately stop new sends, drain work under the original authority,
fence external delivery to one generation, and verify the correct instance and store.
The lock covers a single transaction. It cannot pause already issued webhooks or queue jobs.

An explicitly invoked operator program can import transfer and rollback from
scripts/identity-migration.ts. Supply a Store implementing the exclusive synchronous
transaction contract (for example the PostgreSQL aggregate row lock). Never use an
unlocked read/replace pair. Pass the read-back snapshot and independently retained
digest as checkpoint, and the reviewed oldOwner and newOwner keys as mapping.

```ts
await transfer(store, checkpoint, mapping);
```

The transaction checks the full checkpoint under lock, changes eligible task and matching
notice link owners, and commits an identityMigration revision and content fingerprints.
Competing transfers from the same checkpoint fail. No grant, subscription, attachment,
revocation, historical message, receipt, task journal or lease is renewed or rebound.

Before any subsequent write, the inverse operation is
`await rollback(store, checkpoint)`. It verifies both fingerprints and revision, restores
collaboration and advances the marker. After intervening changes it refuses restoration.
Keep admission fenced, preserve newer writes and reconcile with a reviewed forward repair.
Never overwrite the state from an old backup. Fresh native subscription verification,
attachment policy review, activation and routing are separate cutover steps.
