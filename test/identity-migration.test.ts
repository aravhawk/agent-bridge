import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { emptyState, MemoryStore } from '../src/store.ts';
import { fingerprint, inventory, transfer, rollback } from '../scripts/identity-migration.ts';
import type { BridgeState } from '../src/types.ts';

const oldOwner = 'a'.repeat(64), newOwner = 'b'.repeat(64), mapping = { oldOwner, newOwner };
const secret = 'fixture-do-not-report';
function fixture() {
  const task = { ownerKey: oldOwner, revision: 4, epoch: 2, phase: 'queued', lease: null, description: secret,
    commands: { peer: { through: 2, recent: [{ id: 'command', sequence: 2, hash: oldOwner, result: { text: secret } }] } } };
  const snapshot = { ...emptyState(),
    collaboration: { version: 1, tasks: { open: { ...task, id: 'open' }, closed: { ...task, id: 'closed', phase: 'succeeded' } },
      noticeLinks: { notice: { taskId: 'open', ownerKey: oldOwner } } },
    messages: { msg: { envelope: { id: 'msg', text: secret }, hash: oldOwner, authorization: { expiresAt: 1 } },
      ack: { envelope: { id: 'ack', kind: 'ack', correlationId: 'msg' }, hash: newOwner, authorization: { expiresAt: 2 } } },
    receipts: { msg: { state: 'complete', claimId: secret, ackMessageId: 'ack' } },
    jobs: { job: { id: 'job', messageId: 'msg', state: 'accepted', body: secret } },
    attachments: { records: { file: { id: 'file', owner: oldOwner, key: secret, expiresAt: 3 } } },
    subscriptions: { sub: { id: 'sub', status: 'unsubscribed', owner: oldOwner, sealed: secret } },
    resourceDenials: { [oldOwner]: { deniedAt: 12 } }, legacyUnresolved: { missing: { recoveryState: 'needs_reconciliation' } },
  } as unknown as BridgeState;
  return { snapshot, digest: fingerprint(snapshot) };
}

test('offline inventory preserves source bytes, reports evidence and suppresses private fields and parse errors', () => {
  const dir = mkdtempSync(join(tmpdir(), 'bridge-inventory-'));
  try {
    const file = join(dir, 'state.json'), { snapshot } = fixture(), raw = JSON.stringify(snapshot);
    const run = () => spawnSync(process.execPath, ['scripts/identity-dry-run.ts', file, oldOwner, newOwner], { encoding: 'utf8' });
    writeFileSync(file, raw);
    const result = run();
    assert.equal(result.status, 0);
    assert.equal(readFileSync(file, 'utf8'), raw);
    assert.ok(!(result.stdout + result.stderr).includes(secret));
    const report = JSON.parse(result.stdout);
    assert.equal(report.messages[1].correlationId, 'msg');
    assert.equal(report.receipts[0].ack, 'ack');
    assert.equal(report.tasks[0].proposedOwner, newOwner);
    assert.equal(report.tasks[1].proposedOwner, oldOwner);
    assert.deepEqual(report.noticeLinks, [{ messageId: 'notice', taskId: 'open', owner: oldOwner }]);
    assert.equal(report.attachments[0].owner, oldOwner);
    assert.equal(report.subscriptions[0].status, 'unsubscribed');
    assert.equal(report.revocations[0].deniedAt, 12);
    assert.equal(report.unresolved.legacy[0].id, 'missing');
    writeFileSync(file, secret);
    const bad = run();
    assert.equal(bad.status, 1);
    assert.ok(!(bad.stdout + bad.stderr).includes(secret));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test('one concurrent transfer commits, preserving all evidence and reversing only from a verified checkpoint', async () => {
  const cp = fixture(), store = new MemoryStore(cp.snapshot);
  const results = await Promise.allSettled([transfer(store, cp, mapping), transfer(store, cp, mapping)]);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  const expected = structuredClone(cp.snapshot);
  expected.collaboration!.tasks.open!.ownerKey = newOwner;
  expected.collaboration!.noticeLinks!.notice!.ownerKey = newOwner;
  const { identityMigration, ...actual } = store.snapshot();
  assert.deepEqual(actual, expected);
  assert.equal(inventory(store.snapshot(), mapping).revision, 1);
  const restarted = new MemoryStore(store.snapshot());
  await assert.rejects(rollback(restarted, { ...cp, digest: newOwner }), /unverified_snapshot/);
  assert.equal((await rollback(restarted, cp)).revision, 2);
  const { identityMigration: rolledBack, ...restored } = restarted.snapshot();
  assert.deepEqual(restored, cp.snapshot);
  await assert.rejects(transfer(restarted, cp, mapping), /stale_checkpoint/);
});

test('tampering, conflicting links and new writes fail closed without partial restoration', async () => {
  const cp = fixture(), store = new MemoryStore(cp.snapshot);
  await assert.rejects(transfer(store, { ...cp, digest: newOwner }, mapping), /unverified_snapshot/);
  await transfer(store, cp, mapping);
  await store.transaction(s => { s.messageIds = { later: { hash: newOwner, kind: 'message', until: 123 } }; });
  const before = store.snapshot();
  await assert.rejects(rollback(store, cp), /rollback_conflict/);
  assert.deepEqual(store.snapshot(), before);
  cp.snapshot.collaboration!.noticeLinks!.notice!.ownerKey = newOwner;
  cp.digest = fingerprint(cp.snapshot);
  const conflict = new MemoryStore(cp.snapshot);
  await assert.rejects(transfer(conflict, cp, mapping), /notice_owner_mismatch/);
  assert.deepEqual(conflict.snapshot(), cp.snapshot);
});
