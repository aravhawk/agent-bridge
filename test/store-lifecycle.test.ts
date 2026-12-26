import test from 'node:test';
import assert from 'node:assert/strict';
import { emptyState, MemoryStore, PostgresStore } from '../src/store.ts';
import type { StorePool } from '../src/store.ts';
import { FencedPostgresStore } from '../cloudflare/postgres-migration.ts';
import { sqlite } from './fixtures/sqlite.ts';

const identity = 'test:postgres', keyId = 'a'.repeat(64);
function postgres(fenced: boolean, failRollback = false) {
  const releases: unknown[] = [], statements: string[] = [];
  const client = {
    async query(sql: string) {
      statements.push(sql);
      if (sql === 'ROLLBACK' && failRollback) throw Error('fixture rollback failure');
      if (sql.includes('bridge_authority')) return { rows: [{ mode: 'active', identity, key_id: keyId }] };
      return { rows: [{ document: emptyState(), revision: '1' }] };
    },
    release(discard?: boolean) { releases.push(discard); },
  };
  const pool = { connect: async () => client } as unknown as StorePool;
  return { store: fenced ? new FencedPostgresStore(pool, identity, keyId) : new PostgresStore(pool), releases, statements };
}

for (const fenced of [false, true]) test('discard the Postgres client only when rollback fails, fenced=' + fenced, async () => {
  for (const failRollback of [true, false]) {
    const { store, releases, statements } = postgres(fenced, failRollback);
    await assert.rejects(store.transaction(() => { throw Error('fixture'); }), { code: 'storage_unavailable' });
    assert.equal(statements.at(-1), 'ROLLBACK');
    assert.deepEqual(releases, [failRollback ? true : undefined]);
  }
});

test('forbidden async transitions roll back and observe late rejections on every store', async t => {
  const memory = new MemoryStore(), disk = sqlite(), pg = [postgres(false), postgres(true)];
  t.after(() => disk.db.close());
  disk.store.seedForTest(emptyState(), 1, keyId);
  for (const store of [memory, disk.store, ...pg.map(p => p.store)]) {
    const pending = Promise.withResolvers<void>();
    await assert.rejects(store.transaction(state => {
      state.schedulerTicks = { marker: 1 };
      return pending.promise;
    }), { code: 'async_storage_operation_forbidden' });
    pending.reject(Error('late transition failure'));
  }
  // Give Node a turn to report any unhandled rejection to the test runner.
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(memory.snapshot(), emptyState());
  assert.equal(disk.store.status().revision, 1);
  for (const { statements } of pg) assert.equal(statements.at(-1), 'ROLLBACK');
});

test('an uncloneable result cannot commit a rejected MemoryStore transaction', async () => {
  const store = new MemoryStore();
  await assert.rejects(store.transaction(state => {
    state.schedulerTicks = { marker: 1 };
    return () => {};
  }), { name: 'DataCloneError' });
  assert.deepEqual(await store.transaction(state => state), emptyState());
});
