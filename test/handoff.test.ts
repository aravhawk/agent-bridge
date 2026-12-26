import test from 'node:test';
import assert from 'node:assert/strict';
import { handoff, type MigrationControl } from '../cloudflare/handoff.ts';
import { emptyState } from '../src/store.ts';
import { sqlite } from './fixtures/sqlite.ts';

const key = 'a'.repeat(64);
function fixture(t: test.TestContext) {
  const source = sqlite(), target = sqlite(':memory:', 'test:cloudflare');
  t.after(() => { source.db.close(); target.db.close(); });
  source.store.seedForTest(emptyState(), 5, key);
  const control = (store: typeof source.store): MigrationControl => ({
    identity: store.identity, status: () => store.status(), inspect: r => store.inspect(r),
    validateCapacity: d => store.validateCapacity(d), freeze: (r, id) => store.freeze(r, id),
    importFrozen: transfer => store.importFrozen(transfer, key), activate: (id, r) => store.activate(id, r),
  });
  return { source: control(source.store), target: control(target.store), destination: target.store };
}

test('an ineligible rollback destination leaves the source writable', async t => {
  const { source, target, destination } = fixture(t);
  destination.seedForTest(emptyState(), 5, key);
  destination.freeze(5, source.identity);
  await assert.rejects(handoff(source, target, 5), /migration_destination/);
  assert.equal((await source.status()).mode, 'active');
});

test('a lost activation reply reconciles the same handoff after a destination write', async t => {
  const { source, target, destination } = fixture(t);
  const result = await handoff(source, { ...target, async activate(id, revision) {
    await target.activate(id, revision);
    await destination.transaction(state => { state.fixture = 1; });
    throw Error('lost reply');
  } }, 5);
  assert.equal(result.revision, 7);
  assert.deepEqual(result, await handoff(source, target, 5));
});
