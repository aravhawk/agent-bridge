import { DatabaseSync } from 'node:sqlite';
import { SQLiteStore } from '../../cloudflare/sqlite-store.ts';
import type { TransactionStorage } from '../../cloudflare/sqlite-store.ts';

export function sqlite(file = ':memory:', identity = 'test:postgres') {
  const db = new DatabaseSync(file);
  const storage: TransactionStorage = { sql: { exec(sql, ...values) {
    const statement = db.prepare(sql);
    if (/^\s*(SELECT|PRAGMA)/i.test(sql)) return { toArray: () => statement.all(...values) };
    statement.run(...values); return { toArray: () => [] };
  } }, transactionSync(fn) { db.exec('BEGIN IMMEDIATE'); try { const out = fn(); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; } } };
  return { db, store: new SQLiteStore(storage, identity) };
}
