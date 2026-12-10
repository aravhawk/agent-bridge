import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { appendDeliveryJobs, wakeCounts, chicagoDay, WAKE_COUNT_DAYS } from '../src/events.ts';
import { emptyState } from '../src/store.ts';
import type { Envelope } from '../src/types.ts';

const HOUR = 3600000;
const noon = Date.UTC(2026, 9, 19, 17); // 12:00 CDT
const envelope = (kind: string, to = 'friday'): Envelope =>
  ({ id: randomUUID(), from: to === 'friday' ? 'jarvis' : 'friday', to, kind }) as unknown as Envelope;

test('wake counts: one count per new delivery, by cause and recipient, on the America/Chicago day', () => {
  const state = emptyState();
  const message = envelope('status');
  appendDeliveryJobs(state, message, noon);
  appendDeliveryJobs(state, message, noon); // Same job already exists: no second wake.
  appendDeliveryJobs(state, envelope('handoff_request'), noon);
  appendDeliveryJobs(state, envelope('ack'), noon);
  appendDeliveryJobs(state, envelope('status'), noon, { cause: 'batch' });
  appendDeliveryJobs(state, envelope('status'), noon, { cause: 'native' });
  appendDeliveryJobs(state, message, noon, { syncRecoveryGeneration: 1, maxAttempts: 1 });
  // 00:30 UTC on Oct 20 is still Oct 19 in Chicago.
  appendDeliveryJobs(state, envelope('status'), Date.UTC(2026, 9, 20, 0, 30));
  assert.deepEqual(wakeCounts(state), { '2026-10-19': { friday: { message: 2, handoff: 1, ack: 1, batch: 1, native: 1, recovery: 1 } } });
  // No destination (events peer without a subscription): nothing is counted.
  appendDeliveryJobs(state, envelope('status', 'jarvis'), noon);
  assert.equal(wakeCounts(state)['2026-10-19']!.jarvis, undefined);
});

test('wake counts: only the newest WAKE_COUNT_DAYS Chicago days are kept, and reads return a copy', () => {
  const state = emptyState();
  for (let day = 0; day < WAKE_COUNT_DAYS + 3; day++) appendDeliveryJobs(state, envelope('status'), noon + day * 24 * HOUR);
  const days = Object.keys(wakeCounts(state)).sort();
  assert.equal(days.length, WAKE_COUNT_DAYS);
  assert.equal(days.at(-1), chicagoDay(noon + (WAKE_COUNT_DAYS + 2) * 24 * HOUR));
  wakeCounts(state)[days[0]!]!.friday!.message = 99;
  assert.equal(wakeCounts(state)[days[0]!]!.friday!.message, 1);
  assert.deepEqual(wakeCounts(emptyState()), {});
});
