import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { appendDeliveryJobs, wakeCounts, chicagoDay, WAKE_COUNT_DAYS } from '../src/events.ts';
import { emptyState } from '../src/store.ts';
import type { Envelope } from '../src/types.ts';

const HOUR = 3600000, DAY = 24 * HOUR;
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
  const late = Date.UTC(2026, 9, 20, 0, 30);
  appendDeliveryJobs(state, envelope('status'), late);
  assert.deepEqual(wakeCounts(state, late), { '2026-10-19': { friday: { message: 2, handoff: 1, ack: 1, batch: 1, native: 1, recovery: 1 } } });
  // No destination (events peer without a subscription): nothing is counted.
  appendDeliveryJobs(state, envelope('status', 'jarvis'), noon);
  assert.equal(wakeCounts(state, noon)['2026-10-19']!.jarvis, undefined);
});

test('wake counts: a calendar window of WAKE_COUNT_DAYS Chicago dates, also after a quiet gap; reads return a copy', () => {
  const state = emptyState();
  for (let day = 0; day < WAKE_COUNT_DAYS + 3; day++) appendDeliveryJobs(state, envelope('status'), noon + day * DAY);
  const last = noon + (WAKE_COUNT_DAYS + 2) * DAY, days = Object.keys(wakeCounts(state, last)).sort();
  assert.equal(days.length, WAKE_COUNT_DAYS);
  assert.equal(days.at(-1), chicagoDay(last));
  wakeCounts(state, last)[days[0]!]!.friday!.message = 99;
  assert.equal(wakeCounts(state, last)[days[0]!]!.friday!.message, 1);
  // Quiet for longer than the window: old activity is not reported, and the next write prunes it.
  const quiet = emptyState();
  appendDeliveryJobs(quiet, envelope('status'), Date.UTC(2026, 9, 1, 17));
  assert.deepEqual(wakeCounts(quiet, noon), {});
  appendDeliveryJobs(quiet, envelope('status'), noon);
  assert.deepEqual(quiet.wakeCounts, { '2026-10-19': { friday: { message: 1 } } });
  assert.deepEqual(wakeCounts(emptyState(), noon), {});
});

test('wake counts: malformed stored counters never block a delivery or leak into reads', () => {
  const state = emptyState();
  state.wakeCounts = { '2026-10-19': { friday: 'bad', jarvis: { ack: -1, message: 1.5, extra: 3 }, other: { message: 4 } }, junk: { friday: { message: 1 } } };
  assert.equal(appendDeliveryJobs(state, envelope('status'), noon).length, 1);
  assert.deepEqual(wakeCounts(state, noon), { '2026-10-19': { friday: { message: 1 } } });
  state.wakeCounts = [1, 2];
  appendDeliveryJobs(state, envelope('ack'), noon);
  assert.deepEqual(wakeCounts(state, noon), { '2026-10-19': { friday: { ack: 1 } } });
});

test('wake counts: Chicago calendar cutoff survives both daylight-saving transitions', () => {
  for (const [instant, expired, oldest] of [
    ['2026-03-09T00:30:00-05:00', '2026-03-01', '2026-03-02'],
    ['2026-11-02T23:30:00-06:00', '2026-10-25', '2026-10-26'],
  ] as const) {
    const state = emptyState(), now = Date.parse(instant);
    const count = { friday: { message: 1 } };
    state.wakeCounts = { [expired]: count, [oldest]: count };
    assert.deepEqual(wakeCounts(state, now), { [oldest]: count });
    appendDeliveryJobs(state, envelope('status'), now);
    assert.deepEqual(state.wakeCounts, { [oldest]: count, [chicagoDay(now)]: count });
  }
});
