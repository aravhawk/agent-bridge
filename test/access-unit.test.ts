import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { resourceDenied, testEnvelopeAllowed } from '../src/access.ts';
import { EVENTS_PEER, counterpart } from '../src/config.ts';
import type { Envelope, Role } from '../src/types.ts';

const owner = 'a'.repeat(64);

test('resourceDenied fails closed on malformed denial state', () => {
  assert.equal(resourceDenied({}, owner), false);
  assert.equal(resourceDenied({ resourceDenials: {} as never }, owner), false);
  assert.equal(resourceDenied({ resourceDenials: { [owner]: {} } as never }, owner), true);
  for (const bad of [null, [], 'x', 1, true]) assert.equal(resourceDenied({ resourceDenials: bad as never }, owner), true, String(bad));
});

test('resourceDenied ignores inherited keys', () => {
  assert.equal(resourceDenied({ resourceDenials: {} as never }, 'constructor'), false);
  assert.equal(resourceDenied({ resourceDenials: {} as never }, '__proto__'), false);
});

test('testEnvelopeAllowed only accepts matching probe or ack envelopes', () => {
  const id = 'abcdef01-2345-4678-9abc-def012345678';
  const sender = EVENTS_PEER as Role, recipient = counterpart(sender);
  const probe = { kind: 'probe', id, from: sender, to: recipient } as unknown as Envelope;
  const ack = { kind: 'ack', correlationId: id, from: recipient, to: sender } as unknown as Envelope;
  assert.equal(testEnvelopeAllowed(probe, id, sender), true);
  assert.equal(testEnvelopeAllowed(ack, id, sender), true);
  // Wrong probe id, direction, kind, or malformed id all fail closed.
  assert.equal(testEnvelopeAllowed(probe, randomUUID(), sender), false);
  assert.equal(testEnvelopeAllowed({ ...probe, from: recipient, to: sender } as Envelope, id, sender), false);
  assert.equal(testEnvelopeAllowed({ ...ack, from: sender, to: recipient } as Envelope, id, sender), false);
  assert.equal(testEnvelopeAllowed({ ...probe, kind: 'message' } as Envelope, id, sender), false);
  assert.equal(testEnvelopeAllowed(probe, id.toUpperCase(), sender), false);
  assert.equal(testEnvelopeAllowed(probe, null, sender), false);
  assert.equal(testEnvelopeAllowed(null, id, sender), false);
  assert.equal(testEnvelopeAllowed(probe, id, 'nobody' as Role), false);
});
