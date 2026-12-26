import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePeers, ConfigurationError } from '../src/config.ts';

test('peer IDs cannot alias the inherited constructor of a per-peer state map', () => {
  for (const peers of ['constructor:events,b:webhook', 'a:events,constructor:webhook']) {
    assert.throws(() => parsePeers(peers), ConfigurationError, peers);
  }
});

test('parsePeers rejects non-string, empty-entry and over-long peer IDs', () => {
  const max = 'a'.repeat(32), tooLong = 'a'.repeat(33);
  for (const value of [undefined, null, 42, ['a:events', 'b:webhook'], { a: 'events' }]) {
    assert.throws(() => parsePeers(value), ConfigurationError, String(value));
  }
  for (const peers of ['a:events,b:webhook,', ',a:events,b:webhook', 'a:events,,b:webhook', `${tooLong}:events,b:webhook`,
    'a:events,b:', ':events,b:webhook', 'a:Events,b:webhook']) {
    assert.throws(() => parsePeers(peers), ConfigurationError, peers);
  }
  assert.deepEqual(parsePeers(`${max}:events,b:webhook`).map(p => p.id), [max, 'b']);
  const peers = parsePeers('a:events,b:webhook');
  assert.ok(Object.isFrozen(peers) && Object.isFrozen(peers[0]) && Object.isFrozen(peers[1]));
});
