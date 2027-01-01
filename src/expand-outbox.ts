import { BridgeError } from './error.ts';
import type { BridgeState } from './types.ts';

// A pre-reservation version can have committed a claim with only a few
// hundred bytes left. In that case a duplicate outbox envelope can point to
// its identical, same-ID source in this same atomic document. Expand it
// before every operation, including retention, so deleting a source always
// materializes the still-unconfirmed sender copy. Never fold archive data.
export function expandOutbox(state: BridgeState): void {
  for (const [id, entry] of Object.entries(state.senderOutbox ?? {})) {
    if (!('envelopeRef' in entry)) continue;
    const source = state.messages[id];
    if (entry.envelopeRef !== id || entry.envelope || source?.envelope.id !== id || source.hash !== entry.hash)
      throw new BridgeError('storage_version_mismatch', 503);
    entry.envelope = structuredClone(source.envelope) as typeof entry.envelope;
    Reflect.deleteProperty(entry, 'envelopeRef');
  }
}
