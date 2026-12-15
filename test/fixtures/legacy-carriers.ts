// Recreate carriers persisted by earlier Workers. Production no longer cuts a
// routine batch on a WAKE send/read. Old carriers still need the same claim,
// ACK, capacity, expiry and rollback coverage.
import { Bridge } from '../../src/bridge.ts';
import { attachRoom, cutBatch } from '../../src/sync.ts';
import { messageAccessAllowed } from '../../src/access.ts';
import { dailyMessage } from '../../src/messages.ts';

export class LegacyCarriers extends Bridge {
  override stageMessage(...args: Parameters<Bridge['stageMessage']>) {
    const result = super.stageMessage(...args);
    if (result.delivery === 'immediate' && !result.duplicate) {
      const state = args[0], m = state.messages[result.messageId]!;
      // Legacy carriers predate the sender outbox and urgent retries.
      delete state.senderOutbox?.[result.messageId];
      const batch = cutBatch(state, m.envelope.to, m.storedAt, { reason: 'wake', policyIds: this.messagePolicyIds });
      if (batch) m.syncBatchIds = [batch.envelope.id];
    }
    return result;
  }
  override syncBatches(...args: Parameters<Bridge['syncBatches']>) {
    const [state, m, role, now] = args;
    if (dailyMessage(m.envelope) && m.envelope.kind !== 'ack' && this.syncEnabled(role) &&
        state.receipts[m.envelope.id]?.state !== 'complete' && attachRoom(state, m) > 0 &&
        messageAccessAllowed(state, m, this.messagePolicyIds, now)) {
      const batch = cutBatch(state, role, now, { reason: 'read', policyIds: this.messagePolicyIds });
      if (batch) (m.syncBatchIds ||= []).push(batch.envelope.id);
    }
    return super.syncBatches(...args);
  }
}
