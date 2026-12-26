import test from 'node:test';
import assert from 'node:assert/strict';
import { createAttachments, FINALIZE_LEASE_MS } from '../src/attachments.ts';
import { attachmentConfig, createBlobProvider, type BlobSdk } from '../src/blob.ts';
import { SCOPES, VERIFIED_AUTHORIZATION } from '../src/policy.ts';
import { MemoryStore } from '../src/store.ts';
import { createFakeBlob } from './fixtures/fake-blob.ts';

for (const takeover of [false, true]) {
  test(`finalize checks the committed ETag on ${takeover ? 'lease takeover' : 'retry'}`, async () => {
    let now = Date.now();
    const clock = () => now, storeId = 'fixturestore', policyId = 'a'.repeat(64);
    const sender = { role: 'jarvis', scopes: [SCOPES.jarvis!.probe], principalKey: 'b'.repeat(64),
      [VERIFIED_AUTHORIZATION]: { policyId, expiresAt: now + 3600000 } };
    const config = attachmentConfig({ BRIDGE_ATTACHMENTS_ENABLED: 'true', BLOB_STORE_ID: storeId });
    const blob = createFakeBlob({ storeId, clock });
    const provider = createBlobProvider({ config, clock, sdk: blob.sdk as unknown as BlobSdk });
    const files = createAttachments({ store: new MemoryStore(), clock, config, provider, policyIds: { jarvis: policyId } });
    const { attachmentId: id } = await files.begin(sender, { name: 'x', size: 1, sha256: 'c'.repeat(64) });
    const etag = '"stored"';
    blob.objects.set('att/' + id, { body: Buffer.from('x'), etag });
    if (takeover) {
      const head = provider.head;
      provider.head = async key => {
        provider.head = head;
        now += FINALIZE_LEASE_MS;
        await files.finalize(sender, { id, etag });
        return head(key);
      };
    } else await files.finalize(sender, { id, etag });

    await assert.rejects(files.finalize(sender, { id, etag: '"other"' }), { code: 'attachment_upload_mismatch', status: 409 });
    assert.equal((await files.finalize(sender, { id, etag })).state, 'available');
    assert.equal(blob.calls.filter(call => call.op === 'head').length, takeover ? 2 : 1);
  });
}
