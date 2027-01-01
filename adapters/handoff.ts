import { createHash } from 'node:crypto';
import { BridgeError } from '../src/policy.ts';
import type { Transfer } from './sqlite-store.ts';
export interface AuthorityStatus {mode:string;revision?:number;epoch?:string;keyId?:string;handoff?:string|null}
export interface MigrationControl {
 identity:string;
 status():AuthorityStatus|Promise<AuthorityStatus>;
 inspect(revision:number):{document:string;revision:number}|Promise<{document:string;revision:number}>;
 validateCapacity(document:string):Promise<void>;
 freeze(revision:number,target:string):Transfer|Promise<Transfer>;
 importFrozen(transfer:Transfer):unknown|Promise<unknown>;
 activate(handoff:string,revision:number):unknown|Promise<unknown>;
}
// Private operator-process coordinator. Never logs, persists or returns document
// bytes to a public route. Lost replies retry only the same immutable operation.
export async function handoff(source:MigrationControl,target:MigrationControl,revision:number) {
 const before=await source.status();
 if(before.mode==='active') {
  const preview=await source.inspect(revision);await target.validateCapacity(preview.document);
  // Export is irreversible. A fresh transfer needs a dormant destination
  // or an older export on the reverse path. Retries may already be staged.
  const {mode,revision:previous,keyId}=await target.status();
  if (mode !== 'dormant' && (!before.keyId || !keyId || before.keyId !== keyId))
   throw new BridgeError('migration_identity_invalid',503);
  const rollback=mode==='exported'&&previous!==undefined&&Number.isSafeInteger(previous)&&previous<revision;
  if(mode!=='dormant'&&!rollback)
   throw new BridgeError('migration_destination_not_ready',503);
 }
 const transfer=await source.freeze(revision,target.identity);
 const activated=(s:AuthorityStatus):s is AuthorityStatus & {revision:number} =>
  s.mode==='active'&&s.handoff===transfer.handoff&&s.keyId===transfer.keyId&&
  s.revision!==undefined&&Number.isSafeInteger(s.revision)&&s.revision>revision;
 const prior=await target.status();
 if(activated(prior))
  return {revision:prior.revision,checksum:transfer.checksum,handoff:transfer.handoff};
 await target.validateCapacity(transfer.document);
 // An ambiguous import is safe to replay, but an unavailable target never
 // permits old-source activation or automatic fallback.
 try{await target.importFrozen(transfer);}catch{await target.importFrozen(transfer);}
 const staged=await target.status();
 if(staged.mode!=='frozen'||staged.revision!==revision||staged.keyId!==transfer.keyId||staged.handoff!==transfer.handoff)
  throw new BridgeError('migration_destination_not_frozen',503);
 try{await target.activate(transfer.handoff,revision);}catch{
  const actual=await target.status();
  if(!activated(actual)||actual.epoch!==staged.epoch)
   throw new BridgeError('migration_activation_uncertain',503);
  return {revision:actual.revision,checksum:transfer.checksum,handoff:transfer.handoff};
 }
 return {revision:revision+1,checksum:transfer.checksum,handoff:transfer.handoff};
}

// Bind the paused deployment check to this exact authority. Neither the
// subscription key nor its fingerprint crosses the public health endpoint.
export function bindingDigest(identity:string, keyId:string, nonce:string, epoch?:string, revision?:number) {
  return createHash('sha256').update(JSON.stringify(['bridge-runtime-v1', identity, keyId, nonce, epoch, revision])).digest('hex');
}
