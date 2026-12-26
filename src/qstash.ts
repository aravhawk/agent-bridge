import { createHash } from 'node:crypto';
import { jwtVerify } from 'jose';
import { BridgeError } from './policy.ts';
import type { JWTPayload } from 'jose';
import type { BridgeState, Millis } from './types.ts';

export type QStashConfig = { valid: true; current: string; next: string; destination: string } | { valid: false };
export interface VerifiedTick { key: string; jti: string; expiresAt: Millis }

// Upstash QStash scheduled trigger for POST /api/cron (provider-specific
// authentication; the flush route itself stays scheduler-neutral and still
// accepts the CRON_SECRET bearer). Implemented with the existing `jose`
// dependency instead of the QStash SDK, following its Receiver semantics
// (current key, then next key; issuer "Upstash"; `sub` equal to the
// destination URL; `body` = SHA-256 of the raw body, unpadded base64url),
// and stricter: HS256 only, every claim required and bounded, the
// destination always checked against trusted configuration (never derived
// from the request URL, which a proxy can change), no development keys, and
// an exact static control body. Upstash-Message-Id, Upstash-Schedule-Id and
// Upstash-Retried are unsigned and never used for any decision.

// The only body a schedule may carry: static control metadata, no content.
export const QSTASH_TICK_BODY = '{"kind":"bridge.scheduled-tick","v":1}';
export const MAX_TICK_BODY_BYTES = 1024;
export const MAX_SIGNATURE_BYTES = 4096;
export const CLOCK_TOLERANCE_S = 5;
// QStash tokens last 5 minutes by default; anything claiming longer is refused.
export const MAX_TOKEN_LIFETIME_S = 15 * 60;
const KEY = /^[\x21-\x7e]{16,256}$/;
const JWS = /^[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}$/;
const JTI = /^[A-Za-z0-9_.:-]{1,128}$/;
const BODY_HASH = /^[A-Za-z0-9_-]{43}=?$/;
type FailureStage = 'body_read' | 'signature_shape' | 'jose_verification' | 'claim_bounds' | 'body_validation';
type ClaimName = 'iss' | 'sub' | 'exp' | 'nbf' | 'iat' | 'jti' | 'body';
type FailureCategory = 'not_attempted' | 'verified' | 'signature_mismatch' | 'subject_invalid' | 'issuer_invalid' |
  'required_claim_missing' | 'time_invalid' | 'expired' | 'claim_invalid' | 'algorithm_disallowed' | 'token_invalid' |
  'unknown' | 'claim_bounds_invalid' | 'token_lifetime_exceeded' | 'body_mismatch';
type Slot = 'current' | 'next';
type SlotDiagnostic = { category: FailureCategory; claim: ClaimName | null };
export const MAX_DIAGNOSTIC_BYTES = 512;

// Read only own data properties: no getters, prototypes, toJSON, message,
// stack, cause or payload. Even proxy descriptor traps are contained.
function ownData(error: unknown, key: string): unknown {
  try {
    if (!error || (typeof error !== 'object' && typeof error !== 'function')) return undefined;
    return Object.getOwnPropertyDescriptor(error, key)?.value;
  } catch { return undefined; }
}
function claimName(value: unknown): ClaimName | null {
  switch (value) {
    case 'iss': case 'sub': case 'exp': case 'nbf': case 'iat': case 'jti': case 'body': return value;
    default: return null;
  }
}
export function projectQStashJoseFailure(error: unknown): SlotDiagnostic {
  const claim = claimName(ownData(error, 'claim'));
  switch (ownData(error, 'code')) {
    case 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED': return { category: 'signature_mismatch', claim: null };
    case 'ERR_JWT_EXPIRED': return { category: 'expired', claim };
    case 'ERR_JOSE_ALG_NOT_ALLOWED': return { category: 'algorithm_disallowed', claim: null };
    case 'ERR_JWT_INVALID': case 'ERR_JWS_INVALID': return { category: 'token_invalid', claim: null };
    case 'ERR_JWT_CLAIM_VALIDATION_FAILED':
      return { category: ownData(error, 'reason') === 'missing' ? 'required_claim_missing' : claim === 'sub' ? 'subject_invalid'
        : claim === 'iss' ? 'issuer_invalid' : claim === 'exp' || claim === 'nbf' || claim === 'iat' ? 'time_invalid' : 'claim_invalid', claim };
    default: return { category: 'unknown', claim: null };
  }
}
export function createQStashFailureDiagnostic(write: (line: string) => void = line => console.warn(line)) {
  const event = { event: 'bridge.qstash_verification_failed', stage: 'body_read' as FailureStage,
    current: { category: 'not_attempted', claim: null } as SlotDiagnostic,
    next: { category: 'not_attempted', claim: null } as SlotDiagnostic };
  let emitted = false, verifiedSlot: Slot | undefined;
  return {
    stage(stage: FailureStage) { event.stage = stage; },
    failed(slot: Slot, error: unknown) { event[slot] = projectQStashJoseFailure(error); },
    verified(slot: Slot) { verifiedSlot = slot; event[slot] = { category: 'verified', claim: null }; },
    bound(claim: ClaimName, category: 'claim_bounds_invalid' | 'time_invalid' | 'token_lifetime_exceeded' | 'body_mismatch') {
      if (verifiedSlot) event[verifiedSlot] = { category, claim };
    },
    emit() {
      if (emitted) return;
      emitted = true;
      try { const line = JSON.stringify(event); if (Buffer.byteLength(line) <= MAX_DIAGNOSTIC_BYTES) write(line); } catch { /* Logging cannot change authentication or its response. */ }
    },
  };
}
type FailureDiagnostic = ReturnType<typeof createQStashFailureDiagnostic>;
// Explicitly typed so a bare reject(...) statement narrows control flow.
const reject: (code: string) => never = code => { throw new BridgeError(code, 401); };

// Trusted configuration, read per invocation: the current and next signing
// keys (QSTASH_CURRENT_SIGNING_KEY / QSTASH_NEXT_SIGNING_KEY) and the exact
// public destination URL the schedule targets (BRIDGE_QSTASH_DESTINATION_URL,
// https, path /api/cron, nothing else). Missing or malformed: not valid, and
// signed requests are refused before any storage access.
export function qstashConfig(env: Readonly<Record<string, string | undefined>>): QStashConfig {
  const current = env.QSTASH_CURRENT_SIGNING_KEY, next = env.QSTASH_NEXT_SIGNING_KEY;
  const destination = env.BRIDGE_QSTASH_DESTINATION_URL;
  let url: URL | null = null;
  try { url = new URL(destination as string); } catch { /* invalid below */ }
  const valid = KEY.test(current || '') && KEY.test(next || '') && !!url && url.href === destination &&
    url.protocol === 'https:' && !url.username && !url.password && !url.port && !url.search && !url.hash &&
    url.pathname === '/api/cron';
  // A valid result has both keys and the destination, as checked above.
  return valid ? { valid, current: current as string, next: next as string, destination: destination as string } : { valid: false };
}

const base64url = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url');
// RFC 7519 NumericDate permits fractional seconds. Preserve them through
// verification and replay expiry; bound conversion to finite safe-range millis.
const numericDate = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value) &&
  value >= 0 && value <= Math.floor(Number.MAX_SAFE_INTEGER / 1000);

// Verify one delivery. `body` is the raw request bytes (a Buffer). Returns
// { key, jti, expiresAt } (key: the signing key that verified, to recheck
// after any later await). Throws BridgeError 401 on any failure; never
// touches storage.
export async function verifyQStashTick({ config, signature, body, now, diagnostic }:
  { config: QStashConfig | null | undefined; signature: unknown; body: unknown; now: Millis; diagnostic?: FailureDiagnostic }): Promise<VerifiedTick> {
  if (!config?.valid) throw new BridgeError('scheduler_not_configured', 503);
  diagnostic?.stage('signature_shape');
  if (typeof signature !== 'string' || Buffer.byteLength(signature) > MAX_SIGNATURE_BYTES || !JWS.test(signature)) {
    reject('scheduler_signature_invalid');
  }
  diagnostic?.stage('body_validation');
  if (!Buffer.isBuffer(body) || body.length > MAX_TICK_BODY_BYTES) reject('scheduler_body_invalid');
  let payload: JWTPayload | null = null, key: string | null = null;
  diagnostic?.stage('jose_verification');
  // config.valid was checked first.
  for (const slot of ['current', 'next'] as const) {
    const candidate = config[slot];
    try {
      ({ payload } = await jwtVerify(signature, new TextEncoder().encode(candidate), {
        algorithms: ['HS256'], issuer: 'Upstash', subject: (config as QStashConfig & { valid: true }).destination, clockTolerance: CLOCK_TOLERANCE_S,
        requiredClaims: ['iss', 'sub', 'exp', 'nbf', 'iat', 'jti', 'body'], currentDate: new Date(now) }));
      diagnostic?.verified(slot); key = candidate; break;
    } catch (error) { diagnostic?.failed(slot, error); /* try the next key */ }
  }
  if (!payload) reject('scheduler_signature_invalid');
  // payload is non-null here (refused above otherwise).
  const verifiedPayload = payload as JWTPayload;
  const seconds = Math.floor(now / 1000), { iat, nbf, exp, jti } = verifiedPayload;
  diagnostic?.stage('claim_bounds');
  const bound: (claim: ClaimName, category?: 'claim_bounds_invalid' | 'time_invalid' | 'token_lifetime_exceeded') => never =
    (claim, category = 'claim_bounds_invalid') => { diagnostic?.bound(claim, category); return reject('scheduler_signature_invalid'); };
  if (!numericDate(iat)) bound('iat');
  // nbf is an independent lower time bound, not an issuance timestamp.
  // RFC 7519 permits finite pre-epoch values; JOSE still enforces now >= nbf (5s tolerance).
  if (typeof nbf !== 'number' || !Number.isFinite(nbf) || Math.abs(nbf) > Math.floor(Number.MAX_SAFE_INTEGER / 1000)) bound('nbf');
  if (!numericDate(exp)) bound('exp');
  if (exp <= nbf) bound('exp', 'time_invalid');
  if (exp - iat > MAX_TOKEN_LIFETIME_S) bound('exp', 'token_lifetime_exceeded');
  if (iat > seconds + CLOCK_TOLERANCE_S) bound('iat', 'time_invalid');
  if (typeof jti !== 'string' || !JTI.test(jti)) bound('jti');
  if (typeof verifiedPayload.body !== 'string' || !BODY_HASH.test(verifiedPayload.body)) bound('body');
  // Every claim and the body were type-checked above.
  const digest = base64url(createHash('sha256').update(body as Buffer).digest());
  diagnostic?.stage('body_validation');
  if (((payload as JWTPayload).body as string).replace(/=+$/, '') !== digest || (body as Buffer).toString('utf8') !== QSTASH_TICK_BODY) {
    diagnostic?.bound('body', 'body_mismatch'); reject('scheduler_body_invalid');
  }
  return { key: key as string, jti: jti as string, expiresAt: (exp as number) * 1000 };
}

// Total time allowed to receive the (tiny) body, whatever the platform does.
export const BODY_READ_TIMEOUT_MS = 5000;
// Raw request bytes, bounded in size (declared and streamed) and in total
// time. Oversize is refused without reading further; a slow or stalled body
// is cancelled at the deadline (408, retryable), before any storage access.
export async function boundedBody(request: Request, limit = MAX_TICK_BODY_BYTES, timeoutMs = BODY_READ_TIMEOUT_MS): Promise<Buffer> {
  const declared = request.headers.get('content-length');
  if (declared !== null && (!/^\d{1,10}$/.test(declared) || Number(declared) > limit)) {
    request.body?.cancel().catch(() => {});
    reject('scheduler_body_too_large');
  }
  const reader = request.body?.getReader();
  if (!reader) return Buffer.alloc(0);
  const deadline = Date.now() + timeoutMs, chunks: Buffer[] = []; let size = 0;
  // Cancellation settles a pending read as EOF even if the producer's
  // cleanup never settles. Check why it ended before accepting the bytes.
  const cancel = () => { reader.cancel().catch(() => {}); };
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; cancel(); }, timeoutMs);
  const { signal } = request;
  signal.addEventListener('abort', cancel, { once: true });
  try {
    signal.throwIfAborted();
    for (;;) {
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (timedOut || Date.now() >= deadline) throw new BridgeError('scheduler_body_timeout', 408);
      if (done) break;
      size += value.length;
      if (size > limit) reject('scheduler_body_too_large');
      if (value.length) chunks.push(Buffer.from(value));
    }
  } catch (error) {
    cancel();
    if (signal.aborted) throw new BridgeError('scheduler_body_aborted', 408);
    throw error;
  } finally {
    clearTimeout(timer);
    signal.removeEventListener('abort', cancel);
    reader.releaseLock();
  }
  return Buffer.concat(chunks);
}

// Accepted tick IDs (jti) are remembered until their token expires, so a
// captured delivery replayed within its lifetime (plus the verifier's clock
// tolerance) is a no-op. This is replay
// suppression only: QStash's own 10-minute publish deduplication and the
// unsigned message ID are not business identity, and every flush, outbox
// job and receipt stays idempotent on its own durable IDs.
// Keys are prefixed, so every accepted jti (including '__proto__' or
// 'constructor') is an ordinary own property, never an inherited one.
const MAX_TICKS = 512, tickKey = (jti: string) => 'j:' + jti;
/** Accepted tick IDs ('j:' + jti) and their token expiry; validated on use. */
type TickRecord = Record<string, number>;
export function tickSeen(state: BridgeState, jti: string, now: Millis): boolean {
  const ticks = state.schedulerTicks as TickRecord | undefined, key = tickKey(jti);
  return !!ticks && typeof ticks === 'object' && Object.hasOwn(ticks, key) && Number(ticks[key]) > now;
}
export function recordTick(state: BridgeState, jti: string, expiresAt: Millis, now: Millis): void {
  const ticks = state.schedulerTicks && typeof state.schedulerTicks === 'object' && !Array.isArray(state.schedulerTicks)
    ? state.schedulerTicks as TickRecord : {};
  for (const [id, until] of Object.entries(ticks)) if (!id.startsWith('j:') || !(Number(until) > now)) delete ticks[id];
  const ids = Object.keys(ticks);
  if (ids.length >= MAX_TICKS) for (const id of ids.sort((a, b) => (ticks[a] as number) - (ticks[b] as number)).slice(0, ids.length - MAX_TICKS + 1)) delete ticks[id];
  // Remember the jti for as long as verifyQStashTick would still accept the
  // token: JOSE admits it until exp + CLOCK_TOLERANCE_S, so a record kept only
  // until exp would let a captured delivery replay in that final window.
  Object.defineProperty(ticks, tickKey(jti), { value: expiresAt + CLOCK_TOLERANCE_S * 1000, enumerable: true, writable: true, configurable: true });
  state.schedulerTicks = ticks;
}
