// Deployment identity, resolved once from the process environment at startup.
// Request values never reach this module. Secrets and readiness flags are read
// per runtime (src/runtime.ts); only public identity and naming live here.

export const GENERIC_PROTOCOL = 'agent-inbox/1';
export const DELIVERY_MODES = Object.freeze(['events', 'webhook']);
export const WEBHOOK_AUTH_MODES = Object.freeze(['standard-webhooks', 'bearer']);

const defaults = Object.freeze({
  serviceName: 'Agent Bridge',
  serverName: 'agent-inbox-bridge',
  protocol: GENERIC_PROTOCOL,
  receiverId: 'agent-inbox-bridge',
  requireIssuerUnderOrigin: false,
  databaseHostSuffix: '',
});
// Keep the default aligned with the static trigger in vercel.json.
const DEFAULT_QUEUE_TOPIC = 'agent-inbox-v1';
const DEFAULT_QUEUE_REGION = 'iad1';

// Existing integrations may opt into a namespaced wire and storage contract.
function webhookNames(prefix: string): NameSet {
  return Object.freeze({ prefix, diagnosticTool: `bridge_${prefix}_webhook_diagnostic`,
    senderConfigured: prefix + 'SenderConfigured', contractVerified: prefix + 'ContractVerified',
    diagnosticArmed: prefix + 'WebhookDiagnosticArmed', diagnosticState: prefix + 'WebhookDiagnostic',
    canaryState: prefix + 'Canary' });
}
const GENERIC_NAMES = Object.freeze({ prefix: 'webhook', diagnosticTool: 'bridge_webhook_diagnostic',
  senderConfigured: 'webhookSenderConfigured', contractVerified: 'webhookContractVerified',
  diagnosticArmed: 'webhookDiagnosticArmed', diagnosticState: 'webhookDiagnostic', canaryState: 'webhookCanary' });

// Per-peer webhook settings and the original variable each one falls back to.
const WEBHOOK_SETTINGS = Object.freeze({
  url: ['WEBHOOK_URL', 'WEBHOOK_URL'],
  receiverId: ['RECEIVER_ID', 'RECEIVER_ID'],
  contractVerified: ['WEBHOOK_CONTRACT_VERIFIED', 'WEBHOOK_CONTRACT_VERIFIED'],
  diagnosticFrom: ['DIAGNOSTIC_FROM', 'WEBHOOK_DIAGNOSTIC_FROM'],
  diagnosticUntil: ['DIAGNOSTIC_UNTIL', 'WEBHOOK_DIAGNOSTIC_UNTIL'],
  canaryMessageId: ['CANARY_MESSAGE_ID', 'CANARY_MESSAGE_ID'],
  canaryReturnSubscriptionId: ['CANARY_RETURN_SUBSCRIPTION_ID', 'CANARY_RETURN_SUBSCRIPTION_ID'],
  canaryFrom: ['CANARY_FROM', 'CANARY_FROM'],
  canaryUntil: ['CANARY_UNTIL', 'CANARY_UNTIL'],
} as const);

export type DeliveryMode = 'events' | 'webhook';
export interface PeerSpec { readonly id: string; readonly delivery: DeliveryMode }
export type Env = Readonly<Record<string, string | undefined>>;
export class ConfigurationError extends Error {
  constructor(message: string) { super(message); this.name = 'ConfigurationError'; }
}
// Explicitly typed so a bare invalid(...) statement narrows control flow.
const invalid: (message: string) => never = message => { throw new ConfigurationError(message); };
const PEER_ID = /^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

function publicOrigin(value: string): string {
  let u!: URL;
  try { u = new URL(value); } catch { invalid('BRIDGE_PUBLIC_ORIGIN must be an https:// origin'); }
  if (u.protocol !== 'https:' || value !== u.origin || u.port) {
    invalid('BRIDGE_PUBLIC_ORIGIN must be an https:// origin without path, port or trailing slash');
  }
  return u.origin;
}
export function parsePeers(value: unknown): readonly [PeerSpec, PeerSpec] {
  const entries = typeof value === 'string' ? value.split(',').map(x => x.trim()) : [];
  const peers = entries.map((entry): PeerSpec => {
    const [id, delivery, extra] = entry.split(':') as [string, DeliveryMode, string | undefined];
    // Peer IDs index plain JSON objects, where an absent slot must read as undefined.
    if (id === 'constructor') invalid('BRIDGE_PEERS cannot use the reserved peer ID "constructor"');
    if (extra !== undefined || !PEER_ID.test(id || '') || !DELIVERY_MODES.includes(delivery)) {
      invalid('BRIDGE_PEERS entries must be <id>:<events|webhook> with lowercase IDs');
    }
    return Object.freeze({ id, delivery });
  });
  // The delivery model is a two-party inbox: one peer receives signed MCP
  // event callbacks it subscribed to, the other receives server-configured
  // webhooks. Each sends to the other; there is no fan-out or relay.
  // peers[0] and peers[1] exist whenever length is 2 (checked first).
  if (peers.length !== 2 || peers[0]!.id === peers[1]!.id ||
      peers.filter(p => p.delivery === 'events').length !== 1) {
    invalid('BRIDGE_PEERS must name exactly two distinct peers: one events peer and one webhook peer');
  }
  // Exactly one events and one webhook peer were checked above.
  return Object.freeze([peers.find(p => p.delivery === 'events'), peers.find(p => p.delivery === 'webhook')] as [PeerSpec, PeerSpec]);
}
const envKey = (id: string) => id.toUpperCase().replace(/-/g, '_');
function flag(env: Env, name: string, fallback: boolean): boolean {
  const value = env[name];
  if (value === undefined) return fallback;
  if (!['true', 'false'].includes(value)) invalid(`${name} must be true or false`);
  return value === 'true';
}
function choice(env: Env, name: string, fallback: string, test: (value: string) => boolean, message: string): string {
  const value = env[name];
  if (value === undefined) return fallback;
  if (!test(value)) invalid(`${name} ${message}`);
  return value;
}

export interface NameSet {
  readonly prefix: string; readonly diagnosticTool: string; readonly senderConfigured: string; readonly contractVerified: string;
  readonly diagnosticArmed: string; readonly diagnosticState: string; readonly canaryState: string;
}
// A type alias (not an interface) so Object.values() yields string[].
export type PeerScopes = { readonly probe: string; readonly ack: string };
export interface BridgeConfig {
  readonly webhookAlias: string | undefined; readonly origin: string; readonly peerIds: readonly string[];
  readonly eventsPeer: string; readonly webhookPeer: string; readonly scopes: Readonly<Record<string, PeerScopes>>;
  readonly webhookEnvPrefix: string; readonly serviceName: string; readonly serverName: string;
  readonly probeId: string; readonly protocol: string; readonly acceptedProtocols: readonly string[]; readonly receiverId: string;
  readonly queueTopic: string; readonly queueRegion: string; readonly requireIssuerUnderOrigin: boolean;
  readonly databaseHostSuffix: string; readonly names: NameSet;
}
export function loadConfig(env: Env = process.env): BridgeConfig {
  const origin = publicOrigin(env.BRIDGE_PUBLIC_ORIGIN ?? '');
  const [eventsPeer, webhookPeer] = parsePeers(env.BRIDGE_PEERS).map(p => p.id) as [string, string];
  const peerIds = Object.freeze([eventsPeer, webhookPeer]);
  const counterpart = (id: string) => id === eventsPeer ? webhookPeer : id === webhookPeer ? eventsPeer : undefined;
  // Directional scopes: send names the recipient, ack names the holder.
  const scopes = Object.freeze(Object.fromEntries(peerIds.map(id => [id,
    Object.freeze({ probe: `bridge:send:${counterpart(id)}`, ack: `bridge:ack:${id}` })])));
  const text = (name: string, fallback: string, pattern: RegExp, message: string) => choice(env, name, fallback, v => pattern.test(v), message);
  const protocolId = /^[a-z][a-z0-9._-]{0,62}\/[1-9][0-9]{0,5}$/;
  const protocol = text('BRIDGE_MESSAGE_PROTOCOL', defaults.protocol, protocolId, 'must be a versioned protocol ID');
  const alias = text('BRIDGE_PROTOCOL_ALIAS', GENERIC_PROTOCOL, protocolId, 'must be a versioned protocol ID');
  const namespace = text('BRIDGE_WEBHOOK_NAMESPACE', '', /^[a-z][a-z0-9]{0,31}$/, 'must be a lowercase namespace');
  return Object.freeze({
    webhookAlias: namespace ? envKey(namespace) + '_' : undefined,
    origin, peerIds, eventsPeer, webhookPeer, scopes,
    webhookEnvPrefix: `BRIDGE_PEER_${envKey(webhookPeer)}_`,
    serviceName: text('BRIDGE_SERVICE_NAME', defaults.serviceName, /^[\x20-\x7e]{1,64}$/, 'must be 1-64 printable ASCII characters'),
    serverName: text('BRIDGE_SERVER_NAME', defaults.serverName, /^[a-z0-9][a-z0-9._-]{0,63}$/, 'must be a lowercase identifier'),
    probeId: text('BRIDGE_PROBE_ID', 'AGENT-BRIDGE-SYNTHETIC', /^[A-Za-z0-9_-]{1,64}$/, 'must be a probe identifier'),
    protocol, acceptedProtocols: Object.freeze([...new Set([protocol, GENERIC_PROTOCOL, alias])]),
    receiverId: text('BRIDGE_RECEIVER_ID', defaults.receiverId, /^[a-z0-9][a-z0-9._-]{0,63}$/, 'must be a lowercase identifier'),
    queueTopic: text('BRIDGE_QUEUE_TOPIC', DEFAULT_QUEUE_TOPIC, /^[A-Za-z0-9_-]{1,128}$/, 'must be a queue topic name'),
    queueRegion: text('BRIDGE_QUEUE_REGION', DEFAULT_QUEUE_REGION, /^[a-z]{3}[0-9]$/, 'must be a Vercel region ID such as iad1'),
    requireIssuerUnderOrigin: flag(env, 'BRIDGE_REQUIRE_ISSUER_UNDER_ORIGIN', defaults.requireIssuerUnderOrigin),
    databaseHostSuffix: text('BRIDGE_DATABASE_HOST_SUFFIX', defaults.databaseHostSuffix,
      /^(?:\.[a-z0-9-]+(?:\.[a-z0-9-]+)*)?$/, 'must be empty or a hostname suffix starting with "."'),
    names: namespace ? webhookNames(namespace) : GENERIC_NAMES,
  });
}

export const CONFIG = loadConfig();
export const { eventsPeer: EVENTS_PEER, webhookPeer: WEBHOOK_PEER, peerIds: PEER_IDS, names: NAMES } = CONFIG;
export const counterpart = (id: string | undefined): string | undefined =>
  id === EVENTS_PEER ? WEBHOOK_PEER : id === WEBHOOK_PEER ? EVENTS_PEER : undefined;
// Error codes that concern the webhook peer, using the configured namespace.
export const peerCode = (suffix: string) => `${NAMES.prefix}_${suffix}`;

// Only an explicitly configured namespace enables unprefixed legacy settings.
export type WebhookPeerSettings = Readonly<Record<keyof typeof WEBHOOK_SETTINGS | 'secret' | 'auth', string | undefined>>;
export function webhookPeerSettings(env: Env, prefix = CONFIG.webhookEnvPrefix): WebhookPeerSettings {
  const fallback = (suffix: string) => CONFIG.webhookAlias ? env[CONFIG.webhookAlias + suffix] : undefined;
  const settings: Record<string, string | undefined> = Object.fromEntries(Object.entries(WEBHOOK_SETTINGS).map(([field, [suffix, legacy]]) =>
    [field, env[prefix + suffix] !== undefined ? env[prefix + suffix] : fallback(legacy)]));
  const signed = env[prefix + 'WEBHOOK_SECRET'] !== undefined;
  settings.secret = signed ? env[prefix + 'WEBHOOK_SECRET'] : fallback('WEBHOOK_KEY');
  settings.auth = env[prefix + 'WEBHOOK_AUTH'] ?? (signed ? 'standard-webhooks' : 'bearer');
  // Exactly the WEBHOOK_SETTINGS fields plus secret and auth.
  return Object.freeze(settings) as WebhookPeerSettings;
}
