// Synthetic deployment for contract tests. Child scenarios supply their own identity.
for (const key of Object.keys(process.env)) {
  if (key.startsWith('BRIDGE_')) delete process.env[key];
}
Object.assign(process.env, {
  BRIDGE_PUBLIC_ORIGIN: 'https://bridge.example.test',
  BRIDGE_PEERS: 'atlas:events,relay:webhook',
  BRIDGE_SERVICE_NAME: 'Atlas Relay Bridge',
  BRIDGE_SERVER_NAME: 'atlas-relay-bridge',
  BRIDGE_MESSAGE_PROTOCOL: 'atlas-relay/1',
  BRIDGE_RECEIVER_ID: 'atlas-relay-bridge-inbox',
  BRIDGE_WEBHOOK_NAMESPACE: 'relay',
  BRIDGE_REQUIRE_ISSUER_UNDER_ORIGIN: 'true',
  BRIDGE_DATABASE_HOST_SUFFIX: '.neon.tech',
});
