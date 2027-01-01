import test from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { resourceFor, ORIGIN } from '../src/resource.ts';
import { SCOPES } from '../src/policy.ts';
import { VERSION } from '../src/release.ts';
import { ISSUER } from './fixtures/provider.ts';
import { tempDir } from './fixtures/temp.ts';

test('portable template is neutral, versioned and has no live origin, issuer or client metadata', () => {
  // JSON.parse coerces the Buffer to its UTF-8 text.
  const read = (name: string) => JSON.parse(readFileSync(new URL('../plugin/' + name, import.meta.url)) as unknown as string);
  const manifest = read('plugin.json'), codex = read('.codex-plugin/plugin.json');
  assert.equal(manifest.name, 'agent-inbox-bridge'); assert.equal(manifest.version, VERSION);
  assert.equal(manifest.extensions['com.openai'].interface.displayName, 'Agent Bridge');
  assert.equal(manifest.extensions['com.openai'].interface.longDescription,
    'Connect to your self-hosted Agent Bridge through its MCP endpoint.');
  assert.equal(codex.interface.displayName, 'Agent Bridge');
  assert.equal(codex.interface.longDescription,
    'Connect to your self-hosted Agent Bridge through its MCP endpoint.');
  assert.equal(manifest.author.name, 'aravhawk'); assert.equal(codex.author.name, 'aravhawk');
  assert.equal(codex.interface.developerName, 'aravhawk'); assert.equal(codex.version, VERSION);
  const server = read('mcp.template.json').mcpServers['agent-inbox-bridge'];
  assert.equal(server.url, '{{RESOURCE}}');
  const auth = server.extensions['com.openai'].auth;
  assert.deepEqual(auth.client, { mode: 'provided', clientId: '{{CLIENT_ID}}', tokenEndpointAuthMethod: 'none' });
  assert.equal(auth.authorizationServerBase, '{{OAUTH_ISSUER}}'); assert.equal(auth.resource, '{{RESOURCE}}');
  assert.deepEqual(auth.baseScopes, ['{{ACK_SCOPE}}', '{{SEND_SCOPE}}', 'offline_access']);
  assert.equal(auth.oidcEnabled, false);
});
test('packaging fixture stays temporary and preserves any prepared release artifact', () => {
  const cwd = new URL('..', import.meta.url);
  const release = new URL('../.reports/plugin-' + VERSION + '.zip', import.meta.url);
  const fingerprint = () => existsSync(release) ? createHash('sha256').update(readFileSync(release)).digest('hex') : null;
  const before = fingerprint();
  const temporary = tempDir('agent-inbox-package-test-');
  const output = join(temporary, 'fixture.zip');
  const run = (args: string[]) => spawnSync('python3', ['scripts/package_plugin.py', '--output', output, '--peer', 'atlas', '--counterpart', 'relay', ...args],
    { cwd, env: { ...process.env, BRIDGE_PUBLIC_ORIGIN: ORIGIN } });
  const client = ['--client-id', 'FIXTURE_PUBLIC_CLIENT'];
  try {
    assert.notEqual(run([]).status, 0);
    assert.notEqual(run(['--issuer', 'https://issuer.example/path', ...client]).status, 0);
    assert.equal(run(['--origin', 'https://bridge example.com', '--issuer', ISSUER, ...client]).status, 2);
    for (const issuer of ['https://127.0.0.1', 'https://auth.localhost', 'https://idp.internal', 'https://login.local'])
      assert.equal(run(['--issuer', issuer, ...client]).status, 2, issuer);
    assert.notEqual(run(['--issuer', 'https://old.clerk.accounts.dev', '--require-issuer-under-origin', ...client]).status, 0);
    assert.notEqual(run(['--issuer', ISSUER, '--peer', 'atlas', '--counterpart', 'atlas', ...client]).status, 0);
    assert.equal(existsSync(output), false);
    const result = run(['--issuer', ISSUER, '--require-issuer-under-origin', ...client]);
    assert.equal(result.status, 0, result.stderr.toString());
    assert.equal(existsSync(output), true);
    const rendered = JSON.parse(execFileSync('python3', ['-c',
      'import sys,zipfile;print(zipfile.ZipFile(sys.argv[1]).read("agent-inbox-bridge/mcp.json").decode())', output]) as unknown as string); // Buffer text
    const packagedLicense = execFileSync('python3', ['-c',
      'import sys,zipfile;sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read("agent-inbox-bridge/LICENSE"))', output]);
    const server = rendered.mcpServers['agent-inbox-bridge'], auth = server.extensions['com.openai'].auth;
    assert.equal(server.url, resourceFor('atlas')); assert.equal(auth.resource, resourceFor('atlas'));
    assert.equal(auth.authorizationServerBase, ISSUER); assert.equal(auth.client.clientId, 'FIXTURE_PUBLIC_CLIENT');
    assert.deepEqual(auth.baseScopes, [SCOPES.atlas!.ack, SCOPES.atlas!.probe, 'offline_access']);
    assert.deepEqual(packagedLicense, readFileSync(new URL('../LICENSE', import.meta.url)));
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
  assert.equal(existsSync(temporary), false);
  assert.equal(fingerprint(), before, 'tests must never create or overwrite the default release ZIP');
});

test('a failed plugin rebuild preserves the complete previous ZIP', () => {
  const cwd = tempDir('agent-inbox-rebuild-'), output = join(cwd, 'release.zip');
  const root = new URL('..', import.meta.url), script = 'scripts/package_plugin.py';
  const args = [script, '--peer', 'atlas', '--counterpart', 'relay', '--origin', ORIGIN, '--issuer', ISSUER, '--client-id', 'FIXTURE_PUBLIC_CLIENT', '--output', output];
  execFileSync('python3', args, { cwd: root });
  const before = readFileSync(output);
  // An incomplete source tree fails on the last archive member.
  cpSync(new URL(script, root), join(cwd, script));
  cpSync(new URL('plugin', root), join(cwd, 'plugin'), { recursive: true });
  const failed = spawnSync('python3', args, { cwd });
  assert.equal(failed.status, 1);
  assert.match(failed.stderr.toString(), /FileNotFoundError: .*LICENSE/);
  assert.ok(readFileSync(output).equals(before), 'failed packaging replaced the previous release');
});
