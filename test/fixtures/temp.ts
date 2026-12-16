// Temporary directories for tests. Every directory is removed when the test
// process exits, including after a failed assertion or an interrupt, so
// repeated runs cannot fill the disk with workerd state and large fixtures.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const created = new Set<string>();
process.on('exit', () => {
  for (const dir of created) try { rmSync(dir, { recursive: true, force: true }); } catch { /* Best effort. */ }
});
for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]] as const) process.once(signal, () => process.exit(code));

export function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  created.add(dir);
  return dir;
}
