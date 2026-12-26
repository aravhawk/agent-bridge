import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

// Vercel's TypeScript 7 builder writes a tsconfig to the OS temp directory,
// extends the project's one from there and runs tsc on the api/ entrypoints.
test('api entrypoints compile without diagnostics from a tsconfig outside the repo', () => {
  const temp = mkdtempSync(join(tmpdir(), 'vercel-typescript-'));
  try {
    const config = join(temp, 'tsconfig.json');
    writeFileSync(config, JSON.stringify({
      extends: join(root, 'tsconfig.json'),
      compilerOptions: { noEmit: false, noCheck: true, rootDir: root, outDir: join(temp, 'output') },
      files: readdirSync(join(root, 'api')).map(name => join(root, 'api', name)),
      include: []
    }));
    const tsc = join(root, 'node_modules', 'typescript', 'bin', 'tsc');
    const result = spawnSync(process.execPath, [tsc, '--project', config], { cwd: root, encoding: 'utf8' });
    assert.equal(result.stdout + result.stderr, '');
    assert.equal(result.status, 0);
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
});
