import { readFileSync } from 'node:fs';
import { inventory } from './identity-migration.ts';

try {
  const [file, oldOwner, newOwner] = process.argv.slice(2);
  if (!file || !oldOwner || !newOwner || process.argv.length !== 5) throw new Error();
  const snapshot = JSON.parse(readFileSync(file, 'utf8'));
  console.log(JSON.stringify(inventory(snapshot, { oldOwner, newOwner }), null, 2));
} catch {
  // JSON parse errors can include the source text.
  console.error('Dry run refused. Expected a v1 state JSON file and two distinct SHA-256 owner keys.');
  process.exitCode = 1;
}
