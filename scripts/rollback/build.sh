#!/bin/sh
# Run from the candidate root. The CI baseline step prepares the pinned
# historical dependency tree. Never read a Worker environment or deploy.
set -eu
reference=a35763b92566173cf67b6e6b150cd68e581f88de
dependencies=${1:?expected the rebuilt a35763b directory}
output=${2:?expected an unused absolute output directory}
root="$PWD"
patch="$root/scripts/rollback/a35763b.patch"
case "$output" in /*) ;; *) exit 2 ;; esac
mkdir "$output"
# Never leave a partial tree behind. A verified build keeps only its sources
# and bundle. The copied dependency tree is removed on every exit.
trap 'status=$?; cd "$root"; if [ "$status" -eq 0 ]; then rm -rf "$output/node_modules"; else rm -rf "$output"; fi' EXIT
git archive "$reference" | tar -xf - -C "$output"
cmp "$dependencies/package-lock.json" "$output/package-lock.json"
cp -R "$dependencies/node_modules" "$output/"
cd "$output"
git apply --check "$patch"
git apply "$patch"
git apply "$root/scripts/rollback/compatibility.patch"
cp "$root/src/completion-capacity.ts" src/
node scripts/build-cloudflare.ts
node --input-type=module <<'JS'
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
const digest = createHash('sha256').update(readFileSync('dist-cloudflare/worker.js')).digest('hex');
assert.equal(digest, '196d0a16a13c1b94392451a42efd6888e326f5e3e12f9c2dfb1796316d361128');
console.log('Verified rollback Worker', digest);
JS
