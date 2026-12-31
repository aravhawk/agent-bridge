#!/bin/sh
# Local-only writer qualification: PostgreSQL 17 on a private Unix socket,
# embedded workerd with intercepted egress, and synthetic OAuth.
# Usage: scripts/qualify-postgres.sh <postgresql-17-bin-directory>
set -eu
umask 077
bin=$(cd "${1:?supply a PostgreSQL 17 bin directory}" && pwd)
cd "$(dirname "$0")/.."
version=$("$bin/postgres" --version | sed -E 's/.*PostgreSQL\) ([0-9]+\.[0-9]+).*/\1/')
# macOS limits a Unix socket path to 103 bytes, so prefer a short parent.
root=$(mktemp -d "${QUALIFY_TMPDIR:-${TMPDIR:-/tmp}}/bridge-pg17-XXXXXXXX")
root=$(cd "$root" && pwd -P)
trap 'if test -f "$root/data/postmaster.pid"; then "$bin/pg_ctl" -D "$root/data" -m fast -w stop >/dev/null; fi; rm -rf "$root"' EXIT
trap 'exit 130' HUP INT TERM
mkdir "$root/socket" "$root/prefix"
ln -s "$bin" "$root/prefix/bin"
printf '{"version":"%s"}\n' "$version" > "$root/provenance.json"
"$bin/initdb" -D "$root/data" -A trust --no-locale -E UTF8 >/dev/null
"$bin/pg_ctl" -D "$root/data" -o "-c listen_addresses='' -k $root/socket" -l "$root/server.log" -w start >/dev/null
# No inherited credential can reach the qualification.
env -i PATH="$PATH" HOME="$root" TMPDIR="$root" USER="$(id -un)" BRIDGE_DATABASE_HOST_SUFFIX=.example.invalid \
  ${BRIDGE_BASELINE_DIR:+BRIDGE_BASELINE_DIR="$BRIDGE_BASELINE_DIR"} \
  node scripts/qualify-cloudflare-postgres.ts "$root"
