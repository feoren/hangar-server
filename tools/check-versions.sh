#!/bin/sh
# Fails when the default version in docker-compose.yml, install.sh, the Unraid template, the README
# or the bug report template differs from Cargo.toml, or when the README screenshots show another
# version (renew them with node tools/screenshots/connect.mjs).
# Run from the repository root; a missing file is skipped.
set -eu

cargo=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ -n "$cargo" ] || { echo "no version in Cargo.toml" >&2; exit 1; }
status=0

check() {
  file=$1
  found=$2
  if [ "$found" != "$cargo" ]; then
    echo "$file: default version '$found' differs from Cargo.toml version $cargo" >&2
    status=1
  fi
}

if [ -f docker-compose.yml ]; then
  check docker-compose.yml "$(sed -n 's/.*HANGAR_VERSION:-\([^}]*\)}.*/\1/p' docker-compose.yml | head -n 1)"
fi
if [ -f README.md ]; then
  check README.md "$(sed -n 's|.*ghcr.io/feoren/hangar-server:\([0-9][0-9A-Za-z.-]*[0-9A-Za-z]\).*|\1|p' README.md | head -n 1)"
fi
if [ -f .github/ISSUE_TEMPLATE/bug_report.yml ]; then
  check bug_report.yml "$(sed -n 's/^ *placeholder: \([0-9][0-9A-Za-z.-]*\)$/\1/p' .github/ISSUE_TEMPLATE/bug_report.yml | head -n 1)"
fi
if [ -f unraid/hangar-server.xml ]; then
  check unraid/hangar-server.xml "$(sed -n 's|.*<Repository>ghcr.io/feoren/hangar-server:\([^<]*\)</Repository>.*|\1|p' unraid/hangar-server.xml | head -n 1)"
fi
if [ -f install.sh ]; then
  check install.sh "$(sed -n 's/^DEFAULT_VERSION=\([0-9][^ ]*\)$/\1/p' install.sh | head -n 1)"
fi
if [ -f docs/images/connect-hangar.version ]; then
  check docs/images/connect-hangar.version "$(tr -d '\r\n' < docs/images/connect-hangar.version)"
fi

[ "$status" = 0 ] && echo "versions match Cargo.toml ($cargo)"
exit "$status"
