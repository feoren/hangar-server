#!/bin/sh
# Tests how install.sh reads versions and finds the binary of a release:
#   sh tests/install/release.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
export HANGAR_LIB_ONLY=1
# shellcheck source=install.sh
. "$here/../../install.sh"

failures=0
is() {
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: '$2' instead of '$3'"; failures=$((failures + 1)); fi
}

is "tag: plain version" "$(release_tag 0.10.0)" 0.10.0
is "tag: version as shown" "$(release_tag 0.10.0-106)" 0.10.0
is "tag: version as in Cargo.toml" "$(release_tag 0.10.0+106)" 0.10.0
is "tag: a pre-release keeps its name" "$(release_tag 1.0.0-rc.1)" 1.0.0-rc.1

sums=$(mktemp)
zeros=0000000000000000000000000000000000000000000000000000000000000000
printf '%s  %s\n' "$zeros" hangar-server-0.10.0-106-aarch64-linux-musl \
  "$zeros" hangar-server-0.10.0-106-x86_64-linux-musl "$zeros" install.sh > "$sums"
is "asset: with the build number" "$(release_asset x86_64 "$sums")" hangar-server-0.10.0-106-x86_64-linux-musl
is "asset: the other architecture" "$(release_asset aarch64 "$sums")" hangar-server-0.10.0-106-aarch64-linux-musl
printf '%s  %s\n' "$zeros" hangar-server-x86_64-linux-musl > "$sums"
is "asset: up to 0.9.0" "$(release_asset x86_64 "$sums")" hangar-server-x86_64-linux-musl
printf '%s  %s\n' "$zeros" hangar-server-0.9.0-x86_64-linux-musl > "$sums"
is "asset: version without a build number" "$(release_asset x86_64 "$sums")" hangar-server-0.9.0-x86_64-linux-musl
is "asset: not in the release" "$(release_asset aarch64 "$sums")" ""
printf '%s  %s\n' "$zeros" ../hangar-server-x86_64-linux-musl > "$sums"
is "asset: no path in the name" "$(release_asset x86_64 "$sums")" ""
rm -f "$sums"

[ "$failures" = 0 ]
