#!/bin/sh
# Writes THIRD_PARTY_LICENSES.md: the license texts of every crate built into the server
# (cargo-about with about.toml and about.hbs), followed by the NOTICE files those crates ship.
# The file goes into the image (/licenses) and the release downloads.
#
#   sh tools/licenses.sh           write the file
#   sh tools/licenses.sh --check   fail if the committed file is out of date (CI)
#
# Needs cargo-about (cargo install cargo-about --version 0.9.3 --locked --features cli).
set -eu

cd "$(dirname "$0")/.."
out=THIRD_PARTY_LICENSES.md
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cargo about generate --locked --fail about.hbs -o "$tmp/raw.md"
# Some crates ship their license with CRLF or trailing blanks; the file is LF throughout.
# The server's own entry goes without its version, so a version bump does not change the file.
tr -d '\r' < "$tmp/raw.md" | sed -e 's/[[:space:]]*$//' \
  -e 's/^- hangar-server [0-9][^ ]*$/- hangar-server (this program)/' > "$tmp/$out"

# NOTICE files (Apache-2.0, section 4 d) of the listed crates, from the registry or vendor/.
registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
sed -n 's/^- \([A-Za-z0-9_-]*\) \([0-9][^ ]*\).*$/\1 \2/p' "$tmp/$out" | sort -u |
while read -r name version; do
  for notice in "$registry"/*/"$name-$version"/NOTICE* vendor/"$name"/NOTICE*; do
    [ -f "$notice" ] || continue
    printf '%s %s\t%s\n' "$name" "$version" "$notice"
  done
done > "$tmp/notices"
if [ -s "$tmp/notices" ]; then
  printf '\n## Notices\n' >> "$tmp/$out"
  while IFS="$(printf '\t')" read -r crate notice; do
    {
      printf '\n### %s\n\n```text\n' "$crate"
      tr -d '\r' < "$notice" | sed 's/[[:space:]]*$//'
      printf '```\n'
    } >> "$tmp/$out"
  done < "$tmp/notices"
fi

if [ "${1:-}" = "--check" ]; then
  if ! tr -d '\r' < "$out" | cmp -s - "$tmp/$out"; then
    echo "$out is out of date: run sh tools/licenses.sh and commit the result" >&2
    exit 1
  fi
  echo "$out is up to date"
else
  cp "$tmp/$out" "$out"
  echo "$out written"
fi
