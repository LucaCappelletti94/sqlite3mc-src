#!/bin/sh -e

# Re-vendors the pinned release byte for byte, trusting the pinned checksum only while the release's signed SHA256SUMS lists it. bump.sh moves the pins.

SQLITE3MC_VERSION="2.8.0"
SQLITE_VERSION="3.54.1"
ARCHIVE_SHA256="426d5f6c1800f6da21bb2f6b8c1ec8f7cd219b48bc4d54319859e5c345444c0f"

cd "$(dirname "$0")"
. ./sigstore.sh
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fetch_signed_sums "$SQLITE3MC_VERSION" "$WORK"

ARCHIVE="sqlite3mc-${SQLITE3MC_VERSION}-sqlite-${SQLITE_VERSION}-amalgamation.zip"
grep -qxF "$ARCHIVE_SHA256  $ARCHIVE" "$WORK/SHA256SUMS" ||
    { echo "the signed SHA256SUMS does not list $ARCHIVE with $ARCHIVE_SHA256" >&2; exit 1; }
curl -sfL -o "$WORK/$ARCHIVE" "https://github.com/utelle/SQLite3MultipleCiphers/releases/download/v${SQLITE3MC_VERSION}/$ARCHIVE"
(cd "$WORK" && echo "$ARCHIVE_SHA256  $ARCHIVE" | shasum -a 256 -c -)

mkdir -p sqlite3mc
for file in sqlite3mc_amalgamation.c sqlite3mc_amalgamation.h sqlite3ext.h; do
    unzip -p "$WORK/$ARCHIVE" "$file" > "sqlite3mc/$file"
done
curl -sfL -o sqlite3mc/LICENSE "https://raw.githubusercontent.com/utelle/SQLite3MultipleCiphers/v${SQLITE3MC_VERSION}/LICENSE"
(cd sqlite3mc && shasum -a 256 sqlite3mc_amalgamation.c sqlite3mc_amalgamation.h sqlite3ext.h LICENSE > SHA256SUMS)
