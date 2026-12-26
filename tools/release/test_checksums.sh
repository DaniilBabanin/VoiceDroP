#!/usr/bin/env bash
# Tests tools/release/checksums.sh against fixture files in a temp directory:
#   - correct files pass `sha256sum -c` against the generated checksums
#   - a changed byte fails that check
#   - a user who only downloaded the APK still verifies with --ignore-missing
#     (both the intact and the changed case)
#   - a missing file fails the generation script itself
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECKSUMS_SH="$SCRIPT_DIR/checksums.sh"

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

apk="$workdir/app-release.apk"
aab="$workdir/app-release.aab"
printf 'fixture apk bytes' > "$apk"
printf 'fixture aab bytes' > "$aab"

fail() { echo "FAIL: $1" >&2; exit 1; }

# 1. Correct files pass.
checksums_file="$workdir/checksums.sha256"
"$CHECKSUMS_SH" "$apk" "$aab" > "$checksums_file"
( cd "$workdir" && sha256sum -c checksums.sha256 > /dev/null ) \
  || fail "correct fixture files did not pass sha256sum -c"
echo "PASS: correct files verify"

# 2. One changed byte fails.
printf 'fixture apk BYTES' > "$apk"   # same length, different content
if ( cd "$workdir" && sha256sum -c checksums.sha256 > /dev/null 2>&1 ); then
  fail "a changed byte still passed sha256sum -c"
fi
echo "PASS: a changed byte is caught"

# Restore the apk for the next cases.
printf 'fixture apk bytes' > "$apk"

# 3. A user who only downloaded the APK (checksums file still lists the AAB
# too, since it's generated once for both) still verifies with
# --ignore-missing — this is the command README.md and release.yml publish.
rm "$aab"
( cd "$workdir" && sha256sum --ignore-missing -c checksums.sha256 > /dev/null ) \
  || fail "an intact APK-only download did not pass --ignore-missing -c"
echo "PASS: an APK-only download verifies with --ignore-missing"

# 4. Same APK-only case, but the APK itself changed — must still fail.
printf 'fixture apk BYTES' > "$apk"
if ( cd "$workdir" && sha256sum --ignore-missing -c checksums.sha256 > /dev/null 2>&1 ); then
  fail "a changed APK-only download still passed --ignore-missing -c"
fi
echo "PASS: a changed APK-only download is caught by --ignore-missing"

# Restore both fixtures for the last case, which needs the AAB present on
# disk so checksums.sh is the one to discover it's missing — not the test.
printf 'fixture apk bytes' > "$apk"
printf 'fixture aab bytes' > "$aab"

# 5. A missing file fails the generation script itself.
rm "$aab"
if "$CHECKSUMS_SH" "$apk" "$aab" > /dev/null 2>&1; then
  fail "checksums.sh succeeded with a missing file"
fi
echo "PASS: a missing file fails checksums.sh"

echo "All tools/release/checksums.sh tests passed."
