#!/usr/bin/env bash
# Prints the SHA-256 of each given file in the format `sha256sum -c` accepts
# (hash, two spaces, file name — no directory), using the file's own name so
# the output can be pasted straight into the release notes and checked
# against the files GitHub publishes.
#
# Usage: checksums.sh <file> [file...]
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 <file> [file...]" >&2
  exit 1
fi

for path in "$@"; do
  if [ ! -f "$path" ]; then
    echo "error: not found: $path" >&2
    exit 1
  fi
done

for path in "$@"; do
  dir="$(dirname "$path")"
  name="$(basename "$path")"
  (cd "$dir" && sha256sum "$name")
done
