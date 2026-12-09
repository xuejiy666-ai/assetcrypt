#!/usr/bin/env bash
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
: "${NDK_PREBUILT:?Set NDK_PREBUILT to the NDK r27d llvm prebuilt directory}"
for cmd in python3 java javac keytool clang-18 clang++-18 patch tar unzip zip sha256sum; do
    command -v "$cmd" >/dev/null || { printf 'Missing command: %s\n' "$cmd" >&2; exit 1; }
done
exec python3 "$ROOT/server.py"
