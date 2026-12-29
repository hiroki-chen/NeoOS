#!/bin/sh
# Legacy entry point. The Homebrew musl cross compiler includes its own sysroot.
set -eu
[ "$(uname -s)" = Darwin ] || { echo "Run on macOS" >&2; exit 1; }
cd "$(dirname "$0")/.."
exec cargo xtask setup "$@"
