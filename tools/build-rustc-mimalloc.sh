#!/usr/bin/env bash
# Build an opt-in rustc wrapper for the dynamically linked x86_64 musl toolchain.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-"$root/build/rustc-mimalloc.tar.gz"}
crate=mold-mimalloc-sys-3.7.2
digest=32605ea2597af92030b16b4fff288fb341f0a7ce3fc75c2a66c667a062683911
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# This crate ships the standalone mimalloc source. Cargo itself isn't needed.
cache=${CARGO_HOME:-"$HOME/.cargo"}/registry/cache
for archive in "$cache"/*/"$crate.crate"; do
    if [[ -f "$archive" ]]; then
        cp "$archive" "$work/source.crate"
        break
    fi
done
if [[ ! -f "$work/source.crate" ]]; then
    curl -fLsS "https://static.crates.io/crates/mold-mimalloc-sys/$crate.crate" \
        -o "$work/source.crate"
fi
echo "$digest  $work/source.crate" | sha256sum --check
tar -xzf "$work/source.crate" -C "$work" "$crate/mimalloc"
src=$work/$crate/mimalloc
dest=$work/rustc-mimalloc
mkdir "$dest"
"${MUSL_CC:-musl-gcc}" -O3 -DNDEBUG -fPIC -shared -pthread -fvisibility=hidden \
    -DMI_MALLOC_OVERRIDE -DMI_SHARED_LIB -DMI_LIB_EXPORT -ftls-model=initial-exec \
    -I"$src/include" "$src/src/static.c" -o "$dest/libmimalloc.so"
cp "$src/LICENSE" "$dest/"
install -m 755 "$root/tools/rustc-mimalloc" "$dest/runner"
mkdir -p "$(dirname "$out")"
tar -czf "$out" -C "$work" rustc-mimalloc
echo "Built $out"
