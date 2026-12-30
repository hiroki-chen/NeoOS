#!/bin/sh
# Prepare a guest-only staging tree. Run manually on x86-64 Linux with musl-tools.
set -eu
cd "$(dirname "$0")/.."
dest=${NEOOS_TCC_DIR:-build/tcc/root}
if [ -e "$dest" ] || [ -e "$dest.tar.gz" ]; then
    echo "Set NEOOS_TCC_DIR to a new staging directory to keep the existing build." >&2
    exit 1
fi
mkdir -p "$(dirname "$dest")"
stage=$(mktemp -d "$(dirname "$dest")/.tcc.XXXXXXXX")
stage=$(cd "$stage" && pwd)
trap 'rm -rf -- "$stage"' EXIT
root="$stage/root"
archive="$stage/tcc.tar.bz2"
if [ -n "${TCC_TARBALL:-}" ]; then
    cp "$TCC_TARBALL" "$archive"
else
    curl -qfsSL --proto '=https' --proto-redir '=https' \
        https://deb.debian.org/debian/pool/main/t/tcc/tcc_0.9.27+git20200814.62c30a4a.orig.tar.bz2 \
        -o "$archive"
fi
echo "d63c113bcdd657f51c8ee197a0b0a24203603313e19a52b5f678d40ab7f5df35  $archive" | sha256sum -c -
mkdir "$stage/src" "$stage/obj"
tar -xjf "$archive" --no-same-owner -C "$stage/src"
(
    cd "$stage/obj"
    # -B can point the finished compiler at this sysroot for host-side tests.
    ../src/configure --prefix=/usr --cc=musl-gcc --config-musl \
        --extra-ldflags=-static '--sysincludepaths={B}/include:{B}/../../include' \
        '--libpaths={B}/..' '--crtprefix={B}/..'
    make tcc
    C_INCLUDE_PATH=/usr/include/x86_64-linux-musl make libtcc1.a
    make install DESTDIR="$root"
    cp config.h ../src/
)
usr="$root/usr"
mkdir -p "$usr/src" "$usr/share/doc/musl"
mv "$stage/src" "$usr/src/tcc"
cp -R /usr/include/x86_64-linux-musl/. "$usr/include/"
cp /usr/lib/x86_64-linux-musl/*.a /usr/lib/x86_64-linux-musl/crt*.o "$usr/lib/"
cp /usr/share/doc/musl/copyright "$usr/share/doc/musl/"
"$usr/bin/tcc" -B"$usr/lib/tcc" -static -o "$stage/hello" "$usr/src/tcc/examples/ex1.c"
for binary in "$usr/bin/tcc" "$stage/hello"; do
    readelf -lW -d "$binary" > "$stage/elf"
    if grep -Eq 'INTERP|NEEDED' "$stage/elf"; then
        echo "$binary is dynamically linked" >&2
        exit 1
    fi
done
"$stage/hello"
tar --format=ustar --owner=0 --group=0 --mode=u+rwX,go+rX,go-w \
    -czf "$stage/tcc-guest.tar.gz" -C "$root" usr
mv "$stage/tcc-guest.tar.gz" "$dest.tar.gz"
mv "$root" "$dest"
echo "TinyCC and its source are ready in $dest and $dest.tar.gz"
