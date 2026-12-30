#!/bin/bash
# Run with ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-mpfr.sh
# Resume by passing an existing obj-mpfr.* directory name after 'bash -s --'.
set -euo pipefail
umask 022
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH" CONFIG_SHELL=/bin/bash LC_ALL=C
root="$HOME/gcc-bootstrap"
prefix="$root/deps"
compiler=${CC:-/usr/local/bin/gcc}
jobs=${JOBS:-4}
archive=mpfr-2.4.2.tar.bz2
digest=c7e75a08a8d49d2082e4caee1591a05d11b9d5627514e678f02d66a124bcf2ba

run_step() {
    local log=$1
    shift
    echo "Running ${log%.log} in $PWD"
    if ! "$@" </dev/null 2>&1 | tee "$log" | awk '
        /--mode=compile/ && ++objects % 25 == 0 {print objects, "compile commands"; fflush()}
        /^PASS:/ && ++passed % 10 == 0 {print passed, "tests passed"; fflush()}
        /^(FAIL:|SKIP:|All .* tests passed)/ {print; fflush()}
    '; then
        tail -n 25 "$log" >&2
        echo "See $PWD/$log" >&2
        exit 1
    fi
}

if [[ ! -r $prefix/include/gmp.h || ! -r $prefix/lib/libgmp.a ]]; then
    echo "Run tools/build-gmp.sh first. Missing GMP in $prefix" >&2
    exit 1
fi
"$compiler" -dumpversion
cd "$root"
if (( $# == 0 )); then
    work=$(mktemp -d "$root/obj-mpfr.XXXXXXXX")
elif (( $# == 1 )) && [[ $1 =~ ^obj-mpfr\.[[:alnum:]]+$ && -f $1/build/Makefile && -f $1/build/libtool ]]; then
    work="$root/$1"
else
    echo "Expected an existing obj-mpfr.* directory in $root" >&2
    exit 2
fi
echo "Using ${work##*/}"

# GNU grep uses splice with pipe input and /dev/null output on older guests.
if [[ -x /busybox ]] && ! (printf 'ok\n' | grep '^ok$') >/dev/null 2>&1; then
    echo "Using BusyBox grep for this build"
    [[ -d $work/compat ]] || mkdir "$work/compat"
    [[ -e $work/compat/grep ]] || ln -s /busybox "$work/compat/grep"
    export PATH="$work/compat:$PATH"
    (printf 'ok\n' | grep '^ok$') >/dev/null
fi

if (( $# == 0 )); then
    if [[ ! -f $archive ]]; then
        curl -qfSL --retry 3 --proto '=https' -o "$work/$archive" \
            "https://gcc.gnu.org/pub/gcc/infrastructure/$archive"
        echo "$digest  $work/$archive" | sha256sum -c -
        mv "$work/$archive" "$archive"
    else
        echo "$digest  $archive" | sha256sum -c -
    fi
    cd "$work"
    if [[ -x /busybox ]]; then
        /busybox tar -xjf "$root/$archive"
    else
        tar -xjf "$root/$archive"
    fi
    mkdir build
    cd build
    export CC="$compiler -static" LDFLAGS=-static
    export CFLAGS="-O2 -pipe -std=gnu89 -fno-strict-aliasing -fwrapv"
    target=x86_64-unknown-linux-gnu
    run_step configure.log bash ../mpfr-2.4.2/configure \
        --host="$target" --build="$target" --prefix="$prefix" \
        --with-gmp="$prefix" --enable-static --disable-shared \
        --disable-thread-safe --disable-decimal-float
else
    cd "$work/build"
    echo "Resuming $PWD"
fi
run_step build.log make -j"$jobs" MAKEINFO=true
run_step check.log make -j"$jobs" MAKEINFO=true LDFLAGS="-all-static -L$prefix/lib" check
# Avoid absolute mkdir -p on kernels that reject an existing /home.
(cd "$root" && mkdir -p deps/share/doc/mpfr/examples deps/share/info)
run_step install.log make MAKEINFO=true 'MKDIR_P=$(install_sh) -d' install

cat >smoke.c <<'EOF'
#include <stdio.h>
#include <gmp.h>
#include <mpfr.h>
int main(void) {
    mpfr_t x;
    mpfr_init2(x, 128);
    mpfr_const_pi(x, GMP_RNDN);
    mpfr_printf("MPFR %s, GMP %s\n%.30Rf\n", mpfr_get_version(), gmp_version, x);
    mpfr_clear(x);
    mpfr_free_cache();
    return 0;
}
EOF
"$compiler" -O2 -static -I"$prefix/include" smoke.c \
    "$prefix/lib/libmpfr.a" "$prefix/lib/libgmp.a" -lm -o smoke
result=$(./smoke)
echo "$result"
[[ $result == $'MPFR 2.4.2, GMP 4.3.2\n3.141592653589793238462643383280' ]]
echo "MPFR ready in $prefix"
