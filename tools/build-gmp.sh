#!/bin/bash
# From the host, run ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gmp.sh
# To resume, pass an existing obj-gmp.* directory name after 'bash -s --'.
set -euo pipefail
umask 022
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
export CONFIG_SHELL=/bin/bash
root="$HOME/gcc-bootstrap"
prefix="$root/deps"
archive=gmp-4.3.2.tar.bz2
digest=936162c0312886c21581002b79932829aa048cfaf9937c6265aeaa14f1cd1775
compiler=${CC:-/usr/local/bin/gcc}
jobs=${JOBS:-4}

run_step() {
    local log=$1
    shift
    echo "Running ${log%.log} in $PWD"
    if ! "$@" </dev/null >"$log" 2>&1; then
        tail -n 30 "$log" >&2
        echo "See $PWD/$log" >&2
        exit 1
    fi
}

"$compiler" -dumpversion
# Older NeoOS kernels reject mkdir("/home/") during an absolute mkdir -p.
cd "$HOME"
[[ -d gcc-bootstrap ]] || mkdir gcc-bootstrap
cd gcc-bootstrap
if (( $# == 0 )); then
    work=$(mktemp -d "$root/obj-gmp.XXXXXXXX")
elif (( $# == 1 )) && [[ $1 =~ ^obj-gmp\.[[:alnum:]]+$ && -f $1/build/Makefile && -f $1/build/libtool ]]; then
    work="$root/$1"
else
    echo "Expected an existing obj-gmp.* build directory under $root" >&2
    exit 2
fi

# GNU grep drains a pipe with splice when stdout is /dev/null. Older
# NeoOS kernels return ENOSYS, which libtool reports as an invalid .lo.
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
    # The original test reads offset[6] past its six-element array.
    sed -i 's/oindex <= numberof (offset)/oindex < numberof (offset)/' \
        gmp-4.3.2/tests/mpz/t-scan.c
    mkdir build
    cd build
    if command -v m4 >/dev/null; then
        target=x86_64-unknown-linux-gnu
        export ABI=64
    else
        # GMP 4.3.2 uses the 'none' CPU for its portable C implementation.
        target=none-unknown-linux-gnu
        unset ABI
    fi
    export CC="$compiler -static" LDFLAGS=-static
    export CFLAGS="-O2 -pipe -std=gnu89 -fno-strict-aliasing -fwrapv"
    run_step configure.log bash ../gmp-4.3.2/configure \
        --build="$target" --host="$target" --prefix="$prefix" \
        --disable-shared --enable-static --disable-cxx
else
    cd "$work/build"
    echo "Resuming $PWD"
fi
grep -E '^(ABI|M4|CC) =' Makefile
run_step build.log make -j"$jobs" MAKEINFO=true
# Old libtool consumes -static itself. Force static test executables too.
run_step check.log make -j"$jobs" MAKEINFO=true LDFLAGS=-all-static check
echo "Tests passed: $(grep -c '^PASS:' check.log)"
# GMP's install-sh checks existing parents before calling mkdir.
run_step install.log make MAKEINFO=true 'mkdir_p=$(SHELL) $(install_sh) -d' install

cat >smoke.c <<'EOF'
#include <stdio.h>
#include <gmp.h>
int main(void) {
    mpz_t x;
    mpz_init(x);
    mpz_bin_uiui(x, 100, 50);
    gmp_printf("GMP %s, %d-bit limbs\n%Zd\n", gmp_version, (int) GMP_NUMB_BITS, x);
    mpz_clear(x);
    return 0;
}
EOF
"$compiler" -O2 -static -I"$prefix/include" smoke.c "$prefix/lib/libgmp.a" -o smoke
result=$(./smoke)
echo "$result"
[[ $result == $'GMP 4.3.2, 64-bit limbs\n100891344545564193334812497256' ]]
echo "GMP ready in $prefix"
