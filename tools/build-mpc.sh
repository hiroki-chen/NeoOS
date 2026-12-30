#!/bin/bash
# Run with ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-mpc.sh
# Resume by passing an existing obj-mpc.* directory name after 'bash -s --'.
set -euo pipefail
umask 022
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH" CONFIG_SHELL=/bin/bash LC_ALL=C
root="$HOME/gcc-bootstrap"
prefix="$root/deps"
compiler=${CC:-/usr/local/bin/gcc}
jobs=${JOBS:-4}
archive=mpc-0.8.1.tar.gz
digest=e664603757251fd8a352848276497a4c79b7f8b21fd8aedd5cc0598a38fee3e4

run_step() {
    local log=$1
    shift
    echo "Running ${log%.log} in $PWD"
    if ! "$@" </dev/null 2>&1 | tee "$log" | awk '
        /--mode=compile/ && ++objects % 10 == 0 {print objects, "compile commands"; fflush()}
        /^PASS:/ && ++passed % 10 == 0 {print passed, "tests passed"; fflush()}
        /^(FAIL:|SKIP:|All .* tests passed)/ {print; fflush()}
    '; then
        tail -n 25 "$log" >&2
        echo "See $PWD/$log" >&2
        exit 1
    fi
}

for dep in gmp mpfr; do
    if [[ ! -r $prefix/include/$dep.h || ! -r $prefix/lib/lib$dep.a ]]; then
        echo "Missing $dep in $prefix. Run tools/build-$dep.sh first." >&2
        exit 1
    fi
done
"$compiler" -dumpversion
cd "$root"
if (( $# == 0 )); then
    work=$(mktemp -d "$root/obj-mpc.XXXXXXXX")
elif (( $# == 1 )) && [[ $1 =~ ^obj-mpc\.[[:alnum:]]+$ && -f $1/build/Makefile && -f $1/build/libtool ]]; then
    work="$root/$1"
else
    echo "Expected an existing obj-mpc.* directory in $root" >&2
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
        /busybox tar -xzf "$root/$archive"
    else
        tar -xzf "$root/$archive"
    fi
    mkdir build
    cd build
    export CC="$compiler -static" LDFLAGS=-static LIBS=-lm
    export CFLAGS="-O2 -pipe -std=gnu89 -fno-strict-aliasing -fwrapv"
    target=x86_64-unknown-linux-gnu
    run_step configure.log bash ../mpc-0.8.1/configure \
        --host="$target" --build="$target" --prefix="$prefix" \
        --with-gmp="$prefix" --with-mpfr="$prefix" \
        --enable-static --disable-shared
else
    cd "$work/build"
    echo "Resuming $PWD"
fi
run_step build.log make -j"$jobs" MAKEINFO=true
run_step check.log make -j"$jobs" MAKEINFO=true LDFLAGS="-all-static -L$prefix/lib" check
# Avoid absolute mkdir -p on kernels that reject an existing /home.
(cd "$root" && mkdir -p deps/share/info)
run_step install.log make MAKEINFO=true 'MKDIR_P=$(install_sh) -d' install

cat >smoke.c <<'END_C'
#include <stdio.h>
#include <mpc.h>
int main(void) {
    mpc_t z;
    int ok;
    mpc_init2(z, 128);
    mpc_set_si_si(z, 3, 4, MPC_RNDNN);
    mpc_sqr(z, z, MPC_RNDNN);
    ok = mpc_cmp_si_si(z, -7, 24) == 0;
    printf("MPC %s, MPFR %s, GMP %s\n",
           mpc_get_version(), mpfr_get_version(), gmp_version);
    mpfr_printf("(3 + 4i)^2 = %.0Rf + %.0Rfi\n", mpc_realref(z), mpc_imagref(z));
    mpc_clear(z);
    mpfr_free_cache();
    return ok ? 0 : 1;
}
END_C
"$compiler" -O2 -static -I"$prefix/include" smoke.c \
    "$prefix/lib/libmpc.a" "$prefix/lib/libmpfr.a" "$prefix/lib/libgmp.a" -lm -o smoke
./smoke
echo "MPC ready in $prefix"
