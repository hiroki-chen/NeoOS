#!/bin/bash
# Run with ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gcc47.sh
# Run the same command again after an interruption to reuse the build tree.
set -euo pipefail
umask 022
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH" LC_ALL=C
export CONFIG_SHELL=/bin/bash SHELL=/bin/bash
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH CXXCPP
root="$HOME/gcc-bootstrap"
work="$root/obj-gcc47"
deps="$root/deps"
prefix="$root/gcc47"
sysroot="$prefix/sysroot"
src="$work/gcc-4.7.4"
archive=gcc-4.7.4.tar.bz2
digest=92e61c6dc3a0a449e62d72a38185fda550168a86702dea07125ebd3ec3996282
compiler=${CC:-/usr/local/bin/gcc}
musl=${MUSL_PREFIX:-/usr}
jobs=${JOBS:-24}
t=x86_64-unknown-linux-gnu

run_step() {
    local log=$1
    shift
    echo "Running ${log%.log} in $PWD"
    if ! "$@" </dev/null 2>&1 | tee "$log" | awk '
        /^Configuring (in|stage)/ { print; fflush() }
        / -c / && / -o / && ++objects % 25 == 0 {print objects, "compile commands"; fflush()}
    '; then
        grep -E 'error:|undefined reference|No rule to make|cannot find|not found|\*\*\*' "$log" | tail -n 15 >&2 || true
        tail -n 8 "$log" >&2
        echo "See $PWD/$log" >&2
        exit 1
    fi
}

for dep in gmp mpfr mpc; do
    if [[ ! -r $deps/include/$dep.h || ! -r $deps/lib/lib$dep.a ]]; then
        echo "Missing $dep in $deps. Run tools/build-$dep.sh first." >&2
        exit 1
    fi
done
for f in "$musl/include/stdio.h" "$musl/lib/"{crt1.o,crti.o,crtn.o,libc.a,libm.a} /usr/bin/{as,ld}; do
    [[ -r $f ]] || { echo "Missing $f" >&2; exit 1; }
done
version=$("$compiler" -dumpversion)
echo "Building GCC 4.7.4 with $compiler $version"
cd "$root"
mkdir -p obj-gcc47/build gcc47

# Older guest kernels cannot splice a pipe into /dev/null for GNU grep.
if [[ -x /busybox ]] && ! (printf 'ok\n' | grep '^ok$') >/dev/null 2>&1; then
    echo "Using BusyBox grep for this build"
    mkdir -p obj-gcc47/compat
    [[ -e $work/compat/grep ]] || ln -s /busybox "$work/compat/grep"
    export PATH="$work/compat:$PATH"
    (printf 'ok\n' | grep '^ok$') >/dev/null
fi

if [[ ! -e $work/source-ready ]]; then
    if [[ ! -f $archive ]]; then
        curl -qfSL --retry 3 --proto '=https' -o "$work/$archive" \
            "https://gcc.gnu.org/pub/gcc/releases/gcc-4.7.4/$archive"
        echo "$digest  $work/$archive" | sha256sum -c -
        mv "$work/$archive" "$archive"
    else
        echo "$digest  $archive" | sha256sum -c -
    fi
    echo "Extracting GCC C and C++ sources"
    cd "$work"
    tar_cmd=(tar)
    if [[ -x /busybox ]]; then tar_cmd=(/busybox tar); fi
    "${tar_cmd[@]}" -xjf "$root/$archive" \
        --exclude gcc-4.7.4/gcc/testsuite --exclude gcc-4.7.4/libjava \
        --exclude gcc-4.7.4/libgo
    # musl provides ucontext_t and does not expose glibc's ctype tables.
    sed -i 's/struct ucontext /ucontext_t /g' "$src/libgcc/config/i386/linux-unwind.h"
    sed -i 's|os_include_dir="os/gnu-linux"|os_include_dir="os/generic"|' \
        "$src/libstdc++-v3/configure.host"
    touch source-ready
    cd "$root"
fi

# Use a private musl sysroot so the new driver does not pick up the first
# compiler's fixed headers or an unrelated libc in /usr/local.
if [[ ! -e $work/sysroot-ready ]]; then
    mkdir -p gcc47/sysroot/usr/{include,lib}
    cp -R "$musl/include/." "$sysroot/usr/include/"
    for f in "$musl/lib/"{crt1.o,crti.o,crtn.o,libc.a,libm.a,libpthread.a,libdl.a,librt.a,libutil.a,libresolv.a,libxnet.a}; do
        if [[ -f $f ]]; then cp "$f" "$sysroot/usr/lib/"; fi
    done
    [[ -d $sysroot/usr/lib64 ]] || ln -s lib "$sysroot/usr/lib64"
    touch "$work/sysroot-ready"
fi

cd "$work/build"
export CC="$compiler -static" CXX=false
export CFLAGS="-O2 -pipe -std=gnu89 -fcommon -fwrapv -fno-strict-aliasing" LDFLAGS=-static
export CFLAGS_FOR_TARGET="-O2 -pipe" CXXFLAGS_FOR_TARGET="-O2 -pipe" LDFLAGS_FOR_TARGET=-static
if [[ ! -e configured ]]; then
    run_step configure.log bash "$src/configure" \
        --build="$t" --host="$t" --target="$t" \
        --prefix="$prefix" --with-sysroot="$sysroot" \
        --with-gmp="$deps" --with-mpfr="$deps" --with-mpc="$deps" \
        --with-as=/usr/bin/as --with-ld=/usr/bin/ld --with-gnu-as --with-gnu-ld \
        '--with-specs=%{!shared:%{!r:%{!static:-static}}}' \
        --enable-languages=c,c++ --disable-bootstrap --disable-build-with-cxx \
        --disable-shared --enable-static --disable-multilib --disable-nls \
        --disable-threads --disable-libstdcxx-pch --disable-linux-futex \
        --enable-clocale=generic --disable-werror --disable-plugin --disable-lto \
        --disable-libgomp --disable-libitm --disable-libssp --disable-libmudflap \
        --disable-libquadmath --disable-decimal-float
    touch configured
fi
# GCC 4.7 probes the C++ preprocessor even when built in C. The bootstrap
# compiler has no cc1plus, so preprocess its .cpp probes as C. Keep this
# override local to all-gcc so libstdc++ uses the newly built C++ frontend.
run_step all-gcc.log make -j"$jobs" MAKEINFO=true CXXCPP="$compiler -E -x c" all-gcc
for step in all-target-libgcc all-target-libstdc++-v3; do
    run_step "$step.log" make -j"$jobs" MAKEINFO=true "$step"
done
for step in install-gcc install-target-libgcc install-target-libstdc++-v3; do
    # The bundled helper checks each parent on guests with BusyBox mkdir.
    run_step "$step.log" make -j1 MAKEINFO=true \
        MKDIR_P="$src/mkinstalldirs" mkdir_p="$src/mkinstalldirs" "$step"
done

# Verify the installed drivers without build-time -B or -I flags.
cc="$prefix/bin/gcc"
cxx="$prefix/bin/g++"
[[ $("$cc" -dumpversion) == 4.7.4 && $("$cxx" -dumpversion) == 4.7.4 ]]
cat >smoke.c <<'EOF'
#include <stdio.h>
int main(void) {
    puts("NeoOS GCC " __VERSION__ " OK");
    return 0;
}
EOF
cat >smoke.cc <<'EOF'
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
int main() {
    std::vector<int> v = {3, 1, 2};
    std::sort(v.begin(), v.end());
    if (v[0] != 1 || v[2] != 3) return 1;
    try {
        v.at(7);
    } catch (const std::out_of_range& ex) {
        if (std::string(ex.what()).empty()) return 2;
        std::cout << "NeoOS G++ " << __VERSION__ << " OK" << std::endl;
        return 0;
    }
    return 3;
}
EOF
"$cc" -O2 smoke.c -o smoke-c
./smoke-c
"$cxx" -O2 -std=c++11 smoke.cc -o smoke-cxx
./smoke-cxx
echo "GCC and G++ ready in $prefix/bin"
