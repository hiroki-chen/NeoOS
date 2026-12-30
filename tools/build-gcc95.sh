#!/bin/bash
# From the host, ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gcc95.sh
# Repeat the command after an interruption. A different JOBS is fine.
set -euo pipefail
umask 022
export LC_ALL=C CONFIG_SHELL=/bin/bash SHELL=/bin/bash
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
unset CPP CXXCPP CPPFLAGS LD_LIBRARY_PATH MAKEFLAGS MAKELEVEL MFLAGS CONFIG_SITE

root="$HOME/gcc-bootstrap"
work="$root/obj-gcc95"
src="$work/gcc-9.5.0"
prefix="$root/gcc95"
sysroot="$prefix/sysroot"
deps="$root/deps"
target=x86_64-unknown-linux-musl
archive=gcc-9.5.0.tar.xz
digest=27769f64ef1d4cd5e2be8682c0c93f9887983e6cfd1a927ce5a0a2915a95cf8f
jobs=${JOBS:-36}
cc=${CC:-/usr/local/bin/gcc}
cxx=${CXX:-/usr/local/bin/g++}
musl=${MUSL_PREFIX:-/usr}

die() { echo "$*" >&2; exit 1; }
run_step() {
    local log=$1
    shift
    if [[ $log == bootstrap.log && -f $log ]]; then
        local saved
        saved=$(mktemp -d ./logs.XXXXXXXX)
        mv "$log" "$saved/"
        echo "Previous bootstrap log saved in $PWD/${saved#./}/$log"
    fi
    echo "Running ${log%.log} in $PWD"
    if ! "$@" </dev/null 2>&1 | tee "$log" | awk '
        /^Configuring (in|stage)|^Comparing stages|^Comparison successful/ {print; fflush()}
        / -c / && / -o / && ++n % 50 == 0 {print n, "compile commands"; fflush()}
    '; then
        awk '
            /error:|undefined reference|No rule to make|cannot find|command not found|out of memory|Killed|[.]o differs|comparison failure|\*\*\*/ {
                if (!seen[$0]++) {print; if (++n == 12) exit}
            }
        ' "$log" >&2
        tail -n 8 "$log" >&2
        die "See $PWD/$log. Rerun with JOBS=1 if memory is tight."
    fi
}

[[ $jobs =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"
[[ -d $root ]] || die "Missing $root. Build GCC 4.7.4 and its dependencies first."
for tool in make awk cmp find tar sha256sum /usr/bin/as /usr/bin/ld "$cc" "$cxx"; do
    command -v "$tool" >/dev/null || die "Missing $tool"
done
cd "$root"
mkdir -p obj-gcc95/build gcc95
if [[ -x /busybox ]] && ! (printf 'ok\n' | grep '^ok$') >/dev/null 2>&1; then
    mkdir -p obj-gcc95/compat
    [[ -e $work/compat/grep ]] || ln -s /busybox "$work/compat/grep"
    export PATH="$work/compat:$PATH"
fi
for dep in gmp mpfr mpc; do
    [[ -r $deps/include/$dep.h && -r $deps/lib/lib$dep.a ]] || die "Missing $dep. Run tools/build-$dep.sh first."
done
echo "Building GCC 9.5.0 using $cc $("$cc" -dumpversion) and $cxx $("$cxx" -dumpversion), jobs=$jobs"
# Check both frontends and the static arithmetic libraries before unpacking.
cat > "$work/check.c" <<'EOF'
#include <stdio.h>
#include <gmp.h>
#include <mpfr.h>
#include <mpc.h>
int main(void) {
    printf("GMP %s, MPFR %s, MPC %s\n", gmp_version, mpfr_get_version(), mpc_get_version());
    return 0;
}
EOF
cat > "$work/check.cc" <<'EOF'
#include <iostream>
#include <vector>
int main() {
    std::vector<int> v(2, 7);
    std::cout << "Bootstrap G++ " << __VERSION__ << std::endl;
    return v.at(1) != 7;
}
EOF
"$cc" -static -I"$deps/include" "$work/check.c" -L"$deps/lib" -lmpc -lmpfr -lgmp -lm -o "$work/check-c"
"$work/check-c"
"$cxx" -static "$work/check.cc" -o "$work/check-cxx"
"$work/check-cxx"

if [[ ! -e $work/source-ready || ! -d $src/gcc/testsuite/selftests ]]; then
    if [[ ! -f $archive ]]; then
        curl -qfSL --retry 3 --proto '=https' -o "$work/$archive.part" \
            "https://gcc.gnu.org/pub/gcc/releases/gcc-9.5.0/$archive"
        echo "$digest  $work/$archive.part" | sha256sum -c -
        mv "$work/$archive.part" "$archive"
    else
        echo "$digest  $archive" | sha256sum -c -
    fi
    echo "Extracting GCC 9.5.0"
    cd "$work"
    tar_cmd=(tar)
    if [[ -x /busybox ]]; then tar_cmd=(/busybox tar); fi
    "${tar_cmd[@]}" -xJf "$root/$archive" --exclude gcc-9.5.0/gcc/testsuite --exclude gcc-9.5.0/libgo
    # The compiler runs these during bootstrap even with checking disabled.
    "${tar_cmd[@]}" -xJf "$root/$archive" gcc-9.5.0/gcc/testsuite/selftests
    [[ $(cat "$src/gcc/BASE-VER") == 9.5.0 ]] || die "Wrong source tree"
    touch source-ready
    cd "$root"
fi

# Keep musl separate from the previous compiler's fixed headers and libgcc.
if [[ ! -e $work/sysroot-ready ]]; then
    mkdir -p gcc95/sysroot/usr/{include,lib}
    cp -R "$musl/include/." "$sysroot/usr/include/"
    for f in "$musl/lib/"{crt1.o,crti.o,crtn.o,libc.a,libm.a,libpthread.a,libdl.a,librt.a,libutil.a,libresolv.a,libxnet.a}; do
        [[ ! -f $f ]] || cp "$f" "$sysroot/usr/lib/"
    done
    [[ -d $sysroot/usr/lib64 ]] || ln -s lib "$sysroot/usr/lib64"
    for f in "$sysroot/usr/include/stdio.h" "$sysroot/usr/lib/"{crt1.o,crti.o,crtn.o,libc.a,libm.a}; do
        [[ -r $f ]] || die "Missing $f"
    done
    touch "$work/sysroot-ready"
fi

cd "$work/build"
export CC="$cc" CXX="$cxx" LDFLAGS=-static
opt='-O2 -g0 -pipe'
export CFLAGS="$opt" CXXFLAGS="$opt"
export CFLAGS_FOR_TARGET="$opt" CXXFLAGS_FOR_TARGET="$opt" LDFLAGS_FOR_TARGET=-static
if [[ ! -f configured ]]; then
    run_step configure.log bash "$src/configure" \
        --build="$target" --host="$target" --target="$target" \
        --prefix="$prefix" --with-sysroot="$sysroot" \
        --with-gmp="$deps" --with-mpfr="$deps" --with-mpc="$deps" \
        --with-as=/usr/bin/as --with-ld=/usr/bin/ld --with-gnu-as --with-gnu-ld \
        '--with-specs=%{!shared:%{!r:%{!static:-static}}}' \
        --enable-languages=c,c++ --enable-bootstrap --without-build-config \
        --disable-stage1-checking --disable-checking --disable-werror \
        --enable-static --disable-shared --disable-multilib --disable-nls \
        --disable-threads --disable-libstdcxx-pch --enable-clocale=generic \
        --disable-plugin --disable-lto --disable-libcc1 --disable-libsanitizer \
        --disable-libgomp --disable-libitm --disable-libssp --disable-libquadmath \
        --disable-libvtv --disable-libmpx --disable-decimal-float --without-isl
    touch configured
fi

# GNU make owns the stage transitions and the stage2/stage3 comparison.
build_flags=(MAKEINFO=true STAGE1_CFLAGS="$opt" STAGE1_CXXFLAGS="$opt" BOOT_CFLAGS="$opt" BOOT_LDFLAGS=-static)
run_step bootstrap.log make -j"$jobs" "${build_flags[@]}" bootstrap
[[ -f compare && ! -e .bad_compare ]] || die "Stage comparison did not complete"
run_step install.log make -j1 "${build_flags[@]}" \
    MKDIR_P="$src/mkinstalldirs" mkdir_p="$src/mkinstalldirs" install

cc="$prefix/bin/gcc"
cxx="$prefix/bin/g++"
for driver in "$cc" "$cxx"; do
    [[ $("$driver" -dumpfullversion) == 9.5.0 && $("$driver" -dumpmachine) == "$target" ]] || die "Unexpected compiler: $driver"
done
cat > smoke.c <<'EOF'
#include <stdio.h>
int main(void) {
    _Static_assert(__GNUC__ == 9 && __GNUC_MINOR__ == 5, "wrong GCC");
    puts("NeoOS GCC " __VERSION__ " OK");
    return 0;
}
EOF
cat > smoke.cc <<'EOF'
#include <algorithm>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <vector>
int main() {
    std::vector<int> v{5, 9, 0};
    std::sort(v.begin(), v.end());
    std::optional<int> result = v.at(1);
    if (result != 5) return 1;
    try { v.at(3); }
    catch (const std::out_of_range&) {
        std::cout << "NeoOS G++ " << __VERSION__ << " C++17 OK" << std::endl;
        return 0;
    }
    return 2;
}
EOF
"$cc" -std=c11 -O2 smoke.c -o smoke-c
./smoke-c
"$cxx" -std=c++17 -O2 smoke.cc -o smoke-cxx
./smoke-cxx
echo "GCC and G++ ready in $prefix/bin"
