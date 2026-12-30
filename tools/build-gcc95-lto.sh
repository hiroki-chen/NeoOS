#!/bin/bash
# After tools/build-gcc95.sh finishes, run this from the host:
# ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gcc95-lto.sh
set -euo pipefail
umask 022
export LC_ALL=C CONFIG_SHELL=/bin/bash SHELL=/bin/bash
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
unset CPP CXXCPP CPPFLAGS LD_LIBRARY_PATH MAKEFLAGS MAKELEVEL MAKEFILES MFLAGS CONFIG_SITE

root="$HOME/gcc-bootstrap"
base="$root/gcc95"
src="$root/obj-gcc95/gcc-9.5.0"
deps="$root/deps"
work="$root/obj-gcc95-lto"
prefix="$root/gcc95-lto"
target=x86_64-unknown-linux-musl
jobs=${JOBS:-36}
lto_jobs=${LTO_JOBS:-8}
export PATH="$base/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
export CC="$base/bin/gcc" CXX="$base/bin/g++"

die() { echo "$*" >&2; exit 1; }
run_step() {
    local log=$1.log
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
        /^checking / && ++checks % 100 == 0 {print "  " $0; fflush()}
        / -c / && / -o / && ++n % 50 == 0 {print n, "compile commands"; fflush()}
        / -flto=/ && / -o (cc1|cc1plus|lto1) / {
            for (i = 1; i < NF; i++) if ($i == "-o") {print "LTO linking", $(i+1); fflush(); break}
        }
    '; then
        awk '
            /error:|undefined reference|No rule to make|cannot find|command not found|out of memory|Killed|[.]o differs|comparison failure|\*\*\*/ {
                if (!seen[$0]++) {print; if (++n == 12) exit}
            }
        ' "$log" >&2
        tail -n 8 "$log" >&2
        die "See $PWD/$log"
    fi
}

[[ $jobs =~ ^[1-9][0-9]*$ && $lto_jobs =~ ^[1-9][0-9]*$ ]] || die "JOBS and LTO_JOBS must be positive integers"
if (( lto_jobs > jobs )); then lto_jobs=$jobs; fi
[[ -f $root/obj-gcc95/source-ready && -f $src/config/bootstrap-lto.mk &&
   -d $src/gcc/testsuite/selftests && -x $CC && -x $CXX ]] || die "Finish tools/build-gcc95.sh first."
for driver in "$CC" "$CXX"; do
    [[ $("$driver" -dumpfullversion) == 9.5.0 && $("$driver" -dumpmachine) == "$target" ]] || die "Unexpected compiler: $driver"
done
for tool in make awk cmp nm ar ranlib readelf objcopy /usr/bin/as /usr/bin/ld; do
    command -v "$tool" >/dev/null || die "Missing $tool"
done
for dep in gmp mpfr mpc; do
    [[ -r $deps/include/$dep.h && -r $deps/lib/lib$dep.a ]] || die "Missing $dep in $deps"
done
mkdir -p "$work/build" "$prefix"
cd "$work/build"
if [[ -x /busybox ]] && ! (printf 'ok\n' | grep '^ok$') >/dev/null 2>&1; then
    mkdir -p "$work/compat"
    [[ -e $work/compat/grep ]] || ln -s /busybox "$work/compat/grep"
    export PATH="$work/compat:$PATH"
fi
/usr/bin/ld --help > ld-help.txt
grep -q -- '-plugin' ld-help.txt || die "GNU ld with plugin support is required"
if [[ ! -f sysroot-ready ]]; then
    mkdir -p "$prefix/sysroot"
    cp -R "$base/sysroot/." "$prefix/sysroot/"
    [[ -r $prefix/sysroot/usr/include/pthread.h && -r $prefix/sysroot/usr/lib/libpthread.a ]] || die "Missing musl pthread development files"
    touch sysroot-ready
fi

cat > pthread.c <<'EOF'
#include <pthread.h>
#include <stdio.h>
static void *worker(void *arg) {
    *(int *)arg = 42;
    return arg;
}
int main(void) {
    int n = 0;
    void *result = NULL;
    pthread_t t;
    if (pthread_create(&t, NULL, worker, &n) != 0) return 1;
    if (pthread_join(t, &result) != 0 || n != 42 || result != &n) return 2;
    puts("POSIX pthread_create and pthread_join OK");
    return 0;
}
EOF
"$CC" -O2 -pthread pthread.c -o check-pthread
./check-pthread || die "The seed compiler's musl pthread test failed"

# The seed has no LTO frontend. Only stage 2 and stage 3 can use -flto.
# Limit each LTO link separately since cc1, cc1plus and lto1 can link together.
opt='-O2 -g0 -pipe'
lto="$opt -flto=$lto_jobs -frandom-seed=1"
export CFLAGS="$opt" CXXFLAGS="$opt" LDFLAGS=''
export CFLAGS_FOR_TARGET="$opt" CXXFLAGS_FOR_TARGET="$opt" LDFLAGS_FOR_TARGET=-static
echo "GCC 9.5.0 POSIX bootstrap from $base, jobs=$jobs, LTO jobs per link=$lto_jobs"
if [[ ! -f configured ]]; then
    run_step configure bash "$src/configure" \
        --build="$target" --host="$target" --target="$target" \
        --prefix="$prefix" --with-sysroot="$prefix/sysroot" \
        --with-gmp="$deps" --with-mpfr="$deps" --with-mpc="$deps" \
        --with-as=/usr/bin/as --with-ld=/usr/bin/ld --with-gnu-as --with-gnu-ld \
        '--with-specs=%{!shared:%{!r:%{!static:-static}}}' \
        --enable-languages=c,c++ --enable-threads=posix --enable-lto \
        --enable-bootstrap --with-build-config=bootstrap-lto \
        --disable-stage1-checking --disable-checking --disable-werror \
        --enable-static --disable-shared --disable-multilib --disable-nls \
        --disable-libstdcxx-pch --enable-clocale=generic \
        --disable-plugin --disable-libcc1 --disable-libsanitizer \
        --disable-libgomp --disable-libitm --disable-libssp --disable-libquadmath \
        --disable-libvtv --disable-libmpx --disable-decimal-float --without-isl
    touch configured
fi

# The top-level Makefile clears MAKEOVERRIDES. Let each lto-plugin submake
# read the override directly. Resolve libc symbols from ld at load time so
# the plugin doesn't embed a second copy of musl from the static sysroot.
export MAKEFILES="$work/plugin.mk"
cat > "$MAKEFILES" <<'EOF'
ifeq ($(notdir $(CURDIR)),lto-plugin)
override AM_LDFLAGS = -Wc,-nodefaultlibs
endif
EOF
flags=(MAKEINFO=true STAGE1_CFLAGS="$opt" STAGE1_CXXFLAGS="$opt" BOOT_CFLAGS="$opt"
       STAGE2_CFLAGS="$lto" STAGE3_CFLAGS="$lto")
run_step bootstrap make -j"$jobs" "${flags[@]}" bootstrap
[[ -f compare && ! -e .bad_compare ]] || die "Stage comparison did not complete"
run_step install make -j1 "${flags[@]}" MKDIR_P="$src/mkinstalldirs" mkdir_p="$src/mkinstalldirs" install
unset MAKEFILES

export PATH="$prefix/bin:$PATH"
export CC="$prefix/bin/gcc" CXX="$prefix/bin/g++"
for driver in "$CC" "$CXX"; do
    [[ $("$driver" -dumpfullversion) == 9.5.0 && $("$driver" -dumpmachine) == "$target" ]] || die "Unexpected compiler: $driver"
    "$driver" -v > driver.log 2>&1
    grep -q '^Thread model: posix$' driver.log || die "Missing POSIX thread support: $driver"
done
[[ -x $("$CC" -print-prog-name=lto1) && -r $prefix/libexec/gcc/$target/9.5.0/liblto_plugin.so ]] || die "Missing LTO frontend or ld plugin"
"$CC" -O2 -pthread -flto=2 pthread.c -o test-pthread
./test-pthread

# A slim LTO object has no native code fallback. Use it from an archive
# through gcc-ar so the link exercises both the plugin and the optimizer.
cat > answer.c <<'EOF'
int answer(int n) { return n * 2; }
EOF
cat > thread.cc <<'EOF'
#include <iostream>
#include <thread>
extern "C" int answer(int);
thread_local int value = 21;
int main() {
    int result = 0;
    std::thread worker([&] { result = answer(value++); });
    worker.join();
    if (result != 42 || value != 21) return 1;
    std::cout << "NeoOS G++ " << __VERSION__ << " C++17 std::thread + LTO OK\n";
}
EOF
"$CC" -O2 -flto -fno-fat-lto-objects -c answer.c -o answer.o
readelf -SW answer.o > answer.sections
grep -q '[.]gnu[.]lto_' answer.sections || die "Missing LTO sections"
"$prefix/bin/gcc-ar" rcs libanswer.a answer.o
"$prefix/bin/gcc-ranlib" libanswer.a
"$CXX" -std=c++17 -O2 -pthread -flto=2 -fuse-linker-plugin thread.cc libanswer.a -o test-thread
./test-thread
echo "GCC and G++ ready in $prefix/bin"
