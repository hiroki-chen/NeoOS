#!/bin/bash
# After tools/build-gcc95.sh finishes, run this from the host:
# ssh -p 2222 neo@127.0.0.1 'bash -s' < tools/build-gcc95-lto.sh
# For one native POSIX build without LTO or a three-stage bootstrap:
# ssh -p 2222 neo@127.0.0.1 'GCC_BUILD=posix JOBS=16 bash -s' < tools/build-gcc95-lto.sh
# For dynamic GCC with shared runtimes staged for /usr/local/gcc95:
# ssh -p 2222 neo@127.0.0.1 'GCC_BUILD=dynamic JOBS=16 bash -s' < tools/build-gcc95-lto.sh
set -euo pipefail
umask 022
export LC_ALL=C CONFIG_SHELL=/bin/bash SHELL=/bin/bash
unset GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH
unset CPP CXXCPP CPPFLAGS LD_LIBRARY_PATH MAKEFLAGS MAKELEVEL MAKEFILES MFLAGS CONFIG_SITE

root="$HOME/gcc-bootstrap"
src="$root/obj-gcc95/gcc-9.5.0"
deps="$root/deps"
target=x86_64-unknown-linux-musl

die() { echo "$*" >&2; exit 1; }

# An installed driver can be a symlink in /usr/local/bin. Ask GCC where
# its musl files live instead of deriving the sysroot from the symlink.
select_seed() {
    local candidate driver version machine sysroot
    for candidate in "$@"; do
        [[ -x $candidate/bin/gcc && -x $candidate/bin/g++ ]] || continue
        for driver in "$candidate/bin/gcc" "$candidate/bin/g++"; do
            version=$("$driver" -dumpfullversion) || continue 2
            machine=$("$driver" -dumpmachine) || continue 2
            if [[ $version != 9.5.0 || $machine != "$target" ]]; then
                echo "Skipping $driver ($version $machine)" >&2
                continue 2
            fi
        done
        sysroot=$("$candidate/bin/g++" -print-sysroot) || continue
        if [[ $sysroot != /* || ! -r $sysroot/usr/include/pthread.h ||
              ! -r $sysroot/usr/lib/libc.a || ! -r $sysroot/usr/lib/libpthread.a ]]; then
            echo "Missing musl development files for $candidate in ${sysroot:-<empty sysroot>}" >&2
            continue
        fi
        base=$candidate
        seed_sysroot=$sysroot
        return 0
    done
    die "No usable GCC and G++ 9.5.0 for $target under $*. Set GCC95_PREFIX to the installation directory containing bin/."
}

run_step() {
    local log=$1.log
    shift
    if [[ -f $log && ( $log == bootstrap.log || $log == build.log ) ]]; then
        local saved
        saved=$(mktemp -d ./logs.XXXXXXXX)
        mv "$log" "$saved/"
        echo "Previous log saved in $PWD/${saved#./}/$log"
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

mode=${GCC_BUILD:-lto}
link_config=(--disable-shared '--with-specs=%{!shared:%{!r:%{!static:-static}}}')
case "$mode" in
    dynamic)
        jobs=${JOBS:-16}
        config=(--disable-bootstrap --without-build-config --enable-lto)
        link_config=(--enable-shared)
        ;;
    posix)
        jobs=${JOBS:-16}
        config=(--disable-bootstrap --without-build-config --disable-lto)
        ;;
    lto)
        jobs=${JOBS:-36}
        lto_jobs=${LTO_JOBS:-8}
        [[ $lto_jobs =~ ^[1-9][0-9]*$ ]] || die "LTO_JOBS must be a positive integer"
        config=(--enable-lto --enable-bootstrap --with-build-config=bootstrap-lto)
        ;;
    *) die "Set GCC_BUILD to posix, dynamic or lto" ;;
esac
[[ $jobs =~ ^[1-9][0-9]*$ ]] || die "JOBS must be a positive integer"
# Never reuse Makefiles, generated headers or target libraries across models.
work="$root/obj-gcc95-$mode"
prefix="$root/gcc95-$mode"
install_prefix=$prefix
install_flags=()
if [[ $mode == dynamic ]]; then
    install_prefix=/usr/local/gcc95
    prefix="$work/stage$install_prefix"
    install_flags=(DESTDIR="$work/stage")
    config+=("--with-build-sysroot=$prefix/sysroot")
fi
[[ -r $src/configure && -r $src/gcc/BASE-VER ]] || die "Missing GCC source files under $src"
[[ $(<"$src/gcc/BASE-VER") == 9.5.0 ]] || die "Expected GCC 9.5.0 in $src"
[[ -d $src/gcc/testsuite/selftests ]] || die "Missing $src/gcc/testsuite/selftests"
if [[ -n ${GCC95_PREFIX:-} ]]; then
    [[ $GCC95_PREFIX == /* ]] || die "GCC95_PREFIX must be an absolute path"
    select_seed "$GCC95_PREFIX"
else
    select_seed "$root/gcc95" /usr/local/gcc95 /usr/local
fi
export PATH="$base/bin:/usr/local/bin:/usr/bin:/bin:$PATH"
export CC="$base/bin/gcc" CXX="$base/bin/g++"
echo "Using $CC and $CXX with sysroot $seed_sysroot"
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
if [[ $mode != posix ]]; then
    [[ -f $src/config/bootstrap-lto.mk ]] || die "Missing bootstrap-lto.mk"
    /usr/bin/ld --help > ld-help.txt
    grep -q -- '-plugin' ld-help.txt || die "GNU ld with plugin support is required"
fi
if [[ ! -f sysroot-ready ]]; then
    mkdir -p "$prefix/sysroot"
    cp -R "$seed_sysroot/." "$prefix/sysroot/"
    [[ -r $prefix/sysroot/usr/include/pthread.h && -r $prefix/sysroot/usr/lib/libpthread.a ]] || die "Missing musl pthread development files"
    if [[ $mode == dynamic ]]; then
        # On musl the ELF interpreter is also the shared C library.
        cp -L /lib/ld-musl-x86_64.so.1 "$prefix/sysroot/usr/lib/libc.so"
        for f in Scrt1.o rcrt1.o; do
            [[ ! -r $prefix/sysroot/usr/lib/$f ]] || continue
            for dir in /usr/lib "${MUSL_CRT_DIR:-$HOME/musl/obj/crt}"; do
                if [[ -r $dir/$f ]]; then
                    cp "$dir/$f" "$prefix/sysroot/usr/lib/"
                    break
                fi
            done
        done
    fi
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

opt='-O2 -g0 -pipe'
export CFLAGS="$opt" CXXFLAGS="$opt" LDFLAGS=''
export CFLAGS_FOR_TARGET="$opt" CXXFLAGS_FOR_TARGET="$opt" LDFLAGS_FOR_TARGET=-static
if [[ $mode == dynamic ]]; then
    # The NeoOS seed injects -static in its configure specs. Override only
    # this compiler invocation, leaving the installed driver untouched.
    printf '%s\n' '*self_spec:' '%<static' '' > "$work/seed.specs"
    seed_flags=("--sysroot=$prefix/sysroot" "-specs=$work/seed.specs")
    "$CC" "${seed_flags[@]}" -O2 -pthread pthread.c -o check-dynamic
    export CC="$CC ${seed_flags[*]}" CXX="$CXX ${seed_flags[*]}"
    export LDFLAGS_FOR_TARGET=''
    readelf -lW check-dynamic > check-dynamic.elf
    grep -Fq '/lib/ld-musl-x86_64.so.1' check-dynamic.elf || die "Seed could not link to musl dynamically"
    ./check-dynamic
    echo "GCC 9.5.0 dynamic POSIX build from $base, jobs=$jobs"
elif [[ $mode == posix ]]; then
    export LDFLAGS=-static
    echo "GCC 9.5.0 single-pass POSIX build from $base, jobs=$jobs"
else
    if (( lto_jobs > jobs )); then lto_jobs=$jobs; fi
    echo "GCC 9.5.0 POSIX bootstrap from $base, jobs=$jobs, LTO jobs per link=$lto_jobs"
fi
if [[ ! -f configured ]]; then
    run_step configure bash "$src/configure" \
        --build="$target" --host="$target" --target="$target" \
        --prefix="$install_prefix" --with-sysroot="$install_prefix/sysroot" \
        --with-gmp="$deps" --with-mpfr="$deps" --with-mpc="$deps" \
        --with-as=/usr/bin/as --with-ld=/usr/bin/ld --with-gnu-as --with-gnu-ld \
        "${link_config[@]}" \
        --enable-languages=c,c++ --enable-threads=posix "${config[@]}" \
        --disable-stage1-checking --disable-checking --disable-werror \
        --enable-static --disable-multilib --disable-nls \
        --disable-libstdcxx-pch --enable-clocale=generic \
        --disable-plugin --disable-libcc1 --disable-libsanitizer \
        --disable-libgomp --disable-libitm --disable-libssp --disable-libquadmath \
        --disable-libvtv --disable-libmpx --disable-decimal-float --without-isl
    touch configured
fi

flags=(MAKEINFO=true)
if [[ $mode != lto ]]; then
    # Build the compiler and matching target libraries in one pass.
    run_step build make -j"$jobs" "${flags[@]}" all
else
    # Use the override in each plugin submake. Resolve libc symbols from ld
    # at load time so the plugin doesn't embed a second copy of musl.
    export MAKEFILES="$work/plugin.mk"
    cat > "$MAKEFILES" <<'EOF'
ifeq ($(notdir $(CURDIR)),lto-plugin)
override AM_LDFLAGS = -Wc,-nodefaultlibs
endif
EOF
    # The seed has no LTO frontend. Only stages 2 and 3 can use -flto.
    lto="$opt -flto=$lto_jobs -frandom-seed=1"
    flags+=(STAGE1_CFLAGS="$opt" STAGE1_CXXFLAGS="$opt" BOOT_CFLAGS="$opt"
            STAGE2_CFLAGS="$lto" STAGE3_CFLAGS="$lto")
    run_step bootstrap make -j"$jobs" "${flags[@]}" bootstrap
    [[ -f compare && ! -e .bad_compare ]] || die "Stage comparison did not complete"
fi
run_step install make -j1 "${flags[@]}" "${install_flags[@]}" MKDIR_P="$src/mkinstalldirs" mkdir_p="$src/mkinstalldirs" install
unset MAKEFILES

if [[ $mode == dynamic ]]; then
    export LD_LIBRARY_PATH="$prefix/lib64:$prefix/lib"
fi
export PATH="$prefix/bin:$PATH"
export CC="$prefix/bin/gcc" CXX="$prefix/bin/g++"
for driver in "$CC" "$CXX"; do
    [[ $("$driver" -dumpfullversion) == 9.5.0 && $("$driver" -dumpmachine) == "$target" ]] || die "Unexpected compiler: $driver"
    "$driver" -v > driver.log 2>&1
    grep -q '^Thread model: posix$' driver.log || die "Missing POSIX thread support: $driver"
done
for component in "$("$CXX" -print-prog-name=cc1plus)" "$("$CXX" -print-file-name=libstdc++.a)" \
                 "$("$CC" -print-libgcc-file-name)" "$("$CC" -print-sysroot)"; do
    [[ $component == "$prefix/"* && -r $component ]] || die "Missing or unexpected toolchain path: $component"
done
cat > answer.c <<'EOF'
int answer(int n) { return n * 2; }
EOF
cat > thread.cc <<'EOF'
#include <iostream>
#include <mutex>
#include <thread>
extern "C" int answer(int);
thread_local int value = 21;
int main() {
    int result = 0;
    std::mutex lock;
    std::thread workers[4];
    for (auto& worker : workers) {
        worker = std::thread([&] {
            std::lock_guard<std::mutex> guard(lock);
            result += answer(value++);
        });
    }
    for (auto& worker : workers) worker.join();
    if (result != 4 * 42 || value != 21) return 1;
    std::cout << "NeoOS G++ " << __VERSION__ << " C++17 std::thread, mutex and TLS OK\n";
}
EOF
if [[ $mode == posix ]]; then
    "$CC" -O2 -pthread pthread.c -o test-pthread
    "$CC" -O2 -c answer.c -o answer.o
    "$CXX" -std=c++17 -O2 -pthread thread.cc answer.o -o test-thread
else
    [[ -x $("$CC" -print-prog-name=lto1) && -r $prefix/libexec/gcc/$target/9.5.0/liblto_plugin.so ]] || die "Missing LTO frontend or ld plugin"
    "$CC" -O2 -pthread -flto=2 pthread.c -o test-pthread
    # A slim LTO object has no native code fallback. Linking this archive
    # exercises both the plugin and the optimizer.
    "$CC" -O2 -flto -fno-fat-lto-objects -c answer.c -o answer.o
    readelf -SW answer.o > answer.sections
    grep -q '[.]gnu[.]lto_' answer.sections || die "Missing LTO sections"
    "$prefix/bin/gcc-ar" rcs libanswer.a answer.o
    "$prefix/bin/gcc-ranlib" libanswer.a
    "$CXX" -std=c++17 -O2 -pthread -flto=2 -fuse-linker-plugin thread.cc libanswer.a -o test-thread
fi
./test-pthread
./test-thread
if [[ $mode == dynamic ]]; then
    for program in "$CC" "$CXX" "$("$CC" -print-prog-name=cc1)" \
                   "$("$CXX" -print-prog-name=cc1plus)" test-pthread test-thread; do
        readelf -lW "$program" > program.elf
        grep -Fq '/lib/ld-musl-x86_64.so.1' program.elf || die "Missing musl interpreter in $program"
    done
    for lib in libgcc_s.so.1 libstdc++.so.6; do
        path=$("$CXX" -print-file-name="$lib")
        [[ $path == "$prefix/"* && -r $path ]] || die "Missing staged $lib"
    done
    readelf -d test-thread > thread.elf
    grep -Fq '[libstdc++.so.6]' thread.elf || die "C++ test did not use shared libstdc++"
    "$CC" -static -O2 -pthread pthread.c -o test-static
    ./test-static
fi
echo "GCC and G++ ready in $prefix/bin"
