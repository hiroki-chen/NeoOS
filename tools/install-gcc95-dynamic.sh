#!/bin/bash
# Activate a staged dynamic toolchain on a NeoOS installation owned by neo.
# Run as the owner of /usr/local/gcc95, with no other builds in progress.
set -euo pipefail
umask 022
export LC_ALL=C PATH=/usr/bin:/bin:/usr/local/bin
unset LD_LIBRARY_PATH LD_PRELOAD GCC_EXEC_PREFIX COMPILER_PATH LIBRARY_PATH
unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH

work="$HOME/gcc-bootstrap/obj-gcc95-dynamic"
dest=/usr/local/gcc95
stage="$work/stage$dest"
die() { echo "$*" >&2; exit 1; }
[[ $EUID != 0 && -O $dest && -w $dest && ! -L $dest ]] ||
    die "Run as the non-root owner of $dest"
for dir in bin lib lib64 include libexec share sysroot; do
    [[ -d $stage/$dir && -d $dest/$dir ]] || die "Missing $dir in stage or installed prefix"
done
for dir in lib64 lib; do
    grep -Fxq "$dest/$dir" /etc/ld-musl-x86_64.path || die "Missing $dest/$dir in the musl search path"
done
cd "$work/build"
for file in test-thread test-pthread test-static; do
    [[ -x $file ]] || die "Finish the dynamic build and smoke tests first"
    LD_LIBRARY_PATH="$stage/lib64:$stage/lib" "./$file"
done
readelf -lW "$stage/bin/gcc" > staged.elf
grep -Fq '/lib/ld-musl-x86_64.so.1' staged.elf || die "Staged GCC is not dynamic"

# The parent directory is root-owned. Replace entire subtrees, keeping the
# installed prefix, its ownership and the existing /usr/bin symlinks intact.
swap=$(mktemp -d "$work/switch.XXXXXXXX")
mkdir "$swap/old" "$swap/new"
cp -R "$stage/." "$swap/new/"
dirs=(lib64 lib include sysroot libexec share bin)
for entry in "$swap/new/"*; do
    case " ${dirs[*]} " in
        *" ${entry##*/} "*) ;;
        *) die "Unexpected staged entry $entry" ;;
    esac
done
echo "Previous toolchain will be saved in $swap/old"
rollback() {
    trap - EXIT HUP INT TERM
    set +e
    echo "Restoring previous installation from $swap/old" >&2
    for dir in "${dirs[@]}"; do
        [[ -d $swap/old/$dir ]] || continue
        if [[ -d $dest/$dir ]]; then
            mv "$dest/$dir" "$swap/new/$dir" || continue
        fi
        mv "$swap/old/$dir" "$dest/$dir"
    done
    exit 1
}
trap rollback EXIT
trap 'exit 1' HUP INT TERM
for dir in "${dirs[@]}"; do
    mv "$dest/$dir" "$swap/old/$dir"
    mv "$swap/new/$dir" "$dest/$dir"
done

# Exercise normal shell lookup and the system loader without temporary paths.
hash -r
[[ $(gcc -dumpfullversion) == 9.5.0 && $(g++ -dumpfullversion) == 9.5.0 ]]
[[ $(gcc -print-sysroot) -ef "$dest/sysroot" ]]
[[ $(g++ -print-prog-name=cc1plus) -ef "$dest/libexec/gcc/x86_64-unknown-linux-musl/9.5.0/cc1plus" ]]
gcc -O2 -pthread pthread.c -o "$swap/pthread"
gcc -O2 -c answer.c -o "$swap/answer.o"
g++ -std=c++17 -O2 -pthread thread.cc "$swap/answer.o" -o "$swap/thread"
readelf -lW "$swap/pthread" > "$swap/pthread.elf"
grep -Fq '/lib/ld-musl-x86_64.so.1' "$swap/pthread.elf"
readelf -d "$swap/thread" > "$swap/thread.elf"
grep -Fq '[libstdc++.so.6]' "$swap/thread.elf"
"$swap/pthread"
"$swap/thread"
./test-thread
gcc -static -O2 -pthread pthread.c -o "$swap/static"
readelf -lW "$swap/static" > "$swap/static.elf"
if grep -q 'INTERP' "$swap/static.elf"; then die "The -static test has an ELF interpreter"; fi
"$swap/static"
sync
trap - EXIT HUP INT TERM
echo "Activated $dest. Previous installation saved in $swap/old"
