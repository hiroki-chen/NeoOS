#!/bin/sh
# Run as root on a fresh, disposable, networked NeoOS image.
set -eu
[ "$(id -u)" = 0 ] && [ ! -e /usr/local/npkg ] || {
    echo 'Use a fresh test image as root.' >&2
    exit 1
}
export PATH=/usr/bin:/bin:/usr/local/bin
user() { HOME=/home/neo /busybox setuidgid neo "$@"; }
reject() {
    if user "$@" >/dev/null 2>&1; then
        echo "Unexpected success: $*" >&2
        exit 1
    fi
}

user npkg list
user npkg index
reject npkg update
reject npkg upgrade
reject npkg link
reject npkg --offline install sqlite
reject npkg add sqlite
reject npkg del sqlite
reject npkg remove sqlite
reject npkg run ../bin/sh
reject npkg --offline deps ncdu
user npkg deps sqlite
[ ! -e /usr/local/npkg ]
npkg update
user npkg index
user npkg --offline search ripgrep | grep '^ripgrep-'
user npkg --offline deps sqlite | grep 'musl-'
user npkg --offline info sqlite3 | grep 'Install with sudo npkg install sqlite'
user npkg --offline deps sqlite3 | grep 'Commands: sqlite3'
reject npkg --offline info sqlite23
user npkg --offline check ncdu
reject npkg check neoos-missing-package
reject npkg check openrc
[ ! -e /usr/local/npkg/root/usr/bin/ncdu ]
npkg install ripgrep sqlite ncdu
user npkg list | grep '^ripgrep-'
user npkg files ncdu | grep 'bin/ncdu'
user npkg info sqlite >/dev/null
user npkg check sqlite
user npkg --offline check ripgrep
user rg --version
[ "$(user sqlite3 -batch :memory: 'select 42')" = 42 ]
user npkg run ncdu --version
npkg install sqlite-dev linux-headers
[ -L /usr/include/sqlite3.h ]
[ -L /usr/include/linux/limits.h ]
[ -L /usr/lib/libsqlite3.so ]
[ -L /usr/lib/pkgconfig/sqlite3.pc ]
user pkg-config --exists sqlite3
rm /usr/include/sqlite3.h
npkg --offline link
[ -L /usr/include/sqlite3.h ]
src=$(mktemp -d)
cat >"$src/test.c" <<'EOF'
#include <linux/limits.h>
#include <sqlite3.h>
int main(void) {
    return !PATH_MAX || sqlite3_libversion_number() != SQLITE_VERSION_NUMBER;
}
EOF
for compiler in gcc tcc; do
    if [ -x "/usr/bin/$compiler" ]; then
        "$compiler" "$src/test.c" -lsqlite3 -o "$src/test"
        "$src/test"
        rm "$src/test"
    fi
done
rm "$src/test.c"
rmdir "$src"
npkg remove sqlite-dev linux-headers
[ ! -L /usr/include/sqlite3.h ]
[ ! -L /usr/include/linux/limits.h ]
[ ! -L /usr/lib/libsqlite3.so ]
[ ! -L /usr/lib/pkgconfig/sqlite3.pc ]
reject npkg remove sqlite
reject touch /usr/local/npkg/root/lib/apk/db/installed
reject touch /usr/local/npkg/root/var/cache/apk/user-write
lib=/usr/local/npkg/root/usr/lib/libgcc_s.so.1
mv "$lib" "$lib.missing"
reject npkg --offline check ripgrep
mv "$lib.missing" "$lib"
npkg remove ripgrep
[ ! -L /usr/local/bin/rg ]
reject npkg run rg
npkg --offline install ripgrep
npkg --offline upgrade
user npkg --offline check ripgrep
npkg remove sqlite ncdu ripgrep
[ -z "$(user npkg list)" ]
npkg install zsh
zsh_version=$(user zsh -fc 'print -r -- "$ZSH_VERSION"')
zle="/usr/lib/zsh/$zsh_version/zsh/zle.so"
[ -L "$zle" ]
user zsh -fic 'zmodload zsh/zle zsh/complete zsh/net/socket && bindkey -e'
rm "$zle"
npkg --offline link
user zsh -fc 'zmodload zsh/zle && autoload -Uz compinit && compinit -D && (( $+functions[compdef] ))'
npkg remove zsh
[ ! -L "$zle" ]
[ ! -L /usr/share/zsh/functions/Completion/compinit ]
[ -z "$(user npkg list)" ]

# CMake writes its absolute path into the Makefile. A later make has no
# LD_LIBRARY_PATH from the launcher. Exercise that path in a fresh process.
npkg install cmake
user /busybox sh -eu <<'EOF'
unset LD_LIBRARY_PATH LD_PRELOAD
src=$(/busybox mktemp -d)
cd "$src"
/busybox cat >CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.15)
project(npkg_link NONE)
add_custom_target(probe ALL COMMAND "${CMAKE_COMMAND}" -E touch built)
CMAKE
cmake -S . -B out -G "Unix Makefiles"
make -C out
test -f out/built
cd /
/busybox rm -r "$src"
EOF
runtime=/usr/local/npkg/cxx-runtime
if [ -L "$runtime/libstdc++.so.6" ]; then
    rm "$runtime/libstdc++.so.6"
    npkg --offline link
    [ -L "$runtime/libstdc++.so.6" ]
fi
user /busybox env -u LD_LIBRARY_PATH -u LD_PRELOAD /usr/local/npkg/root/usr/bin/cmake --version
npkg remove cmake
[ ! -L "$runtime/libstdc++.so.6" ]
[ ! -L "$runtime/libgcc_s.so.1" ]
[ -z "$(user npkg list)" ]

# Exercise packaged interpreters, shared data and nested modules without
# relying on the launcher's PATH or a preconfigured ICU environment.
npkg install nodejs npm
module=/usr/lib/node_modules/npm/package.json
[ -L /usr/bin/node ]
[ -L /usr/bin/npm ]
[ -L "$module" ]
rm /usr/bin/node "$module"
npkg --offline link --verbose
[ -L /usr/bin/node ]
[ -L "$module" ]
user /busybox sh -eu <<'EOF'
unset ICU_DATA NODE_ICU_DATA LD_LIBRARY_PATH
src=$(/busybox mktemp -d)
cd "$src"
export HOME="$src" PATH="/usr/bin:/bin"
/usr/bin/node -e 'if (new Intl.Collator("en").compare("a","b") >= 0 || "a".localeCompare("b") >= 0) process.exit(1)'
/busybox mkdir pkg
echo '{"name":"npkg-probe","version":"1.0.0","bin":{"npkg-probe":"cli.js"}}' >pkg/package.json
printf '%s\n' '#!/usr/bin/node' 'console.log("a".localeCompare("b") < 0)' >pkg/cli.js
/busybox chmod +x pkg/cli.js
npm --offline --no-audit --no-fund --ignore-scripts install -g --prefix "$src/prefix" "$src/pkg"
test "$("$src/prefix/bin/npkg-probe")" = true
cd /
/busybox rm -r "$src"
EOF
npkg remove npm nodejs
[ ! -L /usr/bin/node ]
[ ! -L /usr/bin/npm ]
[ ! -L /usr/local/bin/npm ]
[ ! -L "$module" ]
[ -z "$(user npkg list)" ]
echo 'npkg smoke test passed'
