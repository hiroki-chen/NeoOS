# Alpine tools in NeoOS

New APFS and SFS images include Alpine x86-64 binaries. A normal boot keeps
an existing disk as it is. To try the new image without touching your
current disk, start in a fresh directory and save its path for later boots.

```sh
work=$(mktemp -d)
echo "$work"
cargo krun --release --work-dir "$work"
```

Use the same `--work-dir` with `--reuse-disk` to return to that installation.
Add `--fs sfs` to both commands for SFS. The explicit `cargo x image` task
replaces the selected disk, so reserve it for a new disk or a disposable copy.

## Included programs

| Directory | Programs |
| --- | --- |
| `/bin` | Bash and the GNU `coreutils` multicall binary |
| `/usr/bin` | npkg, procps-ng ps, Git, curl, jq, nano, less, file, find, xargs, GNU awk, grep, sed, diff, tar, gzip, xz, zip, unzip, make, patch, tput and selected binutils |
| `/usr/local/bin` | tree and xxd |

BusyBox still supplies the base applets and `/bin/sh`. Use
`coreutils --help` to list the GNU applets and
`coreutils --coreutils-prog=ls --version` to select one explicitly.
NeoOS supplies its own init, accounts and login tools.

## Install packages with npkg

The [Rust client](../userspace/npkg/src/main.rs) lets all users query the
indexes and run installed commands. Updating the indexes and installing,
removing, upgrading or linking packages require root. The same checks apply to
the `add` and `del` aliases and to offline transactions.
It uses a private [Alpine apk-tools](https://pkgs.alpinelinux.org/packages?branch=v3.23&repo=main&arch=x86_64&name=apk-tools)
backend for dependency resolution, repository signatures and transactions.
The repositories are Alpine v3.23 `main` and `community` for x86-64.

```sh
sudo npkg update
npkg index
npkg search 'ripgrep*'
npkg info ripgrep
npkg info sqlite3
npkg deps ripgrep
npkg check ripgrep
sudo npkg install ripgrep sqlite ncdu
npkg check ripgrep
rg --version
npkg run sqlite3 :memory: 'select 42'
npkg list
npkg files ncdu
sudo npkg upgrade
sudo npkg remove ncdu
sudo npkg --offline install ncdu
```

`info`, `deps` and `check` accept package names and command names.
For example, `npkg info sqlite3` identifies the `sqlite` package and
prints its description, sizes, license, requirements and installation command.
`deps` shows direct requirements such as shared library names, the commands
a package provides, and the resolved packages with versions and installation
status. `check` checks the target architecture and musl loader, flags known
Linux and OpenRC packages and simulates the transaction. Once installed,
it also inspects ELF commands and asks the system musl loader to resolve
their libraries. A successful check cannot guarantee syscall coverage,
service support, script interpreters or access to data at absolute paths.
Run a small workload to verify the feature you need.

`sudo npkg update` downloads signed indexes to
`/usr/local/npkg/root/var/cache/apk`. Use `npkg index` to see the files and
package counts. Queries read the local indexes without refreshing them.
Before the first download, online queries can use indexes in memory.
`npkg --offline deps ncdu` and `npkg --offline check ncdu` work even
when the ncdu archive is missing. An offline install also needs the
archives for all missing packages and dependencies.

The managed filesystem, database and cache live in `/usr/local/npkg/root`.
The dependency solver accounts for packages in that root, so it may
install private copies of libraries present in the base image. Package
scripts and commit hooks are disabled. The installer creates launchers
in `/usr/local/bin` and skips existing system commands. Use `npkg run NAME` to
select an installed command explicitly. Its private library search path
applies to that process and its children. Programs run with your account's
normal access to files. The package directory provides no execution sandbox.
Use `--offline` before a command to use cached indexes and packages only.

### Repair links after upgrading npkg

Starting with 0.3.0, npkg reads the installed APK file list and links
individual files into shared directories. This supports applications that
open data, plugins and helper programs by absolute path. Upgrade the
[client](#add-npkg-to-an-existing-disk) and run the following command once.

```sh
sudo npkg --offline link --verbose
```

Install, upgrade and removal refresh the same links automatically. The
summary counts new, unchanged, removed and skipped paths. Use `--verbose`
to identify conflicts, missing sources and unsafe directories. An existing
system file takes precedence. Removal only unlinks a recorded symlink if
its target still matches.

* Commands get a launcher at their packaged path under `/bin`, `/sbin`,
  `/usr/bin` or `/usr/sbin` as well as in `/usr/local/bin`. Both use the
  private library path. An existing command in any of these directories
  takes priority over a new launcher.
* The file list covers `/usr/share`, `/usr/libexec`, subdirectories of
  `/usr/lib`, headers and linkable libraries. Package manager files under
  `/usr/lib/npkg` and `/usr/share/npkg` stay private. Package configuration
  under `/etc`, mutable state under `/var` and the system loader stay separate.
* Only trusted files inside the package root are eligible. Links that
  resolve outside it, privileged executables and group- or world-writable
  files are skipped.

### Use Node.js and npm

For a new installation, run `sudo npkg install nodejs npm`. For an existing
installation that reports `Internal error. Icu error.`, refresh the links
with npkg 0.3.0 or later. ICU reads its archive under `/usr/share/icu`.
Check that lookup without setting `NODE_ICU_DATA`.

```sh
node -p 'new Intl.Collator("en").compare("a", "b")'
```

A negative result confirms that comparison works. If a global npm install
reports `EACCES` under `/usr/local/lib/node_modules`, choose a writable
prefix as your regular user. For one install, pass `--prefix "$HOME/.local"`.
For a persistent user default, run

```sh
npm config set prefix "$HOME/.local" --location=user
export PATH="$HOME/.local/bin:$PATH"
```

Add the `export` line to your shell startup file, such as `~/.zshrc`, to
find those commands in future sessions.

### Compile against installed libraries

Install the development package for the headers and linker names. For
example, a program that includes `<sqlite3.h>` can use the following commands
on a guest with GCC or TinyCC installed.

```sh
sudo npkg install sqlite-dev
pkg-config --libs sqlite3
gcc main.c -lsqlite3 -o main
./main
```

Starting with npkg 0.2.3, install, upgrade and remove refresh symlinks
for headers in `/usr/include`, shared and static libraries in `/usr/lib`,
and pkg-config and CMake files under `/usr/lib` and `/usr/share`.
NeoOS also links headers and libraries into the GCC 9.5 sysroot at
`/usr/local/gcc95/sysroot/usr` when it exists and is root-owned. TinyCC
uses a link to the system musl loader for the libc dependency of shared
libraries. Existing files and links are preserved. Removal only deletes
links recorded by npkg whose targets are unchanged.

Run `sudo npkg link` to expose packages installed by an older version,
or after adding GCC. This uses the installed database and works offline.

### Use CMake with GCC 9.5

Generated Makefiles run CMake by absolute path. This bypasses the launcher
and its private library path. If `cmake --version` works but `make` reports
missing C++ symbols such as `__cxa_call_terminate`, upgrade the client to
0.2.5 or later and run `sudo npkg link`. Retry `make` in the same build
directory. You can check the path recorded in existing Makefiles directly
with `/usr/local/npkg/root/usr/bin/cmake --version`.

When GCC 9.5's library directory precedes `/usr/lib` and contains its
own `libstdc++.so.6`, npkg links the installed Alpine `libstdc++.so.6`
and `libgcc_s.so.1` under `/usr/local/npkg/cxx-runtime`. It puts this
directory first in `/etc/ld-musl-x86_64.path`. This affects system-wide
musl runtime resolution for these two names. GCC's files and link-time
library paths stay unchanged. Removing the packaged C++ runtime removes
the managed links and the added search path. Install, upgrade and remove
also refresh these links.

### Use Zsh

Since npkg 0.2.4, `sudo npkg install zsh` also links Zsh's versioned modules
under `/usr/lib/zsh` and its functions and completion scripts under
`/usr/share/zsh`. Zsh searches these paths directly. If you installed Zsh
with an older npkg, update the client and run `sudo npkg link` once.
To check the line editor, run `zsh -fic 'zmodload zsh/zle && bindkey -e'`.

### Add npkg to an existing disk

On the host, `cargo x npkg --work-dir build/npkg` produces
`build/npkg/npkg.tar.gz` without rebuilding a disk. Copy the archive
into your home directory on an Alpine-enabled NeoOS guest with musl,
OpenSSL 3, zlib and CA certificates. In that guest, run

```sh
sudo tar -xzmf "$HOME/npkg.tar.gz" -C /usr
npkg --version
sudo npkg link
sudo npkg update
```

Version 0.2 uses a shared database. Previous per-user package files in
`~/.npkg` are left untouched. Reinstall desired packages through sudo and
remove any legacy `~/.npkg/bin` PATH entry from the login profile.
Run [test.sh](../userspace/npkg/test.sh) as root on a fresh disposable
networked guest to test both roles, offline queries and missing libraries. Host tests run with
`cargo test --manifest-path userspace/npkg/Cargo.toml`.

## Packages and cache

The [base manifest](../xtask/alpine.lock) and [npkg manifest](../xtask/npkg.lock)
pin the filenames and SHA-256 hashes
from [Alpine v3.23 main](https://dl-cdn.alpinelinux.org/alpine/v3.23/main/x86_64/).
The first image build downloads about 17 MiB of APKs using curl. Each build
verifies every selected package, including cached copies, before extracting
any files. The default cache is `target/neoos-alpine`. Set
`NEOOS_ALPINE_CACHE` to a directory containing the pinned APKs for an
offline build. You will also need BusyBox and the normal build dependencies.
If a cached package fails verification, remove only the named APK from the
cache and retry. Keep a copy of the verified cache for long-lived builds,
since the upstream mirror may retire old revisions.

Each manifest line contains a digest, the APK filename and one or more
space-separated file paths. A suffix such as
`usr/lib/libreadline.so.8.3:usr/lib/libreadline.so.8` installs the regular
payload under its runtime name. This avoids symlinks in the APFS boot
archive. Updates should check the new Alpine package signatures, refresh
the pinned digests and test dependencies with the matching musl loader.
The Linux APFS boot archive, including the samples, must fit in 64 MiB.
