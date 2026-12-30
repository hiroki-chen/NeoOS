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
| `/usr/bin` | Git, curl, jq, nano, less, file, find, xargs, GNU awk, grep, sed, diff, tar, gzip, xz, zip, unzip, make, patch, tput and selected binutils |
| `/usr/local/bin` | tree and xxd |

BusyBox still supplies the base applets and `/bin/sh`. Use
`coreutils --help` to list the GNU applets and
`coreutils --coreutils-prog=ls --version` to select one explicitly.
NeoOS supplies its own init, accounts and login tools. The guest does not
run Alpine's package manager or post-install scripts. Commands that need
unimplemented Linux system calls may have limited functionality.

## Packages and cache

The [manifest](../xtask/alpine.lock) pins the filenames and SHA-256 hashes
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
