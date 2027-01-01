"""Test real Rust modules on a fresh NeoOS guest, locally or via ktest."""
import base64
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BUILD = Path(__file__).resolve().parent / "build"
sys.path.insert(0, str(ROOT / "tools"))
import ktest


def case():
    script = bytearray(ktest.SMOKE)
    for name in ["echo", "boot_time", "reject"]:
        data = (BUILD / f"{name}.next").read_bytes()
        encoded = base64.b64encode(data).decode()
        script += f"echo {encoded} | /busybox base64 -d > /tmp/{name}.next\n".encode()
    script += rb"""
reject() {
    errno=$1
    shift
    if "$@" >/tmp/error 2>&1; then
        echo "Unexpected success: $*"
        exit 1
    fi
    /busybox cat /tmp/error
    /busybox grep -q "(os error $errno)" /tmp/error
}

test -z "$(/probe list)"
test ! -e /dev/next_echo
echo 'Checking privilege, malformed input and failed initialization'
echo 'nobody:x:65534:65534:nobody:/tmp:/bin/sh' > /etc/passwd
echo 'nobody:x:65534:' > /etc/group
reject 1 /busybox setuidgid nobody /probe load /tmp/echo.next
reject 1 /busybox unshare -U /probe load /tmp/echo.next
reject 8 /probe load /case.sh
echo 'Checking collision with an existing device'
/busybox cp /tmp/echo.next /tmp/null.next
printf 'null\000\000\000\000\000' | /busybox dd of=/tmp/null.next bs=1 seek=24 conv=notrunc 2>/dev/null
reject 17 /probe load /tmp/null.next
reject 22 /probe load /tmp/reject.next
test ! -e /dev/next_echo
test -z "$(/probe list)"

echo 'Checking initialization-only extension'
/probe load /tmp/boot_time.next
test ! -e /dev/boot_time
/probe list | /busybox grep '^boot_time extension 1 '

echo 'Checking device, offsets and cross-process writes'
/probe load /tmp/echo.next
test -c /dev/next_echo
/probe list | /busybox grep '^next_echo char 1 '
test "$(/busybox cat /dev/next_echo)" = 'Hello from Rust NeXT!'
echo hello-neo > /dev/next_echo
test "$(/busybox dd if=/dev/next_echo bs=2 2>/dev/null)" = hello-neo
reject 17 /probe load /tmp/echo.next
test "$(/busybox cat /dev/next_echo)" = hello-neo
echo 'Rust NeXT test passed'
"""
    return script


def main():
    script = BUILD / "case.sh"
    script.write_bytes(case())
    program = BUILD / "nextctl"
    if os.uname().sysname == "NeoOS":
        return subprocess.call([
            sys.executable, str(ROOT / "tools/ktest.py"), "run", "--no-build",
            "--work-dir", str(BUILD), "--script", str(script), "--program", str(program)
        ])
    boot = BUILD / "esp/efi/boot"
    parts = [boot / "bootx64.efi", boot / "kernel.img", boot / "boot.cfg",
             ROOT / "test/busybox", script, program]
    status, console, log = ktest.boot([p.read_bytes() for p in parts], 30)
    (BUILD / "ktest-console.log").write_bytes(console)
    (BUILD / "ktest-kernel.log").write_bytes(log)
    print(ktest.clean(console.split(b"NEOOS_TEST_BEGIN", 1)[-1]).strip())
    if status:
        print(ktest.clean(log[-1000:]), file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main())
