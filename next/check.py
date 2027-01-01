"""Test real Rust modules on a fresh NeoOS guest, locally or via ktest."""
import argparse
import base64
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BUILD = Path(__file__).resolve().parent / "build"
sys.path.insert(0, str(ROOT / "tools"))
import ktest


def stage(names):
    script = bytearray(b"/probe stage\n")
    for name in names:
        data = (BUILD / f"{name}.next").read_bytes()
        encoded = base64.b64encode(data).decode()
        script += f"echo {encoded} | /busybox base64 -d > /tmp/{name}.next\n".encode()
    return script


def benchmark():
    script = stage(["perf"])
    script += b"/probe bench\n" * 3
    script += b"/tmp/nextctl load /tmp/perf.next\n"
    for i in range(7):
        for mode in (["stop", "start"] if i % 2 else ["start", "stop"]):
            script += f"/tmp/nextctl trace {mode} perf\n".encode()
            script += f"/probe bench | /busybox tee -a /tmp/{mode}\n".encode()
    script += rb"""
for mode in stop start; do
    test "$(/busybox wc -l < /tmp/$mode)" -eq 7
    median() {
        /busybox cut -d' ' -f"$1" /tmp/$mode | /busybox cut -d= -f2 | /busybox sort -n | /busybox sed -n 4p
    }
    echo "$mode median ns/call futex=$(median 2) getuid=$(median 3)"
done
"""
    return script


def case():
    script = bytearray(ktest.SMOKE)
    script += stage(["echo", "boot_time", "reject", "perf", "activity"])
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

test -z "$(/tmp/nextctl list)"
test ! -e /dev/next_echo
echo 'Checking privilege, malformed input and failed initialization'
echo 'nobody:x:65534:65534:nobody:/tmp:/bin/sh' > /etc/passwd
echo 'nobody:x:65534:' > /etc/group
reject 1 /busybox setuidgid nobody /tmp/nextctl load /tmp/echo.next
reject 1 /busybox unshare -U /tmp/nextctl load /tmp/echo.next
reject 8 /tmp/nextctl load /case.sh
echo 'Checking collision with an existing device'
/busybox cp /tmp/echo.next /tmp/null.next
printf 'null\000\000\000\000\000' | /busybox dd of=/tmp/null.next bs=1 seek=24 conv=notrunc 2>/dev/null
reject 17 /tmp/nextctl load /tmp/null.next
reject 22 /tmp/nextctl load /tmp/reject.next
test ! -e /dev/next_echo
test -z "$(/tmp/nextctl list)"

echo 'Checking initialization-only extension'
/tmp/nextctl load /tmp/boot_time.next
test ! -e /dev/boot_time
/tmp/nextctl list | /busybox grep '^boot_time extension 1 '

echo 'Checking device, offsets and cross-process writes'
/tmp/nextctl load /tmp/echo.next
test -c /dev/next_echo
/tmp/nextctl list | /busybox grep '^next_echo char 1 '
test "$(/busybox cat /dev/next_echo)" = 'Hello from Rust NeXT!'
echo hello-neo > /dev/next_echo
test "$(/busybox dd if=/dev/next_echo bs=2 2>/dev/null)" = hello-neo
reject 17 /tmp/nextctl load /tmp/echo.next
test "$(/busybox cat /dev/next_echo)" = hello-neo
echo 'Checking tracepoint discovery before loading a subscriber'
/tmp/nextctl trace list > /tmp/sites
for name in kernel_turn futex_wait futex_wake sched_yield; do
    test "$(/busybox grep -cx "$name" /tmp/sites)" -eq 1
done
echo 'Checking trace control and per-CPU map'
/tmp/nextctl load /tmp/perf.next
/tmp/nextctl load /tmp/activity.next
/probe activity
/tmp/nextctl map dump activity > /tmp/activity
/busybox cat /tmp/activity
/busybox awk '{n[$1]=$2} END {exit !(n["yields"]==3 && n["futex_ops"]==14)}' /tmp/activity
/tmp/nextctl list | /busybox grep '^perf trace 1 '
/tmp/nextctl trace stop perf
/tmp/nextctl map dump perf > /tmp/frozen
/busybox grep '^perf stopped pid=0' /tmp/frozen
/busybox awk '$1 == "turn_count" && $2 > 0 { ok=1 } END {exit !ok}' /tmp/frozen
/tmp/nextctl map dump perf > /tmp/again
/busybox cmp /tmp/frozen /tmp/again
/tmp/nextctl trace start perf 9999999
/tmp/nextctl trace stop perf
/tmp/nextctl map dump perf > /tmp/empty
/busybox awk '$1 == "turn_count" && $2 == 0 { ok=1 } END {exit !ok}' /tmp/empty
reject 13 /busybox setuidgid nobody /tmp/nextctl map dump perf
echo 'Checking exact WAIT, WAKE, BITSET and timeout counts'
/probe exact
/tmp/nextctl map dump perf > /tmp/exact
/busybox awk '
    { n[$1]=$2 }
    END {exit !(n["wait_count"] == 102 && n["wait_eagain"] == 101 &&
                n["wait_timeout"] == 1 && n["wait_bitset"] == 1 &&
                n["wake_count"] == 101 && n["wake_woken"] == 0)}
' /tmp/exact || { /busybox cat /tmp/exact; exit 1; }
echo 'Checking concurrent kernel turns and futex wakeups'
/probe stress
/tmp/nextctl map dump perf > /tmp/stress
/busybox cat /tmp/stress
/busybox awk '
    NR > 2 {
        sum=0
        for (i=3;i<=NF;i++) sum+=$i
        if (sum!=$2) bad=1
        n[$1]=$2
        if ($1=="turn_count" && NF>=4) smp=1
    }
    END {exit !(!bad && smp && n["turn_count"]>=4000 &&
         n["turn_held_ns"]>0 && n["wait_eagain"]>=4000 &&
         n["wait_woken"]>0 && n["wake_woken"]>0 && n["wake_count"]>=4001)}
' /tmp/stress
/tmp/nextctl map dump activity > /tmp/still
/busybox cmp /tmp/activity /tmp/still
echo 'Rust NeXT test passed'
"""
    return script


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", action="store_true", help="compare tracing off and on")
    args = parser.parse_args()
    script = BUILD / "case.sh"
    script.write_bytes(benchmark() if args.bench else case())
    program = BUILD / "workload"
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
