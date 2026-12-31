#!/usr/bin/env python3
"""Run a kernel built in NeoOS on a disposable sibling KVM guest."""

import argparse
import fcntl
import hashlib
import io
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

MIB = 1 << 20
CACHE = Path.home() / ".cache/neoos-ktest"
SOCK = str(CACHE / "worker.sock")
# Fixed order. The guest supplies file contents, never host paths or QEMU flags.
MAGIC = b"NEOKT01\n"
REQUEST = (2 * MIB, 64 * MIB, 32768, 4 * MIB, MIB, 32 * MIB)
REPLY = (1, MIB, 2 * MIB)
SMOKE = b"""\
/busybox uname -a
test -r /proc/self/status
echo selfhost > /tmp/probe
test "$(/busybox cat /tmp/probe)" = selfhost
/busybox echo pipe | /busybox grep -q '^pipe$'
echo 'Process, procfs, APFS and pipe smoke test passed'
"""


def read_exact(stream, length):
    data = bytearray()
    while len(data) < length:
        chunk = stream.read(min(65536, length - len(data)))
        if not chunk:
            raise EOFError("connection closed during test transfer")
        data.extend(chunk)
    return bytes(data)


def receive(stream, limits):
    if read_exact(stream, len(MAGIC)) != MAGIC:
        raise ValueError("unexpected test protocol")
    parts = []
    for limit in limits:
        (size,) = struct.unpack(">I", read_exact(stream, 4))
        if size > limit:
            raise ValueError(f"test payload exceeds {limit} bytes")
        parts.append(read_exact(stream, size))
    return parts


def send(stream, parts, limits):
    if len(parts) != len(limits) or any(len(p) > n for p, n in zip(parts, limits)):
        raise ValueError("invalid or oversized test payload")
    stream.write(MAGIC)
    for part in parts:
        stream.write(struct.pack(">I", len(part)))
        stream.write(part)
    stream.flush()


def relay(_args):
    """SSH runs this in the development VM. Only the local user can submit jobs."""
    CACHE.mkdir(parents=True, exist_ok=True, mode=0o700)
    meta = CACHE.lstat()
    if CACHE.is_symlink() or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError(f"expected a private directory at {CACHE}")
    with (CACHE / "lock").open("a") as lock, socket.socket(socket.AF_UNIX) as listener:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if Path(SOCK).is_socket():
            Path(SOCK).unlink()
        listener.bind(SOCK)
        try:
            listener.listen(1)
            print("NeoOS kernel test worker ready", file=sys.stderr, flush=True)
            while True:
                ready, _, _ = select.select([listener, sys.stdin.buffer], [], [])
                if sys.stdin.buffer in ready:
                    return
                conn, _ = listener.accept()
                with conn, conn.makefile("rwb") as client:
                    try:
                        request = receive(client, REQUEST)
                    except (EOFError, OSError, ValueError):
                        continue
                    send(sys.stdout.buffer, request, REQUEST)
                    reply = receive(sys.stdin.buffer, REPLY)
                    try:
                        send(client, reply, REPLY)
                    except BrokenPipeError:
                        pass
        finally:
            Path(SOCK).unlink(missing_ok=True)


def run(args):
    if not Path(SOCK).is_socket():
        raise ValueError("no kernel test worker. Start tools/ktest.py serve on the host")
    work = Path(args.work_dir).resolve()
    if not args.no_build:
        subprocess.run(["cargo", "kbuild", "--release", "--work-dir", str(work)], check=True)
    boot = work / "esp/efi/boot"
    script = (
        args.script.read_bytes() if args.script else (b"exec /probe\n" if args.program else SMOKE)
    )
    program = args.program.read_bytes() if args.program else b""
    kernel = (boot / "kernel.img").read_bytes()
    request = [
        (boot / "bootx64.efi").read_bytes(),
        kernel,
        (boot / "boot.cfg").read_bytes(),
        Path("/busybox").read_bytes(),
        script,
        program,
    ]
    print(f"Testing kernel {hashlib.sha256(kernel).hexdigest()}", flush=True)
    with socket.socket(socket.AF_UNIX) as conn:
        try:
            conn.connect(SOCK)
        except ConnectionRefusedError as exc:
            raise ValueError(
                f"no relay listening at {SOCK}. After a guest reboot, "
                "restart tools/ktest.py serve on the host to reconnect SSH"
            ) from exc
        with conn.makefile("rwb") as stream:
            send(stream, request, REQUEST)
            code, console, kernel_log = receive(stream, REPLY)
    if len(code) != 1:
        raise ValueError("missing test result")
    (work / "ktest-console.log").write_bytes(console)
    (work / "ktest-kernel.log").write_bytes(kernel_log)
    if code[0] and b"NEOOS_TEST_BEGIN" not in console:
        print(clean(kernel_log[-3000:]), file=sys.stderr)
    print(clean(console.split(b"NEOOS_TEST_BEGIN", 1)[-1]).strip(), flush=True)
    print(f"Test exit {code[0]}. Logs in {work}/ktest-{{console,kernel}}.log")
    return code[0]


def clean(data):
    data = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", data)
    return "".join(c for c in data.decode(errors="replace") if c.isprintable() or c in "\n\t")


def make_disk(disk, busybox, script, program, marker):
    import tarfile

    launch = (
        b"""\
/busybox chown 0:0 /
/busybox chmod 1777 /tmp
echo NEOOS_TEST_BEGIN
/busybox sh -eu /case.sh
status=$?
echo
echo """
        + marker
        + b"""$status
exec /busybox sleep 300
"""
    )
    # The kernel imports this ustar after mounting the fresh APFS container.
    # It accepts regular files and directories, not archive symlinks.
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in ["dev", "proc", "sys", "etc", "bin", "tmp", "root", "usr", "usr/bin"]:
            entry = tarfile.TarInfo("./" + name)
            entry.type, entry.mode = tarfile.DIRTYPE, 0o755
            archive.addfile(entry)
        for name, data in [
            ("busybox", busybox),
            ("bin/sh", busybox),
            ("start", launch),
            ("case.sh", script),
            ("probe", program),
        ]:
            if data:
                entry = tarfile.TarInfo("./" + name)
                entry.mode, entry.size = 0o755, len(data)
                archive.addfile(entry, io.BytesIO(data))
    with disk.open("xb") as out:
        out.truncate(512 * MIB)
    subprocess.run(
        ["mkapfs", "-L", "ktest", str(disk)], check=True, stdout=subprocess.DEVNULL, timeout=30
    )
    with disk.open("ab") as out:
        out.write(struct.pack("<8sQ", b"NEOTAR01", payload.tell()).ljust(512, b"\0"))
        out.write(payload.getbuffer())
        out.write(b"NEOLOG01".ljust(512, b"\0"))
        out.truncate(out.tell() + 1024 * MIB)


def qemu(directory, marker, timeout, cpus):
    firmware = Path(os.environ.get("UEFI", "/usr/share/OVMF/OVMF_CODE_4M.fd")).resolve()
    variables = firmware.with_name(firmware.name.replace("OVMF_CODE", "OVMF_VARS"))
    command = [
        "qemu-system-x86_64",
        "-enable-kvm",
        "-cpu",
        "host",
        "-smp",
        str(cpus),
        "-m",
        "3G",
        "-display",
        "none",
        "-monitor",
        "none",
        "-no-reboot",
        "-nic",
        "none",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={firmware}",
        "-drive",
        f"if=pflash,format=raw,snapshot=on,file={variables}",
        "-drive",
        "format=raw,file=fat:rw:esp",
        "-device",
        "virtio-rng-pci",
        "-drive",
        "format=raw,file=scratch.raw,if=none,id=root",
        "-device",
        "ahci,id=ahci0",
        "-device",
        "ide-hd,drive=root,bus=ahci0.0",
        "-serial",
        "stdio",
    ]
    console, kernel = bytearray(), bytearray()
    result = re.compile(marker + rb"([0-9]{1,3})\r?\n")
    # Bound both serial streams even when a broken kernel loops in panic.
    rx, tx = socket.socketpair()
    with rx, tx:
        command.extend(["-chardev", f"socket,id=log,fd={tx.fileno()}", "-serial", "chardev:log"])
        with subprocess.Popen(
            command,
            cwd=directory,
            pass_fds=(tx.fileno(),),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        ) as vm:
            tx.close()
            outputs = {vm.stdout: (console, REPLY[1]), rx: (kernel, REPLY[2])}
            end = time.monotonic() + timeout
            try:
                while outputs:
                    ready, _, _ = select.select(
                        list(outputs), [], [], max(0, end - time.monotonic())
                    )
                    if not ready or time.monotonic() >= end:
                        console.extend(b"\nQEMU test timed out\n")
                        return 124, console, kernel
                    for source in ready:
                        data = os.read(source.fileno(), 65536)
                        if not data:
                            del outputs[source]
                            continue
                        buf, limit = outputs[source]
                        buf.extend(data)
                        if len(buf) >= limit - 128:
                            console = console[: REPLY[1] - 128] + b"\nSerial output limit reached\n"
                            return 125, console, kernel[: REPLY[2]]
                        if buf is console:
                            match = result.search(console, max(0, len(console) - len(data) - 64))
                            if match:
                                status = int(match[1])
                                return (
                                    status if status <= 255 else 125,
                                    console[: match.start()],
                                    kernel,
                                )
                console.extend(b"\nQEMU exited before the test finished\n")
                return 125, console, kernel
            finally:
                if vm.poll() is None:
                    vm.kill()


def boot(parts, timeout, cpus=4):
    efi, kernel, config, busybox, script, program = parts
    if not (
        efi.startswith(b"MZ")
        and kernel.startswith(b"\x7fELF")
        and busybox.startswith(b"\x7fELF")
        and script
    ):
        raise ValueError("missing or invalid boot or test files")
    for field, value in [(b"first_proc", b"/bin/sh"), (b"args", b"/start")]:
        config, count = re.subn(
            rb"(?m)^" + field + rb"\s*=.*$", field + b' = "' + value + b'"', config
        )
        if count != 1:
            raise ValueError("expected one first_proc and args setting in boot.cfg")
    marker = b"NEOOS_TEST_" + os.urandom(12).hex().encode() + b"="
    with tempfile.TemporaryDirectory(prefix="neoos-ktest-") as tmp:
        directory = Path(tmp)
        dest = directory / "esp/efi/boot"
        dest.mkdir(parents=True)
        (dest / "bootx64.efi").write_bytes(efi)
        (dest / "kernel.img").write_bytes(kernel)
        (dest / "boot.cfg").write_bytes(config)
        make_disk(directory / "scratch.raw", busybox, script, program, marker)
        return qemu(directory, marker, timeout, cpus)


def serve(args):
    for tool in ["mkapfs", "qemu-system-x86_64", "ssh"]:
        if not shutil.which(tool):
            raise ValueError(f"missing {tool} on the host")
    # One authenticated outgoing SSH channel. No host listener, port forwarding,
    # guest-supplied shell commands, or access to the development disk.
    remote = (
        "export PATH=/usr/local/bin:/usr/bin:/bin; exec python3 "
        + shlex.quote(args.guest_tool)
        + " relay"
    )
    command = [
        "ssh",
        "-T",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ServerAliveInterval=15",
        "-p",
        str(args.port),
        "--",
        args.guest,
        remote,
    ]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as ssh:
        try:
            while True:
                request = receive(ssh.stdout, REQUEST)
                print("Booting", hashlib.sha256(request[1]).hexdigest(), flush=True)
                try:
                    status, console, kernel = boot(request, args.timeout, args.cpus)
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    status, console, kernel = 125, str(exc).encode()[:4096], b""
                send(ssh.stdin, [bytes([status]), console, kernel], REPLY)
                print(f"Test exit {status}", flush=True)
                if args.once:
                    return status
        finally:
            ssh.stdin.close()
            try:
                ssh.wait(timeout=3)
            except subprocess.TimeoutExpired:
                ssh.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    client = commands.add_parser("run", help="build and test in the development guest")
    client.add_argument("--no-build", action="store_true", help="test the existing ESP")
    client.add_argument("--work-dir", default="test")
    client.add_argument("--script", type=Path, help="BusyBox sh test to run with -eu")
    client.add_argument("--program", type=Path, help="static binary to place at /probe")
    worker = commands.add_parser("serve", help="run the QEMU worker on the Linux host")
    worker.add_argument("--guest", default="neo@127.0.0.1")
    worker.add_argument("--port", type=int, default=2222)
    worker.add_argument(
        "--guest-tool", default="NeoOS/tools/ktest.py", help="script path relative to guest home"
    )
    worker.add_argument("--timeout", type=int, default=90, help="QEMU timeout in seconds")
    worker.add_argument(
        "--cpus", type=int, default=4, choices=range(1, 65), metavar="N",
        help="test VM vCPUs (1 to 64, default 4)",
    )
    worker.add_argument("--once", action="store_true")
    commands.add_parser("relay", help="internal SSH transport")
    args = parser.parse_args()
    return {"run": run, "serve": serve, "relay": relay}[args.mode](args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, EOFError, subprocess.SubprocessError) as error:
        sys.exit(f"ktest: {error}")
    except KeyboardInterrupt:
        sys.exit(130)
