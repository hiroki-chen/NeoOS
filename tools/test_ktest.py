"""Host checks for the test protocol and disposable APFS boot files."""

import io
import struct
import tarfile
import unittest
from unittest.mock import patch

import ktest


class KernelTest(unittest.TestCase):
    def test_framing(self):
        stream = io.BytesIO()
        request = [b"MZ", b"\x7fELF", b"config", b"busybox", b"exit 17", b""]
        reply = [bytes([17]), b"\r\nconsole", b"kernel\x00log"]
        for parts, limits in [(request, ktest.REQUEST), (reply, ktest.REPLY)]:
            ktest.send(stream, parts, limits)
        stream.seek(0)
        self.assertEqual(ktest.receive(stream, ktest.REQUEST), request)
        self.assertEqual(ktest.receive(stream, ktest.REPLY), reply)

    def test_malformed_input(self):
        for prefix in [b"wrongtag", ktest.MAGIC + struct.pack(">I", 2**32 - 1)]:
            with self.assertRaises(ValueError):
                ktest.receive(io.BytesIO(prefix), ktest.REQUEST)
        with self.assertRaises(EOFError):
            ktest.receive(io.BytesIO(ktest.MAGIC + struct.pack(">I", 5) + b"x"), ktest.REQUEST)

    def test_disposable_image(self):
        def inspect(directory, marker, timeout, cpus):
            self.assertEqual(timeout, 42)
            self.assertEqual(cpus, 64)
            dest = directory / "esp/efi/boot"
            self.assertEqual((dest / "kernel.img").read_bytes(), b"\x7fELFkernel")
            self.assertEqual(
                (dest / "boot.cfg").read_bytes(), b'first_proc = "/bin/sh"\nargs = "/start"\n'
            )
            with (directory / "scratch.raw").open("rb") as disk:
                disk.seek(512 * ktest.MIB)
                tag, size = struct.unpack("<8sQ", disk.read(512)[:16])
                self.assertEqual(tag, b"NEOTAR01")
                with tarfile.open(fileobj=io.BytesIO(disk.read(size))) as root:
                    self.assertTrue(all(f.isfile() or f.isdir() for f in root))
                    self.assertIn(marker, root.extractfile("./start").read())
                    self.assertEqual(root.extractfile("./case.sh").read(), b"/probe")
                    self.assertEqual(root.extractfile("./probe").read(), b"probe")
                self.assertEqual(disk.read(512)[:8], b"NEOLOG01")
                end = disk.tell()
                self.assertEqual(disk.seek(0, 2) - end, 1024 * ktest.MIB)
            return directory

        config = b'first_proc = "/init"\nargs = ""\n'
        parts = [b"MZ", b"\x7fELFkernel", config, b"\x7fELFbox", b"/probe", b"probe"]
        with patch.object(ktest.subprocess, "run"), patch.object(ktest, "qemu", inspect):
            directory = ktest.boot(parts, 42, cpus=64)
            self.assertFalse(directory.exists())
            with self.assertRaises(ValueError):
                ktest.boot(parts[:2] + [config + config] + parts[3:], 42)


if __name__ == "__main__":
    unittest.main()
