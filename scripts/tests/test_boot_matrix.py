"""Verify retained boot evidence and resumable matrix verdicts without a VM."""
import importlib.util
import json
import pathlib
import struct
import tempfile
import unittest
from unittest import mock
import zlib


SPEC = importlib.util.spec_from_file_location(
    "boot_matrix", pathlib.Path(__file__).resolve().parents[1] / "test-boot-matrix.py")
MATRIX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MATRIX)


class BootMatrixChecks(unittest.TestCase):
    def test_compaction_preserves_every_pixel_and_png_crc(self):
        pixels = bytes(range(18))
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            source = root / "desktop.ppm"
            source.write_bytes(b"P6\n3 2\n255\n" + pixels)
            MATRIX.compact_screenshots(root)
            self.assertFalse(source.exists())
            png = source.with_suffix(".png").read_bytes()
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
            offset, compressed = 8, b""
            while offset < len(png):
                size, = struct.unpack_from(">I", png, offset)
                kind = png[offset + 4:offset + 8]
                data = png[offset + 8:offset + 8 + size]
                crc, = struct.unpack_from(">I", png, offset + 8 + size)
                self.assertEqual(crc, zlib.crc32(kind + data))
                if kind == b"IHDR":
                    self.assertEqual(struct.unpack(">IIBBBBB", data), (3, 2, 8, 2, 0, 0, 0))
                if kind == b"IDAT":
                    compressed += data
                offset += 12 + size
            self.assertEqual(zlib.decompress(compressed), b"\0" + pixels[:9] + b"\0" + pixels[9:])

    def test_invalid_frame_keeps_original_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            source = root / "truncated.ppm"
            data = b"P6\n3 2\n255\nshort"
            source.write_bytes(data)
            with self.assertRaises(ValueError):
                MATRIX.compact_screenshots(root)
            self.assertEqual(source.read_bytes(), data)
            self.assertFalse(source.with_suffix(".png").exists())

    def test_resume_retains_passed_cell_and_archives_failed_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "build").mkdir()
            output = root / "evidence"
            old = output / "ext4/x86_64"
            old.mkdir(parents=True)
            (old / "serial.log").write_text("previous failure")
            passed = {"architecture": "x86_64", "format": "ntfs", "passed": True}
            failed = {"architecture": "x86_64", "format": "ext4", "passed": False}
            (output / "summary.json").write_text(json.dumps({"results": [passed, failed]}))

            def call(command, **kwargs):
                if "--images-dir" in command:
                    cell = pathlib.Path(command[command.index("--output") + 1]) / "x86_64"
                    cell.mkdir(parents=True)
                    (cell / "result.json").write_text(json.dumps(dict(failed, passed=True)))
                    # A failed subprocess must override a stale positive verdict.
                    return 1
                return 0

            argv = ["test-boot-matrix.py", "--architectures", "x86_64", "--formats", "ntfs", "ext4",
                    "--reuse-staging", "--resume", "--output", str(output)]
            with mock.patch.object(MATRIX, "ROOT", root), mock.patch("sys.argv", argv), \
                    mock.patch.object(MATRIX.subprocess, "call", side_effect=call) as calls:
                self.assertEqual(MATRIX.main(), 1)
            # Firmware preparation, layout audit, packaging and guest boot.
            self.assertEqual(calls.call_count, 4)
            self.assertEqual((output / "ext4/x86_64-attempt-1/serial.log").read_text(), "previous failure")
            summary = json.loads((output / "summary.json").read_text())
            self.assertFalse(summary["passed"])
            self.assertEqual(summary["results"][0], passed)
            self.assertFalse(summary["results"][1]["passed"])


if __name__ == "__main__":
    unittest.main()
