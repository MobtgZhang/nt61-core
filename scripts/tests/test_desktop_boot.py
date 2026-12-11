"""Host tests for the framebuffer checks used by the QEMU desktop regression."""

import importlib.util
import json
import pathlib
import socket
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "desktop_boot", pathlib.Path(__file__).resolve().parents[1] / "test-desktop-boot.py"
)
BOOT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BOOT)


class FramebufferChecks(unittest.TestCase):
    def inspect(self, pixel, truncate=False):
        width, height = 320, 240
        pixels = bytes(channel for y in range(height) for x in range(width)
                       for channel in pixel(x, y))
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "screen.ppm"
            data = b"P6\n# QEMU framebuffer\n320 240\n255\n" + pixels
            path.write_bytes(data[:-1] if truncate else data)
            return BOOT.inspect_screen(path)

    def test_complete_color_frame(self):
        self.assertTrue(self.inspect(lambda x, y: (x % 256, y, 128))["passed"])

    def test_partial_copy_with_black_bottom(self):
        # The LoongArch user-copy walk formerly stopped across a directory
        # boundary, leaving a desktop marker but the bottom half black.
        result = self.inspect(lambda x, y: (x % 256, y, 128) if y < 120 else (0, 0, 0))
        self.assertFalse(result["passed"])
        self.assertEqual(result["lit_bands"][2:], [0.0, 0.0])

    def test_solid_fallback_is_not_a_desktop(self):
        self.assertFalse(self.inspect(lambda _x, _y: (0, 80, 160))["passed"])

    def test_truncated_dump_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Truncated screenshot"):
            self.inspect(lambda _x, _y: (0, 80, 160), truncate=True)


class NativeBootDriverChecks(unittest.TestCase):
    mapped = "[WINLOAD] Native BOOT_START mapped: volmgr.sys"
    registered = "[BOOT_DRIVER] volmgr.sys DriverEntry succeeded; BOOT_START registered"
    read = "[BOOT_DRIVER] volmgr.sys completed IRP_MJ_READ of system volume boot sector"
    desktop = "[EXPLORER] desktop frame ready"

    def test_mapping_and_desktop_do_not_prove_registration(self):
        with self.assertRaisesRegex(RuntimeError, "DriverEntry"):
            BOOT.check_native_boot_volume("\n".join((self.mapped, self.desktop)))

    def test_read_must_follow_successful_registration(self):
        with self.assertRaisesRegex(RuntimeError, "IRP_MJ_READ"):
            BOOT.check_native_boot_volume("\n".join((self.mapped, self.read, self.registered)))

    def test_registered_image_handles_system_volume_read(self):
        BOOT.check_native_boot_volume("\n".join((self.mapped, self.registered, self.read, self.desktop)))

    def test_read_after_desktop_is_not_boot_evidence(self):
        with self.assertRaisesRegex(RuntimeError, "IRP_MJ_READ"):
            BOOT.check_native_boot_volume("\n".join((self.mapped, self.registered, self.desktop, self.read)))


class BootRamChecks(unittest.TestCase):
    def test_four_gib_boot_allows_firmware_reservations(self):
        log = ("[mm] installed bytes=4290772992 managed bytes=4026531840 free bytes=3221225472\n"
               "[mm] high RAM read/write verified at 0x0000000130000000\n")
        self.assertEqual(BOOT.check_desktop_ram(log, 4)["installed_bytes"], 4290772992)
        with self.assertRaisesRegex(RuntimeError, "Expected"):
            BOOT.check_desktop_ram(log, 8)

    def test_four_gib_boot_still_requires_access_above_the_mmio_hole(self):
        log = ("[mm] installed bytes=4290772992 managed bytes=4026531840 free bytes=3221225472\n"
               "[mm] high RAM read/write verified at 0x00000000f0000000\n")
        with self.assertRaisesRegex(RuntimeError, "Expected"):
            BOOT.check_desktop_ram(log, 4)


class QmpCleanup(unittest.TestCase):
    def test_monitor_log_preserves_order_and_partial_replies_after_disconnect(self):
        monitor = mock.Mock()
        monitor.call.side_effect = ["first", "second", RuntimeError("QEMU closed QMP")]
        with tempfile.TemporaryDirectory() as directory:
            requests = pathlib.Path(directory) / "monitor-commands.json"
            destination = pathlib.Path(directory) / "monitor-replies.jsonl"
            requests.write_text(json.dumps(["info registers", "info registers", "info qom-tree"]))
            with self.assertRaisesRegex(RuntimeError, "QEMU closed QMP"):
                BOOT.record_monitor_replies(monitor, requests, destination)
            self.assertEqual([json.loads(line) for line in destination.read_text().splitlines()], [
                {"command": "info registers", "reply": "first"},
                {"command": "info registers", "reply": "second"},
                {"command": "info qom-tree", "error": "QEMU closed QMP"},
            ])

    def test_timeout_identifies_the_command_and_closes_the_connection(self):
        monitor = BOOT.Qmp.__new__(BOOT.Qmp)
        monitor.socket, guest = socket.socketpair()
        with guest:
            monitor.socket.settimeout(.01)
            stream = monitor.stream = monitor.socket.makefile("rwb")
            with self.assertRaisesRegex(RuntimeError, "QMP command screendump timed out"):
                monitor.call("screendump", filename="unused.ppm")
            self.assertTrue(monitor.socket._closed)
            self.assertTrue(stream.closed)
            with self.assertRaisesRegex(RuntimeError, "QMP is disconnected before stop"):
                monitor.call("stop")

    def test_disconnected_guest_with_buffered_output_still_closes_socket(self):
        monitor = BOOT.Qmp.__new__(BOOT.Qmp)
        monitor.socket, guest = socket.socketpair()
        stream = monitor.stream = monitor.socket.makefile("rwb")
        try:
            monitor.stream.write(b'{"execute":"screendump"}\n')
            guest.close()
            monitor.close()
            self.assertTrue(monitor.socket._closed)
            self.assertTrue(stream.closed)
        finally:
            guest.close()
            monitor.socket.close()


if __name__ == "__main__":
    unittest.main()
