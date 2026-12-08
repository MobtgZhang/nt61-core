import importlib.util
import pathlib
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location(
    'original_notepad', pathlib.Path(__file__).resolve().parents[1] / 'test-original-notepad.py'
)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ProjectAcceptance(unittest.TestCase):
    def test_hash_mismatch_rejects_source_before_copy_or_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / 'disk.img').write_bytes(b'wrong image')
            output = root / 'reports'
            arguments = ['test-original-notepad.py', '--x64', 'notepad64.exe', '--x86', 'notepad32.exe',
                         '--images-dir', str(root), '--output', str(output),
                         '--expected-image-sha256', '0' * 64]
            with mock.patch('sys.argv', arguments), mock.patch.object(probe, 'validate_image'), \
                    mock.patch.object(probe.subprocess, 'run') as command, \
                    mock.patch.object(probe.subprocess, 'Popen') as emulator, mock.patch('builtins.print'):
                self.assertEqual(probe.main(), 1)
            command.assert_not_called()
            emulator.assert_not_called()
            report = output / 'x86_64' / 'result.json'
            self.assertIn('The source disk differs from the pinned project build output', report.read_text())

    def test_requires_project_boot_markers_in_order(self):
        markers = probe.PROJECT_BOOT_MARKERS
        self.assertTrue(probe.project_boot_verified('\n'.join(markers)))
        self.assertFalse(probe.project_boot_verified('\n'.join(reversed(markers))))
        for missing in markers:
            with self.subTest(missing=missing):
                self.assertFalse(probe.project_boot_verified('\n'.join(
                    marker for marker in markers if marker != missing)))

    def test_rejects_partial_exit_even_when_it_looks_like_success(self):
        prefix = b'[PE] Guest exited C:\\muiprobe.exe:'
        trace = (b'[SCHED-SWITCH] n=0x0000000000000055 cur=0x000000021C70F360 '
                 b'next=0x000000021B6C85C0 nrsp=0x000000021E902500\r\n')
        self.assertEqual(probe.guest_records(prefix + trace + b' 0', r'C:\muiprobe.exe'), [])
        self.assertEqual(probe.guest_records(prefix + trace + b' 0\r\n', r'C:\muiprobe.exe'),
                         [r'[PE] Guest exited C:\muiprobe.exe: 0'])

    def test_start_and_normal_exit_match_complete_tagged_records(self):
        running = r'[PE] Running C:\notepad64.exe'
        exited = r'[PE] Guest exited C:\notepad64.exe: 0'
        self.assertTrue(probe.has_guest_record([running + ' [run=7]'], running))
        self.assertTrue(probe.has_guest_record([exited + ' [run=7]'], exited))
        self.assertFalse(probe.has_guest_record([exited + 'x1 [run=7]'], exited))

    def test_editor_uses_full_width_and_close_check_tolerates_pointer_pixels(self):
        width, height = 640, 400
        baseline = bytes(width * height * 3)
        frame = bytearray(baseline)
        for row in range(80, 200):
            start = (row * width + 40) * 3
            frame[start:start + 500 * 3] = b'\xff' * (500 * 3)
        for row in range(80, 90):
            start = (row * width + 240) * 3
            frame[start:start + 15 * 3] = bytes(15 * 3)
        area = probe.locate_editor(frame, baseline, width, height)
        self.assertEqual(area, (40, 90, 540))
        self.assertIsNone(probe.locate_editor(frame, frame, width, height))
        for row in range(95, 110):
            start = (row * width + 300) * 3
            frame[start:start + 15 * 3] = bytes(15 * 3)
        self.assertFalse(probe.editor_disappeared(frame, width, area))
        self.assertTrue(probe.editor_disappeared(baseline, width, area))

    def test_reopened_text_above_first_solid_white_editor_row(self):
        width, height = 320, 240
        left, top, right = 40, 60, 280
        desktop = bytes(width * height * 3)
        empty = bytearray(desktop)
        for row in range(top, 135):
            start = (row * width + left) * 3
            empty[start:start + (right - left) * 3] = b'\xff' * ((right - left) * 3)
        reopened = bytearray(empty)
        for row in range(top + 2, top + 9):
            start = (row * width + left + 6) * 3
            reopened[start:start + 12] = bytes(12)

        saved_area = probe.locate_editor(empty, desktop, width, height)
        reopened_area = probe.locate_editor(reopened, desktop, width, height)
        self.assertEqual(saved_area, (left, top, right))
        self.assertEqual(reopened_area, (left, top + 9, right))
        saved_glyphs = probe.editor_glyphs(reopened, width, saved_area, empty)
        self.assertEqual(len(saved_glyphs), 28)
        self.assertEqual(probe.editor_glyphs(reopened, width, reopened_area), saved_glyphs)
