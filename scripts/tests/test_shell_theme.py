"""The shell extractor must preserve the original straight-alpha artwork."""
import importlib.util
import pathlib
import struct
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('shell_theme', ROOT / 'scripts/generate-shell-theme.py')
THEME = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(THEME)


class ShellThemeTests(unittest.TestCase):
    def test_namespace_icons_use_native_truecolor_entry(self):
        from PIL import Image
        source = ROOT / 'crates/desktop/assets/windows7/icons/imageres/ICON183_1.ico'
        with Image.open(source) as icon:
            expected = icon.ico.getimage((16, 16), 32).convert('RGBA').tobytes()
        self.assertEqual(THEME.icon_image(source, 16).convert('RGBA').tobytes(), expected)
        asset = ROOT / 'crates/desktop/src/applications/explorer/resources/shell/desktop-16.rgba'
        self.assertEqual(asset.read_bytes(), expected)

    def test_dib_preserves_straight_alpha_and_bottom_up_rows(self):
        header = struct.pack('<IiiHHIIiiII', 40, 1, 2, 1, 32, 0, 8, 0, 0, 0, 0)
        dib = header + bytes([30, 80, 150, 64, 12, 40, 210, 128])
        image = THEME.bitmap(dib)
        self.assertEqual(image.getpixel((0, 0)), (210, 40, 12, 128))
        self.assertEqual(image.getpixel((0, 1)), (150, 80, 30, 64))

    def test_checked_in_navigation_has_native_size_and_visible_disabled_glyphs(self):
        assets = ROOT / 'crates/desktop/src/applications/explorer/resources/shell'
        for direction in ['back', 'forward']:
            for state in ['normal', 'hot', 'disabled', 'pressed']:
                raw = (assets / f'{direction}-{state}.rgba').read_bytes()
                self.assertEqual(len(raw), 27*27*4)
                self.assertTrue(any(raw[3::4]))
            disabled = (assets / f'{direction}-disabled.rgba').read_bytes()
            # The arrow in the middle must retain contrast, not turn white.
            center = disabled[(13*27+13)*4:][:4]
            self.assertEqual(tuple(center), (234, 238, 241, 132))


if __name__ == '__main__':
    unittest.main()
