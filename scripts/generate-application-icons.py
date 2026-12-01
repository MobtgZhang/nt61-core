#!/usr/bin/env python3
"""Refresh raster sizes from retained ICO artwork; SVG rebuilding is explicit."""
from pathlib import Path
import argparse
import io
import struct
import subprocess
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SIZES = (16, 24, 32, 48, 64, 256)

def render_retained_icon(folder, missing_only):
    """Keep the original ICO and its native frames as the source of truth."""
    with Image.open(folder / 'icon.ico') as source:
        for size in SIZES:
            rgba_path = folder / f'icon-{size}.rgba'
            legacy_path = folder / 'icon.rgba'
            needs_legacy = size == 64 and not legacy_path.is_file()
            if missing_only and rgba_path.is_file() and not needs_legacy:
                continue
            native = min(source.ico.sizes(), key=lambda s: (s[0] < size, abs(s[0] - size)))
            picture = source.ico.getimage(native).convert('RGBA')
            if picture.size != (size, size):
                picture = picture.resize((size, size), Image.Resampling.LANCZOS)
            if not missing_only:
                picture.save(folder / f'icon-{size}.png')
                if size == 64:
                    picture.save(folder / 'icon.png')
            if not missing_only or not rgba_path.is_file():
                rgba_path.write_bytes(picture.tobytes())
            if size == 64 and (not missing_only or needs_legacy):
                legacy_path.write_bytes(picture.tobytes())

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app', help='Regenerate only this application resource directory')
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--from-svg', action='store_true',
                        help='Explicitly rebuild non-native application icons from their SVG source')
    modes.add_argument('--missing-only', action='store_true',
                       help='Restore missing build-time RGBA files from existing ICOs')
    args = parser.parse_args()
    for svg in sorted((ROOT / 'crates/desktop/src/applications').glob('*/resources/icon.svg')):
        folder = svg.parent
        if args.app and folder.parent.name != args.app:
            continue
        native = folder.parent.name in ('notepad', 'paint', 'wordpad', 'task_manager')
        if (folder / 'icon.ico').is_file() and (native or not args.from_svg):
            render_retained_icon(folder, args.missing_only)
            continue
        if args.missing_only:
            parser.error(f'Missing retained artwork: {folder / "icon.ico"}')
        raw = subprocess.check_output(['convert', '-background', 'none', '-density', '384', str(svg), 'png:-'])
        master = Image.open(io.BytesIO(raw)).convert('RGBA')
        payloads = []
        for size in SIZES:
            image = master.resize((size, size), Image.Resampling.LANCZOS)
            path = folder / f'icon-{size}.png'
            image.save(path)
            (folder / f'icon-{size}.rgba').write_bytes(image.tobytes())
            payloads.append(path.read_bytes())
            if size == 64:
                image.save(folder / 'icon.png')
                (folder / 'icon.rgba').write_bytes(image.tobytes())
        offset = 6 + 16 * len(SIZES)
        ico = bytearray(struct.pack('<HHH', 0, 1, len(SIZES)))
        for size, payload in zip(SIZES, payloads):
            ico.extend(struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(payload), offset))
            offset += len(payload)
        ico.extend(b''.join(payloads))
        (folder / 'icon.ico').write_bytes(ico)

if __name__ == '__main__':
    main()
