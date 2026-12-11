#!/usr/bin/env python3
"""Extract the shell's small Win7 SP1 theme sprites; never execute source PEs.

Input: selected files extracted from install.wim, image 4. Existing ICOs are
reused for namespace icons. Outputs belong to Explorer and are shared by the
common file dialog and System page. Pillow and pefile are build-time tools.
"""
import argparse
import hashlib
import io
import json
import struct
from pathlib import Path

import pefile
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'crates/desktop/src/applications/explorer/resources/shell'


def payload(pe, kind, name):
    for group in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if group.id == kind:
            for entry in group.directory.entries:
                if entry.id == name:
                    item = entry.directory.entries[0].data.struct
                    return pe.get_data(item.OffsetToData, item.Size)
    raise ValueError((kind, name))


def bitmap(data):
    header, width, height = struct.unpack_from('<Iii', data)
    bits = struct.unpack_from('<H', data, 14)[0]
    if bits == 32:
        image = Image.frombytes('RGBA', (width, abs(height)), data[header:],
                                'raw', 'BGRA', 0, -1 if height > 0 else 1)
        # These ExplorerFrame resources contain straight-alpha RGB. Applying
        # unpremultiplication bleaches the disabled glyph and its blue edges.
        return image
    palette = (1 << bits)*4 if bits <= 8 else 0
    prefix = b'BM' + struct.pack('<IHHI', len(data)+14, 0, 0, 14+header+palette)
    return Image.open(io.BytesIO(prefix+data)).convert('RGBA')


def icon_image(source, size):
    with Image.open(source) as icon:
        dimensions = min(icon.ico.sizes(), key=lambda s: abs(s[0]-size))
        # Multiple entries share a size: the first can be the 16-color fallback.
        # Select the highest color depth explicitly, preserving native pixels.
        entries = struct.unpack_from('<H', source.read_bytes(), 4)[0]
        directory = source.read_bytes()
        depth = max(struct.unpack_from('<H', directory, 6+16*i+6)[0]
                    for i in range(entries)
                    if (directory[6+16*i] or 256, directory[7+16*i] or 256) == dimensions)
        image = icon.ico.getimage(dimensions, depth).copy()
    if image.size != (size, size):
        image = image.resize((size, size), Image.Resampling.LANCZOS)
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', type=Path)
    args = parser.parse_args()
    DEST.mkdir(parents=True, exist_ok=True)
    records = []

    def save(name, image, source):
        raw = image.convert('RGBA').tobytes()
        (DEST/(name+'.rgba')).write_bytes(raw)
        records.append(dict(name=name, size=list(image.size), source=source,
                            sha256=hashlib.sha256(raw).hexdigest()))

    frame_path = args.reference/'Windows/System32/ExplorerFrame.dll'
    frame = pefile.PE(str(frame_path))
    for state, resource in [('normal', 577), ('hot', 578), ('disabled', 579), ('pressed', 581)]:
        strip = bitmap(payload(frame, 2, resource))
        assert strip.size == (54, 27)
        for index, direction in enumerate(['back', 'forward']):
            save(direction+'-'+state, strip.crop((index*27, 0, (index+1)*27, 27)),
                 f'ExplorerFrame.dll RT_BITMAP/{resource} cell {index}')
    save('search', bitmap(payload(frame, 2, 291)).crop((0, 0, 16, 16)),
         'ExplorerFrame.dll RT_BITMAP/291 cell 0')
    save('refresh', bitmap(payload(frame, 2, 288)).crop((32, 0, 48, 16)),
         'ExplorerFrame.dll RT_BITMAP/288 cell 2')
    names = dict(favorites=1024, desktop=183, downloads=184, recent=117,
                 libraries=1023, documents=112, music=108, pictures=113,
                 videos=189, computer=109, drive=32, network=120, shield=78,
                 help=99, folder=3, document=2, printer=51)
    for name, group in names.items():
        source = ROOT/f'crates/desktop/assets/windows7/icons/imageres/ICON{group}_1.ico'
        sizes = [16, 32] if name == 'printer' else [16, 48] if name in ['computer', 'drive', 'folder'] else [16]
        for size in sizes:
            image = icon_image(source, size)
            save(f'{name}-{size}', image, f'imageres.dll RT_GROUP_ICON/{group}')
    # The category icons have 4-, 8- and 32-bit frames at the same size.
    # Reuse the explicit depth selection above to avoid the dithered fallback.
    for index, group in enumerate([195, 120, 196, 87, 88, 197, 144, 86]):
        source = ROOT / f'references/windows-ui-assets/Icons/Windows 7/ico/imageres.dll/ICON{group}_1.ico'
        save(f'control-category-{index}', icon_image(source, 48), str(source.relative_to(ROOT)))
        records[-1]['input_sha256'] = hashlib.sha256(source.read_bytes()).hexdigest()
    brand_path = args.reference/'Windows/Branding/ShellBrd/shellbrd.dll'
    brand = pefile.PE(str(brand_path))
    save('windows-brand', bitmap(payload(brand, 2, 1000)), 'shellbrd.dll RT_BITMAP/1000')
    save('system-logo', bitmap(payload(brand, 2, 1050)), 'shellbrd.dll RT_BITMAP/1050')
    manifest = dict(reference='Windows 7 Ultimate SP1 x64, 6.1.7601',
                    inputs={str(p.relative_to(args.reference)): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in [frame_path, brand_path]}, assets=records)
    (DEST/'sources.json').write_text(json.dumps(manifest, indent=2)+'\n')


if __name__ == '__main__':
    main()
