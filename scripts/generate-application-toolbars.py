#!/usr/bin/env python3
"""Render original toolbar vectors for the Windows 7 accessory UI.

Requires ImageMagick and Pillow. Icon ordering matches shared/toolbar.rs.
The SVG source and raster sheets live with each owning application.
"""
from pathlib import Path
import io
import subprocess
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
# 24-unit artboard. Geometry, rather than platform font glyphs, defines every icon.
ART = {
    'Paste': '<rect x="5" y="4" width="14" height="18" rx="2" fill="#dba95b"/><path d="M9 4V2h6v4H9" fill="#8c9ead"/><path d="M9 10h12v12H9z" fill="#fff"/><path d="M12 13h6m-6 3h6m-6 3h4"/>',
    'Cut': '<circle cx="6" cy="18" r="3" fill="#d5eafa"/><circle cx="17" cy="18" r="3" fill="#d5eafa"/><path d="M8 16L19 3M15 16L4 3"/>',
    'Copy': '<path d="M4 3h11v15H4z" fill="#dcecff"/><path d="M9 7h11v15H9z" fill="#fff"/><path d="M12 11h5m-5 4h5m-5 3h4"/>',
    'Save': '<path d="M3 3h16l2 2v16H3z" fill="#558ab9"/><path d="M7 3h10v7H7zM7 14h10v7H7z" fill="#fff"/><path d="M14 4v4m-5 9h6"/>',
    'Undo': '<path d="M8 4L2 10l6 5v-4c9-3 12 3 9 9 8-10 0-15-9-12z" fill="#68a4ce" stroke="#346a97"/>',
    'Redo': '<g transform="translate(24 0) scale(-1 1)"><path d="M8 4L2 10l6 5v-4c9-3 12 3 9 9 8-10 0-15-9-12z" fill="#68a4ce" stroke="#346a97"/></g>',
    'Bold': '<path d="M6 4h8a4 4 0 010 8H6m0 0h9a4 4 0 010 8H6V4" stroke-width="3.5"/>',
    'Italic': '<path d="M11 4h8M5 20h8M15 4L9 20" stroke-width="2.5"/>',
    'Underline': '<path d="M6 3v10a6 6 0 0012 0V3M4 22h16" stroke-width="2"/>',
    'Strike': '<path d="M18 5C7-2 3 10 12 12s5 13-7 7M2 12h20" stroke-width="2"/>',
    'Color': '<path d="M5 18L12 3l7 15M8 13h8" stroke-width="2.5"/><path d="M3 22h18" stroke="#c82828" stroke-width="4"/>',
    'Highlight': '<path d="M4 19h16v4H4z" fill="#ffee00" stroke="none"/><path d="M8 15l-3 4h6l10-12-6-4z" fill="#f9d44c"/><path d="M9 14l5 4"/>',
    'AlignLeft': '<path d="M3 4h18M3 9h11M3 14h18M3 19h11" stroke-width="2"/>',
    'AlignCenter': '<path d="M3 4h18M6 9h12M3 14h18M6 19h12" stroke-width="2"/>',
    'AlignRight': '<path d="M3 4h18M10 9h11M3 14h18M10 19h11" stroke-width="2"/>',
    'IndentLeft': '<path d="M3 3h18M11 8h10M11 13h10M11 18h10M3 22h18"/><path d="M8 8l-6 5 6 5z" fill="#478fbc" stroke="none"/>',
    'IndentRight': '<path d="M3 3h18M11 8h10M11 13h10M11 18h10M3 22h18"/><path d="M2 8l6 5-6 5z" fill="#478fbc" stroke="none"/>',
    'Bullets': '<path d="M9 5h13M9 12h13M9 19h13" stroke-width="2"/><g fill="#31577c"><circle cx="3" cy="5" r="2"/><circle cx="3" cy="12" r="2"/><circle cx="3" cy="19" r="2"/></g>',
    'Find': '<circle cx="10" cy="9" r="6" fill="#d8edf9" stroke="#3b7094" stroke-width="2"/><path d="M14 14l7 7" stroke-width="4"/>',
    'Replace': '<path d="M2 5h13l-3-3m3 3l-3 3M22 19H9l3 3m-3-3l3-3" stroke="#4b91b4"/><path d="M3 10l3 8m-4-2h8l-4-6M16 10h4v6h-4z"/>',
    'Calendar': '<rect x="3" y="5" width="18" height="17" rx="1" fill="#fff"/><path d="M3 5h18v5H3z" fill="#b95146"/><path d="M7 2v6m10-6v6M7 13h2m3 0h2m3 0h1M7 17h2m3 0h2m3 0h1"/>',
    'SelectAll': '<path d="M2 2h20v20H2z" stroke-dasharray="2 2"/><path d="M6 7h12M6 11h12M6 15h12M6 19h8"/>',
    'ZoomIn': '<circle cx="10" cy="10" r="7" fill="#d9effa"/><path d="M15 15l7 7M6 10h8m-4-4v8" stroke-width="2"/>',
    'ZoomOut': '<circle cx="10" cy="10" r="7" fill="#d9effa"/><path d="M15 15l7 7M6 10h8" stroke-width="2"/>',
    'ActualSize': '<path d="M4 2h16v20H4z" fill="#fff"/><path d="M8 7h8M8 12h8M8 17h8"/>',
    'Ruler': '<path d="M2 7h20v11H2z" fill="#f4e3b4"/><path d="M6 7v6m4-6v4m4-4v6m4-6v4"/>',
    'Status': '<path d="M2 3h20v18H2z" fill="#fff"/><path d="M2 17h20v4H2z" fill="#b9d4e9"/><path d="M16 17v4"/>',
    'Wrap': '<path d="M2 4h20M2 9h15a4 4 0 010 8h-4m0 0l3-3m-3 3l3 3M2 14h6M2 20h6"/>',
    'Grow': '<path d="M2 18L8 4l6 14M4 13h8m4-6h7m-3-3v6" stroke-width="2"/>',
    'Shrink': '<path d="M2 18L8 4l6 14M4 13h8m4-6h7" stroke-width="2"/>',
    'Pencil': '<path d="M3 21l2-7L17 2l5 5L10 19z" fill="#efc94c"/><path d="M5 14l5 5M15 4l5 5M3 21l2-4 2 2z" fill="#4e6073"/>',
    'Brush': '<path d="M12 15L19 2l3 2-7 13z" fill="#a66d37"/><path d="M12 13c-7 0-1 8-10 9 7 2 16-2 12-7z" fill="#4f8fb5"/>',
    'Eraser': '<path d="M3 15L14 3l8 7-11 12H9z" fill="#e9a9ba"/><path d="M3 15l5-5 8 7-5 5H9z" fill="#e2e9f0"/>',
    'Fill': '<path d="M2 11l9-9 11 11-9 9z" fill="#d4e3ed"/><path d="M3 12h17l-7 9z" fill="#7bb9db"/><path d="M20 14c-5 7 5 7 0 0z" fill="#3f8bb8"/>',
    'Picker': '<path d="M3 21l3-8L17 2l5 5-11 11z" fill="#b8d7e9"/><path d="M13 4l7 7M3 21l4-2M6 14l4 4"/>',
    'Line': '<path d="M3 21L21 3" stroke-width="2"/>',
    'Rectangle': '<rect x="3" y="5" width="18" height="15" fill="#edf5fa" stroke-width="2"/>',
    'Ellipse': '<ellipse cx="12" cy="12" rx="10" ry="8" fill="#edf5fa" stroke-width="2"/>',
    'Rotate': '<path d="M6 8a8 8 0 111 11M6 3v6H1" stroke="#3e87b1" stroke-width="2"/><path d="M10 9h8v7h-8z" fill="#dceaf5"/>',
    'FlipH': '<path d="M12 2v20" stroke-dasharray="2 2"/><path d="M2 18L9 5v13zm20 0L15 5v13z" fill="#75acd1"/>',
    'FlipV': '<g transform="rotate(90 12 12)"><path d="M12 2v20" stroke-dasharray="2 2"/><path d="M2 18L9 5v13zm20 0L15 5v13z" fill="#75acd1"/></g>',
    'BrushSize': '<path d="M3 4h18M3 11h18M3 20h18"/><path d="M3 11h18" stroke-width="3"/><path d="M3 20h18" stroke-width="5"/>',
    'Clear': '<path d="M5 2h11l4 4v16H5z" fill="#fff"/><path d="M8 10l9 9m0-9l-9 9" stroke="#bd544c" stroke-width="2"/>',
    'Resize': '<path d="M2 3h20v18H2z" fill="#d8e9f5"/><path d="M2 13h9v8H2z" fill="#fff"/><path d="M13 12l6-6m-6 0h6v6"/>',
    'Grid': '<path d="M2 2h20v20H2zM2 8h20M2 15h20M8 2v20M15 2v20" stroke="#65839e"/>',
}

def main():
    for app in ('wordpad', 'paint'):
        folder = ROOT / f'crates/desktop/src/applications/{app}/resources'
        groups = ''.join(f'<g transform="translate({i*24} 0)">{art}</g>' for i, art in enumerate(ART.values()))
        source = f'<svg xmlns="http://www.w3.org/2000/svg" width="{24*len(ART)}" height="24" viewBox="0 0 {24*len(ART)} 24"><g fill="none" stroke="#324c63" stroke-width="1.4" stroke-linejoin="round" stroke-linecap="round">{groups}</g></svg>'
        svg = folder / 'toolbar.svg'
        svg.write_text(source)
        for size in (16,32):
            raw = subprocess.check_output(['convert','-background','none',str(svg),'-resize',f'{size*len(ART)}x{size}!', 'png:-'])
            image=Image.open(io.BytesIO(raw)).convert('RGBA')
            image.save(folder/f'toolbar-{size}.png')
            (folder/f'toolbar-{size}.rgba').write_bytes(image.tobytes())
        (folder/'toolbar-LICENSE.txt').write_text('Original NT61 accessory toolbar artwork. Copyright 2026 NT61 contributors.\nSPDX-License-Identifier: MIT\nPermission is hereby granted, free of charge, to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of this artwork. THE ARTWORK IS PROVIDED AS IS, WITHOUT WARRANTY OF ANY KIND.\n')
    module=ROOT/'crates/desktop/src/applications/shared/toolbar.rs'
    # Enum order is generated with the atlas; draw code stays ordinary Rust.
    module.write_text('''//! Original accessory toolbar icons. Regenerate with generate-application-toolbars.py.
use crate::graphics::{Rect, Surface};
#[derive(Clone, Copy, Debug)]
#[repr(u32)]
pub enum Icon {
'''+''.join(f'    {name},\n' for name in ART)+'''}
const COUNT: u32 = '''+str(len(ART))+''';
pub fn draw(frame: &mut Surface, atlas: &[u8], icon: Icon, size: u32, bounds: Rect) {
    for y in 0..bounds.height {
        for x in 0..bounds.width {
            let source_x = icon as u32 * size + x * size / bounds.width;
            let source_y = y * size / bounds.height;
            let at = ((source_y * size * COUNT + source_x) * 4) as usize;
            if let Some(pixel) = atlas.get(at..at + 4) {
                let target_x = bounds.x + x as i32;
                let target_y = bounds.y + y as i32;
                if target_x >= 0 && target_y >= 0 {
                    frame.blend_pixel(target_x as u32, target_y as u32,
                        u32::from_le_bytes([pixel[2],pixel[1],pixel[0],pixel[3]]));
                }
            }
        }
    }
}
''')

if __name__ == '__main__':
    main()
