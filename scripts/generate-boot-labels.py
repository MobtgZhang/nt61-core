#!/usr/bin/env python3
"""Regenerate fixed boot-animation alpha masks (requires Pillow).

The DejaVu Sans source and its license are in crates/fonts/assets.
Runtime boot rendering uses these masks without parsing a font or allocating.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "crates/drivers/src/drivers/bootvid/assets"


def main():
    OUTPUT.mkdir(exist_ok=True)
    for name, text, size in (
        ("starting", "Starting Windows", 26),
        ("copyright", "© Microsoft Corporation", 14),
    ):
        font = ImageFont.truetype(str(ROOT / "crates/fonts/assets/DejaVuSans.ttf"), size)
        left, top, right, bottom = font.getbbox(text)
        mask = Image.new("L", (right - left, bottom - top))
        ImageDraw.Draw(mask).text((-left, -top), text, font=font, fill=255)
        (OUTPUT / f"{name}.alpha").write_bytes(mask.tobytes())
        print(f"{name}: {mask.width} x {mask.height}")


if __name__ == "__main__":
    main()
