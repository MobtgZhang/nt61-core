#!/usr/bin/env python3
"""Extract fixed English SP1 boot text masks from QEMU captures (requires Pillow)."""

import argparse
from pathlib import Path

from PIL import Image


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "crates/drivers/src/drivers/bootvid/assets"


def read_frame(path):
    with Image.open(path) as frame:
        if frame.size != (1024, 768):
            raise ValueError(f"{path}: expected a 1024x768 SP1 capture")
        return frame.convert("L")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("startup", type=Path, help="frame showing Starting Windows")
    parser.add_argument("loading", type=Path, help="frame showing Windows is loading files...")
    args = parser.parse_args()
    startup = read_frame(args.startup)
    loading = read_frame(args.loading)
    outputs = (
        (startup, (419, 525, 605, 549), OUTPUT / "starting.alpha"),
        (startup, (431, 720, 593, 735), OUTPUT / "copyright.alpha"),
        (loading, (330, 587, 654, 608), ROOT / "crates/boot-types/assets/loading.alpha"),
    )
    for frame, bounds, output in outputs:
        mask = frame.crop(bounds)
        low, high = mask.getextrema()
        if low != 0 or high < 64:
            raise ValueError(f"{output.name}: expected gray text on a black background")
    for frame, bounds, output in outputs:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(frame.crop(bounds).tobytes())


if __name__ == "__main__":
    main()
