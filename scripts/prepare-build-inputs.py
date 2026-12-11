#!/usr/bin/env python3
"""Generate required local assets and write their build provenance."""

import argparse
import hashlib
from importlib import metadata
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

from sp1_reference import WIM_HASH
from build_source import SP1_INPUTS, SP1_OUTPUTS, desktop_icon_paths, folder_picker_paths, worktree_source


ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("pefile", "pycdlib", "Pillow")


def file_record(path):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": path.relative_to(ROOT).as_posix(), "sha256": digest, "bytes": path.stat().st_size}


def run_generator(script, *arguments):
    subprocess.run([sys.executable, script, *arguments], cwd=ROOT, check=True)


def prepare(wim):
    versions = {package: metadata.version(package) for package in PACKAGES}
    seven_zip = shutil.which("7z") or shutil.which("7zz")
    if seven_zip is None:
        raise ValueError("Install 7-Zip (7z or 7zz) to read the SP1 WIM.")
    seven_zip_info = subprocess.check_output([seven_zip, "i"], text=True)
    seven_zip_version = next(line.strip() for line in seven_zip_info.splitlines() if line.strip())
    rust_version = subprocess.check_output(["rustc", "--version"], cwd=ROOT, text=True).strip()
    cargo_version = subprocess.check_output(["cargo", "--version"], cwd=ROOT, text=True).strip()
    records = {"python": platform.python_version(), "7zip": seven_zip_version,
               "rustc": rust_version, "cargo": cargo_version}
    records.update(versions)

    sp1 = "scripts/audit-sp1-foundation.py"
    icons = "scripts/generate-application-icons.py"
    sp1_command = [sp1, "--metadata-only", "--wim", "<operator-supplied install.wim>"]
    icons_command = [icons, "--missing-only"]
    run_generator(sp1, "--metadata-only", "--wim", str(wim))
    run_generator(*icons_command)

    source = worktree_source(ROOT)
    source["inputs"] = [file_record(ROOT / path) for path in ("Cargo.lock", "rust-toolchain.toml")]

    icon_sources = []
    icon_outputs = []
    for source_icon, rasters in desktop_icon_paths(ROOT):
        icon_sources.append(file_record(source_icon))
        for raster, size in rasters:
            record = file_record(raster)
            if record["bytes"] != size * size * 4:
                raise ValueError(f"Invalid {size}x{size} RGBA input: {raster}")
            icon_outputs.append(record)

    folder_picker = ROOT / "crates/desktop/assets/folder-picker"
    return {
        "schema_version": 1,
        "tools": records,
        "cache": {"cargo_registry": "runner-local", "cargo_artifacts": "runner-local",
                  "cargo_target_dir": os.environ.get("CARGO_TARGET_DIR") or "target",
                  "firmware": "isolated image staging", "generated_icons": "reuse if present"},
        "source": source,
        "sp1": {
            "reference": {"version": "6.1.7601.17514", "architecture": "amd64", "index": 4,
                          "sku": "Ultimate", "language": "zh-CN", "sha256": WIM_HASH},
            "inputs": [file_record(ROOT / path) for path in SP1_INPUTS],
            "outputs": [file_record(ROOT / path) for path in SP1_OUTPUTS],
            "command": ["python3", *sp1_command],
            "provenance": "README.md#prepare-build-inputs",
        },
        "desktop_icons": {
            "inputs": [file_record(ROOT / icons), *icon_sources],
            "outputs": icon_outputs,
            "command": ["python3", *icons_command],
            "provenance": "docs/desktop/theme-license.md",
        },
        "folder_picker_icons": {
            "inputs": [file_record(path) for path in folder_picker_paths(ROOT)],
            "provenance": (folder_picker / "README.md").relative_to(ROOT).as_posix(),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wim", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        manifest = prepare(args.wim.resolve())
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.output.parent,
                                         delete=False) as stream:
            staged = Path(stream.name)
            try:
                json.dump(manifest, stream, indent=2, sort_keys=True)
                stream.write("\n")
                stream.close()
                staged.replace(args.output)
            finally:
                staged.unlink(missing_ok=True)
    except metadata.PackageNotFoundError as error:
        parser.error(f"Missing Python dependency {error.name}. See README.md#prepare-build-inputs.")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    print(f"Build input manifest: {args.output}")


if __name__ == "__main__":
    main()
