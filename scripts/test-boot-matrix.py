#!/usr/bin/env python3
"""Build once per architecture and verify every container using real QEMU frames.

Volumes are packaged in a temporary directory, one at a time, to avoid keeping
28 large disk images. Logs, screenshots and incremental results are preserved.
The refs column tests this project's experimental format, not Microsoft ReFS.
"""
import argparse
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
ARCHES = ("x86_64", "aarch64", "riscv64", "loongarch64")
FORMATS = ("ntfs", "fat32", "ext4", "refs", "qcow2", "ramfs", "iso")


def compact_screenshots(directory):
    """Losslessly retain QEMU frames as PNG with only the Python standard library."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    for path in directory.rglob("*.ppm"):
        header, pixels = path.read_bytes().split(b"\n255\n", 1)
        magic, width, height = header.split()
        width, height = int(width), int(height)
        if magic != b"P6" or len(pixels) != width * height * 3:
            raise ValueError(f"Invalid QEMU PPM: {path}")
        stride = width * 3
        rows = b"".join(b"\0" + pixels[row:row + stride] for row in range(0, len(pixels), stride))
        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
               + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
        path.with_suffix(".png").write_bytes(png)
        path.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architectures", nargs="+", choices=ARCHES, default=list(ARCHES))
    parser.add_argument("--formats", nargs="+", choices=FORMATS, default=list(FORMATS))
    parser.add_argument("--reuse-staging", action="store_true", help="skip compilation; use existing build/<arch>/ntfs trees")
    parser.add_argument("--resume", action="store_true", help="retain passed cells from this output directory and retry remaining cells")
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--size-mb", type=int, default=1024)
    parser.add_argument("--compact", action="store_true", help="convert screenshots losslessly to PNG after checks")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "build/boot-matrix" / time.strftime("%Y%m%d-%H%M%S"))
    args = parser.parse_args()
    if args.timeout <= 0 or not 512 <= args.size_mb <= 2048:
        parser.error("timeout must be positive; size-mb must be between 512 and 2048")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=args.resume)
    summary = output / "summary.json"
    requested = {(arch, fmt) for arch in args.architectures for fmt in args.formats}
    previous = json.loads(summary.read_text())["results"] if args.resume and summary.is_file() else []
    results = [item for item in previous if item.get("passed") and
               (item["architecture"], item["format"]) in requested]
    def save():
        (output / "summary.json").write_text(json.dumps({"passed": len(results) == len(args.architectures) * len(args.formats)
            and all(item["passed"] for item in results), "results": results}, indent=2) + "\n")
    save()
    for arch in args.architectures:
        pending = [fmt for fmt in args.formats if not any(item["architecture"] == arch and
                   item["format"] == fmt for item in results)]
        if not pending:
            continue
        if not args.reuse_staging:
            with (output / f"build-{arch}.log").open("w") as log:
                code = subprocess.call(["make", "build", f"ARCH={arch}", "FORMAT=ntfs", f"SYSTEM_SIZE_MB={args.size_mb}"], cwd=ROOT, stdout=log, stderr=log)
            if code:
                results.extend({"architecture": arch, "format": fmt, "passed": False, "error": "build failed"} for fmt in pending)
                save()
                continue
        with (output / f"firmware-{arch}.log").open("w") as log:
            code = subprocess.call(["make", "prepare-firmware", f"ARCH={arch}", "FORMAT=ntfs"],
                                   cwd=ROOT, stdout=log, stderr=log)
        if code:
            results.extend({"architecture": arch, "format": fmt, "passed": False,
                            "error": "firmware preparation failed"} for fmt in pending)
            save()
            continue
        with (output / f"layout-{arch}.log").open("w") as log:
            code = subprocess.call([sys.executable, str(ROOT / "scripts/test-image-layout.py"), arch,
                "--output", str(output / f"layout-{arch}.json")], cwd=ROOT, stdout=log, stderr=log)
        if code:
            results.extend({"architecture": arch, "format": fmt, "passed": False, "error": "system layout/architecture audit failed"} for fmt in pending)
            save()
            continue
        for fmt in pending:
            print(f"Checking {arch}/{fmt}", flush=True)
            with tempfile.TemporaryDirectory(prefix="nt61-matrix-", dir=ROOT / "build") as packaged:
                with (output / f"package-{arch}-{fmt}.log").open("w") as log:
                    code = subprocess.call([str(ROOT / "target/debug/build-tool"), "--build", "image", "--source-dir", str(ROOT / "build" / arch / "ntfs"),
                        "--build-dir", packaged, "--format-flag", fmt, "--size-mb", str(args.size_mb), "--arch", arch], cwd=ROOT, stdout=log, stderr=log)
                if code:
                    results.append({"architecture": arch, "format": fmt, "passed": False, "error": "packaging failed"})
                else:
                    cell_output = output / fmt
                    # Preserve failed screenshots/logs when retrying a cell.
                    existing = cell_output / arch
                    if existing.exists():
                        attempt = 1
                        while (cell_output / f"{arch}-attempt-{attempt}").exists():
                            attempt += 1
                        existing.rename(cell_output / f"{arch}-attempt-{attempt}")
                    with (output / f"boot-{arch}-{fmt}.log").open("w") as log:
                        code = subprocess.call([sys.executable, str(ROOT / "scripts/test-desktop-boot.py"), arch, "--format", fmt,
                            "--images-dir", str(pathlib.Path(packaged) / "images"), "--gpu", "virtio", "--timeout", str(args.timeout), "--output", str(cell_output)], cwd=ROOT, stdout=log, stderr=log)
                    result_file = cell_output / arch / "result.json"
                    result = json.loads(result_file.read_text()) if result_file.is_file() else {
                        "architecture": arch, "format": fmt, "passed": False, "error": f"test exited {code}"}
                    if code:
                        result.update(passed=False, error=result.get("error", f"test exited {code}"))
                    results.append(result)
                    if args.compact and result_file.is_file():
                        compact_screenshots(result_file.parent)
                print(f"{arch}/{fmt}: {'PASS' if results[-1]['passed'] else 'FAIL'}", flush=True)
                save()
    return 0 if all(item["passed"] for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
