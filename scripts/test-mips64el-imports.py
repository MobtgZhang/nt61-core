#!/usr/bin/env python3
"""Boot a disposable copy of an audited MIPS64EL disk with a native import probe."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_fixture(work):
    spec = importlib.util.spec_from_file_location("native_sync", ROOT / "scripts/test-native-sync.py")
    native_sync = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native_sync)
    source = ROOT / "scripts/fixtures/native-services/mips64el-imports.S"
    prefix = "mips64el-linux-gnuabi64-"
    subprocess.run([prefix + "as", "-mabi=64", "-march=mips64r2", source, "-o", "probe.o"], cwd=work, check=True)
    image_base = 0x40000000
    subprocess.run([prefix + "ld", "-e", "_start", f"-Ttext={image_base + 4096:#x}",
                    "probe.o", "-o", "probe.elf"], cwd=work, check=True)
    subprocess.run([prefix + "objcopy", "-j", ".text", "-O", "binary", "probe.elf", "text.bin"], cwd=work, check=True)
    code = (work / "text.bin").read_bytes()
    if not 0 < len(code) <= 4096:
        raise ValueError("Expected the fixture code to fit in one page")
    table = bytearray(native_sync.thread_import_table(0x2000))
    struct.pack_into("<5I", table, 20, 0x2190, 0, 0, 0x2180, 0x2078)
    table[0x180:0x18a] = b"ntdll.dll\0"
    struct.pack_into("<Q", table, 0x190, (1 << 63) | 223)
    probe = work / "logonui.exe"
    probe.write_bytes(native_sync.pe_fixture(code.ljust(4096, b"\0") + table, 4096, 0x166,
                                             native_imports=True, image_base=image_base))
    return probe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=240)
    args = parser.parse_args()
    disk, output = args.disk.resolve(strict=True), args.output.resolve()
    manifest = json.loads(args.manifest.read_text())
    base_hash = digest(disk)
    if manifest["architecture"] != "mips64el" or manifest["disk"]["sha256"] != base_hash:
        raise ValueError("Source disk does not match the audited MIPS64EL image")
    output.mkdir(parents=True, exist_ok=False)
    target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    with tempfile.TemporaryDirectory(prefix="nt61-mips-imports-") as temporary:
        work = Path(temporary)
        (work / "images").mkdir()
        disk_copy = work / "images/disk.img"
        subprocess.run(["cp", "--reflink=auto", "--sparse=always", disk, disk_copy], check=True)
        if digest(disk_copy) != base_hash:
            raise ValueError("Disposable disk differs from the audited source")
        probe = build_fixture(work)
        subprocess.run([target / "debug/build-tool", "--cp", "--partition", "2", "--src", probe,
                        "--dst", f"{disk_copy}:/Windows/System32/logonui.exe"], cwd=ROOT, check=True)
        boot_hash = digest(disk_copy)
        serial = work / "images/serial_mips64el_ntfs.log"
        env = dict(os.environ, MIPS64EL_BUILD_DIR=str(work), MIPS64EL_FORMAT="ntfs",
                   MIPS64EL_MEMORY_GIB="4", MIPS64EL_DISPLAY="none", QEMU_AUDIO_BACKEND="none",
                   MIPS64EL_COMMAND_REPORT=str(output / "command.json"))
        with (output / "qemu.log").open("w") as console:
            with subprocess.Popen(["bash", "scripts/boot-mips64el-probe.sh", "run-system"], cwd=ROOT,
                                  env=env, stdout=console, stderr=subprocess.STDOUT) as guest:
                log = ""
                deadline = time.monotonic() + args.timeout
                try:
                    while time.monotonic() < deadline and guest.poll() is None:
                        if serial.is_file():
                            log = serial.read_text(errors="replace")
                        if "[MIPS64EL-IMPORTS] " in log or "K:native-import:" in log:
                            break
                        time.sleep(0.25)
                finally:
                    if guest.poll() is None:
                        guest.terminate()
                    guest.wait(timeout=15)
        passed = "[LOGONUI] enter ring3" in log and "[MIPS64EL-IMPORTS] PASS" in log
        (output / "serial.log").write_text(log)
        spec = importlib.util.spec_from_file_location("desktop_boot", ROOT / "scripts/test-desktop-boot.py")
        desktop = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(desktop)
        command = json.loads((output / "command.json").read_text())
        result = dict(passed=passed, architecture="mips64el", cpus=4,
                      execution_identity=desktop.execution_identity(command),
                      audited_disk_sha256=base_hash, boot_disk_sha256=boot_hash,
                      fixture_sha256=digest(probe), imports=["ntdll.dll!#223", "kernel32.dll!GetLastError",
                          "kernel32.dll!SetLastError", "kernel32.dll!TlsAlloc", "kernel32.dll!TlsSetValue",
                          "kernel32.dll!TlsGetValue", "kernel32.dll!TlsFree"])
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))
    return not passed


if __name__ == "__main__":
    raise SystemExit(main())
