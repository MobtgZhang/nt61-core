#!/usr/bin/env python3
"""Firmware-boot the MIPS64EL disk and exercise the native login and desktop."""

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
import wave


ROOT = Path(__file__).resolve().parents[1]
RTC_BASE = "2012-02-29T12:34:56"
PRIVATE_MODULES = ("nt61rtc.sys", "nt61pcm.dll")
spec = importlib.util.spec_from_file_location("desktop_boot", Path(__file__).with_name("test-desktop-boot.py"))
desktop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(desktop)


def wait_for(process, deadline, predicate, label):
    while process.poll() is None and time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.2)
    raise RuntimeError(f"Did not reach {label}; see make-run.log and serial.log")


def check_native_images(build):
    system = build / "system"
    for image in (system / "Windows" / "System32").rglob("*"):
        if image.name.lower() in PRIVATE_MODULES:
            raise RuntimeError(f"Unexpected private boot module in the system image: {image}")
    for name, subsystem, is_dll in (
        ("esp/EFI/BOOT/BOOTMIPS.EFI", 10, False),
        ("esp/EFI/Microsoft/Boot/bootmgfw.efi", 10, False),
        ("system/Windows/System32/winload.efi", 10, False),
        ("system/Windows/System32/ntoskrnl.exe", 1, False),
        ("system/Windows/System32/hal.dll", 1, True),
        ("system/Windows/System32/ntdll.dll", None, True),
        ("system/Windows/System32/kernel32.dll", None, True),
        ("system/Windows/System32/drivers/volmgr.sys", 1, False),
        ("system/Windows/explorer.exe", None, False),
        ("system/Windows/System32/logonui.exe", None, False),
        ("system/Windows/System32/application-host.exe", None, False),
    ):
        image = build / name
        with image.open("rb") as executable:
            header = executable.read(64)
            if len(header) != 64 or not header.startswith(b"MZ"):
                raise RuntimeError(f"Invalid PE image: {image}")
            executable.seek(struct.unpack_from("<I", header, 60)[0])
            header = executable.read(94)
        if (len(header) != 94 or header[:6] != b"PE\0\x00\x66\x01"
                or struct.unpack_from("<H", header, 24)[0] != 0x20B):
            raise RuntimeError(f"Expected a native MIPS64EL PE32+ image: {image}")
        flags = struct.unpack_from("<H", header, 22)[0]
        if (bool(flags & 0x2000) != is_dll
                or (subsystem is not None and struct.unpack_from("<H", header, 92)[0] != subsystem)):
            raise RuntimeError(f"Incorrect PE image type: {image}")


def check_clock(log):
    start = re.search(r"\[RTC\] NT epoch 100ns=(\d+)", log)
    ready = re.search(r"\[RTC\] Ready rtc=(\d+) system=(\d+) uptime=(\d+)", log)
    if not start or not ready:
        raise RuntimeError("Missing RTC and kernel clock observations")
    seeded = int(start[1])
    rtc, system, uptime = map(int, ready.groups())
    epoch = datetime.datetime(1601, 1, 1)
    minimum = int((datetime.datetime.fromisoformat(RTC_BASE) - epoch).total_seconds()) * 10_000_000
    if not (minimum <= seeded <= minimum + 120 * 10_000_000 and rtc >= seeded
            and uptime > 0 and system == seeded + uptime):
        raise RuntimeError(f"Wrong RTC seed or kernel clock: {start[0]}; {ready[0]}")


def check_sound(path):
    with wave.open(str(path), "rb") as audio:
        if audio.getnchannels() != 2 or audio.getsampwidth() != 2 or audio.getnframes() < 1000:
            raise RuntimeError(f"Unexpected QEMU audio format: {audio.getparams()}")
        peak = 0
        nonzero = 0
        while data := audio.readframes(4096):
            for (sample,) in struct.iter_unpack("<h", data):
                peak = max(peak, abs(sample))
                nonzero += sample != 0
        if peak < 32 or nonzero < 1000:
            raise RuntimeError(f"QEMU captured silence or noise only: peak={peak}, samples={nonzero}")
        return peak


def exercise(process, socket, serial, build, output, deadline, filesystem):
    fatal_markers = ("[MIPS64EL] unhandled exception=", "[BUGCHECK]", "KERNEL PANIC:", "[LOGONUI] assets failed",
                     "[EXPLORER] panic:", "[EXPLORER] fallback frame ready")

    def connect():
        try:
            return desktop.Qmp(socket)
        except (FileNotFoundError, ConnectionRefusedError):
            return None

    def wait_for_log(marker):
        def reached():
            log = serial.read_text(errors="replace") if serial.is_file() else ""
            for line in log.splitlines():
                if any(fatal in line for fatal in fatal_markers):
                    raise RuntimeError(line)
            return marker in log
        wait_for(process, deadline, reached, marker)

    def screen(qmp, name):
        path = output / f"{name}.ppm"
        qmp.call("screendump", filename=str(path))
        result = desktop.inspect_screen(path)
        if not result["passed"]:
            raise RuntimeError(f"Incomplete {name} framebuffer: {result}")
        return result

    qmp = wait_for(process, deadline, connect, "QEMU monitor")
    try:
        check_native_images(build)
        boot_chain = ("[BOOT-MENU] ready", r"BCD selected: Windows 7 -> \Windows\System32\winload.efi",
                      "NT6.1 MIPS64EL winload", f"[WINLOAD] System volume: {filesystem.upper()}",
                      r"[WINLOAD] Loaded \Windows\System32\ntoskrnl.exe (MIPS64EL PE32+)",
                      r"[WINLOAD] Loaded \Windows\System32\hal.dll (MIPS64EL PE32+)",
                      "[AUDIO] HDA PCM DMA ready")
        for marker in boot_chain:
            wait_for_log(marker)
        log = serial.read_text(errors="replace")
        if any(module in log.lower() for module in PRIVATE_MODULES):
            raise RuntimeError("WINLOAD or the kernel still references a private boot module")
        offsets = [log.index(marker) for marker in boot_chain]
        if offsets != sorted(offsets):
            raise RuntimeError("Out-of-order firmware/BCD/loader/kernel boot chain")
        for marker in ("[SMP] enumerated=4", "[SMP] online cpu=1", "[SMP] online cpu=2",
                       "[SMP] online cpu=3", "[SMP] cpu_count=4",
                       "[SMP] dispatch/spinlock cpu_mask=0xf updates=1024 shootdown=ok"):
            wait_for_log(marker)
        if filesystem == "ntfs":
            for marker in ("[BOOT_DRIVER] volmgr.sys DriverEntry succeeded; BOOT_START registered",
                           "[BOOT_DRIVER] volmgr.sys completed IRP_MJ_READ of system volume boot sector"):
                wait_for_log(marker)
        wait_for_log("[LOGONUI] assets loaded")
        log = serial.read_text(errors="replace")
        desktop.check_native_boot_volume(log)
        ram = desktop.check_boot_ram(log, minimum_installed=4 << 30, minimum_free=2 << 30)
        if "[mm] bootstrap heap mapping result=ok" not in log or re.search(
            r"\[mm\] WARN: (?:heap|kernel static) pfn (?:range )?reserve failed",
            log,
        ):
            raise RuntimeError("Bootstrap heap mapping or kernel PFN reservation failed")
        check_clock(log)
        screen(qmp, "login")
        qmp.call("human-monitor-command", **{"command-line": "sendkey ret 100"})
        wait_for_log("[LOGON] interactive session 1 authenticated")
        wait_for_log("[LOGONUI] welcome frame ready")
        wait_for_log("[EXPLORER] desktop frame ready")
        wait_for_log("[SMP] scheduler_ap_count=3")
        wait_for_log("[AUDIO] HDA DMA position advanced")
        dimensions = screen(qmp, "desktop")
        result = desktop.check_start_menu(qmp, output, dimensions, rounds=2)
        if not result["passed"]:
            raise RuntimeError(f"Start menu did not respond to the virtio tablet: {result}")
        def click(x, y, button):
            qmp.call("input-send-event", events=[
                {"type": "abs", "data": {"axis": "x", "value": x * 32767 // (dimensions["width"] - 1)}},
                {"type": "abs", "data": {"axis": "y", "value": y * 32767 // (dimensions["height"] - 1)}},
            ])
            for down in (True, False):
                time.sleep(0.25)
                qmp.call("input-send-event", events=[
                    {"type": "btn", "data": {"button": button, "down": down}},
                ])

        click(44, 37, "right")
        time.sleep(1)
        click(80, 130, "left")

        def properties_opened():
            screen(qmp, "system-properties")
            size = dimensions["width"] * dimensions["height"] * 3
            pixels = (output / "system-properties.ppm").read_bytes()[-size:]
            return pixels.count(b"\xea\xf1\xfb") >= 25_000

        wait_for(process, deadline, properties_opened, "System Properties")
        print(f"Four-core dispatch, spinlock, TLB IPI, native desktop and high RAM verified: {ram}; {output}")
        qmp.call("quit")
        return {"ram": ram, "interaction": result}
    finally:
        qmp.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "desktop-validation"
                        / time.strftime("mips64el-%Y%m%d-%H%M%S"))
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--build-dir", type=Path, help="Use this Make BUILD_DIR instead of a temporary one")
    source.add_argument("--staging-root", type=Path, help="Boot an already built and audited esp/system/images tree")
    parser.add_argument("--manifest", type=Path, help="Require the staged disk to match an audited PE manifest")
    parser.add_argument("--format", choices=("fat32", "ntfs"), default="fat32")
    parser.add_argument("--timeout", type=float, default=480)
    args = parser.parse_args()
    if args.manifest and not args.staging_root:
        parser.error("--manifest requires --staging-root")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="nt61-mips-desktop-") as temporary:
        socket = Path(temporary) / "qmp.sock"
        build_dir = args.build_dir.resolve() if args.build_dir else Path(temporary)
        build = args.staging_root.resolve(strict=True) if args.staging_root else build_dir / "mips64el" / args.format
        serial = build / f"images/serial_mips64el_{args.format}.log"
        audio = output / "hda-output.wav"
        env = dict(os.environ, MIPS64EL_MEMORY_GIB="4", MIPS64EL_DISPLAY="none", MIPS64EL_QMP_SOCKET=str(socket),
                   MIPS64EL_RTC_BASE=RTC_BASE, QEMU_AUDIO_BACKEND="wav", QEMU_AUDIO_OPTIONS=f",path={audio}",
                   MIPS64EL_COMMAND_REPORT=str(output / "command.json"))
        disk_sha256 = None
        if args.staging_root:
            with (build / "images/disk.img").open("rb") as disk:
                disk_sha256 = hashlib.file_digest(disk, "sha256").hexdigest()
            if args.manifest:
                manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
                if manifest["architecture"] != "mips64el" or manifest["disk"]["sha256"] != disk_sha256:
                    raise ValueError("Source disk does not match the audited MIPS64EL image")
            env.update(MIPS64EL_BUILD_DIR=str(build), MIPS64EL_FORMAT=args.format)
            command = ["bash", "scripts/boot-mips64el-probe.sh", "run-system"]
        else:
            command = ["make", "run", "ARCH=mips64el", f"FORMAT={args.format}", f"BUILD_DIR={build_dir}"]
        with (output / "make-run.log").open("w") as log:
            process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=log, stderr=log, start_new_session=True)
            try:
                result = exercise(process, socket, serial, build, output, time.monotonic() + args.timeout,
                                  args.format)
                if status := process.wait(timeout=15):
                    raise RuntimeError(f"QEMU launcher exited with status {status}; see make-run.log")
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                if serial.is_file():
                    shutil.copyfile(serial, output / "serial.log")
        peak = check_sound(audio)
        result.update(passed=True, architecture="mips64el", cpus=4, format=args.format,
                      disk_image_sha256=disk_sha256, audio_peak=peak)
        command_report = output / "command.json"
        if args.staging_root or command_report.is_file():
            result["execution_identity"] = desktop.execution_identity(json.loads(command_report.read_text()))
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(f"Disk-loaded kernel and HAL, platform RTC, and HDA playback verified (WAV peak={peak})")


if __name__ == "__main__":
    main()
