#!/usr/bin/env python3
"""Compare the MIPS64EL and x86-64 menus using one BCD and QEMU screenshots."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import time


spec = importlib.util.spec_from_file_location(
    "boot_menu", Path(__file__).with_name("test-boot-menu.py")
)
boot_menu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot_menu)

KEYS = (
    ("down", "main-selected"),
    ("f8", "advanced"),
    ("down", "advanced-selected"),
    ("esc", "main-restored"),
    ("tab", "tools"),
    ("up", "main-default"),
    ("down", "main-final"),
)
SCREENS = ("initial", *(name for _, name in KEYS))


def wait_for(proc, predicate, seconds, failure):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and proc.poll() is None:
        if predicate():
            return
        time.sleep(.03)
    raise AssertionError(failure)


def capture(command, output, selected, handoff=None):
    output.mkdir(parents=True, exist_ok=True)
    serial = output / "serial.log"
    with tempfile.TemporaryDirectory(prefix="nt61-menu-") as temporary:
        socket = Path(temporary) / "qmp"
        with (output / "qemu.log").open("w") as log, subprocess.Popen(
            command + ["-display", "none", "-serial", f"file:{serial}",
                       "-qmp", f"unix:{socket},server=on,wait=off"], stdout=log, stderr=log
        ) as proc:
            try:
                wait_for(proc, socket.exists, 5, f"QEMU did not start: {output}")
                qmp = boot_menu.boot.Qmp(socket)
                try:
                    def has(marker):
                        return serial.exists() and marker in serial.read_text(errors="replace")

                    def frame(name):
                        path = output / f"{name}.ppm"
                        qmp.call("screendump", filename=str(path))
                        return path

                    def key(code):
                        reply = qmp.call("human-monitor-command", **{"command-line": f"sendkey {code} 90"})
                        if reply:
                            raise AssertionError(f"QEMU rejected key {code}: {reply}")
                        time.sleep(.35)

                    wait_for(proc, lambda: has("[BOOT-MENU] ready"), 60, f"No boot menu: {serial}")
                    initial = frame("initial")
                    if not boot_menu.menu_visible(initial):
                        raise AssertionError(f"No graphical boot menu: {initial}")
                    previous = initial.read_bytes()
                    for code, name in KEYS:
                        key(code)
                        image = frame(name).read_bytes()
                        if image == previous:
                            raise AssertionError(f"Key {code} did not change the menu: {output}")
                        previous = image
                    time.sleep(5.2)
                    if frame("after-timeout").read_bytes() != previous:
                        raise AssertionError(f"A keyboard selection did not cancel automatic boot: {output}")
                    key("ret")
                    wait_for(proc, lambda: has(selected), 10, f"Enter did not launch the second BCD entry: {serial}")
                    if handoff:
                        wait_for(proc, lambda: has(handoff), 10, f"Selected entry did not reach the probe: {serial}")
                finally:
                    qmp.close()
            finally:
                proc.terminate()


def main():
    mips_disk, reference_efi, firmware_code, firmware_vars = map(Path, sys.argv[1:5])
    mips_command = sys.argv[5:]
    output = mips_disk.parent / "menu-test"
    capture(mips_command, output / "mips64el", "BCD selected: Windows 7 (Command Prompt) ->",
            "NT61 MIPS64EL HANDOFF OK (probe, not NT kernel)")

    with tempfile.TemporaryDirectory(prefix="nt61-x64-", dir=mips_disk.parent) as temporary:
        disk = Path(temporary) / "disk.img"
        subprocess.run(["cp", "--reflink=auto", "--sparse=always", mips_disk, disk], check=True)
        subprocess.run(["mcopy", "-o", "-i", f"{disk}@@1048576", reference_efi,
                        "::/EFI/BOOT/BOOTX64.EFI"], check=True)
        capture([
            "qemu-system-x86_64", "-machine", "q35", "-accel", "tcg", "-cpu", "max",
            "-m", "1024", "-smp", "1", "-nic", "none", "-no-reboot", "-snapshot", "-vga", "none",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={firmware_code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={firmware_vars}",
            "-drive", f"if=none,format=raw,file={disk},id=esp",
            "-device", "virtio-blk-pci,drive=esp,bootindex=1",
            "-device", "virtio-gpu-pci,xres=1024,yres=768",
            "-device", "qemu-xhci", "-device", "usb-kbd",
        ], output / "x86_64", "[BOOT-MENU] selected index=1")

    for name in SCREENS:
        mips, x64 = ((output / arch / f"{name}.ppm").read_bytes() for arch in ("mips64el", "x86_64"))
        if not mips.startswith(b"P6\n1024 768\n255\n") or mips != x64:
            raise AssertionError(f"1024x768 screenshots differ: {output}/*/{name}.ppm")
    print(f"{len(SCREENS)} pixel-identical 1024x768 menu frames: {output}")


if __name__ == "__main__":
    main()
