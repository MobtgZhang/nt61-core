#!/usr/bin/env python3
"""Boot real system images, verify animation, log on, and capture desktops.

Build the requested images with make build ARCH=<arch> first for the default
isolated QEMU launcher, which uses snapshots. --launcher make exercises the
normal make run ARCH=... path, including its build, firmware and PCI devices;
that mode writes disk/firmware variables just like an interactive make run.
--launcher make-positional checks the equivalent make run <arch> shorthand.
--memory-gib 4 exercises the minimum desktop test configuration with QEMU.
No third-party Python packages are required.
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import tomllib


ROOT = pathlib.Path(__file__).resolve().parents[1]
ARCHES = ("x86_64", "aarch64", "riscv64", "loongarch64")


def inspect_screen(path):
    """Reject blank or partially copied login/desktop frames, including black bottoms."""
    data = path.read_bytes()
    offset = 0

    def token():
        nonlocal offset
        while offset < len(data):
            if data[offset:offset + 1] == b"#":
                offset = data.index(b"\n", offset) + 1
            elif data[offset:offset + 1].isspace():
                offset += 1
            else:
                break
        start = offset
        while offset < len(data) and not data[offset:offset + 1].isspace():
            offset += 1
        return data[start:offset]

    if token() != b"P6":
        raise ValueError(f"Unsupported screenshot: {path}")
    width, height, maximum = int(token()), int(token()), int(token())
    if maximum != 255 or width < 320 or height < 240:
        raise ValueError(f"Invalid screenshot dimensions or depth: {path}")
    # P6 separates the header and binary pixels by exactly one whitespace.
    offset += 1
    pixels = memoryview(data)[offset:]
    if len(pixels) != width * height * 3:
        raise ValueError(f"Truncated screenshot: {path}")
    bands, colors = [], set()
    for band in range(4):
        lit = total = 0
        for y in range(height * band // 4, height * (band + 1) // 4, 4):
            for x in range(0, width, 4):
                index = (y * width + x) * 3
                rgb = tuple(pixels[index:index + 3])
                colors.add(rgb)
                lit += max(rgb) > 24
                total += 1
        bands.append(round(lit / total, 4))
    # The shipped login wallpaper and Explorer fill all four bands.
    # This checks the actual framebuffer, not just a guest log marker.
    return {"passed": min(bands) >= 0.95 and len(colors) >= 64,
            "width": width, "height": height, "lit_bands": bands,
            "sampled_colors": len(colors)}


def start_menu_shutdown_point(screen):
    with (ROOT / "docs/desktop/win7-metrics.toml").open("rb") as source:
        metrics = tomllib.load(source)
    menu = metrics["start_menu"]
    menu_width = min(menu["width"], screen["width"] - 4)
    left = menu_width * menu["left_pane_width"] // menu["width"]
    button = min(menu["power_button_width"], max(0, menu_width - left - 16 - menu["power_arrow_width"]))
    return (left + 8 + button // 2,
            screen["height"] - metrics["screen"]["taskbar_height"]
            - menu["power_bottom_offset"] + menu["power_button_height"] // 2)


def check_start_menu(qmp, out, screen, rounds=1):
    """Drive the guest's real virtio pointer and wait for a substantial repaint."""
    baseline = (out / "desktop.ppm").read_bytes()
    x = 26 * 32767 // (screen["width"] - 1)
    y = (screen["height"] - 20) * 32767 // (screen["height"] - 1)
    qmp.call("input-send-event", events=[
        {"type": "abs", "data": {"axis": "x", "value": x}},
        {"type": "abs", "data": {"axis": "y", "value": y}},
    ])
    completed = []
    for index in range(rounds):
        time.sleep(0.2)
        if index == 0:
            time.sleep(1)
            qmp.call("screendump", filename=str(out / "start-orb-hover.ppm"))
        qmp.call("input-send-event", events=[{"type": "btn", "data": {"button": "left", "down": True}}])
        time.sleep(0.2)
        if index == 0:
            time.sleep(1)
            qmp.call("screendump", filename=str(out / "start-orb-pressed.ppm"))
        qmp.call("input-send-event", events=[{"type": "btn", "data": {"button": "left", "down": False}}])
        deadline = time.monotonic() + 45
        changed = 0
        path = out / ("start-menu.ppm" if index == 0 else f"input-{index + 1:02}.ppm")
        while time.monotonic() < deadline:
            time.sleep(1)
            qmp.call("screendump", filename=str(path))
            current = path.read_bytes()
            changed = sum(a != b for a, b in zip(baseline, current))
            # A moved 32x32 cursor cannot account for this much repainting.
            if len(baseline) == len(current) and changed >= 16_384:
                completed.append(changed)
                baseline = current
                break
        else:
            return {"passed": False, "changed_bytes": changed,
                    "completed_rounds": len(completed), "round_changes": completed}
    return {"passed": True, "changed_bytes": min(completed),
            "completed_rounds": len(completed), "round_changes": completed}


def check_native_boot_volume(log):
    log = log.partition("[EXPLORER] desktop frame ready")[0]
    markers = (
        "[WINLOAD] Native BOOT_START mapped: volmgr.sys",
        "[BOOT_DRIVER] volmgr.sys DriverEntry succeeded; BOOT_START registered",
        "[BOOT_DRIVER] volmgr.sys completed IRP_MJ_READ of system volume boot sector",
    )
    position = 0
    for marker in markers:
        offset = log.find(marker, position)
        if offset == -1:
            raise RuntimeError(f"Missing or out-of-order native boot driver event: {marker}")
        position = offset + len(marker)


def check_boot_ram(log, minimum_installed=4 << 30, minimum_free=4 << 30):
    match = re.search(r"\[mm\] installed bytes=(\d+) managed bytes=(\d+) free bytes=(\d+)", log)
    high_page = re.search(r"\[mm\] high RAM read/write verified at (?:0x){1,2}([0-9a-fA-F]+)\s", log)
    if match is None or high_page is None:
        raise RuntimeError("Missing kernel RAM accounting or high-memory read/write evidence")
    installed, managed, free = map(int, match.groups())
    if (installed < minimum_installed or not (installed >= managed >= free >= minimum_free)
            or int(high_page[1], 16) < 1 << 32):
        raise RuntimeError(f"Expected {minimum_installed} installed and {minimum_free} free RAM bytes: "
                           f"{match[0]}; {high_page[0]}")
    return {"installed_bytes": installed, "managed_bytes": managed, "free_bytes": free,
            "test_physical_address": high_page[1]}


def check_desktop_ram(log, memory_gib):
    if memory_gib == 4:
        return check_boot_ram(log, minimum_installed=(4 << 30) - (16 << 20),
                              minimum_free=1 << 30)
    return check_boot_ram(log)


def check_login_ui(qmp, out, serial_path, width, height):
    """Password focus and secondary buttons must never submit credentials."""
    records = []

    def capture(name):
        path = out / (name + ".ppm")
        previous = None
        stable = 0
        time.sleep(1.5)
        for _ in range(60):
            qmp.call("screendump", filename=str(path))
            current = path.read_bytes()
            stable = stable + 1 if current == previous else 0
            if stable >= 2:
                return current
            previous = current
            time.sleep(0.5)
        raise RuntimeError("Login did not finish painting " + name)

    def move(x, y):
        qmp.call("input-send-event", events=[
            {"type": "abs", "data": {"axis": "x", "value": x * 32767 // (width - 1)}},
            {"type": "abs", "data": {"axis": "y", "value": y * 32767 // (height - 1)}},
        ])

    move(width // 2, 160)
    before = capture("login-cursor-before")
    move(width - 80, 160)
    moved = capture("login-cursor-away")
    if before == moved:
        raise RuntimeError("Login cursor did not move")
    move(width // 2, 160)
    restored = capture("login-cursor-restored")
    if before != restored:
        raise RuntimeError("Login cursor left a trail")
    records.append({"name": "login cursor moves without trails", "passed": True})

    def click(x, y):
        qmp.call("input-send-event", events=[
            {"type": "abs", "data": {"axis": "x", "value": x * 32767 // (width - 1)}},
            {"type": "abs", "data": {"axis": "y", "value": y * 32767 // (height - 1)}},
        ])
        time.sleep(0.5)
        for down in (True, False):
            qmp.call("input-send-event", events=[
                {"type": "btn", "data": {"button": "left", "down": down}}])
            time.sleep(0.5)

    # The default image has an Administrator tile with a blank password.
    serial = serial_path.read_text(errors="replace")
    if "[LOGONUI] user selection ready" in serial and "[LOGONUI] credentials ready" not in serial:
        power_x, power_y = width - 44, height - 48
        move(power_x, power_y)
        picker = capture("login-account-picker")
        click(power_x, power_y)
        popup = capture("login-account-picker-power-menu")
        qmp.call("human-monitor-command", **{"command-line": "sendkey esc"})
        restored = capture("login-account-picker-power-dismissed")
        if picker == popup or restored != picker or "[EXPLORER] startup" in serial_path.read_text(errors="replace"):
            raise RuntimeError("Account picker power menu did not open and dismiss cleanly")
        records.append({"name": "account picker power menu keeps login", "passed": True})
        click(width // 2, height // 2 + 70)
        deadline = time.monotonic() + 45
        while "[EXPLORER] startup" not in serial_path.read_text(errors="replace"):
            if time.monotonic() >= deadline:
                raise RuntimeError("Administrator tile did not start Explorer")
            time.sleep(.2)
        records.append({"name": "mouse account selection starts Explorer", "passed": True})
        (out / "login-ui.json").write_text(json.dumps(records, indent=2) + "\n")
        return {"passed": True, "checks": records}

    field_height = max(height * 30 // 768, 26)
    bottom = height - field_height - height // 28
    for name, x, y in [
            ("password focus keeps login", width // 2, height * 61 // 100 + 12),
            ("ease button keeps login", 32 + field_height // 2, bottom + field_height // 2),
            ("power options keep login", width - 24 - field_height // 2, bottom + field_height // 2)]:
        click(x, y)
        time.sleep(2)
        passed = "[EXPLORER] startup" not in serial_path.read_text(errors="replace")
        records.append({"name": name, "passed": passed})
        (out / "login-ui.json").write_text(json.dumps(records, indent=2) + "\n")
        if not passed:
            raise RuntimeError("Login control submitted credentials: " + name)
    # The last check opened the shutdown options menu. Dismiss it before
    # focusing the password field; an outside click only dismisses the popup.
    qmp.call("human-monitor-command", **{"command-line": "sendkey esc"})
    time.sleep(.4)
    field_width = max(height * 225 // 768, 200)
    padding = 4  # AuthUX's Submit margin at 96 DPI.
    submit_x = (width - field_width - padding - field_height) // 2 + field_width + padding + field_height // 2
    # Administrator has an empty password: any nonempty password must fail.
    click(width // 2, height * 61 // 100 + field_height // 2)
    empty = capture("login-password-empty")
    qmp.call("human-monitor-command", **{"command-line": "sendkey x"})
    typed = capture("login-password-entered")
    def password_pixels(data):
        pixels = data[-width * height * 3:]
        x = (width - field_width - padding - field_height) // 2 + 6
        y = height * 61 // 100 + 4
        return b"".join(pixels[((y + row) * width + x) * 3:
                               ((y + row) * width + x + 90) * 3]
                        for row in range(field_height - 8))
    entered = sum(a != b for a, b in zip(password_pixels(empty), password_pixels(typed))) > 20
    records.append({"name": "focused password field displays entered character", "passed": entered})
    if not entered:
        raise RuntimeError("Test password did not reach the credential field")
    click(submit_x, height * 61 // 100 + field_height // 2)
    capture("login-invalid-password")
    passed = "[EXPLORER] startup" not in serial_path.read_text(errors="replace")
    records.append({"name": "nonempty password cannot authenticate Administrator", "passed": passed})
    if not passed:
        raise RuntimeError("Administrator accepted an incorrect password")
    click(width // 2, height * 61 // 100 + field_height // 2)
    qmp.call("human-monitor-command", **{"command-line": "sendkey backspace"})
    time.sleep(.3)
    click(submit_x, height * 61 // 100 + field_height // 2)
    deadline = time.monotonic() + 45
    while "[EXPLORER] startup" not in serial_path.read_text(errors="replace"):
        if time.monotonic() >= deadline:
            raise RuntimeError("Login submit button did not start Explorer")
        time.sleep(0.2)
    records.append({"name": "mouse submit starts Explorer", "passed": True})
    (out / "login-ui.json").write_text(json.dumps(records, indent=2) + "\n")
    return {"passed": True, "checks": records}


def check_shell_ui(qmp, out, screen):
    """Exercise real shell hit regions; a cursor move cannot satisfy the repaint checks."""
    width, height = screen["width"], screen["height"]
    records = []

    def move(x, y):
        qmp.call("input-send-event", events=[
            {"type": "abs", "data": {"axis": "x", "value": x * 32767 // (width - 1)}},
            {"type": "abs", "data": {"axis": "y", "value": y * 32767 // (height - 1)}},
        ])
        time.sleep(0.25)

    def click(x, y, button="left"):
        move(x, y)
        for down in (True, False):
            qmp.call("input-send-event", events=[
                {"type": "btn", "data": {"button": button, "down": down}}])
            time.sleep(0.25)

    def key(name):
        qmp.call("human-monitor-command", **{"command-line": "sendkey " + name})
        time.sleep(0.35)

    def pixel(image, x, y):
        start = len(image) - width * height * 3 + (y * width + x) * 3
        return image[start:start + 3]

    def capture(name, expect=None):
        path = out / (name + ".ppm")
        previous = None
        stable = 0
        # Two equal captures can be the old frame while the guest is drawing.
        # Allow the event queue to drain before requiring three stable samples.
        time.sleep(1.5)
        for _ in range(60):
            time.sleep(0.5)
            qmp.call("screendump", filename=str(path))
            current = path.read_bytes()
            if expect is not None:
                x, y, predicate = expect
                if not predicate(pixel(current, x, y)):
                    stable = 0
                    previous = None
                    continue
            stable = stable + 1 if previous == current else 0
            if stable >= 2:
                return current
            previous = current
        raise RuntimeError("Shell did not finish painting " + name)

    def changed(name, before, after, minimum=8000):
        count = sum(a != b for a, b in zip(before, after))
        records.append({"name": name, "changed_bytes": count, "passed": count >= minimum})
        if count < minimum:
            raise RuntimeError(f"Shell action {name} failed: only {count} bytes changed")

    key("esc")
    move(width // 2, 160)
    base = capture("shell-desktop")
    wallpaper = pixel(base, 300, 220)
    bare_desktop = (300, 220, lambda rgb: rgb == wallpaper)
    window_visible = (300, 220, lambda rgb: rgb != wallpaper)
    # Each namespace icon has its own context actions and opens a real page.
    for name, icon_y, property_offset in [
            ("computer", 12, 94), ("network", 108, 46),
            ("recycle-bin", 204, 70), ("control-panel", 300, 46)]:
        move(44, icon_y + 25)
        hovered = capture("shell-" + name + "-hover")
        changed(name + " hover", base, hovered, 1000)
        click(44, icon_y + 25)
        selected = capture("shell-" + name + "-selected")
        changed(name + " selection", hovered, selected, 100)
        click(44, icon_y + 25, "right")
        menu = capture("shell-" + name + "-menu")
        changed(name + " context menu", selected, menu, 8000)
        click(80, icon_y + 25 + 15)
        opened = capture("shell-" + name + "-open", window_visible)
        changed(name + " Open", menu, opened, 20000)
        open_width = 800 if name == "control-panel" else 600
        click(130 + open_width - 24, 102)
        base = capture("shell-" + name + "-closed", bare_desktop)
        changed(name + " window closes", opened, base, 20000)
        click(44, icon_y + 25, "right")
        capture("shell-" + name + "-properties-menu")
        click(80, icon_y + 25 + property_offset)
        properties = capture("shell-" + name + "-properties", window_visible)
        changed(name + " Properties", base, properties, 20000)
        # Namespace properties now share the actual shell window origin (80,60).
        # System uses an 800px window; the other property pages use 560px.
        properties_width = 800 if name == "computer" else 560
        click(80 + properties_width - 22, 77)
        base = capture("shell-" + name + "-properties-closed", bare_desktop)
        changed(name + " properties closes", properties, base, 20000)

    move(44, 37)
    for _ in range(2):
        for down in (True, False):
            qmp.call("input-send-event", events=[
                {"type": "btn", "data": {"button": "left", "down": down}}])
            time.sleep(0.06)
    double_clicked = capture("shell-computer-double-click", window_visible)
    changed("Computer double-click opens", base, double_clicked, 20000)
    click(706, 102)
    base = capture("shell-double-click-closed", bare_desktop)

    # Cursor-only movement must restore its old footprint exactly.
    move(750, 160)
    cursor_before = capture("shell-cursor-before")
    move(800, 200)
    cursor_after = capture("shell-cursor-after")
    old_pixels, new_pixels = cursor_before[-width * height * 3:], cursor_after[-width * height * 3:]
    # The old cursor area must match a clean desktop capture at this position.
    clean_pixels = base[-width * height * 3:]
    restored = all(new_pixels[(y * width + 750) * 3:(y * width + 783) * 3] ==
                   clean_pixels[(y * width + 750) * 3:(y * width + 783) * 3]
                   for y in range(160, 193))
    records.append({"name": "cursor leaves no trail", "passed": restored})
    if not restored:
        raise RuntimeError("Cursor footprint was not restored")
    base = cursor_after
    for name, x in [("overflow", width - 174), ("notifications", width - 150),
                    ("network", width - 126), ("volume", width - 102), ("clock", width - 44)]:
        capture_name = "shell-flyout-" + name
        click(x, height - 20)
        opened = capture(capture_name)
        changed(name + " opens", base, opened)
        if name == "volume":
            # A vertical track click and a mute click must repaint inside the panel.
            panel_y = height - 40 - 264 - 4
            click(width - 102, panel_y + 58)
            level = capture("shell-volume-level")
            changed("volume slider", opened, level, 100)
            click(width - 102, panel_y + 210)
            muted = capture("shell-volume-muted")
            changed("volume mute", level, muted, 100)
        click(x, height - 20)
        closed = capture(capture_name + "-closed")
        changed(name + " closes on second click", opened, closed)
        # Check outside dismissal independently from the toggle.
        click(x, height - 20)
        capture(capture_name + "-reopened")
        click(width // 2, 180)
        dismissed = capture(capture_name + "-dismissed")
        changed(name + " dismisses outside", opened, dismissed)
        base = dismissed

    click(26, height - 20)
    start = capture("shell-start")
    changed("Start opens", base, start)
    metrics = tomllib.loads((ROOT / "docs/desktop/win7-metrics.toml").read_text())
    menu = metrics["start_menu"]
    taskbar_height = metrics["screen"]["taskbar_height"]
    menu_height = min(menu["height"], height - taskbar_height - 12)
    menu_width = min(menu["width"], width - 4)
    menu_top = height - taskbar_height - menu_height
    left_width = menu_width * menu["left_pane_width"] // menu["width"]
    program_height = min(menu["item_height"], max(0, menu_height - 128) // 7)
    link_height = min(35, max(0, menu_height - 152) // 7)
    previous = start
    for index in (1, 2, 3, 0):
        move(100, menu_top + 10 + index * program_height + program_height // 2)
        current = capture(f"shell-start-program-{index}-hover")
        changed(f"Start program {index} hover", previous, current, 1000)
        previous = current
    for index in range(7):
        move(left_width + 45, menu_top + 110 + index * link_height + link_height // 2)
        current = capture(f"shell-start-link-{index}-hover")
        changed(f"Start link {index} hover", previous, current, 1000)
        previous = current
    for letter in "command":
        key(letter)
    search = capture("shell-search")
    changed("search filters results", start, search, 1000)
    key("ret")
    dark = lambda rgb: max(rgb) < 40
    desktop = lambda rgb: max(rgb) > 80 and rgb[2] > rgb[0]
    launched = capture("shell-command-prompt", (300, 220, dark))
    changed("Enter launches search result", search, launched)
    click(44, 325, "right")
    capture("shell-overlap-menu")
    click(80, 340)
    covered = capture("shell-overlap-covered", (300, 220, lambda rgb: min(rgb) > 160))
    changed("Control Panel covers Command Prompt", launched, covered, 20000)
    click(906, 102)
    console_pixel = pixel(launched, 300, 220)
    exposed = capture("shell-overlap-exposed", (300, 220, lambda rgb: rgb == console_pixel))
    console_restored = all(pixel(exposed, x, y) == pixel(launched, x, y)
                           for y in range(212, 228) for x in range(292, 308))
    records.append({"name": "closing the upper window restores the covered pixels",
                    "passed": console_restored})
    if not console_restored:
        raise RuntimeError("Closing Control Panel did not restore the covered Command Prompt")
    click(170, height - 20)
    minimized = capture("shell-minimized", bare_desktop)
    changed("taskbar minimizes active window", launched, minimized)
    click(170, height - 20)
    restored = capture("shell-restored", (300, 220, dark))
    changed("taskbar restores minimized window", minimized, restored)
    click(width - 5, height - 20)
    peek = capture("shell-show-desktop", (300, 220, desktop))
    changed("Show Desktop strip", restored, peek)
    click(width - 5, height - 20)
    capture("shell-show-desktop-restored", (300, 220, dark))
    click(26, height - 20)
    start_over_window = capture(
        "shell-start-over-window", (left_width - 18, menu_top + 47, lambda rgb: min(rgb) > 220)
    )
    # The split power arrow is at the bottom of the right pane.
    button_width = min(menu["power_button_width"], max(0, menu_width - left_width - 16 - menu["power_arrow_width"]))
    power_arrow_x = left_width + 8 + button_width + menu["power_arrow_width"] // 2
    power_arrow_y = height - taskbar_height - menu["power_bottom_offset"] + menu["power_button_height"] // 2
    click(power_arrow_x, power_arrow_y)
    power = capture("shell-power", (460, height - 100, lambda rgb: min(rgb) > 200))
    changed("power split menu", start_over_window, power)
    click(power_arrow_x, power_arrow_y)
    power_closed = capture("shell-power-closed", (460, height - 100, desktop))
    changed("power split closes on second click", power, power_closed)
    click(power_arrow_x, power_arrow_y)
    capture("shell-power-reopened", (460, height - 100, lambda rgb: min(rgb) > 200))
    key("esc")
    capture("shell-power-dismissed")
    # Right-edge context menus must have matching drawing and hit-test rectangles.
    click(width - 120, height // 2, "right")
    capture("shell-context-right-edge")
    key("esc")
    click(600, 250, "right")
    context = capture("shell-context-desktop")
    move(650, 265)
    view = capture("shell-context-view")
    changed("desktop View submenu", context, view, 8000)
    key("esc")
    # Leave no task behind: application checks rely on the first-window geometry.
    click(60 + 480 - 22, 77)
    closed = capture("shell-command-closed", (300, 220, desktop))
    changed("Command Prompt closes", launched, closed)
    result = {"passed": all(item["passed"] for item in records), "checks": records}
    (out / "shell-ui.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


class Qmp:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(30)
        self.stream = None
        try:
            self.socket.connect(str(path))
            self.stream = self.socket.makefile("rwb")
            try:
                greeting = self.stream.readline()
            except TimeoutError as error:
                raise RuntimeError(f"QMP timed out waiting for greeting on {path}") from error
            if not greeting or "QMP" not in json.loads(greeting):
                raise RuntimeError(f"QEMU did not send a QMP greeting on {path}")
            self.call("qmp_capabilities")
        except (OSError, RuntimeError, ValueError):
            self.close()
            raise

    def call(self, command, **arguments):
        if self.stream is None:
            raise RuntimeError(f"QMP is disconnected before {command}")
        try:
            self.stream.write(json.dumps({"execute": command, "arguments": arguments}).encode() + b"\n")
            self.stream.flush()
            while True:
                line = self.stream.readline()
                if not line:
                    raise RuntimeError(f"QEMU closed QMP during {command}")
                reply = json.loads(line)
                if "error" in reply:
                    raise RuntimeError(f"QMP {command} failed: {reply['error']}")
                if "return" in reply:
                    return reply["return"]
        except TimeoutError as error:
            self.close()
            raise RuntimeError(f"QMP command {command} timed out") from error

    def close(self):
        stream, self.stream = self.stream, None
        try:
            if stream is not None:
                stream.close()
        except OSError:
            # A disconnected guest may leave buffered output. Cleanup must not
            # hide the original failure or prevent result.json from being saved.
            pass
        finally:
            self.socket.close()


def block_io_error(qmp):
    if qmp.call("query-status")["status"] == "io-error":
        return qmp.call("query-block")
    return None


def record_monitor_replies(qmp, requests, destination):
    commands = json.loads(requests.read_text())
    if not isinstance(commands, list) or any(not isinstance(command, str) for command in commands):
        raise ValueError("monitor-commands.json must contain an array of HMP command strings")
    requests.unlink()
    with destination.open("a", buffering=1) as target:
        for command in commands:
            try:
                reply = qmp.call("human-monitor-command", **{"command-line": command})
            except (OSError, RuntimeError, ValueError) as error:
                target.write(json.dumps({"command": command, "error": str(error)}) + "\n")
                raise
            target.write(json.dumps({"command": command, "reply": reply}) + "\n")


def check_boot_animation_order(serial, *, require_loader=False, optical=False):
    markers = [
        ("kernel first frame", "[ANIM] first paint done"),
        ("session initialization", "[SMSS] desktop sequence enter"),
        ("Explorer image load", "[SMSS] load explorer.exe"),
        ("LogonUI image load", "[SMSS] load logonui.exe"),
        ("LogonUI user mode", "[LOGONUI] enter ring3"),
        ("LogonUI ready to paint", "[ANIM] display target ready"),
        ("final animation frame", "[ANIM] sequence complete"),
        ("LogonUI first frame", "[LOGONUI] assets loaded"),
    ]
    if require_loader or "[ANIM] loader first paint done" in serial:
        loader_markers = []
        if require_loader:
            loader_markers.append(("partition loading started", "[WINLOAD] capture ESP begin"))
        if optical:
            loader_markers.append(("optical loading bar", "[ANIM] optical loading bar started"))
        loader_markers.append(("loader first frame", "[ANIM] loader first paint done"))
        if require_loader and not optical:
            loader_markers.append(("loader frame during partition loading", "[ANIM] loader playback advanced"))
        if require_loader:
            loader_markers.append(("partition loading completed", "[WINLOAD] capture SYS end"))
        markers[:0] = loader_markers + [
            ("kernel image load", "[WINLOAD] load kernel begin"),
            ("boot driver load", "[WINLOAD] load drivers begin"),
            ("registry hive load", "[WINLOAD] load hives begin"),
            ("loader display release", "[ANIM] loader released display"),
            ("kernel resumed playback", "[ANIM] kernel resumed loader frame"),
        ]

    previous = -1
    for name, marker in markers:
        index = serial.find(marker, previous + 1)
        if index == -1:
            raise RuntimeError(f"Boot display milestone missing or out of order: {name}")
        previous = index
    return [name for name, _ in markers]


def command_for(arch, out, qmp_path, cpus, gpu="ramfb", disk_copy=None, image_format="ntfs", images_dir=None,
                *, prepare_disk=None):
    images = images_dir or ROOT / "build" / arch / image_format / "images"
    firmware = ROOT / "scripts" / "firmware" / arch
    command = ["qemu-system-" + arch, "-machine", "q35" if arch == "x86_64" else "virt",
               "-m", "8G", "-smp", str(cpus), "-display", "none", "-net", "none", "-no-reboot"]
    if arch == "x86_64":
        command += ["-cpu", "max", "-vga", "none"]
        code = pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
        variables = images / "edk2_ovmf_vars_x86_64.fd"
    elif arch == "aarch64":
        command += ["-cpu", "cortex-a57"]
        code = images / "edk2_aarch64_efi_padded.fd"
        variables = images / "edk2_aarch64_vars.fd"
    elif arch == "riscv64":
        command += ["-cpu", "rv64,sv48=off,sv57=off",
                    "-bios", "/usr/share/qemu/opensbi-riscv64-generic-fw_dynamic.bin"]
        code = images / "edk2_riscv64_virt_padded.fd"
        variables = images / "edk2_ovmf_vars_riscv64.fd"
    else:
        command += ["-cpu", "la464"]
        code = firmware / "DEBUGLOONGARCH64_QEMU_EFI.fd"
        variables = images / "edk2_loongarch64_vars.fd"
    disk = images / {"qcow2": "disk.qcow2", "iso": "nt61.iso"}.get(image_format, "disk.img")
    # Firmware is architecture-specific and may already be prepared by another format.
    fallback = ROOT / "build" / arch / "ntfs" / "images"
    if not code.is_file(): code = fallback / code.name
    if not variables.is_file(): variables = fallback / variables.name
    for path in (code, variables, disk):
        if not path.is_file():
            raise RuntimeError(f"Missing {path}; build and set up firmware for {arch} first")
    emulator = shutil.which(command[0])
    if not emulator:
        raise RuntimeError(f"Missing {command[0]}")
    command[0] = emulator
    if disk_copy is not None:
        if prepare_disk is None:
            # A separate disk also permits testing while an interactive QEMU owns
            # the built image. Never stop or unlock the user's running VM.
            subprocess.run(["cp", "--reflink=auto", "--sparse=always", str(disk), str(disk_copy)], check=True)
        else:
            prepare_disk(disk_copy)
        disk = disk_copy
    storage_device = "virtio-scsi-pci,id=scsi0" if image_format == "iso" else "virtio-blk-pci,drive=hd0"
    if arch == "riscv64" and image_format != "iso":
        storage_device += ",bootindex=1"
    command += ["-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
                "-drive", f"if=pflash,format=raw,unit=1,file={variables},snapshot=on",
                "-drive", f"if=none,format={'qcow2' if image_format == 'qcow2' else 'raw'},file={disk},id=hd0,snapshot=on" + (",media=cdrom" if image_format == "iso" else ""),
                "-device", storage_device, "-device",
                "virtio-gpu-pci,xres=1024,yres=768" if gpu == "virtio" else "ramfb",
                "-device", "qemu-xhci", "-device", "usb-kbd", "-device", "virtio-keyboard-pci",
                "-device", "virtio-tablet-pci", "-serial", f"file:{out / 'serial.log'}",
                "-qmp", f"unix:{qmp_path},server=on,wait=off"]
    if image_format == "iso": command += ["-device", "scsi-cd,drive=hd0,bus=scsi0.0,bootindex=1"]
    return command


def execution_identity(command):
    from qemu_command import acceleration

    def option(name, default=None):
        return command[command.index(name) + 1] if name in command else default

    firmware = []
    for index, argument in enumerate(command[:-1]):
        if argument == '-bios':
            firmware.append(command[index + 1])
        elif argument == '-drive' and command[index + 1].startswith('if=pflash,'):
            firmware.append(next(field[5:] for field in command[index + 1].split(',') if field.startswith('file=')))
    records = []
    for name in firmware:
        with open(name, 'rb') as image:
            records.append({'path': name, 'sha256': hashlib.file_digest(image, 'sha256').hexdigest()})
    return {'qemu': subprocess.check_output([command[0], '--version'], text=True).splitlines()[0],
            'machine': option('-machine'), 'cpu': option('-cpu'), 'cpus': option('-smp'),
            'memory': option('-m'), 'acceleration': acceleration(command), 'firmware': records}


def run(arch, options):
    out = options.output.resolve() / arch
    out.mkdir(parents=True, exist_ok=False)
    memory_gib = getattr(options, "memory_gib", 8)
    result = {"architecture": arch, "passed": False, "animation_frames": 0,
              "gpu": options.gpu, "format": options.format, "cpus": options.cpus,
              "configured_memory_gib": memory_gib,
              "runner_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()}
    frames = set()
    process = qmp = None
    serial_path = out / "serial.log"
    started = time.monotonic()
    boot_started = started
    make_launcher = options.launcher in ("make", "make-positional")
    try:
        with contextlib.ExitStack() as cleanup:
            temporary = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="nt61-desktop-"))
            if make_launcher:
                qmp_path = pathlib.Path(f"/tmp/nt61-qmp-{arch}.sock")
                if qmp_path.exists():
                    # Never replace a running user's monitor socket.
                    probe = socket.socket(socket.AF_UNIX)
                    try:
                        probe.connect(str(qmp_path))
                    except (ConnectionRefusedError, FileNotFoundError):
                        pass
                    else:
                        raise RuntimeError(f"QEMU already running for {arch}: {qmp_path}")
                    finally:
                        probe.close()
                serial_path = ROOT / "build" / arch / options.format / "images" / f"serial_{arch}_{options.format}.log"
                command = ["make", "run", arch if options.launcher == "make-positional" else f"ARCH={arch}", f"FORMAT={options.format}",
                           "QEMU_GENERIC_DISPLAY=-display none",
                           "QEMU_GPU_MODE=" + ("safe" if options.gpu == "virtio" else "ramfb")]
            else:
                monitor = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="nt61-qmp-", dir="/tmp"))
                qmp_path = pathlib.Path(monitor) / "qmp.sock"
                keep_disk = getattr(options, "keep_disk", False)
                disk_copy = (out if keep_disk else pathlib.Path(temporary)) / "disk.img"
                command = command_for(arch, out, qmp_path, options.cpus, options.gpu, disk_copy, options.format, getattr(options, "images_dir", None))
                if memory_gib != 8:
                    command[command.index("-m") + 1] = f"{memory_gib}G"
                if keep_disk:
                    disk_drive = command.index(next(arg for arg in command if ",id=hd0,snapshot=on" in arg))
                    command[disk_drive] = command[disk_drive].replace(",id=hd0,snapshot=on", ",id=hd0")
                    result["retained_disk"] = str(disk_copy)
                    if getattr(options, "power_cut_after_interaction", False):
                        command[disk_drive] += ",cache=none"
                if getattr(options, "allow_reboot", False):
                    command.remove("-no-reboot")
                # Bind evidence to the actual disposable disk passed to QEMU.
                # The make launcher can rebuild its disk later and is excluded.
                with disk_copy.open("rb") as image:
                    result["disk_image_sha256"] = hashlib.file_digest(image, "sha256").hexdigest()
                if getattr(options, "document_applications", False):
                    # A disposable second disk proves partition writes reach
                    # the device without modifying the boot image.
                    scratch = out / "diskpart-scratch.img"
                    with scratch.open("wb") as disk:
                        disk.truncate(64 * 1024 * 1024)
                    command += ["-drive", f"if=none,format=raw,file={scratch},id=appcheck",
                                "-device", "virtio-blk-pci,drive=appcheck"]
            (out / "command.json").write_text(json.dumps(command, indent=2) + "\n")
            if not make_launcher:
                result["execution_identity"] = execution_identity(command)
            with (out / "qemu.log").open("w") as log:
                boot_started = time.monotonic()
                process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
                if not make_launcher:
                    cleanup.callback(stop_process, process)
                while True:
                    if process.poll() is not None or time.monotonic() - boot_started > options.timeout:
                        raise RuntimeError("QEMU failed to start; see qemu.log")
                    if qmp_path.exists():
                        try:
                            qmp = Qmp(qmp_path)
                        except (ConnectionRefusedError, FileNotFoundError):
                            pass
                        else:
                            break
                    time.sleep(0.1)
                frame_number = 0
                last_capture = last_enter = 0.0
                transition_frames = set()
                transition_capture = 0.0
                login_captured = False
                boot_selected = False
                while time.monotonic() - boot_started < options.timeout:
                    if process.poll() is not None:
                        raise RuntimeError(f"QEMU exited with {process.returncode}")
                    serial = serial_path.read_text(errors="replace")
                    if any(marker in serial for marker in (
                            "[FATAL] bugcheck", "[EXPLORER] panic", "KERNEL PANIC:")):
                        result["error"] = "Guest failed; see serial.log"
                        break
                    now = time.monotonic()
                    milestones = result.setdefault("milestones_seconds", {})
                    for name, marker in [
                            ("winload", "[WINLOAD] os_loader_run entered"),
                            ("loader_animation", "[ANIM] loader first paint done"),
                            ("loader_animation_advanced", "[ANIM] loader playback advanced"),
                            ("kernel_animation", "[ANIM] first paint done"),
                            ("display_target_ready", "[ANIM] display target ready"),
                            ("animation_complete", "[ANIM] sequence complete"),
                            ("login", "[LOGONUI] assets loaded"),
                            ("desktop", "[EXPLORER] desktop frame ready")]:
                        if name not in milestones and marker in serial:
                            milestones[name] = round(now - boot_started, 3)
                    if not boot_selected and "[BOOT] keyboard wait timeout" in serial:
                        qmp.call("human-monitor-command", **{"command-line": "sendkey ret"})
                        boot_selected = True
                    for marker in ("[ANIM] loader first paint done", "[ANIM] first paint done"):
                        if marker in serial:
                            milestones.setdefault("animation", round(now - boot_started, 3))
                            break
                    animating = "animation" in milestones and "animation_complete" not in milestones
                    if (options.format == "iso" and "[ANIM] optical loading bar started" in serial
                            and not animating and "animation" not in milestones
                            and not (out / "optical-loading.ppm").exists()):
                        qmp.call("screendump", filename=str(out / "optical-loading.ppm"))
                    if animating and now - last_capture >= 0.5:
                        frame = out / "animation-current.ppm"
                        qmp.call("screendump", filename=str(frame))
                        digest = hashlib.sha256(frame.read_bytes()).digest()
                        if digest not in frames:
                            frames.add(digest)
                            if frame_number < 24:
                                frame.rename(out / f"animation-{frame_number:02}.ppm")
                                frame_number += 1
                        last_capture = now
                    if "[LOGONUI] assets loaded" in serial:
                        if not login_captured:
                            qmp.call("screendump", filename=str(out / "login.ppm"))
                            login_captured = True
                            if getattr(options, "display_integrity", False):
                                import importlib.util
                                spec = importlib.util.spec_from_file_location("display_integrity", ROOT / "scripts/test-display-integrity.py")
                                display_integrity = importlib.util.module_from_spec(spec)
                                spec.loader.exec_module(display_integrity)
                                result["login_display_integrity"] = display_integrity.check(
                                    qmp, out, inspect_screen(out / "login.ppm"), serial_path, "login")
                            if getattr(options, "shell_ui", False):
                                screen = inspect_screen(out / "login.ppm")
                                result["login_ui"] = check_login_ui(
                                    qmp, out, serial_path, screen["width"], screen["height"])
                        login_action = getattr(options, "login_action", None)
                        if login_action is not None and not last_enter:
                            last_enter = now
                            login_action(qmp, out)
                        if (login_action is None and not getattr(options, "shell_ui", False)
                                and "[EXPLORER] startup" not in serial and now - last_enter >= 2):
                            qmp.call("human-monitor-command", **{"command-line": "sendkey ret"})
                            last_enter = now
                    if last_enter and now - transition_capture >= 0.08 and len(transition_frames) < 40:
                        transition = out / 'logon-transition-current.ppm'
                        qmp.call('screendump', filename=str(transition))
                        digest = hashlib.sha256(transition.read_bytes()).digest()
                        if digest not in transition_frames:
                            transition_frames.add(digest)
                            transition.rename(out / f'logon-transition-{len(transition_frames):02}.ppm')
                        transition_capture = now
                    if "[EXPLORER] desktop frame ready" in serial:
                        if arch != "x86_64" and options.format in ("fat32", "ntfs"):
                            check_native_boot_volume(serial)
                            if not re.search(rf"\[SMP\] cpu_count={options.cpus}\b", serial):
                                raise RuntimeError(f"Kernel did not bring {options.cpus} CPUs online")
                            result["native_boot_volume"] = True
                        result["ram"] = check_desktop_ram(serial, memory_gib)
                        qmp.call("screendump", filename=str(out / "desktop.ppm"))
                        result["screens"] = {
                            name: inspect_screen(out / f"{name}.ppm")
                            for name in ("login", "desktop") if (out / f"{name}.ppm").exists()
                        }
                        if arch != "mips64el":
                            result["boot_animation_order"] = check_boot_animation_order(
                                serial, require_loader=arch == "x86_64" and options.launcher == "qemu",
                                optical=arch == "x86_64" and options.format == "iso")
                        result["passed"] = ("[ANIM] sequence complete" in serial and len(frames) >= 3
                                            and login_captured and len(result["screens"]) == 2
                                            and all(screen["passed"] for screen in result["screens"].values()))
                        result["gpu_initialized"] = "[ANIM] gpu display init ok" in serial
                        result["desktop_ready_seconds"] = round(now - boot_started, 3)
                        if last_enter:
                            result['logon_transition'] = {
                                'distinct_frames': len(transition_frames),
                                'welcome_presented': '[LOGONUI] welcome frame ready' in serial,
                                'desktop_fade_completed': '[EXPLORER] desktop fade complete' in serial,
                            }
                        if getattr(options, "display_integrity", False):
                            result["desktop_display_integrity"] = display_integrity.check(
                                qmp, out, result["screens"]["desktop"], serial_path, "desktop")
                        if options.gpu == "virtio":
                            result["passed"] &= result["gpu_initialized"]
                        if result["passed"]:
                            result["interaction"] = check_start_menu(
                                qmp, out, result["screens"]["desktop"], getattr(options, "input_rounds", 1))
                            result["passed"] = result["interaction"]["passed"]
                        if result["passed"] and getattr(options, "shell_ui", False):
                            result["shell_ui"] = check_shell_ui(qmp, out, result["screens"]["desktop"])
                            result["passed"] = result["shell_ui"]["passed"]
                        if result["passed"] and getattr(options,"applications",False):
                            import importlib.util
                            spec=importlib.util.spec_from_file_location("default_apps",ROOT/"scripts/test-default-applications.py")
                            module=importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(module)
                            result["applications"]=module.check(qmp,out,result["screens"]["desktop"])
                            result["passed"]=result["applications"]["passed"]
                        if result["passed"] and getattr(options, "document_applications", False):
                            import importlib.util
                            spec = importlib.util.spec_from_file_location("document_apps", ROOT / "scripts/test-document-applications.py")
                            module = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(module)
                            result["document_applications"] = module.check(qmp, out, result["screens"]["desktop"])
                            result["passed"] = result["document_applications"]["passed"]
                        if result["passed"] and getattr(options, "aero", False):
                            import importlib.util
                            spec = importlib.util.spec_from_file_location("aero_glass", ROOT / "scripts/test-aero-glass.py")
                            module = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(module)
                            result["aero"] = module.check(qmp, out, result["screens"]["desktop"])
                            result["passed"] = result["aero"]["passed"]
                        if result["passed"] and getattr(options,"explorer_vfs",False):
                            import importlib.util
                            spec=importlib.util.spec_from_file_location("explorer_vfs",ROOT/"scripts/test-explorer-vfs.py")
                            module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
                            result["explorer_vfs"]=module.check(qmp,out,result["screens"]["desktop"])
                            result["passed"]=result["explorer_vfs"]["passed"]
                        if result["passed"] and getattr(options, "window_resize", False):
                            import importlib.util
                            spec = importlib.util.spec_from_file_location("window_resize", ROOT / "scripts/test-window-resize.py")
                            module = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(module)
                            result["window_resize"] = module.check(qmp, out, result["screens"]["desktop"])
                            result["passed"] = result["window_resize"]["passed"]
                        if result["passed"] and getattr(options,"pointer_stress",False):
                            import importlib.util
                            spec = importlib.util.spec_from_file_location("pointer_response", ROOT / "scripts/test-pointer-response.py")
                            module = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(module)
                            result["pointer_stress"] = module.check(qmp, out, result["screens"]["desktop"])
                            result["passed"] = result["pointer_stress"]["passed"]
                        if not result["passed"]:
                            result["error"] = result.get("interaction", {}).get(
                                "error", "Desktop reached, but animation, login, full-frame, or input checks failed")
                        break
                    # Optional diagnostic requests, useful during platform bring-up.
                    requests = out / "monitor-commands.json"
                    if requests.exists():
                        record_monitor_replies(qmp, requests, out / "monitor-replies.jsonl")
                    time.sleep(0.1)
                else:
                    result["error"] = "Timed out before the full desktop frame"
                result["animation_frames"] = len(frames)
                if result["passed"] and getattr(options, "power_cut_after_interaction", False):
                    process.kill()
                    result["qemu_power_cut_returncode"] = process.wait(timeout=5)
                    if result["qemu_power_cut_returncode"] != -signal.SIGKILL:
                        raise RuntimeError("QEMU did not terminate by SIGKILL during the power cut")
                elif getattr(options, "wait_for_shutdown", False) and (
                    result["passed"] or result.get("interaction", {}).get("shutdown_requested")
                ):
                    try:
                        result["qemu_shutdown_returncode"] = process.wait(timeout=30)
                    except subprocess.TimeoutExpired as error:
                        try:
                            block_error = block_io_error(qmp)
                        except (OSError, RuntimeError, ValueError) as query_error:
                            result["shutdown_block_query_error"] = str(query_error)
                        else:
                            if block_error is not None:
                                result["qemu_shutdown_block_io_error"] = block_error
                        try:
                            qmp.call("screendump", filename=str(out / "shutdown-timeout.ppm"))
                        except (OSError, RuntimeError, ValueError) as capture_error:
                            result["shutdown_capture_error"] = str(capture_error)
                        if "qemu_shutdown_block_io_error" in result:
                            raise RuntimeError("QEMU paused after a host block I/O error during guest shutdown") from error
                        raise RuntimeError("Guest did not power off after the shutdown request") from error
                    if result["qemu_shutdown_returncode"] != 0:
                        raise RuntimeError("QEMU exited unsuccessfully during guest shutdown")
                else:
                    qmp.call("stop")
                    (out / "registers.txt").write_text(qmp.call("human-monitor-command", **{"command-line": "info registers"}))
                    # Firmware may elect any RISC-V boot hart. A default HMP
                    # register dump can show only a parked CPU and hide a fault.
                    (out / "registers-all.json").write_text(json.dumps({
                        cpu: qmp.call("human-monitor-command", **{
                            "command-line": "info registers", "cpu-index": cpu})
                        for cpu in range(options.cpus)
                    }, indent=2) + "\n")
                    qmp.call("screendump", filename=str(out / "final.ppm"))
    except (OSError, RuntimeError, ValueError) as error:
        result["passed"] = False
        result["animation_frames"] = len(frames)
        result["error"] = str(error)
    finally:
        if qmp is not None:
            if make_launcher:
                # make owns a QEMU child; terminating make alone leaks it.
                try:
                    qmp.call("quit")
                except (OSError, RuntimeError):
                    pass
            qmp.close()
        if make_launcher and serial_path.exists():
            shutil.copyfile(serial_path, out / "serial.log")
        if make_launcher and process is not None:
            stop_process(process)
    result["elapsed_seconds"] = round(time.monotonic() - started, 1)
    (out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    return result["passed"]


def stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architectures", nargs="*", choices=ARCHES, default=list(ARCHES))
    parser.add_argument("--format", choices=("ntfs", "fat32", "ext4", "refs", "qcow2", "ramfs", "iso"), default="ntfs")
    parser.add_argument("--images-dir", type=pathlib.Path, help="use a separately packaged image directory (one architecture)")
    parser.add_argument("--timeout", type=float, default=600)
    parser.add_argument("--cpus", type=int, default=4)
    parser.add_argument("--memory-gib", type=int, choices=(4, 8), default=8,
                        help="RAM configured in QEMU (default: 8 GiB)")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--input-rounds", type=int, default=1,
                        help="toggle the Start menu this many times to check continued input")
    parser.add_argument("--shell-ui", action="store_true",
                        help="exercise tray flyouts, search, taskbar and popup dismissal")
    parser.add_argument("--aero", action="store_true", help="verify glass samples real lower windows and retains stable hover composition")
    parser.add_argument("--pointer-stress", action="store_true", help="measure button hover latency with six overlapping applications")
    parser.add_argument("--display-integrity", action="store_true", help="compare CPU pixels to scanout and stress overlapping cursor moves at all edges")
    parser.add_argument("--applications",action="store_true",help="exercise built-in application behavior and rendered results")
    parser.add_argument("--document-applications", action="store_true", help="verify editor and Paint dialogs, VFS saves, DiskPart and BCDEdit")
    parser.add_argument("--explorer-vfs", action="store_true", help="verify System32 pixels, DLL icons, and live volume operations")
    parser.add_argument("--window-resize", action="store_true", help="exercise all eight resize handles and caption controls")
    parser.add_argument("--gpu", choices=("ramfb", "virtio"), default="ramfb",
                        help="exercise firmware framebuffer or the real VirtIO GPU scanout")
    parser.add_argument("--launcher", choices=("qemu", "make", "make-positional"), default="qemu")
    parser.add_argument("--output", type=pathlib.Path,
                        default=ROOT / "build" / "desktop-validation" / time.strftime("%Y%m%d-%H%M%S"))
    options = parser.parse_args()
    if options.images_dir is not None and (len(options.architectures) != 1 or options.launcher != "qemu"):
        parser.error("images-dir requires one architecture and the qemu launcher")
    if options.timeout <= 0 or options.cpus < 1 or options.jobs < 1 or options.input_rounds < 1:
        parser.error("timeout, cpus, jobs, and input-rounds must be positive")
    if options.launcher != "qemu" and options.cpus != 4:
        parser.error("the make launcher currently uses the Makefile's four CPUs")
    if options.launcher != "qemu" and options.memory_gib != 8:
        parser.error("--memory-gib 4 requires the qemu launcher")
    with concurrent.futures.ThreadPoolExecutor(max_workers=options.jobs) as executor:
        results = list(executor.map(lambda arch: run(arch, options), options.architectures))
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
