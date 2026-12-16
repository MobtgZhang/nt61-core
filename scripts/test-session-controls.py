#!/usr/bin/env python3
"""Exercise login power menus, session shortcuts and Task Manager in a disposable VM."""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Checks:
    def __init__(self, qmp, out):
        self.qmp, self.out = qmp, out
        self.records, self.masks = [], {}

    def key(self, value):
        self.qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 50'})
        time.sleep(.18)

    def move(self, x, y):
        self.qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])

    def button(self, down):
        self.qmp.call('input-send-event', events=[
            {'type': 'btn', 'data': {'button': 'left', 'down': down}}])

    def click(self, x, y):
        self.move(x, y)
        for down in (True, False):
            self.button(down)
            time.sleep(.15)

    def capture(self, name):
        path = self.out / (name + '.ppm')
        self.qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-1024 * 768 * 3:]

    def record(self, name, passed):
        self.records.append({'name': name, 'passed': bool(passed)})
        (self.out / 'session-checks.json').write_text(json.dumps(self.records, indent=2) + '\n')
        print(name, bool(passed), flush=True)
        if not passed:
            raise RuntimeError('Session check failed: ' + name)

    def glyphs(self, text, size=None):
        # Compare fully covered glyph pixels from the production font renderer.
        # Background and antialias colors can differ on the Aero wallpaper.
        key = (text, size)
        if key not in self.masks:
            path = self.out / ('text-' + str(len(self.masks)) + '.ppm')
            subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features',
                            'resource-gen', '--bin', 'application-preview', '--',
                            '--text', text, str(path), *([str(size)] if size else [])], cwd=ROOT, check=True,
                           stdout=subprocess.DEVNULL)
            pixels = path.read_bytes()[-640 * 460 * 3:]
            self.masks[key] = [(dx, dy) for dy in range(32)
                                for dx in range(min(600, len(text) * 12))
                                if min(pixels[((dy + 10) * 640 + dx + 10) * 3:
                                              ((dy + 10) * 640 + dx + 10) * 3 + 3]) > 205]
        assert len(self.masks[key]) > 10, 'Empty glyph oracle'
        return self.masks[key]

    def label(self, name, text, x, y, light=False, maximum=70, size=None, horizontal_slack=0):
        points = self.glyphs(text, size)
        deadline = time.monotonic() + 15
        passed = False
        while time.monotonic() < deadline:
            pixels = self.capture(name)
            for start_x in range(x - horizontal_slack, x + horizontal_slack + 1):
                matched = 0
                for dx, dy in points:
                    at = ((y + dy) * 1024 + start_x + dx) * 3
                    rgb = pixels[at:at + 3]
                    matched += min(rgb) > 190 if light else max(rgb) < maximum
                if matched / len(points) >= .90:
                    passed = True
                    break
            if passed:
                break
            time.sleep(.25)
        self.record(name, passed)


def login(qmp, out, serial_path, width, height):
    assert (width, height) == (1024, 768)
    c = Checks(qmp, out)
    c.move(982, 720)
    time.sleep(.4)
    closed = c.capture('login-power-closed')
    c.click(982, 720)

    def menu_region(pixels):
        return b''.join(pixels[(y * width + 850) * 3:(y * width + 990) * 3]
                        for y in range(630, 705))

    opened = c.capture('login-power-popup')
    c.record('login-power-popup', menu_region(closed) != menu_region(opened))
    c.key('esc')
    time.sleep(.4)
    dismissed = c.capture('login-power-dismissed')
    c.record('login-popup-escape-keeps-login',
             menu_region(dismissed) == menu_region(closed)
             and '[EXPLORER] startup' not in serial_path.read_text(errors='replace'))
    c.key('ret')
    return {'passed': True, 'checks': c.records}


def desktop(qmp, out, screen, *_):
    c = Checks(qmp, out)
    c.key('esc')
    c.key('ctrl-alt-delete')
    c.label('secure-attention', 'Lock this computer', 397, 244, True)
    c.key('esc')
    c.key('alt-f4')
    c.label('desktop-alt-f4', 'Shut Down Windows', 304, 245, maximum=85)
    c.key('esc')
    c.key('ctrl-shift-esc')
    # The initial Task Manager window is at (60,60), client origin (66,90).
    left = 66 + 8
    for page, (label, width) in enumerate(zip(['Applications', 'Processes', 'Services',
                                              'Performance', 'Networking', 'Users'],
                                             [88, 75, 63, 89, 85, 50])):
        c.click(left + width // 2, 128)
        c.label('task-manager-' + label.lower(), label, left + 5, 123)
        left += width
    c.click(66 + 8 + 88 + 75 + 63 + 30, 128)
    c.label('task-manager-performance-counters', 'CPU Usage History', 82, 162)
    c.key('alt-f4')
    c.key('meta_l-l')
    c.label('lock-shortcut', 'Locked', 372, 279, True)
    c.key('esc')
    c.label('locked-escape-stays-locked', 'Locked', 372, 279, True)
    c.key('ctrl-alt-delete')
    c.label('locked-secure-attention-stays-locked', 'Locked', 372, 279, True)
    c.key('ret')
    c.key('alt-f4')
    c.label('unlock-restores-desktop', 'Shut Down Windows', 304, 245, maximum=85)
    c.key('esc')
    return {'passed': True, 'checks': c.records}


def lifecycle(qmp, out, screen, *_):
    c = Checks(qmp, out)
    c.key('esc')
    c.click(26, 748)
    c.label('start-main', 'Getting Started', 51, 264, maximum=110)
    c.move(232, 271)
    c.label('start-getting-started-tasks', 'Discover Windows 7', 297, 280, maximum=110)
    c.click(90, 658)
    c.label('start-all-programs', 'Default Programs', 35, 254, maximum=110)
    c.click(115, 450)
    c.label('start-accessories', 'Calculator', 54, 273, maximum=110)
    c.move(248, 400)
    c.button(True)
    time.sleep(.15)
    c.move(248, 698)
    time.sleep(.15)
    c.button(False)
    c.label('start-programs-dragged', 'Startup', 35, 615, maximum=110)
    c.key('esc')

    c.glyphs('Logging off...', 24)
    c.glyphs('Please wait...', 24)
    c.glyphs('Shutting down...', 24)

    def popup():
        c.click(26, 748)
        c.click(344, 697)

    def progress(name, title, point=None):
        # Prepare the font oracle before clicking to sample the short
        # presentation immediately, even if the VM takes time to repaint.
        points = c.glyphs(title, 24)
        right = max(x for x, _ in points)
        x = (1024 - right + 30) // 2
        if point is not None:
            c.move(*point)
            time.sleep(.15)
            c.button(True)
            time.sleep(.15)
            c.button(False)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                pixels = c.capture(name)
            except (OSError, RuntimeError):
                break
            for origin in range(x - 8, x + 9):
                matches = sum(
                    min(pixels[at:at + 3]) > 190
                    for dx, dy in points
                    for at in [((307 + dy) * 1024 + origin + dx) * 3]
                )
                if matches / len(points) >= .90:
                    c.record(name, True)
                    return
            time.sleep(.015)
        c.record(name, False)

    popup()
    c.label('start-power-menu', 'Switch user', 381, 575, maximum=110)
    c.click(404, 582)
    c.label('switch-user', 'Logged on', 481, 511, True, horizontal_slack=10)
    c.key('ret')
    time.sleep(.8)
    popup()
    progress('logging-off', 'Logging off...', (404, 602))
    progress('logoff-please-wait', 'Please wait...')
    time.sleep(.8)
    c.capture('logon-after-logoff')
    c.key('ret')
    time.sleep(1)
    popup()
    c.label('logon-restores-start-menu', 'Switch user', 381, 575, maximum=110)
    c.key('esc')
    c.click(26, 748)
    progress('shutting-down', 'Shutting down...', boot.start_menu_shutdown_point(screen))
    return {'passed': True, 'checks': c.records, 'shutdown_requested': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--lifecycle', action='store_true')
    args = parser.parse_args()
    global boot
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    boot.check_login_ui = login
    boot.check_start_menu = lifecycle if args.lifecycle else desktop
    boot.check_shell_ui = lambda *_: {'passed': True}
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=240,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=True, memory_gib=4,
                              wait_for_shutdown=args.lifecycle)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
