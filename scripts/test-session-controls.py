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

    def click(self, x, y):
        self.qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])
        for down in (True, False):
            self.qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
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

    def label(self, name, text, x, y, light=False, maximum=70):
        # Compare fully covered glyph pixels from the production font renderer.
        # Background and antialias colors can differ on the Aero wallpaper.
        if text not in self.masks:
            path = self.out / ('text-' + str(len(self.masks)) + '.ppm')
            subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features',
                            'resource-gen', '--bin', 'application-preview', '--',
                            '--text', text, str(path)], cwd=ROOT, check=True,
                           stdout=subprocess.DEVNULL)
            pixels = path.read_bytes()[-640 * 460 * 3:]
            self.masks[text] = [(dx, dy) for dy in range(24)
                                for dx in range(min(600, len(text) * 12))
                                if min(pixels[((dy + 10) * 640 + dx + 10) * 3:
                                              ((dy + 10) * 640 + dx + 10) * 3 + 3]) > 205]
        points = self.masks[text]
        assert len(points) > 10, 'Empty glyph oracle'
        deadline = time.monotonic() + 15
        passed = False
        while time.monotonic() < deadline:
            pixels = self.capture(name)
            matched = 0
            for dx, dy in points:
                at = ((y + dy) * 1024 + x + dx) * 3
                rgb = pixels[at:at + 3]
                matched += min(rgb) > 205 if light else max(rgb) < maximum
            passed = matched / len(points) >= .90
            if passed:
                break
            time.sleep(.25)
        self.record(name, passed)


def login(qmp, out, serial_path, width, height):
    assert (width, height) == (1024, 768)
    c = Checks(qmp, out)
    c.click(990, 726)
    c.label('login-power-popup', 'Restart', 852, 628)
    c.key('esc')
    time.sleep(.4)
    c.record('login-popup-escape-keeps-login',
             '[EXPLORER] startup' not in serial_path.read_text(errors='replace'))
    c.key('ret')
    return {'passed': True, 'checks': c.records}


def desktop(qmp, out, screen, *_):
    c = Checks(qmp, out)
    c.key('esc')
    c.key('ctrl-alt-delete')
    c.label('secure-attention', 'Lock this computer', 397, 244, True)
    c.key('esc')
    c.key('alt-f4')
    c.label('desktop-alt-f4', 'Shut Down Windows', 304, 245)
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
    c.label('unlock-restores-desktop', 'Shut Down Windows', 304, 245)
    c.key('esc')
    return {'passed': True, 'checks': c.records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    boot.check_login_ui = login
    boot.check_start_menu = desktop
    boot.check_shell_ui = lambda *_: {'passed': True}
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=240,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=True)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
