#!/usr/bin/env python3
"""Check SP1 window-placement transitions through real guest keyboard/pointer input."""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(qmp, out, screen, *_):
    width, height = screen['width'], screen['height']
    records = []
    png = load('resize_png', 'test-window-resize.py').write_png

    def key(name):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name + ' 50'})
        time.sleep(.25)

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': (x * 32767 + width - 2) // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': (y * 32767 + height - 2) // (height - 1)}}])
        time.sleep(.2)

    def button(down):
        qmp.call('input-send-event', events=[
            {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
        time.sleep(.25)

    def click(x, y):
        move(x, y)
        button(True)
        button(False)

    def capture(name):
        path = out / ('snap-' + name + '.ppm')
        previous, stable = None, 0
        for _ in range(80):
            time.sleep(.3)
            qmp.call('screendump', filename=str(path))
            current = path.read_bytes()
            stable = stable + 1 if current == previous else 0
            if stable >= 2:
                pixels = current[-width * height * 3:]
                png(path.with_suffix('.png'), pixels, width, height)
                path.unlink()
                return pixels
            previous = current
        raise RuntimeError('Guest did not finish painting ' + name)

    def geometry(name):
        pixels = capture(name)
        points = []
        for y in range(height - 40):
            row = pixels[y * width * 3:(y + 1) * width * 3]
            xs = [x for x in range(width) if row[x * 3:x * 3 + 3] == b'\x0c\x0c\x0c']
            if len(xs) > 150:
                points.append((min(xs), max(xs), y))
        if not points:
            return None
        left, right = min(p[0] for p in points), max(p[1] for p in points)
        return (left - 6, points[0][2] - 31, right - left + 13,
                points[-1][2] - points[0][2] + 38)

    def maximized_client(name):
        # The outer sizing frame is off screen. A screenshot can verify the
        # clipped visible client, not infer an invisible GetWindowRect frame.
        pixels = capture(name)
        rows = [y for y in range(height - 40)
                if pixels[(y * width) * 3:(y * width) * 3 + 3] == b'\x0c\x0c\x0c'
                and pixels[(y * width + width - 1) * 3:(y * width + width) * 3] == b'\x0c\x0c\x0c']
        return (rows[0], rows[-1]) if rows else None

    def record(name, actual, expected):
        passed = actual == expected
        records.append({'name': name, 'actual': actual, 'expected': expected, 'passed': passed})
        (out / 'snap-checks.json').write_text(json.dumps(records, indent=2) + '\n')
        print(name, actual, passed, flush=True)
        if not passed:
            raise RuntimeError(f'{name}: {actual} != {expected}')

    key('esc')
    click(26, height - 20)
    capture('start')
    for char in 'cmd':
        key(char)
    capture('search')
    key('ret')
    initial = geometry('opened')
    record('real command window launched', initial is not None, True)
    left = (0, 0, width // 2, height - 40)
    right = (width // 2, 0, width - width // 2, height - 40)
    for direction, targets in [('left', [left, right, initial]), ('right', [right, left, initial])]:
        for index, target in enumerate(targets):
            key('meta_l-' + direction)
            record(direction + '-cycle-' + str(index), geometry(direction + str(index)), target)
    for direction, opposite, target in [('left', 'right', left), ('right', 'left', right)]:
        key('meta_l-' + direction)
        record(direction + '-before-opposite', geometry(direction + '-before-opposite'), target)
        key('meta_l-' + opposite)
        record(direction + '-opposite-restores', geometry(direction + '-opposite'), initial)
    key('meta_l-left')
    key('meta_l-down')
    record('down-restores-snap', geometry('down-snap'), initial)
    key('meta_l-left')
    key('meta_l-up')
    record('maximized client fills visible work area', maximized_client('maximized-after-snap'),
           (23, height - 41))
    key('meta_l-down')
    record('down-after-maximize-restores-original', geometry('down-maximized'), initial)
    key('meta_l-down')
    record('down-from-normal-minimizes', geometry('minimized'), None)
    key('meta_l-up')
    record('up-does-not-resurrect-minimized-window', geometry('still-minimized'), None)
    click(140, height - 20)
    record('taskbar-restores-minimized-window', geometry('taskbar-restore'), initial)

    def drag(start, end):
        move(*start)
        button(True)
        for step in range(1, 5):
            move(*(a + (b - a) * step // 4 for a, b in zip(start, end)))
        button(False)
        move(width - 25, height - 75)

    x, y, w, h = initial
    for name, end, target in [('left', (0, 200), left), ('right', (width - 1, 200), right)]:
        drag((x + 100, y + 14), end)
        record('caption-drag-' + name, geometry('drag-' + name), target)
        key('meta_l-down')
        record('drag-' + name + '-restores-normal', geometry('drag-' + name + '-restore'), initial)

    key('meta_l-left')
    drag((200, 14), (300, 200))
    restored = (100, 186, w, h)
    record('drag-out-restores-size-and-caption-anchor', geometry('drag-out'), restored)
    key('meta_l-right')
    key('meta_l-down')
    record('drag-out-updates-normal-placement', geometry('drag-out-normal'), restored)
    drag((restored[0] + 100, restored[1] + 14), (300, 0))
    record('caption-drag-top-maximizes', maximized_client('drag-top'), (23, height - 41))
    key('meta_l-down')
    record('drag-top-restores-normal', geometry('drag-top-normal'), restored)
    key('meta_l-up')
    drag((200, 14), (300, 200))
    # Original SP1 maxdrag.json, width 480, four movement events, anchor 200.
    record('maximized-drag-reference-width', w, 480)
    restored = (67, 178, w, h)
    record('drag-out-of-maximized-caption', geometry('drag-out-maximized'), restored)
    key('ctrl-alt-delete')
    secure = capture('secure-before')
    for direction in ['left', 'up', 'right', 'down']:
        key('meta_l-' + direction)
    record('window-shortcuts-leave-secure-screen-unchanged', capture('secure-after') == secure, True)
    key('esc')
    record('secure-screen-keeps-window-placement', geometry('secure-return'), restored)
    key('alt-f4')
    record('close', geometry('closed'), None)
    return {'passed': True, 'checks': records,
            'reference': 'docs/desktop/baselines/win7-sp1-window-placement/placement.json',
            'scope': 'Single-monitor placement and input; not Aero pixel or native Win32 ABI conformance.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--aero', action='store_true', help='Also run existing lower-window glass regression')
    parser.add_argument('--resize', action='store_true', help='Also exercise all eight resize handles')
    args = parser.parse_args()
    boot = load('desktop_boot', 'test-desktop-boot.py')
    def interactions(qmp, out, screen, *extra):
        result = check(qmp, out, screen, *extra)
        if args.resize:
            result['resize'] = load('window_resize', 'test-window-resize.py').check(qmp, out, screen)
            result['passed'] = result['passed'] and result['resize']['passed']
        return result
    boot.check_start_menu = interactions
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=300,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=False, aero=args.aero)
    paths = [pathlib.Path(__file__), ROOT / 'scripts/test-desktop-boot.py',
             ROOT / 'scripts/test-window-resize.py', args.images_dir / 'disk.img',
             ROOT / 'docs/desktop/baselines/win7-sp1-window-placement/placement.json']
    paths.append(ROOT / 'docs/desktop/baselines/win7-sp1-window-placement/maximized-drag.json')
    args.output.mkdir(parents=True, exist_ok=False)
    def digest(path):
        sha = hashlib.sha256()
        with path.open('rb') as file:
            for block in iter(lambda: file.read(1024 * 1024), b''):
                sha.update(block)
        return sha.hexdigest()
    hashes = {str(path.resolve()): digest(path) for path in paths}
    (args.output / 'inputs.json').write_text(json.dumps(hashes, indent=2) + '\n')
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
