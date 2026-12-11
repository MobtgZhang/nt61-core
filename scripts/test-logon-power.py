#!/usr/bin/env python3
"""Measure real login popup/cursor latency and dismissal on a disposable QEMU disk."""
import argparse
import importlib.util
import json
import pathlib
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def check(qmp, out, serial_path, width, height, limit_ms=100):
    assert (width, height) == (1024, 768)
    path = out / 'power-current.ppm'
    metrics = {}

    def capture(name=None):
        target = out / (name + '.ppm') if name else path
        qmp.call('screendump', filename=str(target))
        data = target.read_bytes()[-width * height * 3:]
        # Include menu, shadow, and cursor at menu destinations; exclude button.
        return b''.join(data[(y * width + 800) * 3:(y * width + 1014) * 3]
                        for y in range(600, 712))

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height - 1)}}])

    def click():
        for down in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            # Keep down/up distinct without adding time to the release response.
            if down:
                time.sleep(.05)

    def key(k):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + k + ' 50'})

    def measure(name, trigger, expected):
        started = time.monotonic()
        trigger()
        while capture() != expected:
            if time.monotonic() - started > 5:
                raise RuntimeError('No final frame in 5 seconds: ' + name)
            time.sleep(.01)
        elapsed = round((time.monotonic() - started) * 1000, 2)
        metrics.setdefault(name, []).append(elapsed)

    def save():
        result = {'passed': all(max(v) < limit_ms for v in metrics.values()),
                  'limit_ms': limit_ms, 'metrics': {
                      k: {'samples_ms': v, 'median_ms': sorted(v)[len(v)//2],
                          'maximum_ms': max(v)} for k, v in metrics.items()}}
        (out / 'power-response.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    move(990, 725)
    time.sleep(.7)
    closed = capture('power-closed')
    click()
    time.sleep(1)
    opened = capture('power-open')
    assert closed != opened, 'Power menu did not open'
    key('esc')
    time.sleep(.6)
    assert capture() == closed, 'Escape did not restore login background'
    for _ in range(4):
        measure('open', click, opened)
        measure('escape', lambda: key('esc'), closed)
    click()
    time.sleep(.7)
    points = [(920, 640), (920, 690), (935, 690)]
    targets = {}
    for x, y in points:
        move(x, y)
        time.sleep(.7)
        targets[x, y] = capture()
    for x, y in points * 3:
        measure('hover' if x == 920 else 'same-row-move', lambda: move(x, y), targets[x, y])
    move(990, 725)
    time.sleep(.5)
    measure('second-arrow-dismiss', click, closed)
    click()
    time.sleep(.5)
    move(780, 560)
    time.sleep(.5)
    click()
    time.sleep(.5)
    move(990, 725)
    time.sleep(.5)
    assert capture() == closed, 'Outside click left menu pixels behind'
    assert '[EXPLORER] startup' not in serial_path.read_text(errors='replace')
    result = save()
    print(json.dumps(result), flush=True)
    move(480, 482)
    click()
    key('ret')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--limit-ms', type=float, default=100)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    boot.check_login_ui = lambda *items: check(*items, limit_ms=args.limit_ms)
    original_start_check = boot.check_start_menu

    def start_check(qmp, out, screen, rounds=1):
        result = original_start_check(qmp, out, screen, rounds)
        qmp.call('screendump', filename=str(out / 'start-power-compact.ppm'))
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': 365 * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': 704 * 32767 // 767}}])
        time.sleep(.15)
        for down in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.15)
        qmp.call('screendump', filename=str(out / 'start-power-popup.ppm'))
        def popup_region(filename):
            data = (out / filename).read_bytes()[-1024 * 768 * 3:]
            return b''.join(data[(y * 1024 + 374) * 3:(y * 1024 + 554) * 3]
                            for y in range(504, 716))

        before = popup_region('start-power-compact.ppm')
        after = popup_region('start-power-popup.ppm')
        result['compact_power_popup_changed'] = sum(a != b for a, b in zip(before, after)) > 10000
        result['passed'] &= result['compact_power_popup_changed']
        return result

    boot.check_start_menu = start_check
    boot.check_shell_ui = lambda *_: {'passed': True}
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=240,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=True)
    passed = boot.run('x86_64', options)
    result = json.loads((args.output / 'x86_64/result.json').read_text())
    return 0 if passed and result.get('login_ui', {}).get('passed') else 1


if __name__ == '__main__':
    raise SystemExit(main())
