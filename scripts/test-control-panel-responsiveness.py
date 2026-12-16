#!/usr/bin/env python3
"""Measure native Control Panel page and pointer latency in a disposable QEMU guest."""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def check(qmp, out, *_):
    metrics, masks = {}, {}
    texts = {
        'category': ("Review your computer's status", 263, 256),
        'system': ('View basic information about your computer', 376, 174),
        'properties': ('Performance', 176, 239),
        'resolution': ('Change the appearance of your display', 196, 172),
    }
    # Generate the production glyph oracle before starting any latency timer.
    for name, (text, x, y) in texts.items():
        path = out / (name + '-mask.ppm')
        subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features',
                        'resource-gen', '--bin', 'application-preview', '--',
                        '--text', text, str(path)], cwd=ROOT, check=True)
        data = path.read_bytes()[-640 * 460 * 3:]
        masks[name] = [(x + dx, y + dy) for dy in range(24)
                       for dx in range(min(600, len(text) * 12))
                       if min(data[((dy + 10)*640 + dx + 10)*3:
                                   ((dy + 10)*640 + dx + 10)*3 + 3]) > 205]
        assert len(masks[name]) > 10

    def capture():
        path = out / 'perf-current.ppm'
        qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-1024 * 768 * 3:]

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])

    def click(x, y):
        move(x, y)
        for down in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.03)

    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 50'})

    def wait(name, started):
        while True:
            data = capture()
            points = masks[name]
            matched = sum(max(data[(y*1024 + x)*3:(y*1024 + x)*3 + 3]) < 225
                          for x, y in points)
            if matched / len(points) > .9:
                break
            if time.monotonic() - started > 15:
                raise RuntimeError('Page did not respond: ' + name)
            time.sleep(.01)
        elapsed = round((time.monotonic() - started)*1000, 2)
        metrics.setdefault(name, []).append(elapsed)
        (out / 'latency.json').write_text(json.dumps(metrics, indent=2) + '\n')
        print(name, elapsed, flush=True)
        time.sleep(.25)

    key('esc')
    time.sleep(.2)
    click(45, 330)
    started = time.monotonic()
    key('ret')
    wait('category', started)
    for _ in range(3):
        click(318, 241)
        time.sleep(.3)
        for name, point in [('system', (395, 306)), ('properties', (212, 310)),
                            ('system', (153, 138)), ('category', (153, 138))]:
            if name == 'category':
                click(*point)
                time.sleep(.25)
            started = time.monotonic()
            click(*point)
            wait(name, started)
    started = time.monotonic()
    click(650, 372)
    wait('resolution', started)

    def roi(data, x, y):
        return b''.join(data[((y + dy)*1024 + x)*3:((y + dy)*1024 + x + 24)*3]
                        for dy in range(24))

    # The destination is blank: a text/button repaint cannot satisfy this oracle.
    samples = []
    for _ in range(12):
        move(220, 500)
        time.sleep(.10)
        clean = roi(capture(), 700, 500)
        started = time.monotonic()
        move(700, 500)
        while True:
            if sum(a != b for a, b in zip(clean, roi(capture(), 700, 500))) >= 12:
                break
            if time.monotonic() - started > 2:
                raise RuntimeError('Cursor did not respond over Screen Resolution')
            time.sleep(.005)
        samples.append(round((time.monotonic() - started)*1000, 2))
    metrics['resolution-pointer'] = samples
    (out / 'latency.json').write_text(json.dumps(metrics, indent=2) + '\n')
    passed = (all(max(values) < 750 for name, values in metrics.items()
                  if name != 'resolution-pointer') and max(samples) < 150)
    return {'passed': passed, 'latency_ms': metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    args = parser.parse_args()
    boot = load('control_perf_boot', 'test-desktop-boot.py')
    boot.check_login_ui = lambda qmp, *_: (qmp.call('human-monitor-command',
        **{'command-line': 'sendkey ret 50'}) or {'passed': True})
    boot.check_start_menu = check
    boot.check_shell_ui = lambda *_: {'passed': True}
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=300,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=True)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
