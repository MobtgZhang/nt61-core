#!/usr/bin/env python3
"""Measure real cursor latency while moving across Task Manager service rows."""
import argparse
import importlib.util
import json
import pathlib
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


session = load('session', ROOT / 'scripts/test-session-controls.py')


def desktop(qmp, out, *_):
    c = session.Checks(qmp, out)
    c.key('esc')
    c.key('ctrl-shift-esc')
    measurements = {}

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])

    def roi(data, x, y):
        return b''.join(data[((y + dy)*1024 + x)*3:
                            ((y + dy)*1024 + x + 24)*3] for dy in range(24))

    for label, x in [('applications', 110), ('services', 267)]:
        c.click(x, 128)
        c.label(label + '-visible', 'Task' if label == 'applications' else 'Name', 88, 159)
        samples = []
        # Capture a clean destination before each move. Row hover and telemetry
        # cannot satisfy this oracle: the destination is the blank right margin.
        for n in range(16):
            move(150, 185 + (n % 10)*20)
            time.sleep(.12)
            before = c.capture('latency-before')
            x, y = 515, 185 + (n % 10)*20
            clean = roi(before, x, y)
            started = time.monotonic()
            move(x, y)
            while True:
                after = c.capture('latency-current')
                if sum(a != b for a, b in zip(clean, roi(after, x, y))) >= 12:
                    samples.append(round((time.monotonic()-started)*1000, 2))
                    break
                if time.monotonic()-started > 4:
                    samples.append(4000)
                    break
                time.sleep(.01)
        measurements[label] = {'samples_ms': samples,
                               'median_ms': sorted(samples)[len(samples)//2],
                               'maximum_ms': max(samples)}
        (out / 'pointer-latency.json').write_text(json.dumps(measurements, indent=2))
    services = measurements['services']
    c.record('services-cursor-median-below-60ms', services['median_ms'] < 60)
    c.record('services-cursor-maximum-below-150ms', services['maximum_ms'] < 150)
    c.key('alt-f4')
    return {'passed': True, 'checks': c.records, 'latency': measurements}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--images-dir', type=pathlib.Path, required=True)
    p.add_argument('--output', type=pathlib.Path, required=True)
    args = p.parse_args()
    boot = load('boot', ROOT / 'scripts/test-desktop-boot.py')
    boot.check_login_ui = lambda qmp, *_: (qmp.call('human-monitor-command',
        **{'command-line': 'sendkey ret 50'}) or {'passed': True})
    boot.check_start_menu = desktop
    boot.check_shell_ui = lambda *_: {'passed': True}
    opts = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=300,
        cpus=4, gpu='virtio', format='ntfs', launcher='qemu', input_rounds=1, shell_ui=True)
    return 0 if boot.run('x86_64', opts) else 1


if __name__ == '__main__':
    raise SystemExit(main())
