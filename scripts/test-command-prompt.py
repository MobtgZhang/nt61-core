#!/usr/bin/env python3
"""Exercise the desktop CMD worker and result transport in a disposable VM."""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(qmp, out, screen):
    pixels = load('guest_dialog_pixels', 'scripts/test-guest-dialogs.py')
    records = []

    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 30'})
        time.sleep(.1)

    def text(value):
        for char in value:
            key({' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                 '-': 'minus', '>': 'shift-dot', '%': 'shift-5'}.get(char, char))

    def expect(name, command, output):
        path = out / ('oracle-' + name + '.ppm')
        subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                        '--bin', 'application-preview', '--', '--text', output, str(path)],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        width = min(600, len(output) * 12)
        template = pixels.region(path.read_bytes()[-640 * 460 * 3:], 10, 10, width, 20, 640)
        text(command); key('ret')
        started = time.monotonic()
        while True:
            capture = out / (name + '.ppm')
            qmp.call('screendump', filename=str(capture))
            passed = pixels.contains(capture.read_bytes()[-1024 * 768 * 3:], template, width, 20)
            if passed or time.monotonic() - started > 12: break
            time.sleep(.15)
        records.append({'name': name, 'passed': passed})
        (out / 'command-checks.json').write_text(json.dumps(records, indent=2) + '\n')
        print(name, passed, flush=True)
        if not passed: raise RuntimeError('CMD response check failed: ' + name)

    key('esc')
    qmp.call('input-send-event', events=[{'type': 'abs', 'data': {'axis': 'x', 'value': 26 * 32767 // 1023}},
                                        {'type': 'abs', 'data': {'axis': 'y', 'value': 748 * 32767 // 767}}])
    for down in (True, False):
        qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
        time.sleep(.1)
    time.sleep(.6); text('cmd'); time.sleep(.5); key('ret'); time.sleep(.8)
    expect('version', 'ver', 'Microsoft Windows [Version 6.1.7601]')
    expect('echo', 'echo %os%', 'Windows_NT')
    expect('directory', 'dir', 'Directory of C:\\')
    expect('unknown-command', 'nt61missingcommand', 'operable program or batch file.')
    return {'passed': True, 'checks': records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--cpus', type=int, default=4)
    args = parser.parse_args()
    boot = load('desktop_boot', 'scripts/test-desktop-boot.py')
    initial = boot.check_start_menu
    def interaction(qmp, out, screen, *rest):
        result = initial(qmp, out, screen, *rest)
        return check(qmp, out, screen) if result['passed'] else result
    boot.check_start_menu = interaction
    options = SimpleNamespace(output=args.output, timeout=240, cpus=args.cpus, gpu='virtio',
                              format='ntfs', launcher='qemu', input_rounds=1)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
