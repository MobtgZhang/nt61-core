#!/usr/bin/env python3
"""Bounded pixel checks for Notepad startup, VFS open and settings in real Ring 3.

Uses the existing boot/QMP harness and a disposable copy of the built NTFS disk.
A stable old frame is never accepted as a completed operation.
"""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


def check(qmp, out, deadline):
    records = []

    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 30'})
        time.sleep(.08)

    def text(value):
        for char in value:
            key({' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                 '-': 'minus'}.get(char, char))

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])

    def click(x, y):
        move(x, y)
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.06)
        move(980, 30)

    def capture(name):
        path = out / (name + '.ppm')
        qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-1024 * 768 * 3:]

    def region(data, x, y, w, h, stride=1024):
        return b''.join(data[((y + row) * stride + x) * 3:((y + row) * stride + x + w) * 3]
                        for row in range(h))

    def oracle(value, scenario='plain'):
        path = out / 'oracle.ppm'
        subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                        '--bin', 'application-preview', '--', '17', value, str(path), scenario,
                        '628', '424'], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        return path.read_bytes()[-628 * 424 * 3:]

    def expect(name, action, predicate):
        started = time.monotonic()
        action()
        passed = False
        while time.monotonic() - started <= deadline:
            if predicate(capture(name)):
                passed = True
                break
            time.sleep(.08)
        elapsed = round(time.monotonic() - started, 3)
        records.append({'name': name, 'passed': passed, 'seconds': elapsed, 'deadline': deadline})
        (out / 'checks.json').write_text(json.dumps(records, indent=2))
        print(name, passed, elapsed, flush=True)
        if not passed:
            regs = qmp.call('human-monitor-command', **{'command-line': 'info registers'})
            (out / (name + '-registers.txt')).write_text(regs)
            raise RuntimeError('Notepad response check failed: ' + name)

    def editor_matches(value, x=66, y=90, scenario='plain'):
        expected = region(oracle(value, scenario), 2, 23, 180, 21, 628)
        return lambda data: region(data, x + 2, y + 23, 180, 21) == expected

    def launch(name):
        click(26, 748)
        time.sleep(.6)
        text(name)
        time.sleep(.5)
        key('ret')

    empty = editor_matches('')
    # Search/menu preparation is outside the measured launch operation.
    click(26, 748); time.sleep(.6); text('notepad'); time.sleep(.5)
    expect('launch', lambda: key('ret'), empty)
    expect('initial-input', lambda: text('hello-file'), editor_matches('hello-file'))
    key('ctrl-s'); time.sleep(.5)
    text('responsive.txt'); key('ret'); time.sleep(.7)

    open_pixels = region(oracle('hello-file', 'open'), 18, 14, 48, 20, 628)
    def open_dialog(data):
        return region(data, 84, 104, 48, 20) == open_pixels
    expect('open-dialog', lambda: key('ctrl-o'), open_dialog)
    text('responsive.txt')
    expect('read-file', lambda: (key('ret'), key('ctrl-end')), editor_matches('hello-file'))

    expected_font = oracle('hello-file', 'font')
    # Centered in the actual 628x424 client, at (89, 32).
    font_pixels = region(expected_font, 90, 33, 448, 320, 628)
    for iteration in range(3):
        click(182, 101)  # Format menu
        time.sleep(.15)
        expect('font-open-' + str(iteration), lambda: key('f'),
               lambda data: region(data, 156, 123, 448, 320) == font_pixels)
        # Moving across the dialog forces repaint; Escape must still be handled promptly.
        click(520, 246)  # Size 10, reuses the parsed face.
        expect('font-cancel-' + str(iteration), lambda: key('esc'), editor_matches('hello-file'))

    click(182, 101); time.sleep(.15); key('f'); time.sleep(.2)
    click(520, 326)  # Size 16.
    large_pixels = region(oracle('hello-file', 'font-16'), 2, 23, 180, 30, 628)
    expect('font-apply-size', lambda: key('ret'),
           lambda data: region(data, 68, 113, 180, 30) == large_pixels)
    click(182, 101); time.sleep(.15); key('f'); time.sleep(.2)
    click(520, 246); key('ret')  # Restore size 10.
    bold_pixels = region(oracle('hello-file', 'font-bold-dialog'), 90, 33, 448, 320, 628)
    for iteration in range(2):
        click(182, 101); time.sleep(.15); key('f'); time.sleep(.2)
        expect('font-bold-preview-' + str(iteration), lambda: click(420, 246),
               lambda data: region(data, 156, 123, 448, 320) == bold_pixels)
        expect('font-bold-cancel-' + str(iteration), lambda: key('esc'), editor_matches('hello-file'))
    page_pixels = region(oracle('hello-file', 'page'), 85, 22, 458, 370, 628)
    click(84, 101); time.sleep(.15)
    expect('page-setup-open', lambda: key('u'),
           lambda data: region(data, 151, 112, 458, 370) == page_pixels)
    expect('page-setup-cancel', lambda: key('esc'), editor_matches('hello-file'))
    key('ctrl-a')
    expect('input-after-dialogs', lambda: text('still-alive'), editor_matches('still-alive'))
    key('ctrl-a'); text('hello-file'); key('ctrl-s'); time.sleep(.4)
    click(678, 77); time.sleep(.4)
    launch('explorer')
    key('ctrl-l'); key('ctrl-a'); text('c:\\users\\administrator\\documents'); key('ret')
    time.sleep(.8)
    key('ctrl-f'); text('responsive.txt'); key('ret'); time.sleep(.8)
    click(300, 192)
    expected = editor_matches('hello-file', 88, 112, 'cursor-start')
    expect('explorer-direct-open', lambda: key('ret'), expected)
    expect('direct-open-input', lambda: text('x'), editor_matches('xhello-file', 88, 112, 'cursor-one'))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', type=int, default=1)
    parser.add_argument('--deadline', type=float, default=3.0)
    parser.add_argument('--images-dir', type=pathlib.Path)
    parser.add_argument('--kvm', action='store_true')
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = {'passed': False, 'cpus': args.cpus}
    with tempfile.TemporaryDirectory(prefix='nt61-notepad-responsive-') as temp:
        sock = pathlib.Path(temp) / 'qmp.sock'
        images = args.images_dir.resolve() if args.images_dir else None
        command = boot.command_for('x86_64', out, sock, args.cpus, 'virtio', pathlib.Path(temp) / 'disk.img', images_dir=images)
        if args.kvm:
            command[command.index('-machine') + 1] = 'q35,accel=kvm'
            command[command.index('-cpu') + 1] = 'host'
        (out / 'command.json').write_text(json.dumps(command))
        result['execution_identity'] = boot.execution_identity(command)
        with (out / 'qemu.log').open('w') as log:
            proc = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=log)
            qmp = None
            try:
                started = time.monotonic()
                for iteration in range(400):
                    time.sleep(.5)
                    if proc.poll() is not None: raise RuntimeError('QEMU exited during boot')
                    if qmp is None and sock.exists(): qmp = boot.Qmp(sock)
                    serial = (out / 'serial.log').read_text(errors='replace') if (out / 'serial.log').exists() else ''
                    if '[EXPLORER] desktop frame ready' in serial: break
                    if qmp and '[LOGONUI] assets loaded' in serial and iteration % 4 == 0:
                        qmp.call('human-monitor-command', **{'command-line': 'sendkey ret'})
                else: raise RuntimeError('Desktop boot timed out')
                result['desktop_ready_seconds'] = round(time.monotonic() - started, 3)
                result['checks'] = check(qmp, out, args.deadline)
                result['passed'] = True
            except Exception as error:
                result['error'] = str(error)
                raise
            finally:
                (out / 'result.json').write_text(json.dumps(result, indent=2))
                if qmp: qmp.close()
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == '__main__':
    main()
