#!/usr/bin/env python3
"""Check native common-dialog routing in a real Ring 3 desktop.

Reuses the responsive-test boot runner, disposable disk and bounded QMP input.
Expected dialog pixels come from the production application renderer.
"""
import importlib.util
import json
import pathlib
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'responsive', ROOT / 'scripts/test-notepad-responsive.py')
responsive = importlib.util.module_from_spec(spec)
spec.loader.exec_module(responsive)


def check(qmp, out, deadline):
    records = []
    client_x, client_y = 66, 90
    client_w, client_h = 628, 424

    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 30'})
        time.sleep(.10)

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])

    def click(x, y):
        move(x, y)
        for down in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.10)
        move(980, 30)

    def launch(name):
        click(26, 748)
        time.sleep(.6)
        for char in name:
            key(char)
        time.sleep(.5)
        key('ret')

    def region(data, x, y, w, h, stride=1024):
        return b''.join(data[((y + row) * stride + x) * 3:
                            ((y + row) * stride + x + w) * 3] for row in range(h))

    def oracle(app, scenario):
        path = out / (f'oracle-{app}-{scenario}.ppm')
        subprocess.run([
            'cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
            '--bin', 'application-preview', '--', str(app), '', str(path), scenario,
            str(client_w), str(client_h)], cwd=ROOT, check=True)
        return path.read_bytes()[-client_w * client_h * 3:]

    def matching(expected, x, y, w, h):
        pixels = region(expected, x, y, w, h, client_w)
        return lambda data: region(data, client_x + x, client_y + y, w, h) == pixels

    def modal(app, scenario, w, h):
        # Aero samples the real owner/backdrop, which differs from the isolated
        # preview. Compare the opaque client content, excluding glass and shadow.
        x = (client_w - w) // 2
        y = min(32, client_h - h)
        return matching(oracle(app, scenario), x + 6, y + 30, w - 12, h - 36)

    def expect(name, action, predicate):
        started = time.monotonic()
        action()
        path = out / (name + '.ppm')
        passed = False
        while time.monotonic() - started <= deadline:
            qmp.call('screendump', filename=str(path))
            if predicate(path.read_bytes()[-1024 * 768 * 3:]):
                passed = True
                break
            time.sleep(.08)
        records.append({'name': name, 'passed': passed,
                        'seconds': round(time.monotonic() - started, 3)})
        (out / 'checks.json').write_text(json.dumps(records, indent=2))
        print(name, passed, flush=True)
        if not passed:
            raise RuntimeError('Common-dialog check failed: ' + name)

    empty = matching(oracle(17, 'plain'), 2, 23, 180, 21)
    font = modal(17, 'common-font', 450, 390)
    page = modal(17, 'common-page', 460, 382)
    page_popup = modal(17, 'common-page-popup', 460, 382)
    page_paper = modal(17, 'common-page-paper', 460, 382)
    printing = modal(17, 'common-print', 480, 340)
    color = modal(2, 'common-color', 540, 398)
    edit_colors_ready = matching(oracle(2, 'plain'), 365, 112, 112, 27)

    def edit_colors():
        click(client_x + 421, client_y + 125)

    expect('launch-notepad', lambda: launch('notepad'), empty)
    click(182, 101)
    expect('font-open', lambda: key('f'), font)
    # Cancel must consume input without modifying the owner document.
    expect('font-cancel', lambda: key('esc'), empty)
    click(84, 101)
    expect('page-open', lambda: key('u'), page)
    expect('paper-popup', lambda: click(client_x + 84 + 30, client_y + 32 + 70), page_popup)
    expect('paper-escape-keeps-page', lambda: key('esc'), page_paper)
    expect('page-cancel', lambda: key('esc'), empty)
    expect('print-open', lambda: key('ctrl-p'), printing)
    expect('print-cancel', lambda: key('esc'), empty)

    key('ctrl-o')
    time.sleep(.3)
    filter_pixels = matching(oracle(17, 'open-types'), 108, 364, 496, 46)
    expect('file-type-popup', lambda: (key('tab'), key('spc')), filter_pixels)
    key('esc')
    expect('open-cancel-after-popup', lambda: key('esc'), empty)
    key('ctrl-s')
    time.sleep(.3)
    encoding_pixels = matching(oracle(17, 'save-encoding'), 18, 259, 372, 122)
    expect('save-encoding-popup', lambda: (key('tab'), key('tab'), key('spc')), encoding_pixels)
    key('esc')
    expect('save-cancel-after-popup', lambda: key('esc'), empty)
    click(678, 77)
    time.sleep(.4)
    expect('launch-paint', lambda: launch('mspaint'), edit_colors_ready)
    expect('paint-color-open', edit_colors, color)
    expect('paint-color-cancel', lambda: key('esc'), edit_colors_ready)
    expect('paint-color-reopen', edit_colors, color)
    expect('paint-color-cancel-after-reopen', lambda: key('esc'), edit_colors_ready)
    return records


if __name__ == '__main__':
    responsive.check = check
    responsive.main()
