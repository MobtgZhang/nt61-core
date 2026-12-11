#!/usr/bin/env python3
"""Drive message-box-probe PE32/PE32+ (use --probe-exit-code 37).

Build the fixtures from scripts/fixtures/message-box-probe.c without a CRT,
using probe as the stdcall entry point and importing user32 and kernel32.
"""
import importlib.util
import pathlib
import re
import time


def interact(qmp, output, index, click):
    def key(value):
        qmp.call('human-monitor-command', **{'command-line': f'sendkey {value} 60'})
        time.sleep(.25)

    def capture(stage):
        filename = output / f'probe{index}-{stage}.ppm'
        qmp.call('screendump', filename=str(filename))
        with filename.open('rb') as stream:
            assert stream.readline() == b'P6\n'
            width, height = map(int, stream.readline().split())
            assert stream.readline() == b'255\n'
            return width, height, stream.read()

    def row(pixels, width, left, right, top):
        return pixels[(top * width + left) * 3:(top * width + right) * 3]

    def has_icon(palette, icon):
        count = 0
        for red, green, blue in zip(palette[::3], palette[1::3], palette[2::3]):
            if (icon == 'blue' and blue > red + 55
                    or icon == 'yellow' and red > blue + 60 and green > blue + 45
                    or icon == 'red' and red > max(green, blue) + 70):
                count += 1
        return count >= 30

    def check_labels(pixels, width, right, footer, buttons):
        for index in range(buttons):
            left = right - 12 - 75 - index * 83
            top = footer + 10
            ink = [(column, line)
                   for line in range(4, 19) for column in range(5, 70)
                   if max(row(pixels, width, left + column, left + column + 1, top + line)) < 150]
            assert ink, f'Button {index + 1} has no label'
            columns, lines = zip(*ink)
            assert abs(min(columns) + max(columns) - 74) <= 2, f'Button {index + 1} is not horizontally centered'
            assert abs(min(lines) + max(lines) - 22) <= 2, f'Button {index + 1} is not vertically centered'

    def wait_for_box(stage, buttons, icon=None, tall=False):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            width, height, pixels = capture(stage)
            for top in range(height * 3 // 4 if tall else height // 4, height - 44):
                for match in re.finditer(rb'\xdf{630,}', row(pixels, width, 0, width, top)):
                    left, right = (match.start() + 2) // 3, match.end() // 3
                    if row(pixels, width, left, left + 8, top + 5) != b'\xf0\xf0\xf0' * 8:
                        continue
                    palette = b''.join(row(pixels, width, left + 12, left + 44, line)
                                       for line in range(top - 44, top - 12))
                    if icon is None or has_icon(palette, icon):
                        check_labels(pixels, width, right, top, buttons)
                        return left, right, top
            time.sleep(.25)
        raise AssertionError(f'Could not find the {stage} message box')

    bounds = wait_for_box('plain', 1)
    key('ctrl-c')
    assert wait_for_box('plain-after-copy', 1) == bounds
    key('ret')
    wait_for_box('information', 2, 'blue')
    key('tab')
    key('ret')
    wait_for_box('warning', 1, 'yellow')
    key('esc')
    bounds = wait_for_box('error', 2, 'red')
    key('esc')
    assert wait_for_box('error-after-escape', 2, 'red') == bounds
    key('ret')
    _, right, top = wait_for_box('question', 3, 'blue')
    click(right - 49, top + 22)
    wait_for_box('extended-ansi', 1)
    key('ret')
    left, right, top = wait_for_box('long-message', 1, tall=True)
    width, _, before = capture('long-message')
    key('pgdn')
    assert wait_for_box('long-message-scrolled', 1, tall=True) == (left, right, top)
    _, _, after = capture('long-message-scrolled')
    assert any(row(before, width, left + 60, right - 12, y)
               != row(after, width, left + 60, right - 12, y)
               for y in range(top - 12)), 'Long message did not scroll'
    key('ret')


if __name__ == '__main__':
    runner_path = pathlib.Path(__file__).with_name('test-windows-installers.py')
    spec = importlib.util.spec_from_file_location('installer_runner', runner_path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    raise SystemExit(runner.main(probe_interaction=interact))
