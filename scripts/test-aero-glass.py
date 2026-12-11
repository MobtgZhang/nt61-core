#!/usr/bin/env python3
"""Check real guest glass against a changing lower window, with fixed geometry."""
import json
import time


def check(qmp, out, screen):
    width, height = screen['width'], screen['height']
    records = []

    def key(name):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name})
        time.sleep(.12)

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height - 1)}}])
        time.sleep(.2)

    def button(down):
        qmp.call('input-send-event', events=[
            {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
        time.sleep(.2)

    def click(x, y):
        move(x, y)
        button(True)
        button(False)

    def capture(name):
        path = out / ('aero-' + name + '.ppm')
        move(980, 680)
        previous = None
        for _ in range(40):
            time.sleep(.4)
            qmp.call('screendump', filename=str(path))
            pixels = path.read_bytes()[-width * height * 3:]
            if pixels == previous:
                return pixels
            previous = pixels
        raise RuntimeError('Glass did not finish composing: ' + name)

    def record(name, passed):
        records.append({'name': name, 'passed': bool(passed)})
        (out / 'aero-checks.json').write_text(json.dumps(records, indent=2) + '\n')
        if not passed:
            raise RuntimeError('Aero check failed: ' + name)

    def launch(name):
        click(26, height - 20)
        time.sleep(.5)
        for char in name:
            key(char)
        time.sleep(.5)
        key('ret')
        capture('launch-' + name)

    def region(pixels, x, y, w, h):
        return b''.join(pixels[((y + row) * width + x) * 3:
                              ((y + row) * width + x + w) * 3] for row in range(h))

    key('esc')
    launch('cmd')
    launch('explorer')
    # Move Explorer's glass caption across CMD's black client area.
    move(300, 74)
    button(True)
    for step in range(1, 5):
        move(300 + 140 * step // 4, 74 + 120 * step // 4)
    button(False)
    lower_window = capture('over-command-prompt')
    click(518, 77)  # Close the exposed CMD caption, leaving Explorer in place.
    wallpaper = capture('over-wallpaper')
    record('Caption glass transmits the actual lower window',
           region(lower_window, 400, 188, 90, 16) != region(wallpaper, 400, 188, 90, 16))
    record('Opaque Explorer content is independent of the lower window',
           region(lower_window, 400, 290, 160, 80) == region(wallpaper, 400, 290, 160, 80))
    # Unrelated hover changes must leave glass pixels stable.
    move(240, 230)
    hover = capture('hover')
    record('Hover preserves cached glass without accumulating tint',
           region(hover, 400, 188, 90, 16) == region(wallpaper, 400, 188, 90, 16))
    click(898, 197)
    capture('closed')
    return {'passed': all(record['passed'] for record in records), 'checks': records}
