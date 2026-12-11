#!/usr/bin/env python3
"""Exercise real Explorer non-client input through QEMU's VirtIO pointer."""
import json
import struct
import time
import zlib


def write_png(path, pixels, width, height):
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    rows = b''.join(b'\0' + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
    path.write_bytes(b'\x89PNG\r\n\x1a\n'
                     + chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
                     + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b''))


def check(qmp, out, screen):
    width, height = screen['width'], screen['height']
    records = []

    def key(name):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name})
        time.sleep(.15)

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
        path = out / ('window-' + name + '.ppm')
        previous = None
        stable = 0
        for _ in range(100):
            time.sleep(.4)
            qmp.call('screendump', filename=str(path))
            current = path.read_bytes()
            stable = stable + 1 if current == previous else 0
            if stable >= 2:
                pixels = current[-width * height * 3:]
                # Keep evidence compact; the raw screenshot is only needed while polling.
                write_png(path.with_suffix('.png'), pixels, width, height)
                path.unlink()
                return pixels
            previous = current
        raise RuntimeError('Window did not finish painting: ' + name)

    def record(name, actual, expected):
        passed = actual == expected
        records.append({'name': name, 'actual': actual, 'expected': expected, 'passed': passed})
        (out / 'window-checks.json').write_text(json.dumps(records, indent=2) + '\n')
        if not passed:
            raise RuntimeError(f'Window check {name}: {actual} != {expected}')

    def geometry(name):
        pixels = capture(name)
        # cmd.exe paints its real client area #0c0c0c. Infer the outer frame
        # from this rectangle, so changes are checked independently of shell state.
        points = []
        ink = b'\x0c\x0c\x0c'
        for y in range(height - 40):
            row = pixels[y * width * 3:(y + 1) * width * 3]
            xs = [x for x in range(width) if row[x * 3:x * 3 + 3] == ink]
            if len(xs) > 150:
                points.append((min(xs), max(xs), y))
        if not points:
            return None
        left = min(p[0] for p in points)
        right = max(p[1] for p in points)
        top, bottom = points[0][2], points[-1][2]
        return (left - 6, top - 31, right - left + 13, bottom - top + 38)

    def drag(start, end):
        move(*start)
        button(True)
        # Cross the original frame while held to exercise pointer capture.
        for step in range(1, 5):
            move(*(a + (b - a) * step // 4 for a, b in zip(start, end)))
        button(False)
        move(width - 25, height - 75)

    def launch():
        key('esc')
        click(26, height - 20)
        capture('start')
        for char in 'cmd':
            key(char)
        capture('search')
        key('ret')
        return geometry('opened')

    initial = launch()
    if initial is None:
        raise RuntimeError('Start search did not launch Command Prompt')
    x, y, w, h = initial
    # Switching away from each native resize cursor must restore every pixel
    # of its former footprint, including the area before the pointer hotspot.
    for name, point in [
        ('horizontal', (x, y + h // 2)),
        ('vertical', (x + w // 2, y)),
        ('nwse', (x, y)),
        ('nesw', (x + w - 1, y)),
    ]:
        move(width - 25, height - 75)
        before = capture('cursor-' + name + '-before')
        move(*point)
        hover = capture('cursor-' + name + '-hover')
        record(name + ' resize cursor visible', sum(a != b for a, b in zip(before, hover)) > 40, True)
        move(width - 25, height - 75)
        after = capture('cursor-' + name + '-after')
        def footprint(data):
            left, right = max(0, point[0] - 32), min(width, point[0] + 32)
            return b''.join(data[(row * width + left) * 3:(row * width + right) * 3]
                            for row in range(max(0, point[1] - 32), min(height, point[1] + 32)))
        record(name + ' cursor leaves no trail', footprint(before) == footprint(after), True)

    # All eight handles must resize, rather than move the whole window.
    for name, point, delta, expected in [
        ('left', (x, y + h // 2), (-32, 0), (x - 32, y, w + 32, h)),
        ('right', (x + w - 1, y + h // 2), (32, 0), (x, y, w + 32, h)),
        ('top', (x + w // 2, y), (0, -24), (x, y - 24, w, h + 24)),
        ('bottom', (x + w // 2, y + h - 1), (0, 24), (x, y, w, h + 24)),
        ('top-left', (x, y), (-32, -24), (x - 32, y - 24, w + 32, h + 24)),
        ('top-right', (x + w - 1, y), (32, -24), (x, y - 24, w + 32, h + 24)),
        ('bottom-left', (x, y + h - 1), (-32, 24), (x - 32, y, w + 32, h + 24)),
        ('bottom-right', (x + w - 1, y + h - 1), (32, 24), (x, y, w + 32, h + 24)),
    ]:
        end = (point[0] + delta[0], point[1] + delta[1])
        drag(point, end)
        record(name, geometry(name), expected)
        drag(end, point)
        record(name + ' restore', geometry(name + '-restore'), initial)

    # Shrinking past the opposite edge clamps size while keeping right/bottom fixed.
    drag((x, y), (x + w - 10, y + h - 10))
    minimum = (x + w - 240, y + h - 120, 240, 120)
    record('minimum size and fixed opposite corner', geometry('minimum'), minimum)
    drag((minimum[0], minimum[1]), (x, y))
    record('resize resumes after minimum', geometry('minimum-restore'), initial)
    move(15, height - 100)
    record('release clears capture', geometry('released'), initial)

    # The visual button positions must match hit testing after each geometry change.
    def maximized_client(name):
        pixels = capture(name)
        rows = [row for row in range(height - 40)
                if pixels[row * width * 3:row * width * 3 + 3] == b'\x0c\x0c\x0c'
                and pixels[(row * width + width - 1) * 3:(row * width + width) * 3] == b'\x0c\x0c\x0c']
        return (rows[0], rows[-1]) if rows else None

    click(x + w - 64, y + 11)
    record('maximize visible client', maximized_client('maximized'), (23, height - 41))
    drag((0, height // 2), (35, height // 2))
    record('maximized frame cannot resize', maximized_client('maximized-border'), (23, height - 41))
    click(width - 64, 11)
    record('restore', geometry('restored'), initial)
    click(x + w - 93, y + 11)
    record('minimize', geometry('minimized'), None)
    click(140, height - 20)
    record('taskbar restore', geometry('taskbar-restore'), initial)
    # Rendering must preserve signed origins rather than clamp the window to x=0.
    drag((x + 70, y + 14), (40, y + 14))
    # Move back before checking geometry, since the oracle assumes an unclipped client.
    clipped = capture('partially-offscreen')
    pixel = lambda data, px, py: tuple(data[(py * width + px) * 3:(py * width + px) * 3 + 3])
    record('offscreen client uses signed origin', pixel(clipped, 2, y + 100), (12, 12, 12))
    close_x = -30 + w - 28
    red = pixel(clipped, close_x, y + 5)
    record('offscreen close button follows window', red[0] > red[1] + 25 and red[0] > red[2] + 25, True)
    drag((40, y + 14), (x + 70, y + 14))
    record('caption drag from offscreen', geometry('back-onscreen'), initial)
    click(x + w - 28, y + 11)
    record('close', geometry('closed'), None)
    return {'passed': all(r['passed'] for r in records), 'checks': records}
