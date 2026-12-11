#!/usr/bin/env python3
"""Compare actual QEMU scanout to CPU pixels and detect persistent cursor trails."""
import json
import pathlib
import re
import time


def check(qmp, out, screen, serial_path, phase):
    width, height = screen['width'], screen['height']
    path = out / (phase + '-display-integrity.ppm')
    records = []

    def capture(name):
        destination = out / (phase + '-' + name + '.ppm')
        previous = None
        for _ in range(50):
            qmp.call('screendump', filename=str(destination))
            pixels = destination.read_bytes()[-width * height * 3:]
            if pixels == previous:
                return pixels
            previous = pixels
            time.sleep(.1)
        raise RuntimeError(phase + ' display never settled')

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height - 1)}}])

    # Inspect the producer's actual high kernel mapping, rather than trusting
    # that a colorful frame or a roundtrip through two equally wrong positions
    # proves correct presentation. This catches lost GOP page offsets and the
    # stale six-pixel strip at the right edge. The top-right region has no shell
    # controls, animation or clock; park the software cursor elsewhere.
    move(width // 2, 120)
    time.sleep(.5)
    shown = capture('scanout')
    serial = serial_path.read_text(errors='replace')
    geometry = re.findall(r'\[DESKHOST\] fb addr=0x([0-9a-f]+) w=0x([0-9a-f]+) h=0x([0-9a-f]+) pitch=0x([0-9a-f]+) bpp=0x([0-9a-f]+)', serial)
    if not geometry:
        raise RuntimeError('Desktop framebuffer diagnostic missing')
    base, fw, fh, pitch, bpp = (int(value, 16) for value in geometry[-1])
    if (fw, fh, bpp) != (width, height, 32):
        raise RuntimeError('Unexpected framebuffer geometry')
    memory = out / (phase + '-cpu-framebuffer.bin')
    reply = qmp.call('human-monitor-command', **{'command-line': f'memsave 0x{base:x} {pitch * height} "{memory}"'})
    if reply.strip() or not memory.exists():
        raise RuntimeError('Cannot read CPU framebuffer: ' + reply)
    cpu = memory.read_bytes()
    differences = 0
    for y in range(0, min(200, height // 3)):
        for x in range(width * 3 // 4, width):
            offset = y * pitch + x * 4
            expected = bytes((cpu[offset + 2], cpu[offset + 1], cpu[offset]))
            index = (y * width + x) * 3
            differences += shown[index:index + 3] != expected
    records.append({'name': 'scanout matches CPU pixels through right edge',
                    'different_pixels': differences, 'passed': differences == 0})
    if differences:
        (out / (phase + '-display-integrity.json')).write_text(json.dumps(records, indent=2) + '\n')
        raise RuntimeError(f'{phase}: {differences} scanout pixels differ from CPU framebuffer')

    home = (width // 2, 120)
    baseline = capture('cursor-clean')
    # Many overlapping moves in BOTH directions: a single distant A/B/A move
    # can hide a persistent partial arrow created before the baseline capture.
    paths = [
        [(x, 120) for x in range(width // 2, width - 1, 5)],
        [(x, 120) for x in range(width - 1, 0, -5)],
        [(width - 1, y) for y in range(0, height - 1, 7)],
        [(0, y) for y in range(height - 1, 0, -7)],
        [(0, 0), (width - 1, 0), (width - 1, height - 1), (0, height - 1)],
    ]
    # Left-edge Explorer icons hover below y=120. Returning home clears any
    # transient hover before comparing every pixel above the clock/taskbar.
    for index, points in enumerate(paths):
        for x, y in points:
            move(x, y)
            time.sleep(.025)
        move(*home)
        time.sleep(.7)
        after = capture(f'cursor-path-{index}')
        cutoff = (height - 48) * width * 3
        differences = sum(baseline[i:i + 3] != after[i:i + 3] for i in range(0, cutoff, 3))
        records.append({'name': f'cursor path {index} restores background',
                        'events': len(points), 'different_pixels': differences,
                        'passed': differences == 0})
        (out / (phase + '-display-integrity.json')).write_text(json.dumps(records, indent=2) + '\n')
        if differences:
            raise RuntimeError(f'{phase}: cursor path {index} left {differences} changed pixels')
    return {'passed': True, 'checks': records}
