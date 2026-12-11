#!/usr/bin/env python3
"""Verify wallpaper previews, placement, cancellation and durable profile settings.

Only the boot harness's disposable disk copy is writable. Screenshot comparisons
check visible desktop pixels; they do not claim Windows 7 Aero pixel equivalence.
"""
import argparse
import importlib.util
import json
import pathlib
import time
from types import SimpleNamespace
from PIL import Image

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


def check(qmp, out, screen, *_):
    width, height = screen['width'], screen['height']
    records = []

    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 40'})
        time.sleep(.15)

    def click(x, y, button='left'):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (width-1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (height-1)}}])
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': button, 'down': down}}])
            time.sleep(.25)

    def capture(name):
        path = out / (name + '.ppm')
        previous, stable = None, 0
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            time.sleep(.8)
            qmp.call('screendump', filename=str(path))
            data = path.read_bytes()
            stable = stable + 1 if data == previous else 0
            previous = data
            if stable >= 3:
                with Image.open(path) as image:
                    image.save(path.with_suffix('.png'))
                    return image.convert('RGB')
        raise RuntimeError('Desktop background did not finish painting: ' + name)

    def record(name, passed):
        records.append({'name': name, 'passed': bool(passed)})
        (out / 'background-checks.json').write_text(json.dumps(records, indent=2) + '\n')
        print(name, bool(passed), flush=True)
        if not passed:
            raise RuntimeError(name)

    def wallpaper(image):
        return image.crop((820, 160, 1000, 650)).tobytes()

    def different(a, b):
        return sum(x != y for x, y in zip(wallpaper(a), wallpaper(b))) > 20000

    def settings_visible(image):
        sample = image.crop((148, 153, 164, 200))
        return sample.getextrema() == ((255, 255),) * 3

    def open_background():
        click(500, 160, 'right')
        capture('desktop-context-menu')
        click(550, 364)
        page = capture('personalization')
        record('Personalize opens its window', settings_visible(page))
        click(240, 541)
        gallery = capture('desktop-background-gallery')
        # Real decoded photographs in the first visible thumbnail, rather than
        # a blank background or a static image of the whole settings page.
        tile = gallery.crop((176, 256, 288, 326))
        record('Installed JPEG thumbnail is displayed', len(set(tile.get_flattened_data())) > 100)

    key('esc')
    baseline = capture('background-initial')
    open_background()
    click(220, 280)
    preview = capture('background-preview')
    record('Selecting a picture changes desktop pixels', different(baseline, preview))
    click(210, 510)
    capture('picture-position-list')
    click(210, 462)  # Tile, fourth entry.
    tiled = capture('background-tile')
    record('Picture position changes desktop pixels', different(preview, tiled))
    click(730, 569)
    cancelled = capture('background-cancelled')
    record('Cancel restores the previous background', wallpaper(cancelled) == wallpaper(baseline))
    open_background()
    click(220, 280)
    capture('background-before-save')
    click(610, 569)
    saved = capture('background-saved')
    record('Save closes settings and keeps the new picture', different(baseline, saved) and not settings_visible(saved))

    serial = out / 'serial.log'
    before = serial.read_text(errors='replace').count('[EXPLORER] desktop frame ready')
    qmp.call('system_reset')
    deadline = time.monotonic() + 180
    last_key = 0
    while time.monotonic() < deadline:
        text = serial.read_text(errors='replace')
        if text.count('[EXPLORER] desktop frame ready') > before:
            break
        if time.monotonic() - last_key > 2:
            key('ret')
            last_key = time.monotonic()
        time.sleep(.5)
    else:
        raise RuntimeError('Machine failed to return to desktop after reset')
    restored = capture('background-after-reset')
    record('Saved wallpaper survives a machine reset', wallpaper(restored) == wallpaper(saved))
    return {'passed': True, 'checks': records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    original = boot.command_for

    def command(*arguments, **kwargs):
        cmd = original(*arguments, **kwargs)
        # command_for always receives a temporary disk_copy from run().
        cmd = [arg.replace(',snapshot=on', '') if ',id=hd0,' in arg else arg for arg in cmd]
        cmd.remove('-no-reboot')
        return cmd

    boot.command_for = command
    boot.check_start_menu = check
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir,
                              timeout=300, cpus=4, gpu='virtio', format='ntfs',
                              launcher='qemu', input_rounds=1)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
