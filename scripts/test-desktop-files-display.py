#!/usr/bin/env python3
"""Exercise Desktop provider sync, Shell New and real GPU mode rollback in QEMU."""
import argparse
import importlib.util
import json
import pathlib
import time
from types import SimpleNamespace
from PIL import Image
ROOT = pathlib.Path(__file__).resolve().parents[1]
DISPLAY_ONLY = False

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

boot = module('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
session = module('desktop_checks', ROOT / 'scripts/test-session-controls.py')

def login(qmp, *_):
    qmp.call('human-monitor-command', **{'command-line': 'sendkey ret 50'})
    return {'passed': True}

def check(qmp, out, _screen, *_):
    serial_path = out / 'serial.log'
    records = []
    dimensions = [1024, 768]
    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 35'})
        time.sleep(.12)
    def text(value):
        mapping = {' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                   '-': 'minus', '>': 'shift-dot', '"': 'shift-apostrophe', '_': 'shift-minus'}
        for char in value:
            key(mapping.get(char, ('shift-' + char.lower()) if char.isupper() else char))
    def click(x, y, button='left'):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (dimensions[0]-1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (dimensions[1]-1)}}])
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': button, 'down': down}}])
            time.sleep(.2)
    def capture(name):
        time.sleep(.6)
        path = out / (name + '.ppm')
        qmp.call('screendump', filename=str(path))
        with Image.open(path) as im:
            dimensions[:] = im.size
            result = im.copy()
            im.save(path.with_suffix('.png'))
        path.unlink()
        return result
    def record(name, passed):
        records.append({'name': name, 'passed': bool(passed)})
        (out / 'desktop-files-display-checks.json').write_text(json.dumps(records, indent=2))
        print(name, bool(passed), flush=True)
        if not passed:
            raise RuntimeError(name)
    def desktop_visible(im):
        # A scanout resize alone can succeed while presentation remains black.
        # Demand real desktop pixels as well as the requested monitor geometry.
        sample = im.convert('RGB').resize((80, 60))
        return sum(max(pixel) > 30 for pixel in sample.get_flattened_data()) > 2400
    def capture_mode(name, expected):
        deadline = time.monotonic() + 8
        while True:
            im = capture(name)
            if im.size == expected and desktop_visible(im) or time.monotonic() >= deadline:
                return im
    def launch(name):
        click(26, dimensions[1]-20)
        text(name)
        time.sleep(.5)
        key('ret')
        time.sleep(.7)
    def command(value):
        text(value)
        key('ret')
        time.sleep(.5)
    key('esc')
    if not DISPLAY_ONLY:
        base = capture('desktop-before-files')
        launch('cmd')
        command(r'echo synced > C:\Users\Administrator\Desktop\synced.txt')
        key('alt-f4')
        created = capture('desktop-external-create')
        cell = (12, 396, 108, 492)
        def changed_pixels(a, b, crop):
            return sum(x != y for x, y in zip(a.crop(crop).getdata(), b.crop(crop).getdata()))
        record('cmd-create-appears-without-refresh', changed_pixels(base, created, cell) > 250)
        launch('cmd')
        command(r'del C:\Users\Administrator\Desktop\synced.txt')
        key('alt-f4')
        # Provider polling is bounded but asynchronous; an immediate screenshot
        # can still show the previous projection under TCG load.
        deadline = time.monotonic() + 5
        while True:
            deleted = capture('desktop-external-delete')
            if changed_pixels(base, deleted, cell) < 30 or time.monotonic() >= deadline:
                break
        record('cmd-delete-disappears-without-refresh', changed_pixels(base, deleted, cell) < 30)
        # New submenu anchored at (400,250), New row starts at 387.
        click(400, 250, 'right')
        click(470, 399)
        capture('desktop-new-submenu')
        click(660, 467)  # Text Document, submenu third row.
        capture('desktop-new-rename')
        key('ctrl-a')
        text('from-new.txt')
        key('ret')
        created = capture('desktop-new-file-created')
        record('new-text-creates-desktop-icon', changed_pixels(base, created, cell) > 250)
        # A real Explorer mutation shares the same Desktop projection.
        launch('explorer')
        key('ctrl-l');key('ctrl-a');text(r'C:\Users\Administrator\Desktop');key('ret')
        capture('explorer-desktop-directory')
        click(300, 146)  # Explorer toolbar: New folder.
        capture('explorer-new-folder')
        key('alt-f4')
        folders = capture('desktop-explorer-new-folder')
        record('explorer-create-appears-on-desktop', changed_pixels(created, folders, (12,492,108,588)) > 250)
    # Open Screen Resolution from the real desktop context menu.
    click(400, 250, 'right');click(470, 429)
    capture('resolution-settings')
    # The navigation toolbar is part of the native settings client. Select
    # relative to the 700x500 window opened by the desktop context menu.
    click(330, 331);capture('resolution-mode-list')
    key('up');key('ret');click(790, 540)
    low = capture_mode('resolution-800x600', (800,600))
    record('gpu-scanout-really-resizes-800x600', low.size == (800,600))
    record('desktop-remains-visible-after-low-mode', desktop_visible(low))
    deadline = time.monotonic()+20
    while time.monotonic()<deadline:
        im=capture('resolution-timeout-current')
        if im.size==(1024,768):break
        time.sleep(.7)
    record('unconfirmed-mode-reverts-after-deadline', dimensions==[1024,768])
    # The driver reports 1920x1080 at index 13; keyboard navigation also
    # exercises list scrolling without depending on a fixed visible row count.
    click(330,331)
    for _ in range(12):key('down')
    capture('resolution-mode-list-scrolled')
    key('ret');click(790,540)
    high=capture_mode('resolution-1920x1080', (1920,1080))
    record('gpu-scanout-really-resizes-1920x1080',high.size==(1920,1080))
    record('desktop-remains-visible-after-high-mode',desktop_visible(high))
    click(580,360)  # Revert confirmation.
    reverted=capture('resolution-explicit-revert')
    record('pointer-and-revert-work-after-resize',reverted.size==(1024,768))
    # Keyboard navigation must cross the console decoder before reaching the
    # ComboBox. Then exercise persistence on the same disposable guest disk.
    click(330,331);key('up');key('ret');click(790,540)
    low=capture_mode('resolution-keyboard-800x600', (800,600))
    record('keyboard-selects-real-display-mode',low.size==(800,600))
    click(400,360)  # Keep changes.
    kept=capture('resolution-kept')
    record('keep-preserves-applied-mode',kept.size==(800,600))
    record('keep-completes-disk-writeback', '[DISPLAY] saved mode persisted' in serial_path.read_text(errors='replace'))
    key('alt-f4')
    offset=serial_path.stat().st_size
    qmp.call('system_reset')
    deadline=time.monotonic()+180
    selected=entered=False
    while time.monotonic()<deadline:
        serial=serial_path.read_bytes()[offset:].decode(errors='replace')
        if any(marker in serial for marker in ('[FATAL] bugcheck','[EXPLORER] panic','KERNEL PANIC:')):
            raise RuntimeError('Guest failed while restoring saved display mode')
        if not selected and '[BOOT] keyboard wait timeout' in serial:
            key('ret');selected=True
        if not entered and '[LOGONUI] assets loaded' in serial:
            key('ret');entered=True
        if '[EXPLORER] desktop frame ready' in serial:
            break
        time.sleep(.25)
    restored=capture('resolution-restored-after-reboot')
    record('keep-restores-real-mode-after-reboot',entered and restored.size==(800,600)
           and '[DISPLAY] saved mode restored' in serial_path.read_bytes()[offset:].decode(errors='replace'))
    return {'passed': True, 'checks': records}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir',type=pathlib.Path,required=True)
    parser.add_argument('--output',type=pathlib.Path,required=True)
    parser.add_argument('--display-only', action='store_true', help='Isolate GPU mode switching from filesystem checks')
    args=parser.parse_args()
    global DISPLAY_ONLY
    DISPLAY_ONLY = args.display_only
    boot.check_login_ui=login;boot.check_start_menu=check;boot.check_shell_ui=lambda *_:{'passed':True}
    options=SimpleNamespace(output=args.output,images_dir=args.images_dir,timeout=240,cpus=4,gpu='virtio',format='ntfs',launcher='qemu',input_rounds=1,shell_ui=True,allow_reboot=True)
    return 0 if boot.run('x86_64',options) else 1

if __name__=='__main__':raise SystemExit(main())
