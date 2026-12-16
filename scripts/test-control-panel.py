#!/usr/bin/env python3
"""Exercise the English Aero Control Panel and real display rollback in QEMU."""
import argparse
import importlib.util
import json
import pathlib
import time
from types import SimpleNamespace
from PIL import Image

ROOT = pathlib.Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


boot = module('control_boot', 'test-desktop-boot.py')
session = module('control_checks', 'test-session-controls.py')


def login(qmp, *_):
    qmp.call('human-monitor-command', **{'command-line': 'sendkey ret 50'})
    return {'passed': True}


def check(qmp, out, _screen, *_):
    c = session.Checks(qmp, out)
    dimensions = [1024, 768]

    def capture(name):
        time.sleep(.7)
        path = out / (name + '.ppm')
        qmp.call('screendump', filename=str(path))
        with Image.open(path) as im:
            dimensions[:] = im.size
            result = im.copy()
            im.save(path.with_suffix('.png'))
        return result

    def click(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // (dimensions[0]-1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // (dimensions[1]-1)}}])
        for down in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.18)

    def mode(name, expected):
        deadline = time.monotonic() + 9
        while True:
            im = capture(name)
            visible = sum(max(p) > 30 for p in im.convert('RGB').resize((80,60)).getdata()) > 2400
            if im.size == expected and visible:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('Mode/presentation failed: ' + name)
        c.record(name, True)
        return im

    c.key('esc')
    # Open the actual desktop Control Panel icon. All following page transitions
    # must retain its (130,90) window origin and the same caption buttons.
    click(45, 330)
    c.key('ret')
    c.label('english-category-shortcut', "Review your computer's status", 263, 256, maximum=225)
    capture('control-panel-category')
    click(318, 241)
    categories = (
        ('system-and-security', 207, 'Action Center', 'Review your computer’s status and resolve issues'),
        ('network-and-internet', 231, 'Network and Sharing Center', 'View network status and tasks'),
        ('hardware-and-sound', 255, 'Devices and Printers', 'Add a device'),
        ('programs', 279, 'Programs and Features', 'Uninstall a program'),
        ('user-accounts', 303, 'User Accounts', 'Change your account picture'),
        ('appearance', 337, 'Personalization', 'Change the theme'),
        ('clock-language-region', 371, 'Date and Time', 'Set the time and date'),
        ('ease-of-access', 405, 'Ease of Access Center', 'Let Windows suggest settings'),
    )
    for name, y, heading, task in categories:
        click(195, y)
        c.label('category-heading-' + name, heading, 370, 172, maximum=225, size=15)
        c.label('category-task-' + name, task, 370, 192, maximum=225, size=12)
    # Return to the top-level page to keep the navigation history used below.
    click(195, 176)
    click(318, 241)
    capture('control-panel-system-and-security')
    click(395, 306)
    c.label('system-information', 'View basic information about your computer', 376, 174, maximum=225)
    c.label('live-system-processor-count', 'x64 · 4 logical processors', 554, 420)
    capture('control-panel-system')
    click(212, 310)
    c.label('advanced-properties', 'Performance', 176, 239)
    capture('control-panel-properties-advanced')
    click(370, 196)
    c.label('hardware-properties', 'Device Manager', 176, 241)
    click(220, 284)
    # Embedded Device Manager returns to the same property page.
    capture('control-panel-device-manager')
    c.key('alt-left')
    c.label('back-from-device-manager', 'Device Manager', 176, 241)
    click(220, 196)
    c.label('computer-name-properties', 'Full computer name:', 176, 286)
    capture('control-panel-properties-computer-name')
    click(800, 196)
    c.label('remote-properties', 'Remote Assistance', 176, 241)
    click(640, 196)
    c.label('system-protection-properties', 'Protection Settings', 176, 286)
    c.key('alt-left')
    c.label('tabs-share-one-history-entry', 'View basic information about your computer', 376, 174, maximum=225)
    c.key('alt-right')
    c.label('forward-restores-selected-tab', 'Protection Settings', 176, 286)
    c.key('alt-left')
    c.key('alt-left')
    c.key('alt-left')
    c.label('back-to-category', "Review your computer's status", 263, 256, maximum=225)
    # View-by menu and English search must remain in this window.
    click(865, 183)
    click(825, 237)
    c.label('large-icons-selected', 'Large icons', 826, 177, maximum=225, size=12)
    capture('control-panel-large-icons')
    click(865, 183)
    click(825, 263)
    c.label('small-icons-selected', 'Small icons', 826, 177, maximum=225, size=12)
    capture('control-panel-small-icons')
    c.key('alt-left')
    c.label('back-restores-large-icons', 'Large icons', 826, 177, maximum=225, size=12)
    c.key('alt-right')
    c.label('forward-restores-small-icons', 'Small icons', 826, 177, maximum=225, size=12)
    c.key('alt-left')
    click(750, 138)
    for char in 'resolution':
        c.key(char)
    c.key('ret')
    c.label('english-search-result', 'Screen Resolution', 444, 255, maximum=225, size=16)
    click(494, 266)
    c.label('screen-resolution', 'Change the appearance of your display', 196, 172, maximum=225)
    capture('control-panel-resolution')
    # Breadcrumb geometry is shared with its hit regions; Back/Forward are real
    # console Alt+arrow sequences as well as the Aero toolbar arrows.
    click(820, 382)
    c.label('advanced-display-page', 'Adapter:    Current system display driver', 241, 256)
    click(153, 138)
    c.label('toolbar-back-to-resolution', 'Change the appearance of your display', 196, 172, maximum=225)
    click(183, 138)
    c.label('toolbar-forward-to-adapter', 'Adapter:    Current system display driver', 241, 256)
    c.key('alt-left')
    click(280, 410)
    c.label('text-size-page', 'You can change the size of text and other items on your screen.', 166, 261)
    c.key('alt-left')
    click(280, 432)
    c.label('resolution-help-page', 'Resolution determines the number of pixels on your screen.', 171, 271)
    c.key('alt-left')
    # Identify paints a transient desktop overlay, not a made-up monitor entry.
    before = capture('identify-before')
    click(825, 253)
    identified = capture('identify-visible')
    c.record('identify-shows-desktop-overlay', before.crop((442,304,582,464)).tobytes() != identified.crop((442,304,582,464)).tobytes())
    time.sleep(2)
    # Real driver mode changes: explicit rollback, deadline rollback, and Keep.
    def apply_low():
        click(310, 351)
        c.key('up')
        c.key('ret')
        click(870, 660)

    apply_low()
    mode('display-applied-800x600', (800,600))
    c.key('esc')
    mode('display-explicit-rollback', (1024,768))
    apply_low()
    mode('display-awaiting-timeout', (800,600))
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        im = capture('display-timeout-current')
        if im.size == (1024,768):
            break
        time.sleep(.5)
    c.record('display-timeout-restores-mode', dimensions == [1024,768])
    apply_low()
    mode('display-before-keep', (800,600))
    c.key('ret')
    mode('display-kept', (800,600))
    serial_path = out / 'serial.log'
    c.record('display-preference-persisted', '[DISPLAY] saved mode persisted' in serial_path.read_text(errors='replace'))
    # Closing once must expose the desktop, without intermediate System/CP windows.
    c.key('alt-f4')
    desktop = capture('single-close-returns-to-desktop')
    c.record('links-did-not-create-extra-windows', desktop.getpixel((400,200)) != (255,255,255))
    offset = serial_path.stat().st_size
    qmp.call('system_reset')
    deadline = time.monotonic()+180
    selected = entered = False
    while time.monotonic() < deadline:
        serial = serial_path.read_bytes()[offset:].decode(errors='replace')
        if any(marker in serial for marker in ('[FATAL] bugcheck','[EXPLORER] panic','KERNEL PANIC:')):
            raise RuntimeError('Guest failed during display preference reboot')
        if not selected and '[BOOT] keyboard wait timeout' in serial:
            c.key('ret'); selected = True
        if not entered and '[LOGONUI] assets loaded' in serial:
            c.key('ret'); entered = True
        if '[EXPLORER] desktop frame ready' in serial:
            break
        time.sleep(.25)
    mode('display-restored-after-reboot', (800,600))
    c.record('saved-mode-reloaded-on-boot', entered and '[DISPLAY] saved mode restored' in serial_path.read_bytes()[offset:].decode(errors='replace'))
    (out / 'control-panel-checks.json').write_text(json.dumps(c.records, indent=2)+'\n')
    return {'passed': True, 'checks': c.records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    boot.check_login_ui = login
    boot.check_start_menu = check
    boot.check_shell_ui = lambda *_: {'passed': True}
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=300,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=True, allow_reboot=True, memory_gib=4)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
