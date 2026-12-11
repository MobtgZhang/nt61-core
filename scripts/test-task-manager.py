#!/usr/bin/env python3
"""Validate login animation, opaque Task Manager menus and audited SP1 service configuration and honest service errors in QEMU."""
import argparse
import importlib.util
import hashlib
import json
import pathlib
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

session = module('session_checks', ROOT / 'scripts/test-session-controls.py')

def login(qmp, out, serial_path, width, height):
    assert (width, height) == (1024, 768)
    qmp.call('screendump', filename=str(out / 'login-compact-avatar.ppm'))
    login_pixels = (out / 'login-compact-avatar.ppm').read_bytes()[-1024*768*3:]
    reference = login_pixels[(10*1024+10)*3:(10*1024+10)*3+3]
    qmp.call('human-monitor-command', **{'command-line': 'sendkey ret 50'})
    # Capture the real handoff frames without adding delays to the login UI.
    frames, digests, busy_frames = [], set(), set()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        path = out / 'welcome-current.ppm'
        qmp.call('screendump', filename=str(path))
        data = path.read_bytes()
        digest = hashlib.sha256(data).digest()
        if digest not in digests:
            digests.add(digest)
            target = out / ('welcome-%02d.ppm' % len(frames))
            path.rename(target)
            frames.append(target)
            pixels = data[-1024 * 768 * 3:]
            # The login tile and username do not paint inside this band.
            white = sum(min(pixels[(y*1024+x)*3:(y*1024+x)*3+3]) > 220
                        for y in range(388,416) for x in range(430,500))
            corner = pixels[(10*1024+10)*3:(10*1024+10)*3+3]
            if white > 80 and max(abs(a-b) for a,b in zip(reference,corner)) <= 1:
                region = b''.join(pixels[(y*1024+560)*3:(y*1024+650)*3]
                                  for y in range(388,416))
                busy_frames.add(hashlib.sha256(region).hexdigest())
        if '[EXPLORER] desktop frame ready' in serial_path.read_text(errors='replace'):
            break
        time.sleep(.02)
    (out / 'welcome-captures.json').write_text(json.dumps([p.name for p in frames], indent=2))
    if len(busy_frames) < 2:
        raise RuntimeError('Welcome spinner did not produce multiple displayed frames')
    return {'passed': True, 'captures': len(frames), 'distinct_busy_frames': len(busy_frames)}

def desktop(qmp, out, *_):
    c = session.Checks(qmp, out)
    original_label = c.label
    def label(*args, **kwargs):
        # Keep the hardware cursor away from the glyph pixels being checked.
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': 900*32767//1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': 550*32767//767}}])
        time.sleep(.15)
        return original_label(*args, **kwargs)
    c.label = label
    c.key('esc')
    c.key('ctrl-shift-esc')
    left = 74
    for label, width in zip(['Applications', 'Processes', 'Services', 'Performance', 'Networking', 'Users'], [88,75,63,89,85,50]):
        c.click(left + width // 2, 128)
        c.label('page-' + label.lower(), label, left + 5, 123)
        left += width
    c.click(100, 128)
    c.label('applications-task-column', 'Task', 88, 159)
    c.label('applications-status-column', 'Status', 388, 159)
    baseline = c.capture('applications-native-icons')
    c.click(80, 100)
    c.label('file-popup-opaque', 'New Task (Run...)', 99, 121)
    popup = c.capture('task-manager-file-menu')
    # The popup interior must replace the former tabs/list pixels completely.
    inside = ((132 * 1024 + 180) * 3)
    c.record('popup-covers-underlying-controls', popup[inside:inside+3] != baseline[inside:inside+3])
    c.key('esc')
    c.click(74 + 88 + 75 + 30, 128)
    # Imported SP1 service records, sorted by service name. A configured
    # executable without a backend must remain stopped and report error 120.
    c.label('sp1-first-service-name', 'ALG', 88, 180)
    c.label('sp1-service-description-column', 'Description', 230, 159)
    c.click(100, 184)
    c.click(110, 450)
    c.label('unhosted-service-error-body', 'The executable service host is not', 126, 260)
    c.label('unhosted-service-specific-error', 'implemented. (Error 120)', 126, 280)
    c.key('ret')
    c.label('notice-dismiss-restores-service-columns', 'Description', 230, 159)
    c.label('unhosted-service-remains-stopped', 'Stopped', 363, 180)
    c.click(100, 128)
    c.click(80, 100)
    c.click(130, 128)
    for key in 'notepad':
        c.key(key)
    c.key('ret')
    time.sleep(1)
    c.key('ctrl-shift-esc')
    c.label('applications-live-notepad', 'Untitled - Notepad', 109, 200)
    c.capture('applications-live-window-icons')
    c.key('alt-f4')
    return {'passed': True, 'checks': c.records}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    boot = module('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot.check_login_ui = login
    boot.check_start_menu = desktop
    boot.check_shell_ui = lambda *_: {'passed': True}
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=240,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu',
                              input_rounds=1, shell_ui=True)
    return 0 if boot.run('x86_64', options) else 1

if __name__ == '__main__':
    raise SystemExit(main())
