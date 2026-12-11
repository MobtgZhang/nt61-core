#!/usr/bin/env python3
"""Create a real SAM user through Control Panel and switch desktops in QEMU.

All disk mutations use the boot harness's disposable snapshot. The password
below is a public test fixture, never a host credential.
"""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]
AUTHENTICATED = '[LOGON] interactive session 1 authenticated'
STANDARD_PASSWORD = 'fixture7'


class AccountCheckError(RuntimeError):
    pass


def create_standard_account(key, text, click, verify):
    key('esc')
    click(26, 748)
    click(340, 376)
    verify('control-panel-entry', "Adjust your computer's settings", 158, 166, size=16)
    click(560, 253)
    verify('account-list', 'Choose the account you would like to change', 184, 164, size=16)
    click(234, 447)
    verify('create-account-page', 'Name the account and choose an account type', 184, 164, size=16)
    text('discard')
    click(102, 128)
    verify('create-back-to-manage', 'Choose the account you would like to change', 184, 164, size=16)
    click(234, 447)
    verify('create-clears-unsubmitted-name', 'New account name', 188, 216, dark_limit=145)
    text('discard')
    click(730, 476)
    verify('create-cancel-to-manage', 'Choose the account you would like to change', 184, 164, size=16)
    click(234, 447)
    text('alice')
    key('ret')
    verify('sam-create-account', 'Your changes have been saved.', 184, 534)
    verify('created-account-listed', 'alice', 265, 280, size=16)
    verify('created-account-is-standard', 'Standard user', 265, 300)


def switch_to_standard_account(qmp, out, records, verify, key, text, click):
    key('ctrl-alt-delete')
    key('s')
    verify('switch-user-gallery', 'alice', 517, 415, True, 140)
    click(580, 350)
    text('wrong')
    key('ret')
    verify('wrong-password-denied', 'The user name or password is incorrect.', 292, 489, True, 460)
    key('ret')
    wait_for_desktop(qmp, out, records)
    key('ctrl-alt-delete')
    click(512, 400)
    verify('standard-password-page', 'Change a password', 372, 279, True)
    key('tab')
    text(STANDARD_PASSWORD)
    key('tab')
    text(STANDARD_PASSWORD)
    key('ret')
    verify('standard-password-saved', 'Your password has been changed.', 292, 489, True)
    key('esc')
    wait_for_desktop(qmp, out, records)
    key('meta_l-l')
    verify('switched-token-and-identity', 'alice', 372, 302, True, 280)
    text(STANDARD_PASSWORD)
    key('ret')
    wait_for_desktop(qmp, out, records)


def wait_for_marker(serial, marker, previous, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        count = serial.read_text(errors='replace').count(marker)
        if count > previous:
            return count
        time.sleep(.2)
    raise AccountCheckError(f'Guest did not report {marker}')


def wait_for_desktop(qmp, out, records):
    width, height = 1024, 768
    rows = [slice((y * width + 3) * 3, (y * width + 34) * 3) for y in range(732, 762)]
    orbs = []
    for path, minimum in ((out / 'desktop.ppm', .90), (out / 'start-orb-hover.ppm', .85)):
        if path.is_file():
            baseline = path.read_bytes()[-width * height * 3:]
            orbs.append((b''.join(baseline[row] for row in rows), minimum))
    path = out / 'standard-desktop.ppm'
    deadline = time.monotonic() + 12
    passed = False
    while time.monotonic() < deadline:
        qmp.call('screendump', filename=str(path))
        frame = path.read_bytes()[-width * height * 3:]
        current = b''.join(frame[row] for row in rows)
        if any(len(current) == len(orb) and sum(a == b for a, b in zip(current, orb)) >= len(orb) * minimum
               for orb, minimum in orbs):
            passed = True
            break
        time.sleep(.25)
    record_check(out, records, 'standard-desktop-ready', passed)


def record_check(out, records, name, passed):
    records.append({'name': name, 'passed': passed})
    (out / 'account-checks.json').write_text(json.dumps(records, indent=2) + '\n')
    print(name, passed, flush=True)
    if not passed:
        raise AccountCheckError('Account check failed: ' + name)


def account_input(qmp):
    def key(value):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 35'})
        time.sleep(.14)

    def text(value):
        for char in value:
            key({' ': 'spc', '.': 'dot', '-': 'minus'}.get(char, char))

    def click(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])
        time.sleep(.16)
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.16)

    return key, text, click


def label_verifier(qmp, out, records):
    masks = {}

    def label(name, value, x, y, light=False, centered_width=None, size=None, dark_limit=90):
        mask_key = (value, size)
        if mask_key not in masks:
            path = out / ('font-' + str(len(masks)) + '.ppm')
            command = [str(ROOT / 'target/debug/application-preview'), '--text', value, str(path)]
            if size is not None:
                command.append(str(size))
            subprocess.run(command, check=True)
            pixels = path.read_bytes()[-640 * 460 * 3:]
            points = [(dx, dy) for dy in range(24) for dx in range(min(600, len(value) * 12))
                      if min(pixels[((dy + 10) * 640 + dx + 10) * 3:((dy + 10) * 640 + dx + 10) * 3 + 3]) > 205]
            masks[mask_key] = points
        points = masks[mask_key]
        assert len(points) > 10
        # Centered text uses the production font's advance, which can be
        # a few pixels wider than its painted bounding box.
        offsets = range(max(0, (centered_width - max(dx for dx, _ in points)) // 2 - 4),
                        max(1, (centered_width - max(dx for dx, _ in points)) // 2 + 3)) if centered_width else [0]
        deadline, passed = time.monotonic() + 12, False
        while time.monotonic() < deadline:
            path = out / (name + '.ppm')
            qmp.call('screendump', filename=str(path))
            pixels = path.read_bytes()[-1024 * 768 * 3:]
            for offset in offsets:
                matched = 0
                for dx, dy in points:
                    at = ((y + dy) * 1024 + x + offset + dx) * 3
                    rgb = pixels[at:at + 3]
                    matched += min(rgb) > 205 if light else (min(rgb) < dark_limit and max(rgb) < 220)
                if matched / len(points) >= .90:
                    passed = True
                    break
            if passed:
                break
            time.sleep(.3)
        record_check(out, records, name, passed)

    return label


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--images-dir', type=pathlib.Path, required=True)
    parser.add_argument('--kvm', action='store_true')
    parser.add_argument('--persist-reboot', action='store_true',
                        help='Write only the disposable disk copy and verify SAM after a machine reset')
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    original = boot.command_for

    def command(arch, out, *rest):
        cmd = original(arch, out, *rest)
        if args.persist_reboot:
            cmd = [arg.replace(',snapshot=on', '') if ',id=hd0,' in arg else arg for arg in cmd]
            cmd.remove('-no-reboot')
        if args.kvm:
            cmd[cmd.index('max')] = 'host'
            cmd += ['-accel', 'kvm']
        return cmd

    def check(qmp, out, *rest):
        records = []
        label = label_verifier(qmp, out, records)
        key, text, click = account_input(qmp)
        create_standard_account(key, text, click, label)
        switch_to_standard_account(qmp, out, records, label, key, text, click)
        key('ctrl-alt-delete'); key('s'); click(430, 350); key('ret')
        label('original-desktop-restored', 'Your changes have been saved.', 184, 534)
        click(260, 220)  # Current Administrator account.
        click(420, 404)
        label('own-password-page', 'Change your password', 110, 196)
        text('wrong'); key('tab'); text('fixture8'); key('tab'); text('fixture8')
        click(520, 400)
        label('old-password-required', 'The change could not be saved (0xC0000022).', 110, 619)
        key('tab'); text('fixture8'); key('tab'); text('fixture8')
        click(520, 400)
        label('own-password-saved', 'Your changes have been saved.', 110, 619)
        key('meta_l-l'); text('wrong'); key('ret')
        label('changed-password-denies-wrong', 'The user name or password is incorrect.', 292, 489, True, 460)
        text('fixture8'); key('ret')
        label('changed-password-unlocks', 'Your changes have been saved.', 110, 619)
        if args.persist_reboot:
            serial = out / 'serial.log'
            previous = serial.read_text(errors='replace').count('[LOGONUI] assets loaded')
            qmp.call('system_reset')
            deadline = time.monotonic() + 80
            while time.monotonic() < deadline:
                if serial.read_text(errors='replace').count('[LOGONUI] assets loaded') > previous:
                    break
                time.sleep(.3)
            else:
                raise RuntimeError('Machine did not return to LogonUI after reset')
            label('sam-account-survives-reset', 'alice', 517, 415, True, 140, size=16)
            # The fresh LogonUI reads SAM again; verify the persisted digest,
            # not merely a cached Explorer session or a tile name.
            click(580, 350)
            text('wrong'); key('ret')
            # Initial LogonUI has a different credential layout from Win+L.
            time.sleep(.5)
            qmp.call('screendump', filename=str(out / 'reboot-wrong-password.ppm'))
            before = serial.read_text(errors='replace').count('[EXPLORER] desktop frame ready')
            assert before == 1, 'Incorrect password launched Explorer after reset'
            text(STANDARD_PASSWORD)
            key('ret')
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if serial.read_text(errors='replace').count('[EXPLORER] desktop frame ready') > before:
                    break
                time.sleep(.2)
            else:
                raise RuntimeError('Persisted account failed to log on after reset')
            key('meta_l-l')
            label('sam-account-authenticates-after-reset', 'alice', 372, 302, True, 280)
        return {'passed': True, 'checks': records}

    boot.command_for = command
    boot.check_start_menu = check
    options = SimpleNamespace(output=args.output, images_dir=args.images_dir.resolve(), timeout=240,
                              cpus=4, gpu='virtio', format='ntfs', launcher='qemu', input_rounds=1)
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
