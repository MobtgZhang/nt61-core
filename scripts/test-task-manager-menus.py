#!/usr/bin/env python3
"""Exercise SP1 Task Manager menus, including popups outside their owner window."""
import argparse
import importlib.util
import pathlib
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


session = load('menu_session', ROOT / 'scripts/test-session-controls.py')


def desktop(qmp, out, *_):
    c = session.Checks(qmp, out)

    def move(x, y):
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])
        time.sleep(.2)

    def label(name, text, x, y, **kw):
        move(950, 700)
        c.label(name, text, x, y, **kw)

    c.key('esc')
    c.key('ctrl-shift-esc')
    c.key('alt-f')
    label('file-new-task', 'New Task (Run...)', 77, 121)
    label('file-exit', 'Exit Task Manager', 77, 173)
    c.key('esc')
    c.key('alt-o')
    label('options-always-on-top', '    Always On Top', 115, 121)
    label('options-minimize-on-use', '✓  Minimize On Use', 115, 147)
    label('options-hide-minimized', '    Hide When Minimized', 115, 173)
    c.key('esc')

    # The Update Speed popup extends past x=540, the owner's right border.
    c.key('alt-v')
    move(210, 155)
    label('speed-submenu-paused', '    Paused', 418, 228)
    c.click(570, 233)
    c.key('alt-v'); move(210, 155)
    label('speed-paused-checkmark', '✓  Paused', 418, 228)
    c.key('esc'); c.key('esc')
    c.key('f5')
    c.key('alt-v'); move(210, 155)
    label('f5-preserves-paused', '✓  Paused', 418, 228)
    c.click(570, 180)  # Normal, outside the owner.
    c.key('alt-v'); move(210, 155)
    label('speed-normal-checkmark', '✓  Normal', 418, 176)
    c.key('esc'); c.key('esc')
    label('submenu-dismiss-restores-list', 'Task', 88, 159)

    c.click(267, 128)
    c.key('alt-v')
    label('services-refresh-only', 'Refresh Now', 177, 121)
    c.key('esc')
    c.click(335, 128)
    c.key('alt-v'); move(210, 207)
    label('cpu-history-submenu', '✓  One Graph Per CPU', 418, 228)
    c.click(570, 207)  # One Graph, All CPUs.
    c.key('alt-v'); move(210, 207)
    label('cpu-history-choice', '✓  One Graph, All CPUs', 418, 202)
    c.key('esc'); c.key('esc')
    c.key('alt-v'); c.click(220, 233)
    c.key('alt-v')
    label('kernel-times-choice', '✓  Show Kernel Times', 177, 225)
    c.key('esc')

    c.click(430, 128)
    c.key('alt-o')
    for name, text, y in [('network-tab-active', '    Tab Always Active', 225),
                           ('network-cumulative', '    Show Cumulative Data', 251),
                           ('network-auto-scale', '✓  Auto Scale', 277),
                           ('network-reset', 'Reset', 303),
                           ('network-show-scale', '✓  Show Scale', 329)]:
        label(name, text, 115, y)
    c.key('esc')
    c.key('alt-v'); move(210, 207)
    label('network-history-bytes-sent', '    Bytes Sent', 418, 202)
    c.click(570, 207)
    c.key('alt-v'); move(210, 207)
    label('network-history-checkmark', '✓  Bytes Sent', 418, 202)
    c.key('esc'); c.key('esc')
    c.key('alt-v'); c.click(220, 233)
    label('network-columns-dialog', 'Select Columns', 126, 224, maximum=150)
    c.key('esc')

    c.click(500, 128)
    c.key('alt-o')
    label('users-full-account-name', '    Show Full Account Name', 115, 225)
    c.key('esc')
    c.key('alt-h'); c.key('down'); c.key('ret')
    label('about-dialog', 'Windows Task Manager', 126, 230, maximum=150)
    c.key('ret')
    c.key('f1')
    label('help-dialog-title', 'Windows Task Manager', 126, 150, maximum=150)
    label('help-last-line-visible', 'navigate menus.', 126, 420)
    label('help-dismiss-button-visible', 'OK', 422, 451)
    c.click(430, 459)
    label('help-dismiss-restores-tabs', 'Users', 479, 123)
    c.key('alt-f'); c.key('down'); c.key('ret')
    c.key('ctrl-shift-esc')
    label('reopen-after-exit', 'Task', 88, 159)
    c.key('alt-f4')
    return {'passed': True, 'checks': c.records}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--images-dir', type=pathlib.Path, required=True)
    p.add_argument('--output', type=pathlib.Path, required=True)
    p.add_argument('--kvm', action='store_true')
    args = p.parse_args()
    boot = load('menu_boot', ROOT / 'scripts/test-desktop-boot.py')
    original = boot.command_for
    if args.kvm:
        def command_for(*a, **kw):
            command = original(*a, **kw)
            command[command.index('max')] = 'host'
            return command + ['-accel', 'kvm']
        boot.command_for = command_for
    boot.check_login_ui = lambda qmp, *_: (qmp.call('human-monitor-command',
        **{'command-line': 'sendkey ret 50'}) or {'passed': True})
    boot.check_start_menu = desktop
    boot.check_shell_ui = lambda *_: {'passed': True}
    opts = SimpleNamespace(output=args.output, images_dir=args.images_dir, timeout=300,
        cpus=4, gpu='virtio', format='ntfs', launcher='qemu', input_rounds=1, shell_ui=True)
    return 0 if boot.run('x86_64', opts) else 1


if __name__ == '__main__':
    raise SystemExit(main())
