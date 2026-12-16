#!/usr/bin/env python3
"""Exercise the real UEFI menu with QMP, using isolated disk/firmware snapshots."""
import argparse
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


def menu_visible(path):
    data = path.read_bytes()
    header, pixels = data.split(b'\n255\n', 1)
    width, height = map(int, header.splitlines()[-1].split())
    def gray(x, y):
        rgb = pixels[(y * width + x) * 3: (y * width + x) * 3 + 3]
        return rgb == bytes((192, 192, 192))
    # The actual title bar and selected entry must both be on screen.
    return all(gray(int(width * x), int(height * .026) + 2) for x in (.2, .4, .6, .8))


def run(arch, scenario, out, gpu, images_dir, memory_gib):
    out.mkdir(parents=True, exist_ok=False)
    serial = out / 'serial.log'
    result = {'arch': arch, 'scenario': scenario, 'passed': False}
    with tempfile.TemporaryDirectory(prefix='nt61-menu-') as temporary:
        socket = pathlib.Path(temporary) / 'qmp'
        command = boot.command_for(arch, out, socket, 4, gpu=gpu, images_dir=images_dir)
        command[command.index('-m') + 1] = '512M' if scenario == 'memory-complete' else f'{memory_gib}G'
        with (out / 'qemu.log').open('w') as log:
            process = subprocess.Popen(command, stdout=log, stderr=log)
            qmp = None
            try:
                deadline = time.monotonic() + 240
                while not socket.exists():
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('QEMU did not start')
                    time.sleep(.05)
                qmp = boot.Qmp(socket)
                path = out / 'menu.ppm'
                while time.monotonic() < deadline:
                    qmp.call('screendump', filename=str(path))
                    # Linear framebuffers expose intermediate glyph writes.
                    # Only capture/drive the menu once the first full frame
                    # has been presented and its countdown has begun.
                    if menu_visible(path) and '[BOOT-MENU] ready' in serial.read_text(errors='replace'):
                        break
                    if '[WINLOAD] os_loader_run' in serial.read_text(errors='replace'):
                        raise AssertionError('Loader started without displaying the boot menu')
                    time.sleep(.05)
                else:
                    raise AssertionError('Boot menu never appeared')
                started = time.monotonic()
                def key(name):
                    qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + name + ' 50'})
                    # USB firmware input and BLT painting run under TCG too.
                    # Leave a complete key-up/report interval between arrows.
                    time.sleep(.4)
                if scenario == 'cancel':
                    key('down')
                    time.sleep(5.5)
                    qmp.call('screendump', filename=str(out / 'cancelled.ppm'))
                    assert '[WINLOAD] os_loader_run' not in serial.read_text(errors='replace'), 'Navigation did not stop countdown'
                    assert menu_visible(out / 'cancelled.ppm'), 'Menu disappeared after navigation'
                    key('up'); key('ret')
                elif scenario.startswith('entry-'):
                    for _ in range(int(scenario[-1])): key('down')
                    key('ret')
                elif scenario == 'f8':
                    key('f8'); qmp.call('screendump', filename=str(out / 'advanced.ppm'))
                    time.sleep(5.5)
                    assert '[WINLOAD] os_loader_run' not in serial.read_text(errors='replace')
                    key('esc'); key('ret')
                elif scenario.startswith('advanced-'):
                    key('f8')
                    for _ in range(int(scenario.split('-')[-1])): key('down')
                    qmp.call('screendump', filename=str(out / 'advanced.ppm'))
                    key('ret')
                elif scenario in ('repair', 'directory'):
                    key('f8')
                    if scenario == 'directory':
                        for _ in range(7): key('down')
                    key('ret'); time.sleep(.4)
                    qmp.call('screendump', filename=str(out / 'notice.ppm'))
                    if scenario == 'repair':
                        key('ret'); time.sleep(2); key('ret'); key('esc')
                    else: key('ret')
                    key('esc'); key('ret')
                elif scenario == 'memory-complete':
                    key('tab'); key('ret'); key('f1'); key('up'); key('tab'); key('down'); key('tab'); key('backspace'); key('1'); key('f10')
                    while '[MEMORY] completed bytes=' not in serial.read_text(errors='replace') and time.monotonic() < deadline:
                        time.sleep(.2)
                    text = serial.read_text(errors='replace')
                    assert '[MEMORY] completed bytes=' in text, 'Memory test did not complete'
                    assert '[MEMORY] completed bytes=0 ' not in text, 'No memory was tested'
                    assert 'begin mix=Basic passes=1' in text, 'Test configuration was not applied'
                    qmp.call('screendump', filename=str(out / 'memory-complete.ppm'))
                    result['passed'] = True
                    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
                    print(json.dumps(result), flush=True)
                    return True
                elif scenario == 'memory':
                    key('tab'); key('ret'); time.sleep(1)
                    qmp.call('screendump', filename=str(out / 'memory.ppm'))
                    key('esc')
                    time.sleep(.4)
                    assert '[MEMORY] cancelled' in serial.read_text(errors='replace'), 'Memory test ignored cancellation'
                    key('tab'); key('ret')
                while time.monotonic() < deadline:
                    text = serial.read_text(errors='replace')
                    if '[BOOT-MENU] selected index=' in text or '[WINLOAD] os_loader_run' in text: break
                    time.sleep(.05)
                else: raise AssertionError('Selection did not reach winload')
                result['menu_seconds'] = round(time.monotonic() - started, 3)
                if scenario == 'auto':
                    assert 4.5 <= result['menu_seconds'] < 6.5, f"Incorrect timeout: {result['menu_seconds']}s"
                mode = int(scenario[-1]) if scenario.startswith('entry-') else 0
                flags = 0
                if scenario.startswith('advanced-'):
                    option = int(scenario.split('-')[-1])
                    flags = {1: 1, 2: 3, 3: 5, 4: 16, 5: 32, 6: 64, 8: 8, 9: 128, 10: 256, 11: 0}[option]
                    mode = 3 if option in (1, 2, 3) else 0
                if scenario == 'entry-2': flags = 8
                if scenario == 'entry-3': flags = 1
                policy = f'[BOOT-POLICY] mode={mode} flags=0x{flags:x}'
                while policy not in serial.read_text(errors='replace') and time.monotonic() < deadline:
                    time.sleep(.2)
                assert policy in serial.read_text(errors='replace'), f'Incorrect boot policy, expected {policy}'
                result['kernel_mode'] = mode
                result['boot_flags'] = flags
                target = '[CMD] enter ring3' if mode in (1, 2) else '[LOGONUI] assets loaded'
                if flags & 4: target = '[CMD] enter ring3'
                while target not in serial.read_text(errors='replace') and time.monotonic() < deadline:
                    text = serial.read_text(errors='replace')
                    assert not any(marker in text for marker in ('[FATAL]', 'PANIC', '[GP] err=', '[DF]')), 'Kernel crashed'
                    time.sleep(.2)
                text = serial.read_text(errors='replace')
                assert target in text, f'Boot did not reach {target}'
                if scenario == 'entry-1':
                    markers = ('[ANIM] first paint done', '[CMD] main thread ok',
                               '[ANIM] display target ready', '[ANIM] sequence complete', target)
                    positions = [text.find(marker) for marker in markers]
                    assert -1 not in positions and positions == sorted(positions), 'CMD display handoff out of order'
                elif scenario in ('entry-2', 'entry-3'):
                    assert '[ANIM] loader first paint done' not in text, 'Loader showed animation in diagnostic mode'
                    assert '[ANIM] first paint done' not in text, 'Kernel showed animation in diagnostic mode'
                time.sleep(.5)
                qmp.call('screendump', filename=str(out / 'booted.ppm'))
                if mode in (0, 3) and not flags & 4:
                    screen = boot.inspect_screen(out / 'booted.ppm')
                    assert screen['passed'], f'Login screen blank or damaged: {screen}'
                if target == '[CMD] enter ring3':
                    # The handoff marker precedes user execution. Require a real
                    # prompt, execute a command through keyboard input and see
                    # both line echo and command output before accepting it.
                    while 'C:\\>' not in serial.read_text(errors='replace') and time.monotonic() < deadline:
                        time.sleep(.2)
                    assert 'C:\\>' in serial.read_text(errors='replace'), 'User-mode CMD never displayed a prompt'
                    time.sleep(.5)
                    qmp.call('screendump', filename=str(out / 'prompt.ppm'))
                    prompt_pixels = (out / 'prompt.ppm').read_bytes().split(b'\n255\n', 1)[1]
                    for name in ['e', 'c', 'h', 'o', 'spc', 'm', 'e', 'n', 'u', 'c', 'h', 'e', 'c', 'k', 'ret']:
                        key(name)
                    while serial.read_text(errors='replace').count('menucheck') < 2 and time.monotonic() < deadline:
                        time.sleep(.2)
                    assert serial.read_text(errors='replace').count('menucheck') >= 2, 'CMD did not execute the typed echo command'
                    time.sleep(.5)
                    qmp.call('screendump', filename=str(out / 'command.ppm'))
                    pixels = (out / 'command.ppm').read_bytes().split(b'\n255\n', 1)[1]
                    def lit_count(data):
                        return sum(max(data[i:i + 3]) > 100 for i in range(0, len(data), 3))
                    lit = lit_count(pixels)
                    assert lit >= 1000, 'Command console has no readable text'
                    assert lit - lit_count(prompt_pixels) >= 200, 'Typed command and output did not repaint the console'
                    result['command_executed'] = True
                    result['console_lit_pixels'] = lit
                if flags & 32:
                    dimensions = boot.inspect_screen(out / 'booted.ppm')
                    assert (dimensions['width'], dimensions['height']) == (640, 480), 'Low-resolution option did not change hardware mode'
                if flags & 16:
                    assert '[BOOTLOG] ntbtlog.txt written' in serial.read_text(errors='replace'), 'Boot log was not written'
                if flags & 128:
                    assert '[CRASH-POLICY] automatic restart disabled' in serial.read_text(errors='replace'), 'F8 did not override CrashControl auto-restart policy'
                result['passed'] = True
            except Exception as error:
                result['error'] = str(error)
                if qmp:
                    (out / 'registers.txt').write_text(qmp.call('human-monitor-command', **{'command-line': 'info registers'}))
                    qmp.call('screendump', filename=str(out / 'failure.ppm'))
            finally:
                if qmp: qmp.close()
                process.terminate()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
    (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)
    return result['passed']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=boot.ARCHES, default='x86_64')
    parser.add_argument('--scenario', choices=['auto', 'cancel', 'f8', 'memory', 'memory-complete', 'repair', 'directory'] + [f'entry-{i}' for i in range(4)] + [f'advanced-{i}' for i in (1,2,3,4,5,6,8,9,10,11)], default='auto')
    parser.add_argument('--gpu', choices=['ramfb', 'virtio'], default='ramfb')
    parser.add_argument('--images-dir', type=pathlib.Path, help='directory containing the built NTFS disk and firmware')
    parser.add_argument('--memory-gib', type=int, choices=(4, 8), default=8)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    raise SystemExit(0 if run(args.arch, args.scenario, args.output.resolve(), args.gpu,
                              args.images_dir, args.memory_gib) else 1)
