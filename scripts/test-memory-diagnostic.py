#!/usr/bin/env python3
"""Drive the shipping memory diagnostic through real UEFI keyboard input."""
import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('boot', ROOT / 'scripts/test-desktop-boot.py')
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)


def desktop_scenario(scenario, out, qmp, serial_text, until, key, capture):
    boot_menu = '[BOOT-MENU] ready'
    default_test = '[MEMORY] begin mix=Standard passes=2'
    until(lambda: boot_menu in serial_text(), 'Boot menu missing', 90)
    key('ret')
    until(lambda: '[LOGONUI] assets loaded' in serial_text(), 'LogonUI did not start', 120)
    time.sleep(3)
    key('ret')
    until(lambda: '[EXPLORER] desktop frame ready' in serial_text(), 'Desktop frame missing', 120)
    time.sleep(2)
    capture('desktop')
    with (out / 'desktop.ppm').open('rb') as frame:
        assert frame.readline().strip() == b'P6', 'Unexpected screenshot format'
        width, height = map(int, frame.readline().split())

    def launch():
        qmp.call('input-send-event', events=[
            {'type': 'abs', 'data': {'axis': 'x', 'value': 22 * 32767 // (width - 1)}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': (height - 19) * 32767 // (height - 1)}},
        ])
        time.sleep(.2)
        for down in (True, False):
            qmp.call('input-send-event', events=[
                {'type': 'btn', 'data': {'button': 'left', 'down': down}},
            ])
            time.sleep(.25)
        for char in 'mdsched':
            key(char)
        key('ret')

    launch()
    capture('dialog')
    key('esc')
    capture('closed')
    launch()
    capture('reopened')
    if scenario == 'desktop-next-boot':
        key('down')
        key('ret')
        capture('scheduled')
        assert serial_text().count(boot_menu) == 1, 'Scheduling restarted the guest unexpectedly'
        key('ret')
        qmp.call('system_reset')
    else:
        key('ret')
        until(lambda: '[SESSION] restarting' in serial_text(), 'Restart request failed', 120)

    # No boot menu input is sent here. Reaching the test proves that Boot
    # Manager consumed the desktop request.
    until(lambda: default_test in serial_text(), 'Boot Manager did not start the requested test', 90)
    capture('running')
    key('esc')
    until(lambda: '[MEMORY] cancelled' in serial_text(), 'Escape did not exit the test')
    previous_boots = serial_text().count(boot_menu)
    qmp.call('system_reset')
    until(lambda: serial_text().count(boot_menu) > previous_boots, 'Second reboot did not reach Boot Manager', 90)
    assert serial_text().count('[MEMORY] begin') == 1, 'Memory test restarted on the second reboot'
    capture('second-restart')


def run(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    result = {'passed': False, 'scenario': args.scenario, 'arch': args.arch, 'accel': args.accel}
    serial = out / 'serial.log'
    with tempfile.TemporaryDirectory(prefix='nt61-memdiag-') as tmp:
        socket = pathlib.Path(tmp) / 'qmp'
        command = boot.command_for(args.arch, out, socket, 1, disk_copy=pathlib.Path(tmp) / 'disk.img', images_dir=args.images_dir)
        command[command.index('-m') + 1] = f'{args.memory_mib}M'
        if args.accel == 'kvm':
            if args.arch != 'x86_64':
                raise ValueError('KVM verification currently requires an x86_64 guest')
            command += ['-accel', 'kvm']
            command[command.index('-cpu') + 1] = 'host'
        command.remove('-no-reboot')
        fault = args.scenario == 'fault'
        ram_file = pathlib.Path(tmp) / 'ram'
        if fault:
            command[command.index('-machine') + 1] += ',memory-backend=diagnostic-ram'
            command += ['-object', f'memory-backend-file,id=diagnostic-ram,size={args.memory_mib}M,mem-path={ram_file},share=on']
        with (out / 'qemu.log').open('w') as log:
            process = subprocess.Popen(command, stdout=log, stderr=log)
            qmp = None
            stop_fault = threading.Event()
            injector = None
            try:
                def text(): return serial.read_text(errors='replace') if serial.exists() else ''
                def until(predicate, message, seconds=30):
                    deadline = time.monotonic() + seconds
                    next_capture = time.monotonic() + 30
                    while time.monotonic() < deadline:
                        if predicate(): return
                        if process.poll() is not None: raise AssertionError('QEMU exited: ' + message)
                        if seconds > 120 and qmp and time.monotonic() >= next_capture:
                            qmp.call('screendump', filename=str(out / 'progress.ppm'))
                            next_capture = time.monotonic() + 30
                        time.sleep(.05)
                    raise AssertionError(message)
                until(socket.exists, 'QMP did not start')
                qmp = boot.Qmp(socket)
                def key(name):
                    qmp.call('send-key', keys=[{'type': 'qcode', 'data': name}], **{'hold-time': 80})
                    time.sleep(.35)
                def capture(name):
                    time.sleep(.7) # A direct framebuffer may still be painting.
                    qmp.call('screendump', filename=str(out / (name + '.ppm')))
                def cache_state():
                    registers = qmp.call('human-monitor-command', **{'command-line': 'info registers'})
                    cr0 = int(re.search(r'CR0=([0-9a-fA-F]+)', registers)[1], 16)
                    flags = int(re.search(r'(?:RFL|EFL)=([0-9a-fA-F]+)', registers)[1], 16)
                    return cr0 & (3 << 29), flags & (1 << 9)
                if args.scenario.startswith('desktop-'):
                    desktop_scenario(args.scenario, out, qmp, text, until, key, capture)
                else:
                    until(lambda: '[BOOT-MENU] ready' in text(), 'Boot menu missing', 90)
                    key('tab'); key('ret')
                    until(lambda: '[MEMORY] begin mix=Standard passes=2' in text(), 'Selecting Windows Memory Diagnostic did not start the default test', 4)
                    capture('running')
                    key('f1')
                    until(lambda: '[MEMORY] options' in text(), 'F1 did not open options')
                    capture('options')
                    original_cache_state = cache_state() if args.arch == 'x86_64' else None
                if args.scenario == 'cancel':
                    key('up')  # A discarded draft must not restart the suite.
                    key('esc')
                    until(lambda: '[MEMORY] resumed' in text(), 'Escape did not resume the test')
                    assert text().count('[MEMORY] begin') == 1, 'Discarded options restarted the test'
                    key('esc')
                    until(lambda: '[MEMORY] cancelled' in text(), 'Escape did not exit the test')
                    capture('cancelled')
                    assert '[MEMORY] completed' not in text(), 'Cancelled test reported success'
                elif args.scenario == 'options':
                    key('up'); key('tab'); key('down'); key('down') # Basic/Off
                    key('tab'); key('backspace'); key('0'); key('f10')
                    until(lambda: '[MEMORY] begin mix=Basic passes=0 cache=Off' in text(), 'Indefinite passes or Cache Off did not apply')
                    until(lambda: '[MEMORY] test pass=1 name=MATS+ cache=Off' in text(), 'Uncached memory sweep did not start')
                    time.sleep(1)
                    capture('uncached-indefinite')
                    if original_cache_state is not None:
                        until(lambda: cache_state()[0] == 1 << 30, 'Cache Off never set CR0.CD=1/NW=0', 10)
                    key('f1')
                    until(lambda: text().count('[MEMORY] options') == 2, 'Cache Off prevented F1 input')
                    if original_cache_state is not None:
                        assert cache_state() == original_cache_state, 'Firmware cache/interrupt state was not restored for options'
                    key('esc'); key('esc')
                    until(lambda: '[MEMORY] cancelled' in text(), 'Indefinite test could not be cancelled')
                    assert '[MEMORY] completed' not in text(), 'Indefinite test stopped on its own'
                elif args.scenario in ('complete', 'fault'):
                    diagnostic_boots = text().count('[BOOT-MENU] ready')
                    def diagnostic_running():
                        assert text().count('[BOOT-MENU] ready') == diagnostic_boots, 'Firmware reset before diagnostic completion'
                        return text()
                    key('up')  # Basic
                    key('tab') # Cache
                    key('down') # On
                    key('tab') # Pass count
                    key('backspace'); key('1')
                    key('f10')
                    until(lambda: '[MEMORY] begin mix=Basic passes=1 cache=On' in text(), 'F10 did not apply options')
                    if fault:
                        until(lambda: len(re.findall(r'reserved bytes=.* first=(0x[0-9a-f]+)', text())) >= 2, 'Diagnostic did not reserve memory for injection')
                        address = int(re.findall(r'reserved bytes=.* first=(0x[0-9a-f]+)', text())[-1], 16)
                        assert 0 < address < args.memory_mib * 1048576, 'Fault target must be a reserved RAM address'
                        def inject():
                            # Only corrupt a page explicitly reserved by the diagnostic.
                            with ram_file.open('r+b', buffering=0) as ram:
                                while not stop_fault.is_set():
                                    ram.seek(address)
                                    ram.write(b'\x5a' * 4096)
                                    stop_fault.wait(.001)
                        injector = threading.Thread(target=inject)
                        injector.start()
                        until(lambda: '[MEMORY] test pass=1 name=SCHCKR' in diagnostic_running(), 'Diagnostic did not continue after injected faults', args.test_timeout)
                        stop_fault.set()
                        injector.join()
                    until(lambda: '[MEMORY] completed bytes=' in diagnostic_running(), 'Basic test did not finish', args.test_timeout)
                    capture('completed')
                    stop_fault.set()
                    if injector: injector.join()
                    assert '[MEMORY] completed bytes=0 ' not in text(), 'Zero-byte success'
                    status = 3 if fault else 2
                    if fault:
                        assert '[MEMORY] fault address=' in text(), 'Injected errors were not detected'
                        assert '[MEMORY] test pass=1 name=SCHCKR' in text(), 'Test stopped after the first fault'
                    until(lambda: text().count('[BOOT-MENU] ready') >= 2, 'No automatic reboot after completion', 90)
                    capture('rebooted')
                    assert f'[MEMORY] saved result status={status}' in text(), 'Result was not persisted'
                    key('ret')
                    until(lambda: f'[MEMORY-RESULT] status={status}' in text(), 'Loader did not hand result to kernel', 120)
                    until(lambda: f'[MEMORY-RESULT] published status={status} report=true notification=true' in text(), 'Kernel did not save the report and notification', 120)
                    assert f'[MEMORY-RESULT] system event={1202 if fault else 1201}' in text(), 'System event missing'
                    until(lambda: '[LOGONUI] assets loaded' in text(), 'Reboot did not reach logon', 120)
                    capture('login')
                    key('ret')
                    until(lambda: '[MEMORY-RESULT] desktop notification shown' in text(), 'Desktop did not display the saved result', 120)
                    until(lambda: '[EXPLORER] desktop frame ready' in text(), 'Desktop frame missing', 60)
                    time.sleep(2)
                    capture('desktop-result')
                    assert '[MEMORY-RESULT] acknowledged=true run=' in text(), 'Published result was not flushed and acknowledged'
                    # An abrupt second reset proves the acknowledgement and
                    # notification consumption reached the backing disk.
                    previous_boots = text().count('[BOOT-MENU] ready')
                    previous_frames = text().count('[EXPLORER] desktop frame ready')
                    previous_logons = text().count('[LOGONUI] assets loaded')
                    qmp.call('system_reset')
                    until(lambda: text().count('[BOOT-MENU] ready') > previous_boots, 'Second reboot did not reach Boot Manager', 90)
                    key('ret')
                    until(lambda: '[MEMORY-RESULT] acknowledged run=' in text(), 'Loader did not consume the durable acknowledgement', 120)
                    until(lambda: text().count('[LOGONUI] assets loaded') > previous_logons, 'Second reboot did not reach logon', 120)
                    key('ret')
                    until(lambda: text().count('[EXPLORER] desktop frame ready') > previous_frames, 'Second desktop frame missing', 120)
                    time.sleep(2)
                    assert text().count('[MEMORY-RESULT] desktop notification shown') == 1, 'Result notification repeated after reboot'
                    capture('desktop-after-second-reboot')
                result['passed'] = True
            except Exception as error:
                result['error'] = str(error)
                if qmp and process.poll() is None: capture('failure')
            finally:
                stop_fault.set()
                if injector: injector.join()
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
    parser.add_argument('--scenario', choices=('cancel', 'options', 'complete', 'fault',
                                               'desktop-next-boot', 'desktop-restart'), default='cancel')
    parser.add_argument('--accel', choices=('tcg', 'kvm'), default='tcg', help='Use KVM when the host exposes hardware virtualization')
    parser.add_argument('--images-dir', type=pathlib.Path)
    parser.add_argument('--test-timeout', type=float, default=1800, help='Seconds allowed for a real Basic sweep under TCG')
    parser.add_argument('--memory-mib', type=int, help='Guest RAM; defaults to 8192 for desktop scheduling and 2048 otherwise')
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    desktop_launch = args.scenario.startswith('desktop-')
    if desktop_launch and args.arch != 'x86_64':
        parser.error('Desktop scheduling requires x86_64.')
    if args.memory_mib is None:
        args.memory_mib = 8192 if desktop_launch else 2048
    raise SystemExit(0 if run(args) else 1)
