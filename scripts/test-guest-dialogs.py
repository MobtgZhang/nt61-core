#!/usr/bin/env python3
"""Exercise production guest DLLs, Explorer modal transport and session printing.

The only writable image is a disposable copy saved with the test evidence.
Six distinct rendered modals must appear in each guest ABI. Each PE also checks
HWND messages, cancellation errors, DC state, spool contents and its exit code.
"""
import argparse
import importlib.util
import json
import pathlib
import re
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def region(data, x, y, w, h, stride):
    return b''.join(data[((y + row) * stride + x) * 3:((y + row) * stride + x + w) * 3]
                    for row in range(h))


def contains(data, template, width, height, stride=1024):
    # Locate a distinctive glyph row first, then validate every template pixel.
    rows = [template[i * width * 3:(i + 1) * width * 3] for i in range(height)]
    row = max(range(height), key=lambda i: len(set(rows[i])))
    start = 0
    while True:
        at = data.find(rows[row], start)
        if at < 0: return False
        start = at + 1
        if at % 3: continue
        y, x = divmod(at // 3, stride); y -= row
        if y >= 0 and x + width <= stride and y + height <= len(data) // (stride * 3):
            if region(data, x, y, width, height, stride) == template: return True


def restore_ntfs_records(data, record_size):
    """Restore sector tails before inspecting resident $DATA in FILE records."""
    data = bytearray(data)
    for start in range(0, len(data) - record_size + 1, record_size):
        if data[start:start + 4] != b'FILE': continue
        usa, count = struct.unpack_from('<HH', data, start + 4)
        if count != record_size // 512 + 1 or not 8 <= usa <= record_size - count * 2: continue
        sequence = data[start + usa:start + usa + 2]
        tails = [start + (i + 1) * 512 - 2 for i in range(count - 1)]
        if not all(data[at:at + 2] == sequence for at in tails): continue
        for i, at in enumerate(tails):
            entry = start + usa + (i + 1) * 2
            data[at:at + 2] = data[entry:entry + 2]
    return data


def check(qmp, out, screen):
    records = []
    width, height = screen['width'], screen['height']
    assert (width, height) == (1024, 768)
    def key(k):
        qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + k + ' 30'}); time.sleep(.10)
    def text(value):
        for c in value:
            key({' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                 '-': 'minus', '|': 'shift-backslash'}.get(c, c))
    def click(x, y):
        qmp.call('input-send-event', events=[{'type': 'abs', 'data': {'axis': 'x', 'value': x * 32767 // 1023}},
                                            {'type': 'abs', 'data': {'axis': 'y', 'value': y * 32767 // 767}}])
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}]); time.sleep(.1)
    def capture(name):
        path = out / (name + '.ppm'); qmp.call('screendump', filename=str(path))
        return path.read_bytes()[-width * height * 3:]
    def oracle(scenario, crop):
        path = out / ('oracle-' + scenario + '.ppm')
        subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                        '--bin', 'application-preview', '--', '17', '', str(path), scenario, '628', '424'],
                       cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
        template = region(path.read_bytes()[-628 * 424 * 3:], *crop, 628)
        # A missing preview scenario can produce an empty rectangle, which
        # falsely matches another modal before the requested one has opened.
        colors = {template[i:i + 3] for i in range(0, len(template), 3)}
        if len(colors) < 8:
            raise RuntimeError('Dialog oracle has no distinctive text: ' + scenario)
        return template
    def expect(name, predicate, timeout=25):
        start = time.monotonic(); passed = False
        while time.monotonic() - start < timeout:
            if predicate(capture(name)): passed = True; break
            time.sleep(.15)
        records.append({'name': name, 'passed': passed, 'seconds': round(time.monotonic() - start, 3)})
        (out / 'guest-dialog-checks.json').write_text(json.dumps(records, indent=2) + '\n')
        print(name, passed, flush=True)
        if not passed: raise RuntimeError('Guest dialog check failed: ' + name)

    # Interior labels/buttons avoid the context-dependent Aero glass pixels.
    templates = [
        ('open', oracle('open', (400, 384, 90, 20)), 90, 20),
        ('save', oracle('save', (400, 384, 90, 20)), 90, 20),
        ('font', oracle('common-font', (103, 71, 80, 20)), 80, 20),
        ('color', oracle('common-color', (58, 62, 130, 20)), 130, 20),
        ('print', oracle('common-print', (92, 72, 170, 20)), 170, 20),
        ('page', oracle('common-page', (100, 71, 155, 20)), 155, 20),
    ]
    marker = 'guest-dialogs-verifiedexit-status-observed'
    path = out / 'oracle-complete.ppm'
    subprocess.run(['cargo', 'run', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                    '--bin', 'application-preview', '--', '--text', marker, str(path)],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
    output = region(path.read_bytes()[-640 * 460 * 3:], 10, 10, 390, 20, 640)
    key('esc'); click(26, 748); time.sleep(.6); text('cmd'); time.sleep(.5); key('ret'); time.sleep(.8)
    for name in ('btl32', 'btl64'):
        text('cls'); key('ret'); text('c:\\tests\\' + name + '.exe || echo exit-status-observed'); key('ret')
        for dialog, template, w, h in templates:
            expect(name + '-' + dialog, lambda d, t=template, w=w, h=h: contains(d, t, w, h))
            key('esc')
        expect(name + '-assertions-and-exit37', lambda d: contains(d, output, 390, 20))
    printing = verify_prints(qmp, out)
    return {'passed': True, 'checks': records, 'print_validation': printing}


def verify_prints(qmp, out):
    # Ask Rust for the actual repr(C) offsets rather than duplicating BootInfo.
    with tempfile.TemporaryDirectory(prefix='nt61-boot-layout-') as temporary:
        temporary = pathlib.Path(temporary)
        source = temporary / 'layout.rs'
        source.write_text(
            '#[path = ' + json.dumps(str(ROOT / 'crates/boot-types/src/boot_driver.rs')) + ']\n'
            '#[allow(dead_code)] mod boot_driver;\n'
            '#[path = ' + json.dumps(str(ROOT / 'crates/boot-types/src/boot_types.rs')) + ']\n'
            '#[allow(dead_code)] mod boot_types;\n'
            'use boot_types::BootInfo;\n'
            'fn main() { println!("{} {} {} {}", '
            'core::mem::offset_of!(BootInfo, sys_image_base), '
            'core::mem::offset_of!(BootInfo, sys_image_size), '
            'BootInfo::MAGIC, BootInfo::VERSION); }\n')
        subprocess.run(['rustc', '--edition=2021', str(source), '-o', str(temporary / 'layout')], check=True)
        base_offset, size_offset, magic, version = map(int, subprocess.check_output([str(temporary / 'layout')]).split())
    match = re.search(r'KBI=0x([0-9a-fA-F]+)', (out / 'serial.log').read_text(errors='replace'))
    if not match: raise RuntimeError('BootInfo physical address missing from serial log')
    # System-volume writes currently modify a RAM mirror. Capture that live
    # backing store, without treating a successful EndDoc as a host-disk flush.
    jobs = []
    qmp.call('stop')
    try:
        with tempfile.TemporaryDirectory(prefix='print-memory-', dir=out) as temporary:
            capture = pathlib.Path(temporary) / 'capture.bin'
            def physical(address, length):
                qmp.call('pmemsave', val=address, size=length, filename=str(capture))
                return capture.read_bytes()
            header = physical(int(match[1], 16), max(base_offset, size_offset) + 8)
            if struct.unpack_from('<QQ', header) != (magic, version):
                raise RuntimeError('Unexpected BootInfo contract')
            base = struct.unpack_from('<Q', header, base_offset)[0]
            size = struct.unpack_from('<Q', header, size_offset)[0]
            if not base or not 0 < size <= 2 * 1024**3:
                raise RuntimeError('Invalid system-volume memory range')
            boot_sector = physical(base, 512)
            if boot_sector[3:11] != b'NTFS    ':
                raise RuntimeError('Print capture currently requires an NTFS system volume')
            clusters = struct.unpack_from('<b', boot_sector, 64)[0]
            cluster_size = struct.unpack_from('<H', boot_sector, 11)[0] * boot_sector[13]
            record_size = 1 << -clusters if clusters < 0 else clusters * cluster_size
            if record_size not in (1024, 2048, 4096):
                raise RuntimeError('Unsupported NTFS FILE record size')
            tail = b''
            for offset in range(0, size, 32 * 1024**2):
                block = physical(base + offset, min(32 * 1024**2, size - offset))
                data = tail + restore_ntfs_records(block, record_size)
                at = 0
                while True:
                    at = data.find(b'%!PS-Adobe-3.0\n', at)
                    if at < 0: break
                    end = data.find(b'%%EOF\n', at, at + 1024**2)
                    if end >= 0:
                        job = data[at:end + 6]
                        if b'Guest Win32 print verified' in job and job not in jobs: jobs.append(job)
                    at += 1
                tail = data[-1024**2:]
    finally:
        qmp.call('cont')
    if not jobs: raise RuntimeError('No complete guest PostScript job found in live system volume')
    # Identical jobs from the two ABIs can have identical bytes. Each PE also
    # independently reopens Print-00000001/2.ps and checks its signature.
    for i, data in enumerate(jobs):
        path = out / ('guest-print-%d.ps' % i); path.write_bytes(data)
        interpreted = subprocess.run(['gs', '-q', '-dNOPAUSE', '-dBATCH', '-dSAFER',
                                      '-sDEVICE=nullpage', str(path)], capture_output=True, text=True)
        if interpreted.returncode:
            raise RuntimeError('Invalid PostScript output: ' + interpreted.stdout + interpreted.stderr)
    result = {'passed': True, 'distinct_job_payloads': len(jobs),
              'postscript_interpreter': 'Ghostscript nullpage',
              'backing_store': 'system-volume RAM mirror', 'durable_after_reboot': False,
              'mirror_bytes': size}
    (out / 'print-validation.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--cpus', type=int, default=4)
    parser.add_argument('--trace', action='store_true', help='record QEMU exception/reset diagnostics')
    args = parser.parse_args()
    guests = load('guest_programs', 'scripts/test-guest-programs.py')
    fixture = load('guest_dialog_fixtures', 'scripts/fixtures/guest-common-dialogs.py')
    boot = load('desktop_boot', 'scripts/test-desktop-boot.py')
    original = boot.command_for
    def command(*a, **kw):
        result = original(*a, **kw)
        out = a[1]; fixtures = out / 'fixtures'; fixtures.mkdir()
        if args.trace:
            result += ['-d', 'int,cpu_reset', '-D', str(out / 'qemu-trace.log')]
        for x64 in (False, True):
            (fixtures / ('btl64.exe' if x64 else 'btl32.exe')).write_bytes(fixture.fixture(x64))
        disk = out / 'test-disk.img'; guests.prepare(disk, out, 'x86_64', advapi_runtime=fixtures)
        result = [v.replace('file=' + str(a[5]) + ',id=hd0,snapshot=on',
                            'file=' + str(disk) + ',id=hd0') for v in result]
        return result
    boot.command_for = command
    initial_check = boot.check_start_menu
    def interaction(qmp, out, screen, *a):
        initial = initial_check(qmp, out, screen, *a)
        if not initial['passed']: return initial
        return check(qmp, out, screen)
    boot.check_start_menu = interaction
    options = SimpleNamespace(output=args.output, timeout=240, cpus=args.cpus, gpu='virtio',
                              format='ntfs', launcher='qemu', input_rounds=1)
    if not boot.run('x86_64', options): return 1
    return 0


if __name__ == '__main__': raise SystemExit(main())
