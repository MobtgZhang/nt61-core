#!/usr/bin/env python3
"""Collect native memory-query observations in an isolated original SP1 VM.

Uses CMD and the reference's .NET C# compiler. Explicit runners locate the
private capture volume by label. The reference disk is opened snapshot-only,
without networking. Only the generated fixture
and result data are placed on a private FAT disk; no original binaries leave
the reference. Keep raw TSV and screenshots even when a capture fails.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import struct
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def gap_image(x64):
    """Source-generated DLL with adjacent RX/RW/no-access sections."""
    image = bytearray(0x800)
    image[:2] = b'MZ'
    struct.pack_into('<I', image, 0x3c, 0x80)
    image[0x80:0x84] = b'PE\0\0'
    opt_size = 240 if x64 else 224
    struct.pack_into('<HHIIIHH', image, 0x84, 0x8664 if x64 else 0x14c,
                     3, 0, 0, 0, opt_size, 0x2023 if x64 else 0x2103)
    opt = 0x98
    struct.pack_into('<H', image, opt, 0x20b if x64 else 0x10b)
    struct.pack_into('<I', image, opt+20, 0x1000)
    if x64:
        struct.pack_into('<Q', image, opt+24, 0x190000000)
    else:
        struct.pack_into('<II', image, opt+24, 0x4000, 0x50000000)
    struct.pack_into('<II', image, opt+32, 0x1000, 0x200)
    struct.pack_into('<HH', image, opt+40, 6, 1)
    struct.pack_into('<HH', image, opt+48, 6, 1)
    struct.pack_into('<II', image, opt+56, 0x4000, 0x200)
    struct.pack_into('<H', image, opt+68, 3)
    struct.pack_into('<I', image, opt+(108 if x64 else 92), 16)
    for i, (name, rva, flags) in enumerate([
        (b'.text', 0x1000, 0x60000020), (b'.data', 0x2000, 0xc0000040),
        (b'.none', 0x3000, 0x40)]):
        section = opt+opt_size+40*i
        image[section:section+len(name)] = name
        struct.pack_into('<IIII', image, section+8, 0x1000, rva, 0x200, 0x200+0x200*i)
        struct.pack_into('<I', image, section+36, flags)
    image[0x200] = 0xc3
    return bytes(image)


def read_screen(path):
    magic, dimensions, depth, pixels = path.read_bytes().split(b'\n', 3)
    width, height = map(int, dimensions.split())
    if magic != b'P6' or depth != b'255' or len(pixels) < width * height * 3:
        raise ValueError('Unsupported QMP screen format')
    return width, height, pixels


def run_dialog_visible(path):
    width, height, pixels = read_screen(path)
    if width < 420 or height < 300:
        return False
    for column, above_bottom in ((20, 240), (200, 173), (335, 117), (32, 100), (27, 74)):
        offset = ((height - above_bottom) * width + column) * 3
        color = pixels[offset:offset + 3]
        if len(color) != 3 or min(color) < 220 or max(color) - min(color) > 24:
            return False
    return True


def reference_logon_visible(path):
    width, height, pixels = read_screen(path)
    if width < 420 or height < 300:
        return False
    for dx, dy in ((0, 60), (-10, 65), (10, 80), (-20, 74), (20, 77)):
        offset = ((height // 2 + dy) * width + width // 2 + dx) * 3
        red, green, blue = pixels[offset:offset + 3]
        if not (red >= 220 and 55 <= green <= 120 and blue <= 10):
            return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-disk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=240)
    parser.add_argument('--desktop-timeout', type=int, default=0,
                        help='wait for the Run dialog on the fixed SP1 reference before typing')
    parser.add_argument('--empty-password-reference', action='store_true',
                        help='log on if the fixed Reference account tile is visible')
    parser.add_argument('--fixture', type=Path, default=ROOT / 'scripts/fixtures/sp1-memory-query.cs')
    parser.add_argument('--scope', help='describe the experiment in the provenance record')
    parser.add_argument('--batch', type=Path, help='use an explicit CMD runner from the capture disk')
    parser.add_argument('--stage', type=Path, help='directory of additional files for an explicit runner')
    parser.add_argument('--result', action='append', default=[], help='root-level output file from an explicit runner')
    parser.add_argument('--capture-progress', action='store_true', help='save a screenshot on each result poll')
    args = parser.parse_args()
    if args.batch is None and (args.stage is not None or args.result):
        parser.error('--stage and --result require --batch')
    if args.empty_password_reference and not args.desktop_timeout:
        parser.error('--empty-password-reference requires --desktop-timeout')
    if args.batch is not None and not args.result:
        parser.error('--batch requires at least one --result')
    if any(name in ('', '.', '..') or Path(name).name != name or '\\' in name for name in args.result):
        parser.error('result names must be individual files')
    stage = None
    staged = []
    if args.stage is not None:
        stage = args.stage.resolve(strict=True)
        staged = sorted(stage.iterdir())
        if any(path.is_symlink() for path in (*staged, *stage.rglob('*'))):
            parser.error('staged files must not contain symlinks')
        reserved = {'done.txt', 'memory.cmd', *(name.casefold() for name in args.result)}
        if any(path.name.casefold() in reserved for path in staged):
            parser.error('staged files must not shadow the runner or capture outputs')
    def digest(path):
        with path.open('rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()

    reference = args.reference_disk.resolve(strict=True)
    if ROOT == reference or ROOT in reference.parents:
        parser.error('reference disk must remain outside the repository')
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location('desktop_boot', ROOT / 'scripts/test-desktop-boot.py')
    boot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boot)
    fixture = None if args.batch is not None else args.fixture.resolve(strict=True)
    inputs = [path for item in staged for path in ([item] if item.is_file() else item.rglob('*')) if path.is_file()]
    size_mib = max(64, 32 + (sum(path.stat().st_size for path in inputs) * 5 // 4 >> 20))
    disk = out / 'capture.img'
    with disk.open('wb') as stream:
        stream.truncate(size_mib << 20)
    # Give the private capture disk a partition table for Windows mounting.
    mbr = bytearray(512)
    struct.pack_into('<B3sB3sII', mbr, 446, 0, b'\xfe\xff\xff', 0x0e,
                     b'\xfe\xff\xff', 2048, (size_mib << 11)-2048)
    mbr[510:512] = b'\x55\xaa'
    with disk.open('r+b') as stream:
        stream.write(mbr)
    fat = str(disk)+'@@1048576'
    subprocess.run(['mkfs.vfat', '--offset=2048', '-n', 'SP1MEMORY', str(disk)], check=True, capture_output=True)
    runner = out / 'memory.cmd'
    runner.write_bytes(b'@echo off\r\ncd /d %~dp0\r\n'
        b'C:\\Windows\\Microsoft.NET\\Framework\\v2.0.50727\\csc.exe /nologo /platform:x86 /out:query32.exe query.cs > compile32.log 2>&1\r\n'
        b'query32.exe memory32.tsv > run32.log 2>&1\r\n'
        b'query32.exe make-laa > laa.log 2>&1\r\n'
        b'query32laa.exe memory32laa.tsv > run32laa.log 2>&1\r\n'
        b'C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727\\csc.exe /nologo /platform:x64 /out:query64.exe query.cs > compile64.log 2>&1\r\n'
        b'query64.exe memory64.tsv > run64.log 2>&1\r\n'
        b'echo complete>done.txt\r\n')
    if args.batch is not None:
        batch = args.batch.read_bytes().replace(b'\r\n', b'\n')
        runner.write_bytes(batch.replace(b'\n', b'\r\n'))
        for item in staged:
            subprocess.run(['mcopy', '-s', '-i', fat, str(item), '::'], check=True)
    else:
        subprocess.run(['mcopy', '-i', fat, str(fixture), '::query.cs'], check=True)
        for x64 in (False, True):
            generated = out / ('gap64.dll' if x64 else 'gap32.dll')
            generated.write_bytes(gap_image(x64))
            subprocess.run(['mcopy', '-i', fat, str(generated), '::'+generated.name], check=True)
    subprocess.run(['mcopy', '-i', fat, str(runner), '::memory.cmd'], check=True)
    with tempfile.TemporaryDirectory(prefix='sp1-memory-qmp-') as directory:
        scratch = Path(directory)
        sock = scratch / 'qmp.sock'
        guest_disk = scratch / disk.name
        shutil.copyfile(disk, guest_disk)
        guest_fat = str(guest_disk) + '@@1048576'
        command = ['qemu-system-x86_64', '-machine', 'pc,accel=kvm', '-cpu', 'host',
            '-m', '2048', '-smp', '2', '-display', 'none', '-vga', 'std', '-net', 'none',
            '-drive', f'file={reference},if=ide,format=qcow2,snapshot=on',
            '-drive', f'file={guest_disk},if=ide,index=1,id=capture,format=raw',
            '-qmp', f'unix:{sock},server=on,wait=off']
        if not args.capture_progress:
            command.append('-no-reboot')
        (out / 'command.json').write_text(json.dumps(command, indent=2) + '\n')
        with (out / 'qemu.log').open('w') as log:
            proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
            qmp = None
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError('reference QEMU exited before QMP')
                    if sock.exists():
                        qmp = boot.Qmp(sock)
                        break
                    time.sleep(.1)
                if qmp is None:
                    raise RuntimeError('QMP unavailable')
                if not args.desktop_timeout:
                    time.sleep(55)
                qmp.call('screendump', filename=str(scratch / 'boot.ppm'))
                def key(value):
                    response = qmp.call('human-monitor-command', **{'command-line': 'sendkey ' + value + ' 40'})
                    if response:
                        raise RuntimeError('sendkey: ' + str(response))
                    time.sleep(.25 if args.desktop_timeout else .12)
                def text(value):
                    keys = {' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                            '/': 'slash', '%': 'shift-5', '(': 'shift-9', ')': 'shift-0',
                            '"': 'shift-apostrophe', "'": 'apostrophe', '$': 'shift-4',
                            '=': 'equal', ';': 'semicolon', '{': 'shift-bracket_left',
                            '}': 'shift-bracket_right', '&': 'shift-7', '+': 'shift-equal',
                            '-': 'minus', '_': 'shift-minus'}
                    for char in value:
                        key(keys.get(char, char))
                dialog = scratch / 'run-dialog.ppm'
                deadline = time.monotonic() + args.desktop_timeout
                while True:
                    if args.empty_password_reference:
                        qmp.call('screendump', filename=str(dialog))
                        if reference_logon_visible(dialog):
                            shutil.copyfile(dialog, scratch / 'reference-logon.ppm')
                            key('ret')
                            time.sleep(10)
                    key('esc')
                    key('alt-l')
                    key('meta_l-r')
                    time.sleep(2)
                    qmp.call('screendump', filename=str(dialog))
                    if not args.desktop_timeout or run_dialog_visible(dialog):
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError('SP1 Run dialog did not become visible')
                    time.sleep(8)
                if args.batch is None:
                    text('cmd /k e:\\memory.cmd')
                else:
                    text('powershell -nop -noexit -c "$v=gwmi win32_logicaldisk -filter '
                         "'volumename=''sp1memory'''; if($v){ & ($v.deviceid+'\\memory.cmd') }\"")
                qmp.call('screendump', filename=str(scratch / 'typed.ppm'))
                key('ret')
                time.sleep(3)
                qmp.call('screendump', filename=str(scratch / 'invoked.ppm'))
                deadline = time.monotonic() + args.timeout
                frame = 0
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        raise RuntimeError('reference QEMU exited during capture')
                    marker = subprocess.run(['mtype', '-i', guest_fat, '::done.txt'],
                                            capture_output=True, text=True)
                    if marker.returncode == 0 and 'complete' in marker.stdout:
                        break
                    if args.capture_progress:
                        qmp.call('screendump', filename=str(scratch / f'progress-{frame:03d}.ppm'))
                        frame += 1
                    # Read-only result polling can otherwise observe delayed
                    # FAT metadata. Keep a screenshot for capture diagnosis.
                    time.sleep(2)
                else:
                    raise RuntimeError('native memory capture timed out')
                # Flush the private disk before reading its final files.
                qmp.call('stop')
                qmp.call('human-monitor-command', **{'command-line': 'drive_del capture'})
                qmp.call('screendump', filename=str(scratch / 'complete.ppm'))
            finally:
                if qmp is not None:
                    try:
                        qmp.call('screendump', filename=str(scratch / 'final.ppm'))
                        qmp.call('quit')
                    except (OSError, RuntimeError, ValueError):
                        pass
                    qmp.close()
                if proc.poll() is None:
                    proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                shutil.copyfile(guest_disk, disk)
                for frame in scratch.glob('*.ppm'):
                    shutil.copyfile(frame, out / frame.name)
    observation_names = args.result or ['memory32.tsv', 'memory32laa.tsv', 'memory64.tsv']
    capture_names = args.result or observation_names + ['compile32.log', 'compile64.log', 'run32.log', 'run32laa.log', 'run64.log']
    for name in capture_names:
        subprocess.run(['mcopy', '-i', fat, '::' + name, str(out / name)], check=True)
    if args.batch is None:
        for name in observation_names:
            lines = (out / name).read_text().splitlines()
            if not lines or lines[-1] != 'complete':
                raise RuntimeError('incomplete capture: ' + name)
    baseline = json.loads((ROOT / 'reports/sp1-foundation-reference.json').read_text())
    scope = args.scope or (f'original SP1 custom runner {args.batch.name}' if args.batch else
                           'original SP1 native NtQueryVirtualMemory and VirtualQuery, private pages and selected errors')
    manifest = {'scope': scope,
        'reference_disk': str(reference), 'snapshot_only': True, 'network': False,
        'iso_sha256': baseline['iso']['sha256'],
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'results': {name: digest(out / name) for name in observation_names}}
    if fixture is not None:
        manifest['fixture_sha256'] = digest(fixture)
    else:
        manifest['reference_sha256'] = digest(reference)
        manifest['batch_sha256'] = digest(runner)
        manifest['staged_inputs'] = {path.relative_to(stage).as_posix(): digest(path) for path in sorted(inputs)}
    (out / 'provenance.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
