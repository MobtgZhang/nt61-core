#!/usr/bin/env python3
"""Exercise BAT, COM, VBS and MSI through CMD on the built NT61 disk."""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import time
from types import SimpleNamespace


ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = '{100B2195-380C-4AE6-8C7F-E8B8578E7B18}'


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stage(directory, wixl, guest):
    test = directory / 'tests'
    test.mkdir()
    (test / 'btl-data.txt').write_bytes(guest.MESSAGE)
    (test / 'precedence.com').write_bytes(guest.fixture(False))
    (test / 'precedence.exe').write_bytes(guest.fixture(True))
    (test / 'dos.com').write_bytes(bytes.fromhex('b8 25 4c cd 21'))
    (test / 'probe.vbs').write_bytes(b'WScript.Echo "vbs-runtime-ok"\r\nWScript.Quit 0\r\n')
    (test / 'write.bat').write_bytes(
        b'@echo off\r\ncall :status\r\n'
        b'if not errorlevel 37 exit /b 0\r\nif errorlevel 38 exit /b 0\r\n'
        b'echo batch-file-ok>c:\\tests\\batch.txt\r\nexit /b 37\r\n'
        b':status\r\nexit /b 37\r\n')
    with tempfile.TemporaryDirectory(prefix='nt61-wix-') as temporary:
        source = pathlib.Path(temporary)
        (source / 'payload.txt').write_text('msi-file-ok\r\n', encoding='ascii')
        (source / 'probe.wxs').write_text(f'''<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="{PRODUCT}" UpgradeCode="271BB998-B328-44BF-8514-241D561897CB"
           Name="NT61 MSI Probe" Language="1033" Version="1.0.0" Manufacturer="NT61">
    <Package InstallerVersion="200" InstallScope="perMachine" Compressed="yes"/>
    <Media Id="1" Cabinet="probe.cab" EmbedCab="yes"/>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLDIR" Name="nt61msiprobe">
          <Component Id="Payload" Guid="26FC9B37-A835-4A0A-8359-27EF0F809469" Win64="yes">
            <File Id="PayloadFile" Source="payload.txt" KeyPath="yes"/>
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="Main" Title="NT61 MSI Probe" Level="1"><ComponentRef Id="Payload"/></Feature>
  </Product>
</Wix>
''', encoding='ascii')
        subprocess.run([wixl, '-a', 'x64', '-o', str(test / 'probe.msi'), 'probe.wxs'], cwd=source, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', required=True, type=pathlib.Path)
    parser.add_argument('--output', required=True, type=pathlib.Path)
    parser.add_argument('--wixl', default='wixl')
    parser.add_argument('--kvm', action='store_true')
    parser.add_argument('--timeout', default=300, type=float)
    args = parser.parse_args()
    boot = load('test-desktop-boot')
    guest = load('test-guest-programs')
    project = load('test-original-notepad')
    base_command = boot.command_for
    base_interaction = boot.check_start_menu
    source = args.images_dir.resolve() / 'disk.img'

    def digest(path):
        with path.open('rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()

    def command(arch, out, qmp_path, cpus, gpu, disk, image_format, images_dir):
        result = base_command(arch, out, qmp_path, cpus, gpu, disk, image_format, images_dir)
        if args.kvm:
            result[result.index('-machine') + 1] = 'q35,accel=kvm'
            result[result.index('-cpu') + 1] = 'host'
        source_sha = digest(source)
        if digest(disk) != source_sha:
            raise RuntimeError('The test disk differs from the project build output before fixture injection')
        with tempfile.TemporaryDirectory(prefix='nt61-command-files-', dir=disk.parent) as temporary:
            root = pathlib.Path(temporary)
            stage(root, args.wixl, guest)
            fixture_hashes = {path.name: digest(path) for path in sorted((root / 'tests').iterdir())}
            subprocess.run([str(ROOT / 'target/debug/build-tool'), '--cp', '--recursive', '--partition', '2',
                            '--src', temporary, '--dst', f'{disk}:/'], cwd=ROOT, check=True)
        evidence = {'source': str(source), 'source_sha256': source_sha,
                    'boot_disk_sha256': digest(disk), 'fixtures': fixture_hashes}
        (out / 'project-image.json').write_text(json.dumps(evidence, indent=2) + '\n')
        result[result.index('-machine') + 1] = 'q35,accel=kvm'
        result[result.index('-cpu') + 1] = 'host'
        result[result.index('-m') + 1] = '8G'
        return result

    def check(qmp, out, screen, *rounds):
        serial = out / 'serial.log'
        if not project.project_boot_verified(serial.read_text(errors='replace')):
            return {'passed': False, 'error': 'Project boot-chain markers were not observed'}
        initial = base_interaction(qmp, out, screen, *rounds)
        if not initial['passed']:
            return initial
        width, height = screen['width'], screen['height']

        def key(name):
            qmp.call('human-monitor-command', **{'command-line': f'sendkey {name} 40'})
            time.sleep(.13)

        def submit(line):
            keys = {' ': 'spc', '\\': 'backslash', ':': 'shift-semicolon', '.': 'dot',
                    '-': 'minus', '&': 'shift-7', '|': 'shift-backslash', '/': 'slash',
                    '"': 'shift-apostrophe'}
            for character in line:
                key(keys.get(character, character))
            key('ret')

        def rows(frame, stride, left, top, count):
            return b''.join(frame[(row * stride + left) * 3:(row * stride + left + count) * 3]
                            for row in range(top, top + 20))

        def observe(name, line, expected, expected_record=None, setup=None):
            oracle = out / 'output-oracle.ppm'
            subprocess.run([str(ROOT / 'target/debug/application-preview'), '--text', expected, str(oracle)],
                           cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
            region_width = 180
            reference = rows(oracle.read_bytes()[-640 * 460 * 3:], 640, 10, 10, region_width)
            submit('cls')
            start = serial.stat().st_size
            if setup:
                submit(setup)
                time.sleep(2)
            submit(line)
            screenshot = out / f'{name}.ppm'
            deadline = time.monotonic() + 10
            while True:
                qmp.call('screendump', filename=str(screenshot))
                frame = screenshot.read_bytes()[-width * height * 3:]
                with serial.open('rb') as stream:
                    stream.seek(start)
                    log = project.SCHED_SWITCH.sub(b'', stream.read())
                output_seen = any(rows(frame, width, 76, top, region_width) == reference
                                  for top in range(121, 374, 21))
                record_seen = expected_record is None or expected_record in log
                if output_seen and record_seen or time.monotonic() >= deadline:
                    break
                time.sleep(.25)
            return {'name': name, 'passed': output_seen and record_seen, 'output_seen': output_seen,
                    'serial_record_seen': record_seen if expected_record else None}

        key('esc')
        for down in (True, False):
            qmp.call('input-send-event', events=[{'type': 'btn', 'data': {'button': 'left', 'down': down}}])
            time.sleep(.2)
        time.sleep(.6)
        submit('cmd')
        time.sleep(1)
        checks = [
            observe('batch', 'c:\\tests\\write.bat || type c:\\tests\\batch.txt', 'batch-file-ok'),
            observe('pe-com-order', 'c:\\tests\\precedence', guest.MESSAGE.decode(),
                    b'[PE] Guest exited C:\\tests\\precedence.com: 37'),
            observe('dos-com-x64', 'c:\\tests\\dos.com || echo dos-com-rejected', 'dos-com-rejected',
                    b'[PE] Legacy COM execution is unavailable: C:\\tests\\dos.com'),
            observe('vbscript', 'cscript //nologo c:\\tests\\probe.vbs', 'vbs-runtime-ok'),
            observe('msi', 'type "c:\\program files\\nt61msiprobe\\payload.txt"', 'msi-file-ok',
                    setup='msiexec /i c:\\tests\\probe.msi /qn'),
        ]
        result = {'passed': all(item['passed'] for item in checks), 'checks': checks}
        (out / 'command-files.json').write_text(json.dumps(result, indent=2) + '\n')
        return result

    subprocess.run(['cargo', 'build', '-q', '-p', 'nt61-desktop', '--features', 'resource-gen',
                    '--bin', 'application-preview'], cwd=ROOT, check=True)
    boot.command_for = command
    boot.check_start_menu = check
    options = SimpleNamespace(output=args.output, timeout=args.timeout, cpus=4, gpu='ramfb', format='ntfs',
                              launcher='qemu', input_rounds=1, images_dir=args.images_dir.resolve())
    return 0 if boot.run('x86_64', options) else 1


if __name__ == '__main__':
    raise SystemExit(main())
