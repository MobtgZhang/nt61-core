#!/usr/bin/env python3
"""Install a PE32 and PE32+ probe as alice, then verify both from a cold boot."""

import argparse
import hashlib
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import time
from importlib.metadata import version
from types import SimpleNamespace

from dissect.ntfs import NTFS
from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, c_ntfs
from dissect.ntfs.exceptions import Error as NtfsError
from dissect.ntfs.secure import Secure
from dissect.util.stream import RangeStream

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / f'test-{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def login_alice(qmp, out):
    accounts = load('desktop-accounts')
    key, text, click = accounts.account_input(qmp)
    checks = []
    verify = accounts.label_verifier(qmp, out, checks)
    serial = out / 'serial.log'
    report = {'passed': False, 'user': 'alice', 'checks': checks}
    try:
        verify('standard-reboot-login', 'alice', 517, 415, True, 140, size=16)
        previous_logons = serial.read_text(errors='replace').count(accounts.AUTHENTICATED)
        click(580, 350)
        time.sleep(.5)
        text(accounts.STANDARD_PASSWORD)
        key('ret')
        accounts.wait_for_marker(serial, accounts.AUTHENTICATED, previous_logons)
    except accounts.AccountCheckError as error:
        report['error'] = str(error)
        raise
    else:
        report['passed'] = True
    finally:
        (out / 'reboot-authentication.json').write_text(json.dumps(report, indent=2) + '\n')


def request_shutdown(qmp, out, screen, accounts, boot):
    key, _, click = accounts.account_input(qmp)
    records = []
    verify = accounts.label_verifier(qmp, out, records)
    key('ctrl-alt-delete')
    verify('shutdown-logoff-option', 'Log off', 397, 342, True)
    click(512, 350)
    verify('shutdown-logon-gallery', 'Choose a user to log on', 352, 55, True, 320)
    verify('shutdown-administrator-tile', 'Administrator', 367, 415, True, 140)
    click(430, 350)
    key('ret')
    accounts.wait_for_desktop(qmp, out, records)
    key('esc')
    click(26, screen['height'] - 20)
    qmp.call('screendump', filename=str(out / 'shutdown-menu.ppm'))
    click(*boot.start_menu_shutdown_point(screen))


def recorded_security(record, secure):
    info = record.attributes[ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION][0].attribute
    security_id = info.security_id
    descriptor = secure.lookup(security_id)
    header = c_ntfs._SECURITY_DESCRIPTOR_HEADER(secure.sii.search(security_id).data)
    secure.sds.seek(header.Offset)
    primary = secure.sds.read(header.Length)
    secure.sds.seek(header.Offset + 0x40000)
    mirror = secure.sds.read(header.Length)
    return {'security_id': security_id, 'owner': descriptor.owner,
            'null_dacl': bool(descriptor.header.Control & 4) and descriptor.dacl is None,
            'has_dacl': descriptor.dacl is not None,
            'sds_sha256': hashlib.sha256(primary).hexdigest(),
            'sds_mirror_matches': len(primary) == header.Length and primary == mirror}


def verify_offline_disk(out, stage, fixtures, initial=None):
    disk = out / 'disk.img'
    records = []
    result = {'passed': False, 'oracle': f'dissect.ntfs {version("dissect.ntfs")}', 'directories': records}
    try:
        with disk.open('rb') as image:
            result['disk_sha256'] = hashlib.file_digest(image, 'sha256').hexdigest()
        table = json.loads(subprocess.check_output(['sfdisk', '--json', disk], timeout=30))['partitiontable']
        if table['label'] != 'gpt' or table['partitions'][1]['name'] != 'System':
            raise ValueError('Expected the System volume in GPT partition 2')
        system = table['partitions'][1]
        sector_size = table['sectorsize']
        with disk.open('rb') as stream:
            volume = NTFS(RangeStream(stream, system['start'] * sector_size, system['size'] * sector_size))
            secure = Secure(volume.mft.get(9))
            users = volume.mft.root.listdir(ignore_dos=True)['Users'].dereference()
            profile = users.listdir(ignore_dos=True)['alice'].dereference()
            profile_entries = profile.listdir(ignore_dos=True)
            owner = recorded_security(profile, secure)['owner']
            neighbor = recorded_security(profile_entries['Documents'].dereference(), secure)
            result['neighbor_security'] = neighbor
            result['neighbor_unchanged'] = initial is None or neighbor == initial['neighbor_security']
            for bits in (32, 64):
                directory = f'nt61-install-probe{bits}'
                parent = f'/Users/alice/{directory}'
                entries = profile_entries[directory].dereference().listdir(ignore_dos=True)
                expected = {'settings.dat': b'c'}
                if stage == 'install':
                    expected.update({'version.dat': b'1', 'app.exe': (fixtures / f'lifeinstall{bits}.exe').read_bytes()})
                files = {}
                for name in sorted(expected.keys() & entries.keys()):
                    record = entries[name].dereference()
                    with record.open() as payload:
                        data = payload.read(len(expected[name]) + 1)
                    security = recorded_security(record, secure)
                    files[name] = {
                        'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'security': security,
                        'matches': data == expected[name] and security['owner'] == owner
                        and security['sds_mirror_matches']
                        and (security['null_dacl'] if name == 'version.dat' else security['has_dacl']),
                    }
                expected_settings = None if initial is None else next(
                    record['files']['settings.dat'] for record in initial['directories'] if record['path'] == parent)
                records.append({'path': parent, 'files': files,
                                'passed': entries.keys() == expected.keys()
                                and all(file['matches'] for file in files.values())
                                and (initial is None or files.get('settings.dat') == expected_settings)})
        result['passed'] = bool(owner) and neighbor['has_dacl'] and neighbor['sds_mirror_matches'] \
            and result['neighbor_unchanged'] and all(record['passed'] for record in records)
    except (KeyError, IndexError, ValueError, OSError, NtfsError, subprocess.SubprocessError) as error:
        result['error'] = str(error)
    (out / 'offline-files.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result['passed']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--images-dir', required=True, type=pathlib.Path)
    parser.add_argument('--fixtures', required=True, type=pathlib.Path,
                        help='directory containing lifeinstall{32,64}.exe and liferead{32,64}.exe')
    parser.add_argument('--output', required=True, type=pathlib.Path)
    parser.add_argument('--build-tool', type=pathlib.Path, default=ROOT / 'target/debug/build-tool')
    parser.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()

    boot = load('desktop-boot')
    guest = load('guest-programs')
    installers = load('windows-installers')
    accounts = load('desktop-accounts')
    original_command = boot.command_for
    original_check = boot.check_start_menu
    installed_disk = args.output / 'install/x86_64/disk.img'

    initial = None
    for stage, prefix in (('install', 'lifeinstall'), ('reboot', 'liferead')):
        programs = (f'{prefix}32', f'{prefix}64')

        def prepare(disk):
            if stage == 'reboot':
                subprocess.run(['cp', '--reflink=auto', '--sparse=always', installed_disk, disk], check=True)
                return
            source = args.images_dir / 'disk.img'
            subprocess.run(['cp', '--reflink=auto', '--sparse=always', source, disk], check=True)
            with tempfile.TemporaryDirectory(prefix='nt61-lifecycle-', dir=disk.parent) as path:
                staged = pathlib.Path(path) / 'tests'
                staged.mkdir()
                manifest = {}
                for name in ('lifeinstall32', 'lifeinstall64', 'liferead32', 'liferead64'):
                    filename = f'{name}.exe'
                    payload = (args.fixtures / filename).read_bytes()
                    manifest[filename] = hashlib.sha256(payload).hexdigest()
                    (staged / filename).write_bytes(payload)
                subprocess.run([str(args.build_tool.resolve()), '--cp', '--recursive', '--partition', '2',
                                '--src', path, '--dst', f'{disk}:/'], cwd=ROOT, check=True)
                (disk.parent / 'fixtures.json').write_text(json.dumps(manifest, indent=2) + '\n')

        def command(*positional, **keywords):
            result = original_command(*positional, **keywords, prepare_disk=prepare)
            result[result.index('-cpu') + 1] = 'host'
            result[result.index('-m') + 1] = '4096'
            result += ['-accel', 'kvm']
            return result

        def check(qmp, out, screen, *extra):
            initial = original_check(qmp, out, screen, *extra)
            if not initial['passed']:
                return initial
            serial = out / 'serial.log'
            offset = serial.stat().st_size
            result = guest.check(qmp, out, screen, semantic_check=stage, semantic_programs=programs,
                                 file_security=True, host_arch='x86_64', switch_standard_user=stage == 'install')
            if stage == 'reboot':
                result['account_stage'] = json.loads((out / 'reboot-authentication.json').read_text())
            with serial.open('rb') as stream:
                stream.seek(offset)
                log = stream.read().decode(errors='replace')
            for name, record in zip(programs, result['checks']):
                records = installers.program_records(log, f'C:\\tests\\{name}.exe')
                children = installers.child_records(log, records)
                expected = [53] if stage == 'install' else [53, 61]
                record['records'] = records
                record['child_runs'] = children
                observed = []
                for line in installers.pe_records(log):
                    run = installers.RUN_SUFFIX.search(line)
                    if run and run[1] in children and line.startswith('[PE] Guest exited '):
                        observed.append(int(installers.RUN_SUFFIX.sub('', line).rsplit(' ', 1)[-1]))
                record['child_exit_codes'] = observed
                record['passed'] = record['passed'] and len(children) == len(expected) and observed == expected
            result['passed'] = result['passed'] and len(result['checks']) == len(programs) and all(
                record['passed'] for record in result['checks'])
            result['serial_start_offset'] = offset
            (out / 'standard-lifecycle.json').write_text(json.dumps(result, indent=2) + '\n')
            if result['passed']:
                request_shutdown(qmp, out, screen, accounts, boot)
            return result

        boot.command_for = command
        boot.check_start_menu = check
        options = SimpleNamespace(output=args.output / stage, timeout=args.timeout, cpus=4, gpu='virtio',
                                  format='ntfs', launcher='qemu', input_rounds=1, images_dir=args.images_dir,
                                  keep_disk=True, memory_gib=4, wait_for_shutdown=True,
                                  login_action=login_alice if stage == 'reboot' else None)
        out = options.output / 'x86_64'
        if not boot.run('x86_64', options):
            authentication = out / 'reboot-authentication.json'
            if stage == 'reboot' and authentication.exists() and not (out / 'standard-lifecycle.json').exists():
                (out / 'standard-lifecycle.json').write_text(json.dumps({
                    'passed': False, 'checks': [], 'account_stage': json.loads(authentication.read_text()),
                }, indent=2) + '\n')
            return 1
        if '[SESSION] shutting down' not in (out / 'serial.log').read_text(errors='replace'):
            print(f'{stage} had no guest shutdown record', flush=True)
            return 1
        if not verify_offline_disk(out, stage, args.fixtures, initial):
            print(f'{stage} passed in the guest but failed offline verification', flush=True)
            return 1
        if stage == 'install':
            initial = json.loads((out / 'offline-files.json').read_text())
        else:
            boot_report = json.loads((out / 'result.json').read_text())
            if boot_report['disk_image_sha256'] != initial['disk_sha256']:
                print('Cold boot disk does not match the offline-verified installation disk', flush=True)
                return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
