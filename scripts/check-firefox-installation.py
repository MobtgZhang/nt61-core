#!/usr/bin/env python3
"""Check an offline NTFS test disk against the extracted Firefox ESR release.

Use a normally shut down guest and the core/ directory from the same release
as the installer. Requires dissect.ntfs and dissect.regf.
"""

import argparse
import configparser
import hashlib
import json
import struct
import subprocess
from pathlib import Path

from dissect.ntfs import NTFS
from dissect.ntfs.exceptions import FileNotFoundError as NtfsFileNotFoundError
from dissect.regf import RegistryHive, RegistryKeyNotFoundError
from dissect.util.stream import RangeStream


UNINSTALL = r'Microsoft\Windows\CurrentVersion\Uninstall'
REQUIRED = ('firefox.exe', 'xul.dll', 'application.ini', 'omni.ja', 'browser/omni.ja', 'uninstall/helper.exe')


def pe_machine(stream):
    dos = stream.read(64)
    if len(dos) != 64 or dos[:2] != b'MZ':
        raise ValueError('Invalid DOS header')
    stream.seek(struct.unpack_from('<I', dos, 60)[0])
    header = stream.read(6)
    if len(header) != 6 or header[:4] != b'PE\0\0':
        raise ValueError('Invalid PE header')
    return struct.unpack_from('<H', header, 4)[0]


def firefox_entries(volume, install_dir):
    with volume.mft.get(r'Windows\System32\config\SOFTWARE').open() as stream:
        hive = RegistryHive(stream)
        entries = []
        for view, prefix in (('amd64', ''), ('x86', 'Wow6432Node\\')):
            try:
                uninstall = hive.open(prefix + UNINSTALL)
            except RegistryKeyNotFoundError:
                continue
            for key in uninstall.subkeys():
                values = {value.name: value.value for value in key.values()}
                location = values.get('InstallLocation', '')
                uninstall_string = values.get('UninstallString', '')
                if (str(location).rstrip('\\').casefold() == install_dir.casefold()
                        or install_dir.casefold() in str(uninstall_string).casefold()):
                    entries.append({'view': view, 'key': prefix + UNINSTALL + '\\' + key.name,
                                    **{name: str(values.get(name, '')) for name in
                                       ('DisplayName', 'DisplayVersion', 'InstallLocation', 'Publisher', 'UninstallString')}})
        return entries


def inspect(disk, core, architecture, phase):
    version = configparser.ConfigParser(interpolation=None)
    with (core / 'application.ini').open(encoding='utf-8') as stream:
        version.read_file(stream)
    app_version = version['App']['Version']
    target_machine = {'x86': 0x14c, 'amd64': 0x8664}[architecture]
    for name in REQUIRED:
        if not (core / name).is_file():
            raise ValueError(f'Missing release file {name}')
    with (core / 'firefox.exe').open('rb') as stream:
        if pe_machine(stream) != target_machine:
            raise ValueError(f'Release firefox.exe differs from the requested architecture {architecture}')

    program_files = 'Program Files (x86)' if architecture == 'x86' else 'Program Files'
    subdirectory = program_files + r'\Mozilla Firefox'
    install_dir = 'C:\\' + subdirectory
    partitions = json.loads(subprocess.check_output(['sfdisk', '--json', disk], timeout=30))['partitiontable']
    system = [partition for partition in partitions['partitions'] if partition.get('name') == 'System']
    if partitions['label'] != 'gpt' or len(system) != 1:
        raise ValueError('Expected exactly one GPT System volume')
    sector_size = partitions['sectorsize']
    with disk.open('rb') as stream:
        disk_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        volume = NTFS(RangeStream(stream, system[0]['start'] * sector_size, system[0]['size'] * sector_size))
        entries = firefox_entries(volume, install_dir)
        try:
            volume.mft.get(subdirectory)
        except NtfsFileNotFoundError:
            install_directory_present = False
        else:
            install_directory_present = True
        files = {}
        for source in sorted(core.rglob('*')):
            if not source.is_file():
                continue
            name = source.relative_to(core).as_posix()
            target = subdirectory + '\\' + name.replace('/', '\\')
            try:
                record = volume.mft.get(target)
            except NtfsFileNotFoundError:
                files[name] = {'present': False}
                continue
            evidence = {'present': True}
            if phase == 'installed':
                with record.open() as payload, source.open('rb') as expected:
                    evidence['sha256'] = hashlib.file_digest(payload, 'sha256').hexdigest()
                    evidence['matches'] = evidence['sha256'] == hashlib.file_digest(expected, 'sha256').hexdigest()
                    if name in ('firefox.exe', 'xul.dll', 'uninstall/helper.exe'):
                        payload.seek(0)
                        machine = pe_machine(payload)
                        evidence['machine'] = f'0x{machine:04x}'
                        evidence['matches'] &= machine == (0x14c if name == 'uninstall/helper.exe' else target_machine)
            files[name] = evidence

    if phase == 'installed':
        files_match = all(item.get('matches', False) for item in files.values())
        registry_matches = len(entries) == 1 and all((
            entries[0]['view'] == architecture,
            entries[0]['DisplayVersion'] == app_version,
            entries[0]['DisplayName'].startswith('Mozilla Firefox'),
            entries[0]['Publisher'] == 'Mozilla',
            entries[0]['InstallLocation'].rstrip('\\').casefold() == install_dir.casefold(),
            entries[0]['UninstallString'].strip('"').casefold() == (install_dir + r'\uninstall\helper.exe').casefold(),
        ))
    else:
        files_match = not install_directory_present and all(not item['present'] for item in files.values())
        registry_matches = not entries
    return {'disk': str(disk), 'disk_sha256': disk_digest, 'phase': phase,
            'architecture': architecture, 'release': app_version, 'install_dir': install_dir,
            'install_directory_present': install_directory_present,
            'files': files, 'uninstall_entries': entries, 'files_match': files_match,
            'registry_matches': registry_matches, 'passed': files_match and registry_matches}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--disk', required=True, type=Path)
    parser.add_argument('--core', required=True, type=Path)
    parser.add_argument('--arch', required=True, choices=('x86', 'amd64'))
    parser.add_argument('--phase', required=True, choices=('installed', 'uninstalled'))
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    report = inspect(args.disk, args.core, args.arch, args.phase)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
