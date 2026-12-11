#!/usr/bin/env python3
"""Import SCM configuration from an unmodified Windows 7 SP1 SYSTEM hive.

Requires python-registry. Does not infer runtime state or implement services.
The generated Rust retains dependencies, accounts, paths and startup policy.
"""
import argparse
import csv
import hashlib
import json
import ntpath
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def extract(hive):
    from Registry import Registry
    registry = Registry.Registry(str(hive))
    current = registry.open('Select').value('Default').value()
    root = registry.open(f'ControlSet{current:03d}\\Services')
    all_records = {}
    for key in root.subkeys():
        values = {v.name(): v.value() for v in key.values()}
        if 'Type' not in values or 'Start' not in values:
            continue
        def strings(name):
            return [v for v in values.get(name, []) if v]
        try:
            dll = key.subkey('Parameters').value('ServiceDll').value()
        except (Registry.RegistryKeyNotFoundException, Registry.RegistryValueNotFoundException):
            dll = ''
        record = dict(name=key.name(), display_name=values.get('DisplayName', key.name()),
                      type=values['Type'], start=values['Start'], error_control=values.get('ErrorControl', 1),
                      image_path=values.get('ImagePath', ''), account=values.get('ObjectName', ''),
                      group=values.get('Group', ''), dependencies=strings('DependOnService'),
                      dependency_groups=strings('DependOnGroup'), service_dll=dll,
                      delayed_auto_start=bool(values.get('DelayedAutoStart', 0)))
        all_records[key.name().casefold()] = record
    # All installed Win32 services, plus their transitive service/group
    # dependencies. Groups contain driver services too (e.g. NetBIOSGroup).
    selected = {n for n, r in all_records.items() if r['type'] & 0x30}
    pending = list(selected)
    while pending:
        record = all_records[pending.pop()]
        dependencies = list(record['dependencies'])
        groups = {group.casefold() for group in record['dependency_groups']}
        dependencies.extend(n for n, r in all_records.items() if r['group'].casefold() in groups)
        for dep in dependencies:
            dep = dep.casefold()
            if dep in all_records and dep not in selected:
                selected.add(dep)
                pending.append(dep)
    return sorted((all_records[n] for n in selected), key=lambda r: r['name'].casefold())


def resolve_names(records, directory):
    import pefile
    files = {p.name.casefold(): p for p in directory.iterdir() if p.is_file()}
    for record in records:
        reference = record['display_name']
        if not reference.startswith('@'):
            continue
        module, resource_id = reference[1:].rsplit(',', 1)
        path = files.get((ntpath.basename(module) + '.mui').casefold())
        if path is None:
            continue
        resource_id = abs(int(resource_id))
        pe = pefile.PE(str(path))
        for typ in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            if typ.id != 6:
                continue
            for block in typ.directory.entries:
                if block.id != resource_id // 16 + 1:
                    continue
                entry = block.directory.entries[0].data.struct
                data = pe.get_data(entry.OffsetToData, entry.Size)
                offset = 0
                for index in range(16):
                    length = int.from_bytes(data[offset:offset+2], 'little')
                    offset += 2
                    value = data[offset:offset+length*2].decode('utf-16le')
                    offset += length*2
                    if index == resource_id % 16 and value:
                        record['localized_display_name'] = value
                        record['mui_sha256'] = digest(path)
                        record['mui_file'] = path.name


def installed_capture(directory, hive, records):
    """Keep measured reference states separate from production readiness."""
    if (directory / 'ERROR.txt').exists() or not (directory / 'COMPLETE.txt').is_file():
        raise ValueError('The clean-install capture did not complete successfully')
    if digest(directory / 'SYSTEM') != digest(hive):
        raise ValueError('Input SYSTEM does not match the installed capture')
    namespace = {'p': 'http://schemas.microsoft.com/powershell/2004/04'}
    os_info = {node.attrib['N']: node.text for node in
               ET.parse(directory / 'operating-system.clixml').findall('.//p:MS/*', namespace)
               if 'N' in node.attrib}
    caption = os_info.get('Caption', '')
    if (os_info.get('Version') != '6.1.7601' or os_info.get('BuildNumber') != '7601'
            or os_info.get('ServicePackMajorVersion') != '1'
            or 'Windows 7' not in caption
            or not any(edition in caption for edition in ['Ultimate', '旗舰版'])
            or not os_info.get('OSArchitecture', '').startswith('64')):
        raise ValueError('Runtime capture is not Windows 7 Ultimate x64 SP1 build 7601')
    with (directory / 'services.csv').open(encoding='utf-8-sig', newline='') as stream:
        services = list(csv.DictReader(stream))
    names = [record['Name'].casefold() for record in services]
    configured = {record['name'].casefold() for record in records if record['type'] & 0x30}
    if len(names) != len(set(names)) or set(names) != configured:
        raise ValueError('WMI Win32_Service inventory does not match the installed SYSTEM hive')
    required = ['SYSTEM', 'SOFTWARE', 'operating-system.clixml', 'services.csv',
                'drivers.csv', 'network.clixml', 'capture.log', 'COMPLETE.txt',
                'Autounattend.xml', 'collect.ps1']
    return dict(
        stage='clean installation after specialize/OOBE and first login; 120-second collector delay',
        operating_system=os_info,
        environment='QEMU PC, 2 vCPU, IDE, standard VGA, e1000, restricted user network; '
                    'Work network profile; no external network or optional components added',
        file_sha256={name: digest(directory / name) for name in required},
        services=sorted(services, key=lambda record: record['Name'].casefold()),
    )


def generate(records, installed=False):
    def q(s):
        # JSON control-character escapes use four hex digits; Rust requires
        # braces. Resource strings can contain trailing NUL characters.
        return re.sub(r'\\(?:u[0-9a-fA-F]{4}|.)',
                      lambda m: '\\u{' + m[0][2:] + '}' if m[0].startswith('\\u') else m[0],
                      json.dumps(s, ensure_ascii=False))
    output = ['// Generated by scripts/import-win7-services.py. Do not edit.',
              '// Windows 7 SP1 Ultimate x64, build 6.1.7601.17514, zh-CN, install.wim image 4.',
              *(['// Configuration captured after specialize/OOBE and first logon.'] if installed else []),
              '// Configuration only. Runtime readiness always comes from a real backend.',
              'const WIN7_SERVICES: &[BaselineService] = &[']
    for r in records:
        deps = '&[' + ','.join(q(d) for d in r['dependencies']) + ']'
        groups = '&[' + ','.join(q(d) for d in r['dependency_groups']) + ']'
        output.append('    BaselineService { ' + ', '.join([
            f'name: {q(r["name"])}', f'display_name: {q(r["display_name"])}',
            f'resolved_name: {q(r.get("localized_display_name", r["name"] if r["display_name"].startswith("@") else r["display_name"]))}',
            f'image_path: {q(r["image_path"])}', f'account: {q(r["account"])}',
            f'group: {q(r["group"])}', f'service_dll: {q(r["service_dll"])}',
            f'service_type: {r["type"]}', f'start: {r["start"]}', f'error: {r["error_control"]}',
            f'delayed: {str(r["delayed_auto_start"]).lower()}', f'dependencies: {deps}',
            f'dependency_groups: {groups}']) + ' },')
    return '\n'.join(output + ['];', ''])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('hive', type=Path)
    p.add_argument('--output', type=Path, default=Path('docs/desktop/baselines/win7-sp1-services.json'))
    p.add_argument('--rust', type=Path, default=Path('crates/system/services/src/win7_baseline.rs'))
    p.add_argument('--mui-directory', type=Path)
    p.add_argument('--source-iso', type=Path, help='Record the original installation ISO SHA-256')
    p.add_argument('--installed-capture', type=Path,
                   help='Validate the matching SYSTEM against first-logon WMI capture files')
    args = p.parse_args()
    records = extract(args.hive)
    if args.mui_directory:
        resolve_names(records, args.mui_directory)
    metadata = dict(source='cn_windows_7_ultimate_with_sp1_x64_dvd_u_677408.iso',
                    member='install.wim:4/Windows/System32/config/SYSTEM',
                    edition='Ultimate', architecture='amd64', language='zh-CN', version='6.1.7601.17514',
                    stage='offline installation image before specialize/OOBE; not a live state capture',
                    hive_sha256=digest(args.hive), services=records)
    if args.source_iso:
        metadata['source'] = args.source_iso.name
        metadata['source_sha256'] = digest(args.source_iso)
    if args.installed_capture:
        metadata['installed_capture'] = installed_capture(args.installed_capture, args.hive, records)
        metadata['stage'] = metadata['installed_capture']['stage']
        metadata['member'] = 'clean installation/Windows/System32/config/SYSTEM'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + '\n')
    args.rust.write_text(generate(records, installed=bool(args.installed_capture)))
    print(f'Imported {len(records)} records; {sum(bool(r["type"] & 0x30) for r in records)} Win32 services')


if __name__ == '__main__':
    main()
