#!/usr/bin/env python3
"""Verify NEW offline REGF fragments from pinned SP1 INFs; never install them.

Run audit-sp1-packages.py first. All output is isolated under ignored build/.
The independent readback below checks stored values against original INF data;
it does not claim that Windows has loaded the fragment or installed a driver.
"""
import hashlib
import json
import shutil
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from importlib.util import module_from_spec, spec_from_file_location

# The audit scripts are also loaded through importlib by regression fixtures.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp1_reference import FOUNDATION, WIM, PACKAGES as PACKAGE_REFERENCE, REGISTRY

ROOT = Path(__file__).resolve().parents[1]
SPEC = spec_from_file_location('packages', ROOT / 'scripts/audit-sp1-packages.py')
PACKAGES = module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGES)


def read_fragment(path):
    """Independent restricted REGF readback for this writer's lh/vk format."""
    data = path.read_bytes()
    def number(offset, fmt='<I'):
        return struct.unpack_from(fmt, data, offset)[0]
    if data[:4] != b'regf' or len(data) % 4096 or number(4) != number(8):
        raise ValueError('bad or dirty hive header')
    checksum = 0
    for offset in range(0, 0x1fc, 4):
        checksum ^= number(offset)
    if checksum != number(0x1fc) or number(0x28) != len(data) - 4096:
        raise ValueError('bad hive checksum/size')
    found = {}
    pending = [('', 4096 + number(0x24), 0)]
    while pending:
        path, node, depth = pending.pop()
        if depth > 64 or path in found or data[node+4:node+6] != b'nk':
            raise ValueError('invalid/cyclic key')
        values = {}
        count = number(node + 0x28)
        if count > 1015:
            raise ValueError('too many values')
        for index in range(count):
            vk = 4096 + number(4100 + number(node + 0x2c) + 4 * index)
            if data[vk+4:vk+6] != b'vk':
                raise ValueError('bad value cell')
            length = number(vk+6, '<H')
            raw_name = data[vk+0x18:vk+0x18+length]
            name = raw_name.decode('ascii' if number(vk+0x14, '<H') & 1 else 'utf-16le')
            raw_length = number(vk+8)
            length = raw_length & 0x7fffffff
            offset = vk+12 if raw_length & 0x80000000 else 4100 + number(vk+12)
            value = data[offset:offset+length]
            if len(value) != length or name in values:
                raise ValueError('truncated/duplicate value')
            values[name] = {'kind': number(vk+0x10), 'data': list(value)}
        found[path] = values
        count = number(node+0x18)
        if count:
            index = 4096 + number(node+0x20)
            if data[index+4:index+6] != b'lh' or number(index+6, '<H') != count or count > 506:
                raise ValueError('bad lh index')
            for i in range(count):
                child = 4096 + number(index+8+8*i)
                length = number(child+0x4c, '<H')
                raw_name = data[child+0x50:child+0x50+length]
                name = raw_name.decode('ascii' if number(child+6, '<H') & 0x20 else 'utf-16le')
                pending.append((path + ('\\' if path else '') + name, child, depth+1))
    return found


def verify_original_segmented_values(path):
    """Independent arithmetic over pinned original db records, not generated hives."""
    data = path.read_bytes()
    def number(offset, fmt='<I'):
        return struct.unpack_from(fmt, data, offset)[0]
    def payload(relative):
        offset = 4096 + relative
        size = number(offset, '<i')
        if size >= 0 or -size < 8 or (-size) % 8 or offset % 8 or offset-size > len(data):
            raise ValueError('invalid original allocated cell')
        return data[offset+4:offset-size]
    evidence = {}
    for name, vk, length, digest in [
        ('ControlSet002/Control/ProductOptions/ProductPolicy', 0x5f5688, 17348,
         'bf54a7fdd25055037dd18fdd0c3a687d6ed1b66990f7f121e970d6de449d83c0'),
        ('ControlSet002/services/rdyboost/Parameters/BootPlan', 0x6ce098, 168068,
         '6c1da2932e0f0fdbb55f33104fc7729dba9171635687d009592fd970f3dcfd09'),
    ]:
        if data[vk+4:vk+6] != b'vk' or number(vk+8) != length:
            raise ValueError('original large value differs')
        db = payload(number(vk+12))
        if db[:2] != b'db':
            raise ValueError('original large value has no db header')
        count = struct.unpack_from('<H', db, 2)[0]
        offsets = payload(struct.unpack_from('<I', db, 4)[0])
        if count != (length+0x3fd7)//0x3fd8:
            raise ValueError('original segment count differs')
        result = bytearray()
        for index in range(count):
            segment = payload(struct.unpack_from('<I', offsets, 4*index)[0])
            result.extend(segment[:min(0x3fd8, length-len(result))])
        if len(result) != length or hashlib.sha256(result).hexdigest() != digest:
            raise ValueError('original segmented value data differs')
        evidence[name] = {'bytes': length, 'segments': count, 'sha256': digest}
    return evidence


def main():
    baseline = ROOT / 'reports/sp1-package-verification.json'
    reference = json.loads(baseline.read_text())
    if reference['iso_sha256'] != PACKAGES.ISO_HASH or reference['wim_sha256'] != PACKAGES.WIM_HASH:
        raise ValueError('different original ISO baseline')
    if PACKAGES.sha(WIM) != PACKAGES.WIM_HASH:
        raise ValueError('cached WIM differs')
    tool = ROOT / 'target/debug/driver-package-plan'
    if PACKAGES.sha(tool) != reference['tool_sha256']:
        raise ValueError('rerun audit-sp1-packages.py with current tool')
    original_system = REGISTRY / '4/Windows/System32/config/SYSTEM'
    original_system.parent.mkdir(parents=True, exist_ok=True)
    seven = shutil.which('7z') or shutil.which('7zz')
    with (ROOT / 'build/sp1-package-verification/offline-original-hive-extract.log').open('w') as log:
        subprocess.run([seven, 'x', '-y', str(WIM),
                        '4/Windows/System32/config/SYSTEM', '-o' + str(REGISTRY)],
                       check=True, stdout=log, stderr=subprocess.STDOUT)
    original_hash = '48690514d748c4e299bc06eda5ed6afeeb33e6d73b2a68e47376811f9575f5d3'
    if PACKAGES.sha(original_system) != original_hash:
        raise ValueError('original SYSTEM hive differs')
    segmented_values = verify_original_segmented_values(original_system)
    with (ROOT / 'build/sp1-package-verification/offline-original-hive-test.log').open('w') as log:
        subprocess.run(['cargo', 'test', '-p', 'nt61-tools', '--test', 'sp1_original_registry',
                        'original_sp1_system_data_and_inline_values', '--', '--ignored', '--exact'],
                       cwd=ROOT, env={**os.environ, 'NT61_SP1_SYSTEM_HIVE': str(original_system)},
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    out = ROOT / 'build/sp1-registry-verification' 
    out.mkdir(exist_ok=True, parents=True)
    evidence = {}
    # Unique run directories make repeated audits deterministic without ever
    # weakening the production publisher's refusal to overwrite an artifact.
    with tempfile.TemporaryDirectory(prefix='run-', dir=out) as temporary:
        working = Path(temporary)
        for name, record in PACKAGES.PACKAGES.items():
            package = reference['packages'][name]
            inf = PACKAGE_REFERENCE / package['path']
            if PACKAGES.sha(inf) != record['sha256']:
                raise ValueError('original INF differs')
            scope = {'EventLog': {'disk.inf': 'disk', 'mshdc.inf': 'atapi', 'net1kx64.inf': 'e1kexpress'}.get(name, 'unused')}
            bindings = [
                {'root': 'LocalMachine', 'scope': None, 'view': 'Native',
                 'source_prefix': r'SYSTEM\CurrentControlSet', 'destination': 'ControlSet001'},
                {'root': 'Relative', 'scope': scope, 'view': 'Native', 'source_prefix': '',
                 'destination': 'ControlSet001\\Services\\EventLog\\System\\' + scope['EventLog']},
            ]
            if name == 'net1kx64.inf':
                bindings += [
                    {'root': 'Relative', 'scope': s, 'view': 'Native', 'source_prefix': '', 'destination': d}
                    for s, d in [('DeviceSoftware', 'Device\\Software'), ('DeviceHardware', 'Device\\Hardware')]
                ]
            config = working / (name + '.bindings.json')
            config.write_text(json.dumps({'bindings': bindings, 'directories': []}, indent=2)+'\n')
            destination = working / (name + '.hiv')
            args = [str(tool), '--inf', str(inf), '--hardware-id', record['device_id'],
                    '--resolve-dependencies', '--resolve-registry', '--registry-bindings', str(config),
                    '--export-registry-hive', str(destination)]
            for include in record.get('includes', []):
                args += ['--include-inf', str(PACKAGE_REFERENCE /
                                             reference['original_include_infs'][include]['path'])]
            result = subprocess.run(args, text=True, capture_output=True, timeout=30)
            entry = {'original_inf_sha256': record['sha256'], 'package_authenticated': False,
                     'installation_executed': False, 'original_driver_executed': False,
                     'bindings': bindings, 'directories': []}
            if name in ('hdaudio.inf', 'net1kx64.inf'):
                expected = 'UnsupportedInterfaces' if name == 'hdaudio.inf' else 'UnsupportedOmittedData'
                if result.returncode != 1 or result.stdout or destination.exists() or expected not in result.stderr:
                    raise ValueError(f'expected atomic rejection of {name}: {result}')
                entry.update({'rejected': True, 'reason': result.stderr.strip(), 'artifact_created': False})
            else:
                if result.returncode:
                    raise ValueError(result.stderr)
                report = json.loads(result.stdout)
                if report['package_authenticated'] or report['installation_executed'] or report['registry_hive_export']['complete_installation']:
                    raise ValueError('offline export claimed authentication/installation')
                keys = read_fragment(destination)
                log = ('controlset001\\services\\eventlog\\system\\' + scope['EventLog'])
                expected = {log: {
                    'eventmessagefile': {'kind': 2, 'data': list(('%SystemRoot%\\System32\\IoLogMsg.dll\0').encode('utf-16le'))},
                    'typessupported': {'kind': 4, 'data': [7, 0, 0, 0]},
                }}
                if name == 'disk.inf':
                    expected[r'controlset001\services\disk'] = {'autorunalwaysdisable': {
                        'kind': 7, 'data': list('Brother RemovableDisk(U)\0\0'.encode('utf-16le'))}}
                # Include every expected ancestor, including the empty hive root.
                for path in list(expected):
                    parts = path.split('\\')
                    for i in range(len(parts)):
                        expected.setdefault('\\'.join(parts[:i]), {})
                if keys != expected:
                    raise ValueError(f'persisted data differs from pinned original INF expectations: {name}')
                before = destination.read_bytes()
                duplicate = subprocess.run(args, text=True, capture_output=True, timeout=30)
                if duplicate.returncode != 1 or duplicate.stdout or destination.read_bytes() != before:
                    raise ValueError('existing hive overwritten')
                entry.update({'rejected': False, 'hive_sha256': PACKAGES.sha(destination),
                              'hive_bytes': len(before), 'keys': keys, 'existing_destination_preserved': True,
                              'changed_operations': report['registry_hive_export']['changed_operations'],
                              'independent_readback_matches_original_inf': True})
                # Durable audit artifacts are snapshots, not installation hives.
                snapshot = out / (PACKAGES.sha(destination) + '.hiv')
                if snapshot.exists() and snapshot.read_bytes() != before:
                    raise ValueError('audit hash collision')
                if not snapshot.exists():
                    snapshot.write_bytes(before)
                entry['hive_path'] = str(snapshot.relative_to(ROOT))
            evidence[name] = entry
    sources = ['crates/tools/tests/sp1_original_registry.rs', 'crates/driver-package/src/registry_apply.rs', 'crates/driver-package/tests/registry_apply.rs',
               'crates/tools/src/registry_hive.rs', 'crates/tools/tests/registry_hive.rs',
               'crates/tools/tests/registry_export_cli.rs', 'crates/tools/src/bin/driver_package_plan.rs',
               'crates/tools/src/regf.rs', 'crates/registry/src/registry/hive.rs',
               'crates/registry/src/registry/hive_writer.rs', 'crates/boot/src/bcd_registry.rs', 'crates/boot/src/bcd_parser.rs', 'scripts/audit-sp1-registry.py']
    report = {'schema': 1, 'iso_sha256': PACKAGES.ISO_HASH, 'wim_sha256': PACKAGES.WIM_HASH, 'image_index': 4,
              'package_evidence_sha256': PACKAGES.sha(baseline), 'tool_sha256': PACKAGES.sha(tool),
              'original_system_hive_sha256': original_hash, 'original_system_kernel_reader_verified': True,
              'original_system_reachable_keys_verified': 18471,
              'original_system_reachable_values_verified': 53921,
              'original_segmented_values': segmented_values,
              'source_sha256': {p: PACKAGES.sha(ROOT / p) for p in sources}, 'packages': evidence,
              'full_file_tasks_completed': 0, 'guest_installation_verified': False,
              'windows_loaded_exported_hive': False,
              'limitations': ['New empty supplemental fragments only; no existing hive import, ACL preservation or installation.',
                  'Registry operation order follows the partial INF plan, not a verified complete SetupAPI execution order.',
                  'ASCII key/value identities and case comparisons; Unicode data supported.',
                  'SDDL, interface-bearing plans and omitted AddReg data are rejected without publication.',
                  'No signature policy, DriverStore, service start, original driver loading or crash recovery.']}
    (ROOT / 'reports/sp1-registry-verification.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print('Original disk/AHCI registry bytes persisted and independently verified; HDA interfaces and ambiguous NIC AddReg rejected; no installation or trust asserted')


if __name__ == '__main__':
    main()
