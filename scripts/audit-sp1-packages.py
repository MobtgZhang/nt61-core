#!/usr/bin/env python3
"""Check the production INF planner against four pinned SP1 DriverStore packages.

Extracts originals only into the external reference directory. No system trust, registry, live
image, or DriverStore is changed. A resolved plan is never install success.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pefile

# The audit scripts are also loaded through importlib by regression fixtures.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp1_reference import FOUNDATION, WIM, PACKAGES as PACKAGE_REFERENCE, REGISTRY

ROOT = Path(__file__).resolve().parents[1]
ISO_HASH = '70cdfb0cdcbeb2659163e9417d5c242b37ae564da810e7da21dac5c8492ab72f'
WIM_HASH = '1066ac545963f0f931a6ffd8fc1502ed3086e9dd1c60290e445035e443874d9b'
PACKAGES = {
    'disk.inf': {
        'directory': 'disk.inf_amd64_neutral_10ce25bbc5a9cc43',
        'sha256': '8785fc82a7be1ab34987faf67bb00bd0804b1767e64f1be19fdda8e777738046',
        'models': 28, 'device_id': 'GenDisk', 'install': 'disk_install.NT',
        'copies': ['disk.sys'], 'services': ['disk'], 'version': [6, 1, 7600, 16385],
    },
    'mshdc.inf': {
        'directory': 'mshdc.inf_amd64_neutral_aad30bdeec04ea5e',
        'sha256': 'b76a200530cdc8e425d7453be658487c556e036169b4bf5a6e129623749e203b',
        'models': 85, 'device_id': r'PCI\CC_010601', 'install': 'msahci_Inst',
        'copies': ['msahci.sys', 'pciidex.sys', 'atapi.sys', 'ataport.sys'],
        'services': ['msahci', 'atapi'], 'version': [6, 1, 7601, 17514],
    },
    'hdaudio.inf': {
        'directory': 'hdaudio.inf_amd64_neutral_ce7bc199c85ae0a0',
        'sha256': '401aadbace34cb9ad8bbc9a7bdd92744d9108dd6b42c47d38deb6ab9786a6660',
        'models': 1, 'device_id': r'HDAUDIO\FUNC_01', 'install': 'HdAudModel',
        'copies': ['hdaudio.sys'], 'services': ['HdAudAddService'],
        'version': [6, 1, 7601, 17514], 'includes': ['ks.inf', 'wdmaudio.inf'],
    },
    'net1kx64.inf': {
        'directory': 'net1kx64.inf_amd64_neutral_1f62482fbb9e52a5',
        'sha256': '95451f1de8a77ad2ec2a66407b30f7f4c839a98bc05d45ed81604a89602c733f',
        'models': 2, 'device_id': r'PCI\VEN_8086&DEV_10DE', 'install': 'E10DE',
        'copies': ['e1k60x64.sys'], 'services': ['e1kexpress'],
        'version': [10, 5, 1, 0], 'includes': ['machine.inf'],
    },
}
INCLUDES = {
    'ks.inf': {
        'directory': 'ks.inf_amd64_neutral_2b583ce4a6a029a1',
        'sha256': '1abbb8d2f48c89dde817c56b36a6d6d945765906d52973c00b0707b5f033a449',
    },
    'wdmaudio.inf': {
        'directory': 'wdmaudio.inf_amd64_neutral_423894ded0ba8fdf',
        'sha256': '473c6b054d92174ab490bdfaef710ac2901f12b91084a3b673c74a16abe388e2',
    },
    'machine.inf': {
        'directory': 'machine.inf_amd64_neutral_a2f120466549d68b',
        'sha256': '8af3cb67e6be02fe5fda8a1dfa93fc5a01d57c8eb1839da45b192d5245662a51',
    },
}
EXPANDED_COPIES = {
    'disk.inf': ['disk.sys'],
    'mshdc.inf': ['msahci.sys', 'pciidex.sys', 'atapi.sys', 'ataport.sys'],
    'hdaudio.inf': ['drmk.sys', 'portcls.sys', 'wmalfxgfxdsp.dll', 'sysfxui.dll', 'hdaudio.sys'],
    'net1kx64.inf': ['e1k60x64.sys'],
}
SELECTED_REGISTRY_COUNTS = {'disk.inf': 3, 'mshdc.inf': 2, 'hdaudio.inf': 1611, 'net1kx64.inf': 130}


def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def main():
    baseline_path = ROOT / 'reports/sp1-foundation-reference.json'
    baseline = json.loads(baseline_path.read_text())
    if baseline['iso']['sha256'] != ISO_HASH or baseline['wim']['sha256'] != WIM_HASH:
        raise ValueError('different Windows ISO baseline')
    wim = WIM
    if sha(wim) != WIM_HASH:
        raise ValueError('cached WIM differs from pinned original ISO member')
    out = ROOT / 'build/sp1-package-verification'
    originals = PACKAGE_REFERENCE
    out.mkdir(parents=True, exist_ok=True)
    originals.mkdir(parents=True, exist_ok=True)
    seven = shutil.which('7z') or shutil.which('7zz')
    if not seven:
        raise RuntimeError('7z required')
    prefix = '4/Windows/System32/DriverStore/FileRepository/'
    with (out / 'extract.log').open('w') as log:
        subprocess.run([seven, 'x', '-y', str(wim), '-o' + str(originals),
                        *[prefix + p['directory'] + '/*' for p in [*PACKAGES.values(), *INCLUDES.values()]]],
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    with (out / 'build.log').open('w') as log:
        subprocess.run(['cargo', 'build', '-p', 'nt61-tools', '--bin', 'driver-package-plan'],
                       cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True)
    tool = ROOT / 'target/debug/driver-package-plan'
    include_evidence = {}
    for name, record in INCLUDES.items():
        path = originals / prefix / record['directory'] / name
        if sha(path) != record['sha256']:
            raise ValueError(f'original Include INF differs: {name}')
        include_evidence[name] = {'path': str(path.relative_to(originals)), 'sha256': sha(path)}

    def dependencies(expected):
        return ['--resolve-dependencies', '--resolve-registry', *[
            argument for name in expected.get('includes', [])
            for argument in ['--include-inf', str(originals / include_evidence[name]['path'])]
        ]]

    def invoke(inf, *args, reject=False):
        result = subprocess.run([str(tool), '--inf', str(inf), *args],
                                text=True, capture_output=True, timeout=30)
        if reject:
            if result.returncode != 1 or result.stdout:
                raise ValueError(f'Expected rejection without success report: {result}')
            return {'rejected': True, 'reason': result.stderr.strip()}
        if result.returncode:
            raise ValueError(result.stderr)
        report = json.loads(result.stdout)
        if report['package_authenticated'] or report['installation_executed']:
            raise ValueError('read-only plan claimed installation or trust')
        return report

    def original_copy(inf_name, copy):
        owner = (PACKAGES | INCLUDES)[inf_name]
        directory = originals / prefix / owner['directory']
        candidates = [p for p in directory.iterdir() if p.name.lower() == copy['source'].lower()]
        if len(candidates) != 1:
            raise ValueError(f'copy source absent/ambiguous in owning INF package: {inf_name}: {copy}')
        local = candidates[0]
        with pefile.PE(str(local)) as image:
            if image.FILE_HEADER.Machine != 0x8664:
                raise ValueError('wrong original copied-module architecture')
            info = image.VS_FIXEDFILEINFO[0]
            return {
                'path': str(local.relative_to(originals)), 'sha256': sha(local),
                'machine': image.FILE_HEADER.Machine,
                'file_version': [info.FileVersionMS >> 16, info.FileVersionMS & 65535,
                                 info.FileVersionLS >> 16, info.FileVersionLS & 65535],
                'imports': [{'dll': i.dll.decode('ascii'),
                             'symbols': [s.name.decode('ascii') if s.name else s.ordinal for s in i.imports]}
                            for i in getattr(image, 'DIRECTORY_ENTRY_IMPORT', [])],
                'original_module_executed': False,
            }

    def registry_value(plan, section, name, scope):
        matches = [op for op in plan['operations'] if op['section'].lower() == section.lower()
                   and op['scope'] == scope and op['action'].get('SetValue', {}).get('name') == name]
        if len(matches) != 1:
            raise ValueError(f'missing/ambiguous original registry value: {section}/{name}/{scope}')
        return matches[0]['action']['SetValue']

    def check_value(value, kind, data, mode='Replace'):
        if value['value']['kind'] != kind or value['value']['data'] != list(data) or value['mode'] != mode:
            raise ValueError('original registry type, encoded bytes or flags differ')

    def wide(value):
        return (value + '\0').encode('utf-16le')

    # Independently check that each emitted operation points to an actual
    # keyless registry-list line in the pinned original INF, never a host path.
    registry_lines = {}
    for name, expected in (PACKAGES | INCLUDES).items():
        path = originals / prefix / expected['directory'] / name
        current = None
        lines = {}
        for index, line in enumerate(path.read_text(encoding='utf-16').splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith('[') and stripped.endswith(']'):
                current = stripped[1:-1].lower()
            elif stripped.upper().startswith(('HKR,', 'HKLM,', 'HKCU,', 'HKU,', 'HKCR,')):
                lines[index] = (current, stripped.split(',', 1)[0].upper())
        registry_lines[name] = lines
    roots = {'HKR': 'Relative', 'HKLM': 'LocalMachine', 'HKCU': 'CurrentUser',
             'HKU': 'Users', 'HKCR': 'ClassesRoot'}

    evidence = {}
    for name, expected in PACKAGES.items():
        directory = originals / prefix / expected['directory']
        inf = directory / name
        if sha(inf) != expected['sha256']:
            raise ValueError(f'original INF differs: {name}')
        all_models = invoke(inf, '--all-models', *dependencies(expected))
        if all_models['available_models'] != expected['models'] or len(all_models['selected']) != expected['models']:
            raise ValueError(f'not all original models resolved: {name}')
        if all_models['version']['driver_version'] != expected['version'] or all_models['version']['catalog'] is not None:
            raise ValueError(f'original version/CatalogFile mismatch: {name}')
        selected = invoke(inf, '--hardware-id', expected['device_id'], *dependencies(expected))
        if len(selected['selected']) != 1:
            raise ValueError(f'expected one model: {name}')
        plan = selected['selected'][0]['plan']
        if plan['install_section'] != expected['install']:
            raise ValueError(f'DDInstall selection mismatch: {name}')
        if [c['source'].lower() for c in plan['copies']] != expected['copies']:
            raise ValueError(f'copy dependencies mismatch: {name}')
        if [s['name'] for s in plan['services']] != expected['services']:
            raise ValueError(f'service dependencies mismatch: {name}')
        includes = [field for p in plan['pending'] if p['key'].lower() == 'include' for field in p['fields']]
        if includes != expected.get('includes', []):
            raise ValueError(f'Include dependency mismatch: {name}')
        expanded = selected['selected'][0]['dependency_plan']
        if expanded['included_infs'] != expected.get('includes', []):
            raise ValueError(f'expanded Include namespace mismatch: {name}')
        copies = [c['source'].lower() for s in expanded['sections'] for c in s['plan']['copies']]
        if copies != EXPANDED_COPIES[name]:
            raise ValueError(f'expanded copy dependencies mismatch: {name}: {copies}')
        # Check sources for ALL models, not just the selected representative.
        expanded_sources = {}
        registry_counts = []
        interface_counts = []
        for selection in all_models['selected']:
            registry = selection['registry_plan']
            if registry is None or registry['root_inf'] != name:
                raise ValueError('missing scoped registry plan')
            registry_counts.append(len(registry['operations']))
            interface_counts.append(len(registry['interfaces']))
            for op in registry['operations']:
                line = registry_lines[op['inf']].get(op['line'])
                if line != (op['section'].lower(), next(k for k, v in roots.items() if v == op['root'])):
                    raise ValueError('registry operation lost original INF/section/line/root provenance')
            for section in selection['dependency_plan']['sections']:
                if any(p['key'].lower() in {'include', 'needs'} for p in section['plan']['pending']):
                    raise ValueError('unresolved Include/Needs in expanded plan')
                for copy in section['plan']['copies']:
                    key = section['inf'] + ':' + copy['source'].lower()
                    if key not in expanded_sources:
                        expanded_sources[key] = original_copy(section['inf'], copy)
        rejection = invoke(inf, '--hardware-id', r'ROOT\NT61_NONEXISTENT', *dependencies(expected), reject=True)
        files = {c['source']: original_copy(name, c) for c in plan['copies']}
        registry = selected['selected'][0]['registry_plan']
        if len(registry['operations']) != SELECTED_REGISTRY_COUNTS[name]:
            raise ValueError('original representative registry dependency count differs')
        if name == 'disk.inf':
            check_value(registry_value(registry, 'autorun_addreg', 'AutoRunAlwaysDisable', {'Service': 'disk'}),
                        7, wide('Brother RemovableDisk(U)') + b'\0\0', 'AppendUnique')
            check_value(registry_value(registry, 'disk_EventLog_AddReg', 'EventMessageFile', {'EventLog': 'disk'}),
                        2, wide(r'%SystemRoot%\System32\IoLogMsg.dll'))
            check_value(registry_value(registry, 'disk_EventLog_AddReg', 'TypesSupported', {'EventLog': 'disk'}),
                        4, (7).to_bytes(4, 'little'))
        if name == 'net1kx64.inf':
            check_value(registry_value(registry, 'PciIoSpaceNotRequired.RegHW', 'IoNotRequired', 'DeviceHardware'),
                        4, (1).to_bytes(4, 'little'))
            check_value(registry_value(registry, 'MSIX.reg', 'MessageNumberLimit', 'DeviceHardware'),
                        4, (6).to_bytes(4, 'little'))
            omitted = [op['action'].get('AddWithoutData') for op in registry['operations']
                       if op['section'] == 'MSIX.reg' and 'AddWithoutData' in op['action']]
            if omitted != [{'name': '0x00000010', 'flags': 0}] * 2:
                raise ValueError('original omitted MSIX value data was silently reinterpreted')
        if name == 'hdaudio.inf':
            if len(registry['interfaces']) != 300 or sum(isinstance(o['scope'], dict) and 'Interface' in o['scope']
                                                       for o in registry['operations']) != 1280:
                raise ValueError('original audio interface registry identities collapsed or disappeared')
            first = registry['interfaces'][0]
            scope = {'Interface': {'class_guid': first['class_guid'], 'reference': first['reference']}}
            check_value(registry_value(registry, 'HdAudModel.PrimarySpeakerWave.AddReg', 'CLSID', scope),
                        1, wide('{17CCA71B-ECD7-11D0-B908-00A0C9223196}'))
            check_value(registry_value(registry, 'HdAudSecurity.AddReg', 'DeviceType', 'DeviceHardware'),
                        4, (0x1d).to_bytes(4, 'little'))
        (out / (name + '-all-models.json')).write_text(json.dumps(all_models, ensure_ascii=False, indent=2)+'\n')
        (out / (name + '-selected.json')).write_text(json.dumps(selected, ensure_ascii=False, indent=2)+'\n')
        evidence[name] = {
            'path': str(inf.relative_to(originals)), 'sha256': sha(inf),
            'version': selected['version'], 'all_models_resolved': expected['models'],
            'selected_device_id': expected['device_id'], 'selected': selected['selected'][0],
            'original_copy_sources': files, 'unknown_device_rejected': rejection,
            'expanded_all_models_original_sources': expanded_sources,
            'registry_operation_counts_per_model': registry_counts,
            'interface_counts_per_model': interface_counts,
            'original_registry_line_provenance_verified': True,
            'all_models_report': str((out / (name + '-all-models.json')).relative_to(ROOT)),
            'all_models_report_sha256': sha(out / (name + '-all-models.json')),
            'package_authenticated': False, 'installation_executed': False,
        }
    # Real ExcludeID examples must override a generic compatible-ID match.
    exclusions = {}
    for name, specific in [
        ('mshdc.inf', r'PCI\VEN_8086&DEV_2653&SUBSYS_0F001179'),
        ('hdaudio.inf', r'HDAUDIO\FUNC_01&VEN_8384&DEV_7661&SUBSYS_104D0800&REV_1042'),
    ]:
        expected = PACKAGES[name]
        inf = originals / prefix / expected['directory'] / name
        exclusions[name] = invoke(inf, '--hardware-id', specific,
                                  '--hardware-id', expected['device_id'], *dependencies(expected), reject=True)
        if 'Excluded' not in exclusions[name]['reason']:
            raise ValueError('did not enforce real original ExcludeID')
    dependency_rejections = {}
    for name in ['hdaudio.inf', 'net1kx64.inf']:
        expected = PACKAGES[name]
        path = originals / prefix / expected['directory'] / name
        result = invoke(path, '--hardware-id', expected['device_id'], '--resolve-dependencies', reject=True)
        if 'MissingInclude' not in result['reason']:
            raise ValueError('missing original Include did not fail')
        dependency_rejections[name] = result
    # Change only a copied KS.INF in ignored build/, keeping originals intact.
    hda = originals / prefix / PACKAGES['hdaudio.inf']['directory'] / 'hdaudio.inf'
    ks = originals / include_evidence['ks.inf']['path']
    mutations = out / 'mutated'
    mutations.mkdir(exist_ok=True)
    mutated_ks = mutations / 'ks.inf'
    original_text = ks.read_text(encoding='utf-16')
    for label, replacement, reason in [
        ('missing_needed_section', '[KS.Registration.NT61_missing]', 'MissingSection'),
        ('self_cycle', '[KS.Registration]\nNeeds=KS.Registration', 'DependencyCycle'),
    ]:
        if original_text.count('[KS.Registration]') != 1:
            raise ValueError('expected unique original KS.Registration')
        mutated_ks.write_text(original_text.replace('[KS.Registration]', replacement), encoding='utf-16')
        args = ['--resolve-dependencies', '--include-inf', str(mutated_ks), '--include-inf',
                str(originals / include_evidence['wdmaudio.inf']['path'])]
        result = invoke(hda, '--hardware-id', PACKAGES['hdaudio.inf']['device_id'], *args, reject=True)
        if reason not in result['reason']:
            raise ValueError(f'mutated dependency failed for wrong reason: {result}')
        dependency_rejections[label] = result
    registry_rejections = {}
    mutated_hda = mutations / 'hdaudio.inf'
    original_hda = hda.read_text(encoding='utf-16')
    for label, old, new, reason in [
        ('missing_registry_list', '[HdAudModel.AddReg]', '[HdAudModel.AddReg.missing]', 'MissingSection'),
        ('missing_interface_list', '[HdAudModel.PrimarySpeakerWave]', '[HdAudModel.PrimarySpeakerWave.missing]', 'MissingSection'),
        ('overflow_registry_dword', 'HKR,,DeviceType,0x10001,0x0000001D', 'HKR,,DeviceType,0x10001,0x100000000', 'Syntax'),
    ]:
        if original_hda.count(old) != 1:
            raise ValueError('expected unique original registry mutation target')
        mutated_hda.write_text(original_hda.replace(old, new), encoding='utf-16')
        result = invoke(mutated_hda, '--hardware-id', PACKAGES['hdaudio.inf']['device_id'],
                        *dependencies(PACKAGES['hdaudio.inf']), reject=True)
        if reason not in result['reason']:
            raise ValueError(f'mutated original registry failed for wrong reason: {result}')
        registry_rejections[label] = result
    sources = ['crates/driver-package/Cargo.toml', 'crates/driver-package/src/lib.rs',
               'crates/driver-package/src/inf.rs', 'crates/driver-package/tests/resolution.rs',
               'crates/driver-package/src/dependency.rs', 'crates/driver-package/tests/dependencies.rs',
               'crates/driver-package/src/registry.rs', 'crates/driver-package/tests/registry.rs',
               'crates/driver-package/src/registry_apply.rs', 'crates/tools/src/registry_hive.rs',
               'crates/tools/src/regf.rs', 'crates/registry/src/registry/hive.rs',
               'crates/registry/src/registry/hive_writer.rs', 'crates/boot/src/bcd_registry.rs', 'crates/boot/src/bcd_parser.rs',
               'crates/tools/src/bin/driver_package_plan.rs', 'scripts/audit-sp1-packages.py']
    report = {
        'schema': 3, 'iso_sha256': ISO_HASH, 'wim_sha256': WIM_HASH, 'image_index': 4,
        'baseline_report_sha256': sha(baseline_path),
        'tool_sha256': sha(tool), 'production_and_test_sources_sha256': {p: sha(ROOT / p) for p in sources},
        'packages': evidence, 'original_model_plans_resolved': sum(p['models'] for p in PACKAGES.values()),
        'original_excluded_devices_rejected': exclusions,
        'original_include_infs': include_evidence,
        'dependency_failure_rejections': dependency_rejections,
        'registry_failure_rejections': registry_rejections,
        'full_file_tasks_completed': 0, 'full_machine_sp1_acceptance_completed': False,
        'limitations': [
            'Production planner executes on host; guest SetupAPI/cfgmgr32/newdev ABI and installation not implemented.',
            'Direct and explicit Include/Needs CopyFiles/AddService dependencies resolved; pending operations remain unexecuted.',
            'Dependency-first graph traversal is descriptive, not Windows SetupAPI operation ordering or full INF syntax.',
            'Cross-INF copying retains explicit owning-INF destinations and inherits the outer default destination; arbitrary Windows installer ordering is not implemented.',
            'Supplemental AddReg/DelReg plans retain typed data, service/event/interface HKR scopes, omitted data and unresolved DIRIDs; no mutation, runtime interface activation or SDDL validation.',
            'No registry/DriverStore writes, source media resolver, PnP ranking or rollback.',
            'In-box CatalogFile absence is preserved; no filename-based trust or CAT bypass was added.',
            'Original driver metadata and import tables are evidence only; no original driver was loaded or executed.',
            'The fixed SP1 AMD64 reference is not evidence for other host backends or full Windows INF syntax.',
        ],
    }
    (ROOT / 'reports/sp1-package-verification.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print('Resolved 116 model and registry plans, including 300 HDA interfaces; missing/cyclic dependencies, malformed registry values and unknown/excluded devices rejected; installation/trust NOT verified')


if __name__ == '__main__':
    main()
