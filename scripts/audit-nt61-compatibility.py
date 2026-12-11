#!/usr/bin/env python3
"""Inventory reference imports and bounded source candidates, without ABI claims.

Requires the immutable reference evidence produced by compare-win7-boot.py.
Only missing reference providers are extracted, beneath the ignored audit tree.
The project PE snapshot is an observation: names do not establish compatibility.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def normalize(name):
    return name.replace('_', '').lower()


def basename(name):
    return name.replace('\\', '/').split('/')[-1].lower()


def source_index(root):
    index = collections.defaultdict(list)
    files = []
    pattern = re.compile(
        r'^\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?'
        r'(?:(?:extern\s+"[^"]+"\s+)?fn\s+(\w+)\s*(?:<[^\n{]*>)?\s*\('
        r'|(?:static\s+(?:mut\s+)?|const\s+)(\w+)\s*:)', re.M)
    for path in sorted((root / 'crates').rglob('*.rs')):
        if any(part in ('target', 'tests') for part in path.parts):
            continue
        source = path.read_text()
        relative = str(path.relative_to(root))
        sha = digest(path)
        files.append({'path': relative, 'sha256': sha})
        for match in pattern.finditer(source):
            # The signature is retained for review, including Rust slices/types.
            start = match.start() + len(match.group(0)) - len(match.group(0).lstrip())
            end = min([i for i in (source.find('{', start), source.find(';', start)) if i >= 0] or [start + 500])
            signature = ' '.join(source[start:min(end, start + 1000)].split())
            architecture = next((a for a in ('x86_64', 'aarch64', 'riscv64', 'loongarch64')
                                 if a in path.parts), None)
            index[normalize(match[1] or match[2])].append({
                'path': relative, 'line': source.count('\n', 0, start) + 1,
                'sha256': sha, 'name': match[1] or match[2],
                'kind': 'function' if match[1] else 'static_or_const',
                'signature': signature, 'architecture_path': architecture,
                'cfg_and_reachability_verified': False,
            })
    return index, files


ALIASES = {
    'ExAllocatePool': [('crates/ntoskrnl/src/mm/pool.rs', 'allocate')],
    'ExAllocatePoolWithTag': [('crates/ntoskrnl/src/mm/pool.rs', 'allocate_tagged')],
    'ExFreePool': [('crates/ntoskrnl/src/mm/pool.rs', 'free')],
    'ExFreePoolWithTag': [('crates/ntoskrnl/src/mm/pool.rs', 'free_with_tag')],
    'MmMapIoSpace': [('crates/ntoskrnl/src/mm/syspte.rs', 'map_io_space')],
    'MmUnmapIoSpace': [('crates/ntoskrnl/src/mm/syspte.rs', 'unmap_io_space')],
    'IoCreateDevice': [('crates/ntoskrnl/src/io/mod.rs', 'create_device')],
    'IoAllocateIrp': [('crates/ntoskrnl/src/io/mod.rs', 'allocate_irp')],
    'IoFreeIrp': [('crates/ntoskrnl/src/io/mod.rs', 'free_irp')],
    'IoAttachDeviceToDeviceStack': [('crates/ntoskrnl/src/io/mod.rs', 'attach_device')],
    'IofCallDriver': [('crates/ntoskrnl/src/io/mod.rs', 'io_call_driver')],
    'IofCompleteRequest': [('crates/ntoskrnl/src/io/mod.rs', 'io_complete_request')],
    'KeBugCheckEx': [('crates/ntoskrnl/src/ke/bugcheck.rs', 'bugcheck_with')],
    'KeQueryPerformanceCounter': [('crates/hal/src/hal/x86_64/hpet.rs', 'hal_query_performance_counter')],
    'KeStallExecutionProcessor': [('crates/hal/src/hal/x86_64/hpet.rs', 'delay_us')],
}

# These are explicit reviewed adapters, not aliases inferred from an API name.
# Final PE export observation and native-driver runtime remain separate fields.
RTL_MEMORY = ['RtlCompareMemory', 'RtlCompareMemoryUlong', 'RtlCopyMemory',
              'RtlFillMemory', 'RtlMoveMemory', 'RtlZeroMemory']
RTL_BITMAP = ['RtlAreBitsClear', 'RtlAreBitsSet', 'RtlClearAllBits', 'RtlClearBit', 'RtlClearBits',
              'RtlFindClearBits', 'RtlFindClearBitsAndSet', 'RtlFindClearRuns', 'RtlFindFirstRunClear',
              'RtlFindLastBackwardRunClear', 'RtlFindLongestRunClear', 'RtlFindNextForwardRunClear',
              'RtlFindSetBits', 'RtlFindSetBitsAndClear', 'RtlInitializeBitMap',
              'RtlNumberOfClearBits', 'RtlNumberOfSetBits', 'RtlSetAllBits', 'RtlSetBit',
              'RtlSetBits', 'RtlTestBit']
RTL_STRINGS = ['RtlCopyString', 'RtlCopyUnicodeString', 'RtlInitAnsiString', 'RtlInitString',
               'RtlInitUnicodeString', 'RtlInitUnicodeStringEx', 'RtlCharToInteger',
               'RtlIntegerToChar', 'RtlIntegerToUnicode', 'RtlIntegerToUnicodeString', 'RtlUnicodeStringToInteger',
               'RtlValidateUnicodeString']
RTL_BIT_SCAN = ['RtlFindLeastSignificantBit', 'RtlFindMostSignificantBit']
RTL_EPOCH = ['RtlSecondsSince1970ToTime', 'RtlSecondsSince1980ToTime',
             'RtlTimeToSecondsSince1970', 'RtlTimeToSecondsSince1980']
RTL_BITMAP_EVIDENCE = ['crates/ntoskrnl/tests/native_bitmap.rs', 'scripts/compare-rtl-bitmap.py']
RTL_STRING_EVIDENCE = ['crates/ntoskrnl/tests/native_strings.rs', 'scripts/compare-rtl-strings.py']
NATIVE_ADAPTERS = {name: ['crates/boot-types/src/native_exports.rs', 'scripts/verify-native-images.rs']
                   for name in RTL_MEMORY}
NATIVE_ADAPTERS.update({name: RTL_BITMAP_EVIDENCE for name in RTL_BITMAP})
NATIVE_ADAPTERS.update({name: RTL_STRING_EVIDENCE for name in RTL_STRINGS + RTL_BIT_SCAN})
NATIVE_ADAPTERS.update({name: ['scripts/compare-rtl-strings.py', 'scripts/verify-native-images.rs']
                        for name in ('RtlAppendStringToString', 'RtlAppendUnicodeStringToString',
                                     'RtlAppendUnicodeToString', 'RtlCompareString',
                                     'RtlEqualString', 'RtlPrefixString')})
NATIVE_ADAPTERS['RtlFindClearRuns'] = ['scripts/compare-rtl-bitmap.py', 'scripts/verify-native-images.rs']
NATIVE_ADAPTERS['RtlNumberOfSetBitsUlongPtr'] = ['scripts/compare-rtl-strings.py', 'scripts/verify-native-images.rs']
NATIVE_ADAPTERS['RtlComputeCrc32'] = ['scripts/compare-rtl-crc32.py', 'scripts/verify-native-images.rs']
NATIVE_ADAPTERS.update({name: ['scripts/compare-rtl-epoch.py', 'scripts/verify-native-images.rs']
                        for name in RTL_EPOCH})
NATIVE_PROVIDERS = {name: 'ntoskrnl.exe' for name in NATIVE_ADAPTERS}
NATIVE_ADAPTERS['HalQueryRealTimeClock'] = [
    'crates/hal/tests/native_rtc_export.rs', 'crates/hal/tests/rtc_cmos.rs',
    'reports/native-pe-exports-20261114.md']
NATIVE_PROVIDERS['HalQueryRealTimeClock'] = 'hal.dll'
for name in NATIVE_ADAPTERS:
    ALIASES.setdefault(name, []).append((
        ('crates/hal/src/hal/native_exports.rs' if NATIVE_PROVIDERS[name] == 'hal.dll'
         else 'crates/ntoskrnl/src/native_exports.rs'), 'nt61_export_' + name))


def reviews():
    # Each review states its source/isolated-function evidence. This does not
    # establish a booted original kernel or complete native driver execution.
    result = [
        {'id': 'rtl-memory', 'priority': 1, 'status': 'native_adapters_implemented_bounded_validation',
         'symbols': RTL_MEMORY,
         'sources': ['crates/ntoskrnl/src/native_exports.rs', 'crates/libs/ntdll/src/ntdll/rtl_memory.rs'],
         'observed': 'Six efiapi wrappers expose memory comparison, copying, filling and overlap behavior with original ordinals. The mapped x64 verification calls the image using the Microsoft calling convention.',
         'required': 'Complete native driver runtime and per-platform execution/ABI validation beyond final-image export and isolated mapped-call checks. Existing internal extern C functions are not used as native x64 entry points.',
         'evidence': ['crates/tools/tests/native_pe_exports.rs', 'crates/boot-types/src/native_exports.rs']},
        {'id': 'rtl-bitmap', 'priority': 1, 'status': 'search_semantics_fixed_bounded_native_validation',
         'symbols': RTL_BITMAP,
         'sources': ['crates/libs/ntdll/src/ntdll/rtl_bitmap.rs'],
         'observed': 'Twenty bitmap exports cover checked run search, bit and range updates, tests and population counts. The four clear-run scanners preserve each original no-hit output, hint boundary and longest-run tie order. The differential compares lengths, output indices and backing storage.',
         'required': 'Validate very large bitmaps and actual driver callers, including their synchronization and IRQL requirements. RtlFindClearRuns and remaining bitmap APIs need separate contracts.',
         'evidence': RTL_BITMAP_EVIDENCE},
        {'id': 'rtl-string', 'priority': 1, 'status': 'counted_string_and_bit_scan_adapters_implemented',
         'symbols': RTL_STRINGS + RTL_BIT_SCAN + ['RtlEqualUnicodeString', 'RtlCompareUnicodeString', 'RtlUpcaseUnicodeChar', 'RtlAnsiStringToUnicodeString', 'RtlUnicodeStringToAnsiString', 'RtlFreeUnicodeString', 'RtlFreeAnsiString'],
         'sources': ['crates/ntoskrnl/src/native_exports.rs', 'crates/libs/ntdll/src/ntdll/string.rs'],
         'observed': 'Native wrappers preserve counted-string layouts, byte counts and return values. They also expose Unicode descriptor validation, integer parsing and scalar bit scans. The original-instruction differential covers these contracts with a narrow memcpy hook for the original copy routines.',
         'required': 'Implement and publish remaining conversion/case/allocation contracts with Unicode tables and correct ownership. Final-image export/mapping evidence does not complete non-x64 execution, legacy internal API or native driver runtime validation.',
         'evidence': RTL_STRING_EVIDENCE},
        {'id': 'hal-rtc', 'priority': 1, 'status': 'native_adapter_implemented_hardware_runtime_pending',
         'symbols': ['HalQueryRealTimeClock'],
         'sources': ['crates/hal/src/hal/native_exports.rs', 'crates/hal/src/hal/common/rtc.rs', 'crates/hal/src/hal/common/cmos.rs'],
         'observed': 'Real efiapi adapter publishes original ordinal 46 and converts the compact internal calendar to 16-byte TIME_FIELDS with eight signed SHORTs and Sunday=0. Original AMD64 disassembly supports milliseconds=500; non-x64 platform RTCs currently supply whole seconds (milliseconds=0). Failed queries preserve output. Eight CMOS model tests and one typed efiapi wrapper test passed; the latter uses a controlled RTC backend.',
         'required': 'Validate real RTC hardware and native callers beyond final-image export/mapping. CMOS century discovery and snapshot tests do not prove all firmware layouts, concurrency or complete original HAL equivalence.',
         'evidence': ['crates/hal/tests/native_rtc_export.rs', 'crates/hal/tests/rtc_cmos.rs', 'reports/native-pe-exports-20261114.md']},
        {'id': 'pool', 'priority': 1, 'status': 'known_contract_mismatch',
         'symbols': ['ExAllocatePool', 'ExAllocatePoolWithTag', 'ExFreePool', 'ExFreePoolWithTag'],
         'sources': ['crates/ntoskrnl/src/mm/pool.rs'],
         'observed': 'Internal allocator takes a project PoolType enum. Values 2 and 3 are session variants here, unlike NT 6.1 must-succeed pool values; free returns a pointer. No native wrapper is established.',
         'required': 'Decode raw NT pool flags explicitly, enforce IRQL/alignment/failure semantics, adapt void frees, and test all architectures.'},
        {'id': 'mmio', 'priority': 1, 'status': 'known_contract_mismatch',
         'symbols': ['MmMapIoSpace', 'MmUnmapIoSpace'],
         'sources': ['crates/ntoskrnl/src/mm/syspte.rs'],
         'observed': 'Internal mapper accepts physical address and byte count and returns Option<u64>; the NT cache-type parameter is absent.',
         'required': 'Implement native entry points with validated ranges and architecture-specific cache attributes, address-space/TLB lifecycle and Windows return semantics.'},
        {'id': 'dpc', 'priority': 0, 'status': 'known_layout_and_callback_mismatch',
         'symbols': ['KeInitializeDpc', 'KeInsertQueueDpc', 'KeRemoveQueueDpc', 'KeSetImportanceDpc', 'KeSetTargetProcessorDpc'],
         'sources': ['crates/ntoskrnl/src/ke/dpc.rs'],
         'observed': 'Project Dpc is a custom structure with Rust fn(*mut u8), and insertion ignores both system arguments and copies the object into a backing array.',
         'required': 'Implement native KDPC layout, four-argument deferred callback, identity/duplicate/removal semantics, IRQL and per-CPU delivery before native driver use.'},
        {'id': 'apc', 'priority': 0, 'status': 'known_layout_and_callback_mismatch',
         'symbols': ['KeInitializeApc', 'KeInsertQueueApc', 'KeRemoveQueueApc'],
         'sources': ['crates/ntoskrnl/src/ke/apc.rs'],
         'observed': 'Custom Apc and a single-argument callback alias represent kernel, rundown and normal callbacks. Initialize ignores environment and normal context.',
         'required': 'Implement distinct native callback signatures, KAPC layout, context/environment and thread rundown/delivery rules; native x64 callback ABI requires explicit validation.'},
        {'id': 'wdm-io', 'priority': 0, 'status': 'known_layout_and_contract_mismatch',
         'symbols': ['IoCreateDevice', 'IoAllocateIrp', 'IoFreeIrp', 'IoAttachDeviceToDeviceStack', 'IofCallDriver', 'IofCompleteRequest', 'IoCallDriver', 'IoCompleteRequest'],
         'sources': ['crates/ntoskrnl/src/io/mod.rs'],
         'observed': 'Device/driver/IRP structures are project types. Internal create_device accepts three arguments with a Rust slice; native IoCreateDevice has seven arguments including extension/characteristics/exclusivity/output.',
         'required': 'Introduce audited WDM structures, IRP stack/dispatch/completion/cancellation and device lifetime; a symbol-only wrapper cannot supply this.'},
        {'id': 'hal-init', 'priority': 0, 'status': 'known_contract_mismatch',
         'symbols': ['HalInitSystem', 'HalInitializeProcessor'],
         'sources': ['crates/hal/src/hal/mod.rs'],
         'observed': 'Internal HalInitSystem takes one opaque loader pointer and returns i32; initialize_processor takes a boolean allocation option. These differ from the NT boot-phase/processor contracts.',
         'required': 'Define native loader block, phase and processor initialization contracts separately from project BootInfo, with real per-architecture HAL services.'},
        {'id': 'timing', 'priority': 1, 'status': 'adapter_candidate',
         'symbols': ['KeQueryPerformanceCounter', 'KeStallExecutionProcessor'],
         'sources': ['crates/hal/src/hal/x86_64/hpet.rs'],
         'observed': 'Internal performance counter lacks native frequency output; delay_us accepts u32 and returns bool. Listed hardware implementation is x86_64-specific.',
         'required': 'Provide monotonic frequency-calibrated counter/stall adapters backed by each architecture timer and validate wraparound/long durations.'},
        {'id': 'native-module-services', 'priority': 0, 'status': 'missing_native_service_validation',
         'provider_modules': ['wmilib.sys', 'pciidex.sys', 'wdfldr.sys', 'watchdog.sys', 'ci.dll', 'clfs.sys', 'pshed.dll', 'kdcom.dll'],
         'sources': ['crates/drivers/src/drivers'],
         'observed': 'Reference providers are required by static imports; partial same-name source subsystems do not prove native provider images or behavior.',
         'required': 'Implement and publish genuine provider service contracts. WDF runtime binding also uses dynamic loading outside static import closure; CI/PSHED/CLFS must not be replaced by unconditional success.'},
    ]
    # A grouped review is not evidence that every member has the same defect.
    known = {
        'rtl-string': ['RtlUpcaseUnicodeChar'],
        'pool': ['ExAllocatePool', 'ExAllocatePoolWithTag', 'ExFreePool', 'ExFreePoolWithTag'],
        'mmio': ['MmMapIoSpace', 'MmUnmapIoSpace'],
        'dpc': ['KeInitializeDpc', 'KeInsertQueueDpc'],
        'apc': ['KeInitializeApc', 'KeInsertQueueApc'],
        'wdm-io': ['IoCreateDevice', 'IoAllocateIrp', 'IoFreeIrp', 'IoAttachDeviceToDeviceStack', 'IofCallDriver', 'IofCompleteRequest'],
        'hal-init': ['HalInitSystem', 'HalInitializeProcessor'],
    }
    for review in result:
        review['known_mismatch_symbols'] = known.get(review['id'], [])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir', type=Path, default=Path('build/win7-sp1-x64-audit'))
    parser.add_argument('--comparison', type=Path)
    parser.add_argument('--output', type=Path, default=Path('reports/nt61-remaining-compatibility.json'))
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    audit = args.audit_dir.resolve()
    comparison = (args.comparison or audit / 'comparison-after.json').resolve()
    data = json.loads(comparison.read_text())
    manifest = json.loads((audit / 'reference-manifest.json').read_text())
    spec = importlib.util.spec_from_file_location('compare_win7', root / 'scripts/compare-win7-boot.py')
    compare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compare)
    original = {basename(k): dict(v, reference_name=k) for k, v in data['original_pe'].items()}
    for pe in original.values():
        if digest(pe['path']) != pe['sha256']:
            raise ValueError('Reference evidence no longer matches snapshot: ' + pe['path'])
    roots = sorted(original)
    archive_paths = {}
    with (audit / 'wim-inventory.txt').open() as stream:
        for line in stream:
            if not line.startswith('Path = '):
                continue
            member = line[7:].strip().replace('\\', '/')
            parts = member.split('/')
            if len(parts) in (4, 5) and '/'.join(parts[:3]).lower() == '4/windows/system32':
                if len(parts) == 4 or parts[3].lower() == 'drivers':
                    archive_paths[basename(member)] = member
    extraction = audit / 'dependency-closure'
    unresolved = set()
    # Iterate to include imports and forwarded export providers of all roots.
    while True:
        required = {basename(imp['module']) for pe in original.values() for imp in pe['imports']}
        for pe in list(original.values()):
            for export in pe['exports']:
                if export.get('forwarder'):
                    module = export['forwarder'].rsplit('.', 1)[0].lower()
                    required.add(next((n for n in original if n.rsplit('.', 1)[0] == module), module + '.dll'))
        missing = required - original.keys() - unresolved
        if not missing:
            break
        members = [archive_paths[n] for n in sorted(missing) if n in archive_paths]
        unresolved.update(n for n in missing if n not in archive_paths)
        to_extract = [p for p in members if not (extraction / p).exists()]
        if to_extract:
            extraction.mkdir(parents=True, exist_ok=True)
            subprocess.run(['7z', 'x', '-y', str(audit / 'media/sources/install.wim'),
                            *to_extract, '-o' + str(extraction)], check=True, stdout=subprocess.DEVNULL)
        for member in members:
            pe = compare.inspect_pe(extraction / member)
            original[basename(member)] = dict(pe, reference_name=member, wim_member=member)
    index, source_files = source_index(root)
    review = reviews()
    requirements = {}
    for consumer, pe in sorted(original.items()):
        for imp in pe['imports']:
            for symbol in imp['symbols']:
                provider = basename(imp['module'])
                key = (provider, symbol['name'] or '#' + str(symbol['ordinal']))
                item = requirements.setdefault(key, {'provider': provider, 'symbol': symbol['name'],
                    'ordinal': symbol['ordinal'], 'consumers': []})
                item['consumers'].append({'module': consumer, 'sha256': pe['sha256'],
                    'kind': imp['kind'], 'iat_rva': symbol['iat_rva']})
    # Follow forwarded exports that are actually required, not just their names.
    pending = list(requirements)
    seen = set()
    while pending:
        key = pending.pop()
        if key in seen:
            continue
        seen.add(key)
        provider, identity = key
        provider_pe = original.get(provider)
        if provider_pe is None:
            continue
        symbol = next((x for x in provider_pe['exports'] if
            x['name'] == identity or (identity.startswith('#') and x['ordinal'] == int(identity[1:]))), None)
        if not symbol or not symbol.get('forwarder'):
            continue
        module, target = symbol['forwarder'].rsplit('.', 1)
        target_provider = next((n for n in original if n.rsplit('.', 1)[0] == module.lower()), module.lower() + '.dll')
        target_key = (target_provider, target)
        item = requirements.setdefault(target_key, {'provider': target_provider,
            'symbol': None if target.startswith('#') else target,
            'ordinal': int(target[1:]) if target.startswith('#') else None,
            'consumers': []})
        item['consumers'].append({'module': provider, 'sha256': provider_pe['sha256'],
            'kind': 'export_forwarder', 'export_rva': symbol['rva'],
            'export_name': symbol['name'], 'forwarder': symbol['forwarder']})
        pending.append(target_key)
    for (provider, identity), item in sorted(requirements.items()):
        name = item['symbol'] or identity
        candidates = [dict(c, match='normalized_identifier_candidate') for c in index.get(normalize(name), [])]
        for path, alias in ALIASES.get(name, []):
            candidates += [dict(c, match='reviewed_semantic_candidate') for c in index.get(normalize(alias), []) if c['path'] == path]
        item['observed_source'] = candidates
        item['review_ids'] = [r['id'] for r in review if name in r.get('symbols', []) or provider in r.get('provider_modules', [])]
        native_adapter = provider == NATIVE_PROVIDERS.get(name)
        item['reviewed_native_adapter'] = {'present': native_adapter,
            'evidence': NATIVE_ADAPTERS[name] if native_adapter else [],
            'calling_convention': 'efiapi' if native_adapter else None,
            'full_native_driver_runtime_proven': False}
        item['abi_support'] = 'reviewed_source_adapter_native_runtime_pending' if native_adapter else (
            'known_mismatch' if any(name in r['known_mismatch_symbols'] for r in review) else 'unverified')
        item['implementation_status'] = 'reviewed_native_adapter' if native_adapter else (
            'source_candidate_requires_review' if candidates else 'no_candidate_in_bounded_source_index')
        item['missing'] = ['native_ABI_and_layout_validation', 'original_driver_runtime_validation']
        if not candidates:
            item['missing'].append('source_implementation_identification_or_implementation')
        item['project_export_observations'] = {}
        for arch, project in data['project'].items():
            image = next((v for k, v in project['files'].items() if basename(k) == provider), None)
            exports = [] if not image else [x for x in image.get('exports', []) if
                (item['symbol'] is not None and x['name'] == item['symbol']) or
                (item['symbol'] is None and x['ordinal'] == item['ordinal'])]
            item['project_export_observations'][arch] = {'provider_in_snapshot': image is not None,
                'provider_sha256': image['sha256'] if image else None,
                'symbol_present': bool(exports), 'exports': exports,
                'abi_or_behavior_proven': False,
                'source_candidates_in_shared_or_architecture_paths': [
                    {'path': c['path'], 'line': c['line']}
                    for c in candidates if c['architecture_path'] in (None, arch)],
                'source_cfg_and_linkage_verified': False}
        item['missing_native_export_architectures'] = [
            arch for arch, observation in item['project_export_observations'].items()
            if not observation['symbol_present']]
        provider_pe = original.get(provider)
        item['reference_provider_export'] = next((x for x in provider_pe['exports'] if
            (item['symbol'] is not None and x['name'] == item['symbol']) or
            (item['symbol'] is None and x['ordinal'] == item['ordinal'])), None) if provider_pe else None
    items = [v for k, v in sorted(requirements.items())]
    for entry in review:
        entry['observed_source_files'] = [s for s in source_files if s['path'] in entry['sources']]
        entry['matching_requirement_count'] = sum(entry['id'] in item['review_ids'] for item in items)
    result = {
        'schema_version': 1,
        'purpose': 'Remaining implementation inventory from original static dependencies and bounded source review; no native ABI compatibility is inferred from names.',
        'reference': manifest['iso'], 'wim_image': manifest['wim_image'],
        'comparison_snapshot': {'path': str(comparison.relative_to(root)), 'sha256': digest(comparison)},
        'architectures': list(data['project']),
        'cross_architecture_rule': 'The reference ISA is AMD64 only. Shared service semantics apply to all four ports; each native ABI/hardware backend and any AMD64 translation path need separate validation.',
        'summary': {'root_count': len(roots), 'closure_module_count': len(original),
            'unique_import_requirements': len(items),
            'import_sites': sum(c['kind'] != 'export_forwarder' for x in items for c in x['consumers']),
            'forwarder_sites': sum(c['kind'] == 'export_forwarder' for x in items for c in x['consumers']),
            'requirements_with_source_candidates': sum(bool(x['observed_source']) for x in items),
            'known_mismatch_requirements': sum(x['abi_support'] == 'known_mismatch' for x in items),
            'requirements_with_reviewed_native_adapters': sum(x['reviewed_native_adapter']['present'] for x in items),
            'reviewed_manifest_adapter_count': len(NATIVE_ADAPTERS),
            'reviewed_manifest_adapters_by_provider': dict(collections.Counter(NATIVE_PROVIDERS.values())),
            'proven_native_compatible_requirements': 0,
            'source_files_indexed': len(source_files)},
        'roots': roots, 'unresolved_providers': sorted(unresolved),
        'reference_modules': {n: {k: pe[k] for k in ('path', 'sha256', 'reference_name', 'machine', 'imports', 'exports')} for n, pe in sorted(original.items())},
        'priority_reviews': review, 'requirements': items,
        'source_snapshot': source_files,
        'limits': [
            'Normal and delay imports plus export forwarders of the selected roots are traversed. This is not the complete installed OS dependency graph.',
            'Dynamic lookup, registry-driven boot services, WDF bind contracts and code/data use reached only at runtime are not proven by PE imports.',
            'Source search covers function/static/const definitions in crates/**/*.rs outside tests/target. Macros, generated symbols and aliases may be missed; absence is bounded.',
            'Candidate normalization removes underscores and folds ASCII case only for discovery. Candidate signatures, cfg reachability and behavior are not automatically equivalent.',
            'Export presence is measured from the supplied PE snapshot; source edits after that snapshot require rebuilding it.',
            'No original Windows kernel was booted and no original driver ran as a native OS driver. Isolated original RTL functions were emulated only within the documented differential scope. No Windows 7 ARM64, RISC-V or LoongArch reference binaries exist in this ISO.',
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(result['summary'], ensure_ascii=False))


if __name__ == '__main__':
    main()
