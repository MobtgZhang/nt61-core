#!/usr/bin/env python3
"""Bind the REGF/BCD regression runs to their isolated rebuilt artifacts.

Capture staging before launching tests, then collect their actual outcomes.
Earlier failed runs remain evidence. This never claims Windows parity.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / 'build/sp1-registry-system'
SNAPSHOT = STAGE / 'staging-evidence.json'
SOURCES = [
    'crates/registry/src/registry/hive.rs',
    'crates/registry/src/registry/hive_writer.rs',
    'crates/boot/src/bcd_registry.rs', 'crates/boot/src/bcd_parser.rs',
    'crates/tools/src/regf.rs', 'crates/tools/src/registry_hive.rs',
    'crates/driver-package/src/registry_apply.rs',
    'scripts/test-native-sync.py', 'scripts/test-desktop-boot.py',
    'scripts/fixtures/native-registry/x86_64.S',
    'scripts/fixtures/native-services/services.c',
    'scripts/fixtures/native-services/x86_64.S',
]


def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def record(relative):
    path = ROOT / relative
    return {'path': relative, 'sha256': sha(path), 'size': path.stat().st_size}


def staging():
    files = [
        'esp/EFI/BOOT/BOOTX64.EFI', 'esp/EFI/Microsoft/Boot/BCD',
        'system/Windows/System32/winload.efi',
        'system/Windows/System32/ntoskrnl.exe',
        'system/Windows/System32/config/SYSTEM', 'images/disk.img',
    ]
    return {
        'staging_root': str(STAGE.relative_to(ROOT)),
        'artifacts': {p: record(str((STAGE / p).relative_to(ROOT))) for p in files},
        'source_sha256': {p: sha(ROOT / p) for p in SOURCES},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture-staging', action='store_true')
    options = parser.parse_args()
    current = staging()
    # The collector may evolve after runs. Preserve the original capture and
    # validate every build/runtime source; report collector hashes separately.
    captured = json.loads(SNAPSHOT.read_text()) if SNAPSHOT.exists() else None
    if captured is not None:
        compared = {**captured, 'source_sha256': {
            p: digest for p, digest in captured['source_sha256'].items()
            if p != 'scripts/audit-sp1-registry-system.py'}}
        if compared != current:
            raise ValueError('staging/runtime source changed after snapshot')
    if options.capture_staging:
        if captured is None:
            SNAPSHOT.write_text(json.dumps(current, indent=2)+'\n')
        print('Captured isolated staging and source hashes before guest runs')
        return
    if captured is None:
        raise ValueError('capture staging before running guests')
    paths = {
        'earlier_bcd_failure': 'build/sp1-registry-native/result.json',
        'registry_mutation_fixture_failure': 'build/sp1-registry-native-fixed/result.json',
        'selected_native_services': 'build/sp1-registry-services/result.json',
        'selected_desktop': 'build/sp1-registry-desktop/x86_64/result.json',
    }
    runs = {name: {**record(path), 'result': json.loads((ROOT / path).read_text())}
            for name, path in paths.items()}
    kernel = current['artifacts']['system/Windows/System32/ntoskrnl.exe']['sha256']
    for name, count, fixture in [
        ('registry_mutation_fixture_failure', 4, 'scripts/fixtures/native-registry/x86_64.S'),
        ('selected_native_services', 48, 'scripts/fixtures/native-services/services.c'),
    ]:
        result = runs[name]['result']
        if Path(result['staging_source']).resolve() != STAGE.resolve():
            raise ValueError('native run used a different staging root')
        if result['staged_kernel_sha256'] != kernel:
            raise ValueError('native run used a different kernel')
        if result['expected_check_count'] != count:
            raise ValueError('native fixture assertion count changed')
        if result['runner_sha256'] != sha(ROOT / 'scripts/test-native-sync.py') or result['fixture_source_sha256'] != sha(ROOT / fixture):
            raise ValueError('native runner/fixture source changed after the run')
        if result['passed'] and len(result['checks']) != count:
            raise ValueError('native success without every assertion')
    desktop = runs['selected_desktop']['result']
    if desktop['disk_image_sha256'] != current['artifacts']['images/disk.img']['sha256']:
        raise ValueError('desktop run used a different disk')
    if desktop['runner_sha256'] != sha(ROOT / 'scripts/test-desktop-boot.py'):
        raise ValueError('desktop runner changed after run')
    native_dir = (ROOT / paths['registry_mutation_fixture_failure']).parent
    serial = (native_dir / 'serial.log').read_text(errors='replace')
    if 'read begin Windows/System32/winload.efi' not in serial:
        raise ValueError('missing corrected BCD path in guest boot')
    if '[NATIVE-REGISTRY] started\nc0000022\n00000001\n[NATIVE-REGISTRY] FAIL' not in serial:
        raise ValueError('registry failure differs from diagnosed access-denied create')
    policy_log = ROOT / 'build/sp1-package-verification/offline-native-registry-policy.log'
    policy = policy_log.read_text()
    policy_case = 'bootstrap_user_cannot_create_in_read_only_root_but_can_read_system_created_key'
    if f'mutation_cases::{policy_case} ... ok' not in policy or '47 passed; 0 failed' not in policy:
        raise ValueError('missing host regression verifying actual bootstrap-user ACL policy')
    evidence = ['reports/sp1-foundation-reference.json', 'reports/sp1-package-verification.json',
                'reports/sp1-registry-verification.json']
    registry = json.loads((ROOT / evidence[-1]).read_text())
    for path, digest in registry['source_sha256'].items():
        if sha(ROOT / path) != digest:
            raise ValueError(f'registry audit has stale source: {path}')
    logs = ['offline-system-final-build.log', 'offline-hive-tests.log',
            'offline-shared-tests.log', 'offline-shared-clippy.log',
            'offline-tools-clippy.log', 'offline-boot-menu-tests.log',
            'offline-original-hive-test.log', 'offline-package-audit.log',
            'offline-registry-audit.log', 'offline-native-registry-policy.log',
            'offline-native-registry-fixed.log', 'offline-native-services.log',
            'offline-desktop.log']
    captures = []
    for path in paths.values():
        directory = (ROOT / path).parent
        for filename in ['serial.log', 'command.json', 'fixture-build.log', 'desktop.ppm', 'desktop.png', 'start-menu.png']:
            candidate = directory / filename
            if candidate.exists():
                captures.append(record(str(candidate.relative_to(ROOT))))
    selected_passed = all(run['result']['passed'] for name, run in runs.items() if name.startswith('selected_'))
    all_post_fix_passed = selected_passed and runs['registry_mutation_fixture_failure']['result']['passed']
    report = {
        'schema': 1, 'architecture': 'x86_64', 'filesystem': 'ntfs',
        **current, 'runs': runs, 'selected_services_and_desktop_passed': selected_passed,
        'all_post_fix_runs_passed': all_post_fix_passed,
        'native_registry_mutation_guest_verified': False,
        'pre_run_staging_capture': record(str(SNAPSHOT.relative_to(ROOT))),
        'collection_source_sha256': {
            p: sha(ROOT / p) for p in ['scripts/audit-sp1-registry-system.py',
                                      'crates/ntoskrnl/tests/native_registry.rs']},
        'registry_fixture_diagnosis': {
            'status': 'STATUS_ACCESS_DENIED', 'stage': 'first NtCreateKey',
            'assertions_executed': 0,
            'cause': 'bootstrap SID_USERS token requests 0x1000f on read-only root; root DACL permits Users generic read only',
            'host_regression': policy_case, 'host_test_target_passed': 47,
            'production_acl_weakened': False,
            'remaining': 'Guest mutation with an authorized writable key has not been verified; original fixture remains failed.',
        },
        'logs': [record('build/sp1-package-verification/'+path) for path in logs],
        'captures': captures, 'supporting_evidence': [record(p) for p in evidence],
        'earlier_failed_staging': record('build/sp1-registry-native/staging-artifacts.json'),
        'full_file_tasks_completed': 0, 'full_machine_sp1_acceptance_completed': False,
        'guest_inf_installation_verified': False, 'original_microsoft_driver_executed': False,
        'limitations': [
            'Fixtures exercise project registry/services, not original SetupAPI or Windows parity.',
            'Offline INF fragments are not installed or loaded by these guest tests.',
            'No original driver execution, WDM/KMDF/RPC or full graphics/network/audio ABI acceptance.',
            'Native runs use 2 GiB; the earlier 512 MiB initialization failure remains unresolved.',
            'The earlier BCD boot failure is preserved and excluded from fixed-run success.',
            'Post-fix native registry mutation fixture still fails; host policy diagnosis does not turn it into guest success.',
        ],
    }
    (ROOT / 'reports/sp1-registry-system-verification.json').write_text(json.dumps(report, indent=2)+'\n')
    print(f'Services/desktop passed={selected_passed}; all post-fix runs passed={all_post_fix_passed}; full SP1 acceptance=False')
    if not all_post_fix_passed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
