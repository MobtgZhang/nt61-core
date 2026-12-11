#!/usr/bin/env python3
"""Collect selected real QEMU results without claiming full SP1 acceptance.

Does not launch tests or upgrade their assertions. Keeps earlier failures,
records each tested artifact, and binds final tests to the current staging.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def main():
    # Keep acceptance images independent of an interactive VM's writable disk.
    stage = ROOT / 'build/sp1-final-system'
    candidates = {
        'kernel': stage / 'system/Windows/System32/ntoskrnl.exe',
        'disk_image': stage / 'images/disk.img',
    }
    artifacts = {name: {'path': str(path.relative_to(ROOT)), 'sha256': sha(path),
                        'size': path.stat().st_size} for name, path in candidates.items()}
    paths = {
        'earlier_native_512_mib': 'build/sp1-native-services-x64/result.json',
        'earlier_native_2048_mib': 'build/sp1-native-services-x64-2g/result.json',
        'earlier_desktop_framebuffer': 'build/sp1-desktop-x64/x86_64/result.json',
        'earlier_rebuilt_native_2048_mib': 'build/sp1-rebuilt-native-services-x64-2g/result.json',
        'final_native_2048_mib': 'build/sp1-final-native-services-x64-2g/result.json',
        'final_desktop_virtio': 'build/sp1-final-network-audio-x64/x86_64/result.json',
        'final_network': 'build/sp1-final-network-audio-x64/x86_64/network-checks.json',
        'final_pcm_output': 'build/sp1-final-network-audio-x64/x86_64/combined-audio-checks.json',
    }
    results = {}
    for name, relative in paths.items():
        path = ROOT / relative
        if not path.exists():
            raise FileNotFoundError(f'Required selected run not recorded: {path}')
        value = json.loads(path.read_text())
        results[name] = {'path': relative, 'sha256': sha(path), 'result': value}
    native = results['final_native_2048_mib']['result']
    desktop = results['final_desktop_virtio']['result']
    if Path(native['staging_source']).resolve() != stage.resolve():
        raise ValueError('Final native fixture did not use isolated staging')
    if native['staged_kernel_sha256'] != artifacts['kernel']['sha256']:
        raise ValueError('Final native fixture used a different kernel')
    if desktop['disk_image_sha256'] != artifacts['disk_image']['sha256']:
        raise ValueError('Final desktop used a different image')
    if native['passed'] and len(native['checks']) != native['expected_check_count']:
        raise ValueError('Native success does not cover all expected assertions')
    logs = {}
    for relative in ('build/sp1-final-system-build.log', 'build/sp1-catalog-tests.log',
                     'build/sp1-rsa-tests.log', 'build/sp1-catalog-audit.log'):
        path = ROOT / relative
        logs[relative] = {'sha256': sha(path), 'size': path.stat().st_size}
    captures = {}
    for relative in ('build/sp1-final-network-audio-x64/x86_64/desktop.ppm',
                     'build/sp1-final-network-audio-x64/x86_64/desktop.png',
                     'build/sp1-final-network-audio-x64/x86_64/network-command.png',
                     'build/sp1-final-network-audio-x64/x86_64/network.pcap',
                     'build/sp1-final-network-audio-x64/x86_64/hardware-output.wav',
                     'build/sp1-final-network-audio-x64/x86_64/command.json',
                     'build/sp1-final-network-audio-x64/x86_64/serial.log',
                     'build/sp1-final-native-services-x64-2g/command.json',
                     'build/sp1-final-native-services-x64-2g/serial.log'):
        path = ROOT / relative
        if path.exists():
            captures[relative] = {'sha256': sha(path), 'size': path.stat().st_size}
    sources = ['scripts/test-native-sync.py', 'scripts/test-desktop-boot.py',
               'scripts/test-desktop-network.py', 'scripts/audit-sp1-system.py']
    evidence = ['reports/sp1-foundation-reference.json',
                'reports/sp1-catalog-verification.json']
    selected_passed = all(v['result']['passed'] for k, v in results.items() if k.startswith('final_'))
    report = {
        'schema': 1, 'architecture': 'x86_64', 'filesystem': 'ntfs',
        'staging_root': str(stage.relative_to(ROOT)),
        'current_staged_artifacts': artifacts, 'runs': results,
        'selected_final_runs_passed': selected_passed,
        'full_machine_sp1_acceptance_completed': False,
        'full_file_tasks_completed': 0,
        'catalog_installation_or_guest_loader_execution_verified': False,
        'logs': logs, 'captures': captures,
        'runner_sha256': {p: sha(ROOT / p) for p in sources},
        'supporting_evidence_sha256': {p: sha(ROOT / p) for p in evidence},
        'limitations': [
            'The 512 MiB initialization failure is preserved, not repaired by testing with more RAM.',
            'Native Ring 3 fixture checks selected project services, not original Windows program compatibility.',
            'Network/PCM/graphics tests exercise project backends, not complete Winsock/WASAPI/WDDM ABIs.',
            'CAT/CRL behavior is tested separately on the host; installation/loader integration is absent.',
            'No original Microsoft driver execution, complete WDM/KMDF/RPC or other-architecture machine acceptance.',
        ],
    }
    destination = ROOT / 'reports/sp1-system-verification.json'
    destination.write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    print(f'Selected final x64 runs passed={selected_passed}; full SP1 acceptance=False')
    if not selected_passed:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
