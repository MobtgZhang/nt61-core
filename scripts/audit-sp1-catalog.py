#!/usr/bin/env python3
"""Audit production CAT math/member matching against pinned SP1 originals.

Does not install Microsoft CATs or grant trust to reimplemented files.
Microsoft-chain diagnostics use synthetic revocation solely to isolate path
validation. Empty authenticated CRL sets must fail closed. Full Windows CI,
installation, root-policy and revocation parity are not asserted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

# The audit scripts are also loaded through importlib by regression fixtures.
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from sp1_reference import FOUNDATION, WIM, PACKAGES as PACKAGE_REFERENCE, REGISTRY

ROOT = Path(__file__).resolve().parents[1]
ISO_HASH = '70cdfb0cdcbeb2659163e9417d5c242b37ae564da810e7da21dac5c8492ab72f'
MS_ROOT_HASH = '885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--anchor', type=Path, default=ROOT / 'build/sp1-ms-root.crt')
    args = parser.parse_args()
    baseline = json.loads((ROOT / 'reports/sp1-foundation-reference.json').read_text())
    if baseline['iso']['sha256'] != ISO_HASH:
        raise ValueError('Unexpected original ISO baseline')
    out = ROOT / 'build/sp1-catalog-audit'
    out.mkdir(parents=True, exist_ok=True)
    probe = out / 'catalog-probe'
    subprocess.run(['rustc', '--edition=2021', '-O', str(ROOT / 'scripts/tests/catalog_probe.rs'),
                    '-o', str(probe)], check=True)

    def invoke(*arguments):
        result = subprocess.run([str(probe), *map(str, arguments)], text=True,
                                capture_output=True, timeout=30)
        if result.returncode not in (0, 1):
            raise RuntimeError(result.stderr)
        return {'accepted': result.returncode == 0, 'output': result.stdout.strip()}

    if args.anchor.exists() and sha(args.anchor) != MS_ROOT_HASH:
        raise ValueError('Explicit Microsoft test anchor differs from pinned fingerprint')
    reference = FOUNDATION
    catalogs = {}
    expected = {'nt5.cat': 12556, 'ntexe.cat': 688, 'ntpe.cat': 309,
                'ntph.cat': 389, 'windows-legacy-whql.cat': 1155}
    for name, record in baseline['images']['x64'].items():
        if name not in expected:
            continue
        path = reference / record['path']
        if sha(path) != record['sha256']:
            raise ValueError(f'Changed original CAT {path}')
        math = invoke('integrity', path)
        if not math['accepted'] or f'members={expected[name]} ' not in math['output']:
            raise ValueError(f'Original signature/count mismatch: {math}')
        members = invoke('members', path)
        if not members['accepted']:
            raise ValueError(members)
        member_set = set(members['output'].splitlines())
        changed = bytearray(path.read_bytes())
        changed[-1] ^= 1
        tampered = out / 'tampered.cat'
        tampered.write_bytes(changed)
        reject = invoke('integrity', tampered)
        if reject['accepted']:
            raise ValueError('Accepted modified original catalog')
        links = []
        for arch in ('x64', 'x86'):
            for pe_name in ('advapi32.dll', 'kernel32.dll', 'gdi32.dll'):
                pe = baseline['images'][arch][pe_name]
                image = reference / pe['path']
                if sha(image) != pe['sha256']:
                    raise ValueError('Changed original PE')
                hash_output = invoke('hash', image)['output'].splitlines()
                def decode_digest(line):
                    if not line.startswith('Ok(['):
                        raise ValueError(f'Unsupported original PE layout: {line}')
                    return ''.join(line[4:-2].split(', '))
                digests = dict(zip(('Sha1', 'Sha256'), map(decode_digest, hash_output)))
                links.append({'path': pe['path'], 'sha256': pe['sha256'], 'sip_digests': digests,
                              'member_algorithms': [a for a, d in digests.items()
                                                    if f'PeImage {a} {d}' in member_set]})
        diagnostic = {'status': 'not_run_anchor_absent'}
        if args.anchor.exists():
            strict = invoke('auth', path, args.anchor, '20261117000000Z', 'good', 'strict')
            no_crls = invoke('auth', path, args.anchor, '20261117000000Z', 'crls', 'legacy', '-')
            diagnostic = {
                'status': 'path_check_only_with_synthetic_revocation_good',
                'strict_legacy_md5_disabled': strict,
                'empty_authenticated_crls': no_crls,
                'real_revocation_or_windows_trust_verified': False,
            }
            if no_crls['accepted']:
                raise ValueError('Missing authenticated CRLs must not authorize a catalog')
        catalogs[name] = {'path': record['path'], 'sha256': record['sha256'],
                          'mathematical_integrity': math, 'tampered_signature_rejected': reject,
                          'member_count': expected[name], 'selected_original_pe_members': links,
                          'chain_diagnostic': diagnostic, 'delivered_replacement_catalog': False}
    if set(catalogs) != set(expected):
        raise ValueError('Missing original catalogs')
    sources = ['crates/crypto/src/crypto/catalog/mod.rs', 'crates/crypto/src/crypto/catalog/der.rs',
               'crates/crypto/src/crypto/catalog/x509.rs', 'crates/crypto/src/crypto/catalog/crl.rs',
               'crates/crypto/src/crypto/rsa.rs', 'crates/drivers/src/drivers/ci/mod.rs',
               'crates/drivers/src/drivers/ci/image_hash.rs', 'scripts/tests/catalog_probe.rs',
               'scripts/tests/test_sp1_catalog.py', 'scripts/tests/crypto_verification.rs',
               'scripts/verify-sp1-catalog.rs', 'scripts/verify-pe-content-hash.rs',
               'scripts/audit-sp1-catalog.py']
    result = {'schema': 1, 'iso_sha256': ISO_HASH, 'catalogs': catalogs,
              'production_and_test_sources_sha256': {p: sha(ROOT / p) for p in sources},
              'explicit_external_test_anchor': {'source': 'https://www.microsoft.com/pki/certs/MicrosoftRootCert.crt',
                  'sha256': MS_ROOT_HASH, 'present': args.anchor.exists(),
                  'from_iso': False, 'installed_in_system_trust': False},
              'limitations': [
                  'Original signatures and PE SIP membership do not authenticate rebuilt project files.',
                  'No original CRL/OCSP evidence was provisioned; Microsoft-chain checks use synthetic status.',
                  'CRL tests use disposable keys and authenticated synthetic full direct CRLs.',
                  'No Windows CI ABI, installation/loader policy, online revocation or original driver execution.',
              ]}
    destination = ROOT / 'reports/sp1-catalog-verification.json'
    destination.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n')
    print('Verified five original CAT signatures, modified-signature rejection and selected SIP memberships; full trust NOT verified')


if __name__ == '__main__':
    main()
