"""Execute source-generated Win32 DLLs through the shipping guest interpreter."""
import hashlib
import json
import importlib.util
import os
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def named_exports(data):
    """Read the emitted EAT independently of the Rust PE factory/reader."""
    u16 = lambda offset: struct.unpack_from('<H', data, offset)[0]
    u32 = lambda offset: struct.unpack_from('<I', data, offset)[0]
    pe = u32(0x3c)
    optional = pe + 24
    table = optional + u16(pe + 20)
    sections = [(u32(at+12), max(u32(at+8), u32(at+16)), u32(at+20))
                for at in range(table, table + u16(pe+6)*40, 40)]
    def offset(rva):
        for start, size, raw in sections:
            if start <= rva < start + size:
                return raw + rva - start
        raise AssertionError(f'unmapped export RVA {rva:x}')
    export = offset(u32(optional + (112 if u16(optional) == 0x20b else 96)))
    base, count = u32(export+16), u32(export+24)
    functions, names, ordinals = (offset(u32(export+n)) for n in (28,32,36))
    result = {}
    for index in range(count):
        at = offset(u32(names+index*4))
        name = data[at:data.index(0, at)].decode('ascii')
        slot = u16(ordinals+index*2)
        rva = u32(functions+slot*4)
        assert rva != 0, name
        result[name] = (base + slot, rva)
    return result


def named_ordinals(data):
    return {name: ordinal for name, (ordinal, _) in named_exports(data).items()}


class RuntimeDllExecution(unittest.TestCase):
    def test_generated_runtime_dlls(self):
        btl = ROOT / 'crates/arch/src/arch/common/btl'
        tools = ROOT / 'crates/tools/src/fs'
        source = '''extern crate alloc;
mod error {
    #[derive(Debug)] pub enum BuildError { InvalidParam(String) }
    pub type Result<T> = std::result::Result<T, BuildError>;
}
mod fs { TOOLS }
mod arch {
 pub fn leaf_entry(_:u64)->Option<u64>{None}
 pub fn page_user_accessible(_:u64,_:bool)->bool{false}
 pub fn translate_virt(_:u64)->Option<u64>{None}
 pub mod common { pub mod btl { MODULES }}
}
'''.replace('TOOLS', '\n'.join(f'#[path="{tools / (n + ".rs")}"] pub mod {n};' for n in ('pe', 'pe_read', 'win32_dlls'))).replace('MODULES', '\n'.join(f'#[path="{btl / (n + ".rs")}"] pub mod {n};' for n in ('abi', 'ir', 'memory', 'x86_decoder', 'exec', 'runtime', 'pe', 'nt61', 'io', 'dialog_wire')))
        source += (ROOT / 'scripts/tests/runtime_dll_execution.rs').read_text()
        source = source.replace('SP1_CONTEXT_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-context.tsv'))
        source = source.replace('SP1_DPI_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-dpi.tsv'))
        source = source.replace('SP1_LOOKUP_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-lookup.tsv'))
        source = source.replace('SP1_UNWIND_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-unwind.tsv'))
        source = source.replace('SP1_OBJECT_ACE_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-object-ace.tsv'))
        source = source.replace('SP1_DENIED_OBJECT_ACE_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-denied-object-ace.tsv'))
        source = source.replace('SP1_AUDIT_OBJECT_ACE_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-audit-object-ace.tsv'))
        source = source.replace('SP1_MANDATORY_ACE_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-mandatory-ace.tsv'))
        source = source.replace('SP1_COM_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-com.tsv'))
        source = source.replace('SP1_COM_IDENTITY_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-com-identity.tsv'))
        source = source.replace('SP1_FORWARDER_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-forwarder.tsv'))
        source = source.replace('SP1_UNLOAD_FIXTURE', str(ROOT / 'scripts/fixtures/sp1-unload.tsv'))
        source += (ROOT / 'scripts/fixtures/sp1-crt.rs').read_text()
        with tempfile.TemporaryDirectory(prefix='nt61-runtime-dlls-') as directory:
            spec = importlib.util.spec_from_file_location('dpi_generator', ROOT / 'scripts/generate-sp1-dpi-fixture.py')
            generator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(generator)
            # Replay exactly the source-generated native PEs observed in SP1,
            # including their worker thread and join, through production code.
            for bits in (32, 64):
                fixture = pathlib.Path(directory) / f'dpi{bits}.exe'
                fixture.write_bytes(generator.native(bits == 64))
                source = source.replace(f'SP1_DPI_PE{bits}', str(fixture))
            spec = importlib.util.spec_from_file_location('com_generator', ROOT / 'scripts/generate-sp1-com-fixture.py')
            generator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(generator)
            for bits in (32, 64):
                fixture = pathlib.Path(directory) / f'com{bits}.exe'
                fixture.write_bytes(generator.native(bits == 64))
                source = source.replace(f'SP1_COM_PE{bits}', str(fixture))
                fixture = pathlib.Path(directory) / f'com-mta{bits}.exe'
                fixture.write_bytes(generator.native(bits == 64, main_mode=0))
                source = source.replace(f'SP1_COM_MTA_PE{bits}', str(fixture))
            spec = importlib.util.spec_from_file_location('lookup_generator', ROOT / 'scripts/generate-sp1-lookup-fixture.py')
            generator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(generator)
            fixture = pathlib.Path(directory) / 'lookup.dll'
            fixture.write_bytes(generator.native())
            source = source.replace('SP1_LOOKUP_DLL', str(fixture))
            spec = importlib.util.spec_from_file_location('forwarder_generator', ROOT / 'scripts/generate-sp1-forwarder-fixture.py')
            generator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(generator)
            for bits in (32, 64):
                fixture = pathlib.Path(directory) / f'forwarder{bits}.dll'
                fixture.write_bytes(generator.native(bits == 64))
                source = source.replace(f'SP1_FORWARDER_DLL{bits}', str(fixture))
            spec = importlib.util.spec_from_file_location('unload_generator', ROOT / 'scripts/generate-sp1-unload-fixture.py')
            generator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(generator)
            for bits in (32, 64):
                for kind in generator.KINDS:
                    fixture = pathlib.Path(directory) / f'unload-{kind}{bits}.dll'
                    fixture.write_bytes(generator.native(bits == 64, kind))
                    source = source.replace(f'SP1_UNLOAD_{kind.upper()}_DLL{bits}', str(fixture))
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            externs = []
            for crate in ('abi', 'boot-types'):
                crate_name = f'nt61_{crate.replace("-", "_")}'
                library = path.with_name(f'lib{crate_name}.rlib')
                build = subprocess.run([
                    'rustc', '--edition=2021', '--crate-type=rlib', '--crate-name', crate_name,
                    str(ROOT / 'crates' / crate / 'src/lib.rs'), '-o', str(library),
                ], capture_output=True, text=True)
                self.assertEqual(build.returncode, 0, build.stderr)
                externs.extend(['--extern', f'{crate_name}={library}'])
            build = subprocess.run([
                'rustc', '--edition=2021', '--test', '-C', 'opt-level=1', '-Awarnings',
                *externs, str(path), '-o', str(binary),
            ], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            if os.environ.get('NT61_RUNTIME_KEEP_BINARY'):
                retained = pathlib.Path(os.environ['NT61_RUNTIME_KEEP_BINARY'])
                retained.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(binary, retained)
                shutil.copy2(path, retained.with_suffix('.rs'))
            env = dict(os.environ, NT61_RUNTIME_MANIFEST_DIR=directory)
            # Keep a finite bound on PE generation and interpreter execution,
            # and retain the last test on timeout.
            try:
                command = [str(binary), '--test-threads=1', '--nocapture']
                if os.environ.get('NT61_RUNTIME_TEST_FILTER'):
                    command.append(os.environ['NT61_RUNTIME_TEST_FILTER'])
                run = subprocess.run(command, capture_output=True, text=True, timeout=180, env=env)
            except subprocess.TimeoutExpired as error:
                self.fail(f'Runtime suite exceeded 180s\n{error.stdout!r}\n{error.stderr!r}')
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            if os.environ.get('NT61_RUNTIME_TEST_FILTER'):
                print(run.stdout, end='')
                return
            for machine in ('AMD64', 'I386'):
                manifest = json.loads((pathlib.Path(directory) / (machine + '.json')).read_text())
                self.assertEqual(manifest['schema'], 2)
                self.assertEqual(manifest['machine'], machine)
                self.assertTrue(manifest['limitations'])
                entries = {(api['dll'], api['name']): api for api in manifest['exports']}
                for api in list(manifest['exports']) + list(manifest['forwarders']) + [a for c in manifest['contracts'] for a in c['forwarders']]:
                    self.assertIn(api['support'], ('implemented_limited', 'host_service', 'unsupported'))
                    self.assertTrue(api['scope'])
                reference = json.loads((ROOT / 'reports/advapi32-win7-reference.json').read_text())
                original = {a['name']: a['ordinal'] for a in reference['images']['x64' if machine == 'AMD64' else 'x86']['exports'] if a['name']}
                advapi = [a for a in manifest['exports'] if a['dll'] == 'advapi32.dll']
                emitted = named_ordinals((pathlib.Path(directory) / (machine + '-advapi32.dll')).read_bytes())
                self.assertEqual(set(emitted), {a['name'] for a in advapi})
                self.assertGreaterEqual(len(advapi), 124)
                host_services = {
                    'SystemFunction036', 'RegisterEventSourceW', 'RegisterEventSourceA',
                    'DeregisterEventSource', 'ReportEventW', 'ReportEventA',
                    'GetFileSecurityW', 'SetFileSecurityW', 'GetNamedSecurityInfoW',
                    'GetSecurityInfo', 'SetNamedSecurityInfoW', 'SetSecurityInfo',
                    'AllocateLocallyUniqueId',
                    'CheckTokenMembership', 'CredDeleteA', 'CredDeleteW', 'CredFree',
                    'CredEnumerateA', 'CredEnumerateW',
                    'CredReadA', 'CredReadW', 'CredWriteA', 'CredWriteW',
                    'GetUserNameA', 'GetUserNameW', 'LogonUserW', 'LookupAccountNameW',
                    'CreateProcessAsUserA', 'CreateProcessAsUserW',
                }
                unsupported = {'SetThreadToken',
                               'RegCreateKeyTransactedA', 'RegCreateKeyTransactedW'}
                for name in ('GetUserNameA', 'GetUserNameW'):
                    self.assertIn(name, emitted)
                for api in advapi:
                    self.assertEqual(api['ordinal'], original[api['name']], api['name'])
                    self.assertEqual(emitted[api['name']], original[api['name']], api['name'])
                    self.assertEqual(api['ordinal_provenance'], 'Windows 7 SP1 reference')
                    expected_support = ('unsupported' if api['name'] in unsupported else
                                        'host_service' if api['name'] in host_services else 'implemented_limited')
                    self.assertEqual(api['support'], expected_support, api['name'])
                for api in reference['notepad']['advapi32_imports']:
                    self.assertIn(('advapi32.dll', api['name']), entries)
                self.assertEqual(entries['crypt32.dll', 'CryptBinaryToStringW']['support'], 'implemented_limited')
                self.assertEqual(entries['ntdll.dll', 'NtReadFile']['support'], 'host_service')
                self.assertEqual(entries['kernel32.dll', 'CreateThreadpoolWork']['support'], 'unsupported')
                for alias in manifest['forwarders']:
                    dll, symbol = alias['target'].split('.', 1)
                    self.assertEqual(alias['support'], entries[dll + '.dll', symbol]['support'])
                baseline = json.loads((ROOT / 'reports/sp1-foundation-reference.json').read_text())
                reference_abi = 'x64' if machine == 'AMD64' else 'x86'
                originals = baseline['images'][reference_abi]
                supplemental = json.loads((ROOT / 'scripts/fixtures/sp1-runtime-ordinal-supplement.json').read_text())
                supplemental = supplemental['images'][reference_abi]
                data_exports = {(api['dll'], api['name']): api for api in manifest['data_exports']}
                self.assertEqual(len(data_exports), len(manifest['data_exports']))
                self.assertTrue(data_exports)
                for dll in sorted({a['dll'] for a in manifest['exports']}):
                    export_table = named_exports((pathlib.Path(directory) / machine / dll).read_bytes())
                    emitted = {name: ordinal for name, (ordinal, _) in export_table.items()}
                    self.assertTrue(dll in originals or dll in supplemental, dll)
                    expected = {e['name']: e['ordinal'] for e in originals.get(dll, {}).get('exports', []) if e['name']}
                    additions = supplemental.get(dll, {}).get('ordinals', {})
                    for name, ordinal in additions.items():
                        if name in expected:
                            self.assertEqual(expected[name], ordinal, (dll, name))
                    expected.update(additions)
                    for (module, name), api in data_exports.items():
                        if module == dll:
                            self.assertEqual(export_table[name], (api['ordinal'], api['rva']))
                            self.assertEqual(api['ordinal'], expected[name])
                            self.assertNotIn((module, name), entries)
                    for name, ordinal in emitted.items():
                        if name in expected:
                            self.assertEqual(ordinal, expected[name], (dll, name))
                        else:
                            self.assertGreaterEqual(ordinal, 0x1000, (dll, name))
                            metadata = entries.get((dll, name)) or next(
                                e for e in manifest['forwarders']
                                if e['dll'] == dll and e['name'] == name)
                            self.assertEqual(metadata['ordinal'], ordinal)
                            self.assertEqual(metadata['ordinal_provenance'], 'NT61 private')
                    for (module, name), api in entries.items():
                        if module == dll:
                            self.assertEqual(emitted[name], api['ordinal'])
                            self.assertEqual(api['ordinal_provenance'],
                                             'Windows 7 SP1 reference' if name in expected else 'NT61 private')
                for contract in manifest['contracts']:
                    if contract.get('baseline') != 'Windows 7 SP1 reference':
                        continue
                    dll = contract['dll']
                    delivered = contract['forwarders']
                    unavailable = contract['unavailable_exports']
                    observed = {e['name']: e['ordinal'] for e in delivered + unavailable}
                    self.assertEqual(len(observed), len(delivered) + len(unavailable), dll)
                    if dll in originals:
                        original = {e['name']: e['ordinal'] for e in originals[dll]['exports'] if e['name']}
                        self.assertEqual(observed, original, dll)
                    else:
                        reference_contract = supplemental[dll]
                        self.assertEqual(len(observed), reference_contract['named_export_count'], dll)
                        canonical = json.dumps(observed, sort_keys=True, separators=(',', ':')).encode()
                        self.assertEqual(hashlib.sha256(canonical).hexdigest(), reference_contract['named_ordinals_sha256'], dll)
                    path = pathlib.Path(directory) / machine / dll
                    self.assertEqual(path.exists(), contract['delivered'])
                    if delivered:
                        self.assertEqual(named_ordinals(path.read_bytes()), {e['name']: e['ordinal'] for e in delivered})
                    for export in delivered:
                        dll, symbol = export['target'].split('.', 1)
                        self.assertEqual(export['support'], entries[dll + '.dll', symbol]['support'])
            print(run.stdout, end='')


if __name__ == '__main__':
    unittest.main()
