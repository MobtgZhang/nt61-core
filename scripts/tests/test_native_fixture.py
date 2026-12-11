"""Check executable/data separation in the real Ring-3 fixture images."""
import importlib.util
import pathlib
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
SPEC = importlib.util.spec_from_file_location('native_runner', ROOT / 'scripts/test-native-sync.py')
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


@unittest.skipUnless(all(shutil.which(tool) for tool in ('as', 'ld', 'objcopy', 'objdump')),
                     'Requires GNU binutils')
class NativeFixtureLayout(unittest.TestCase):
    def test_thread_boundary_compiles_for_every_native_architecture(self):
        for arch, (prefix, machine) in RUNNER.ARCH_TOOLS.items():
            with self.subTest(architecture=arch), tempfile.TemporaryDirectory() as directory:
                if not all(shutil.which(prefix + tool) for tool in ('gcc', 'ld', 'objcopy', 'objdump')):
                    self.skipTest(f'Cross compiler missing: {prefix}')
                image = RUNNER.portable_fixture(pathlib.Path(directory), arch, thread_boundary=True)
                self.assertEqual(struct.unpack_from('<HH', image, 0x84), (machine, 2))
                directory_rva, directory_size = struct.unpack_from('<II', image, 0x98 + 120)
                self.assertGreaterEqual(directory_rva, 0x2000)
                self.assertEqual(directory_size, 60)
                self.assertIn(b'kernel32.dll\0', image)
                self.assertIn(b'TlsGetValue\0', image)
                self.assertIn(b'[NATIVE-THREAD] handle access and lifetime passed', image)
                self.assertIn(b'[NATIVE-THREAD] token access and lifetime passed', image)
                self.assertIn(b'[NATIVE-THREAD] Kernel32 dynamic TLS and last error passed', image)
                if arch == 'riscv64':
                    self.assertIn(b'user thread pointer isolation and preservation', image)

    def test_native_imports_fixture_compiles_for_portable_architectures(self):
        for arch, (prefix, machine) in RUNNER.ARCH_TOOLS.items():
            if arch == 'x86_64':
                continue
            with self.subTest(architecture=arch):
                if not all(shutil.which(prefix + tool) for tool in ('gcc', 'ld', 'objcopy', 'objdump')):
                    self.skipTest(f'Cross compiler missing: {prefix}')
                with tempfile.TemporaryDirectory() as directory:
                    image = RUNNER.portable_fixture(pathlib.Path(directory), arch, native_imports=True)
                    self.assertEqual(struct.unpack_from('<H', image, 0x84)[0], machine)
                    self.assertIn(b'process handle isolation passed', image)

    def test_sync_only_uses_shared_cases_on_every_architecture(self):
        for arch, (prefix, machine) in RUNNER.ARCH_TOOLS.items():
            with self.subTest(architecture=arch):
                if not all(shutil.which(prefix + tool) for tool in ('gcc', 'ld', 'objcopy', 'objdump')):
                    self.skipTest(f'Cross compiler missing: {prefix}')
                with tempfile.TemporaryDirectory() as directory:
                    image = RUNNER.portable_fixture(pathlib.Path(directory), arch, sync_only=True)
                    self.assertEqual(struct.unpack_from('<H', image, 0x84)[0], machine)
                    self.assertIn(b'[NATIVE-SERVICES] sync delay passed', image)
                    self.assertIn(b'[NATIVE-SERVICES] sync locale profile passed', image)
                    self.assertIn(b'[NATIVE-SERVICES] PASS', image)
                    self.assertNotIn(b'font removal lifetime passed', image)

    def test_vm_only_executes_only_the_memory_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            image = RUNNER.portable_fixture(pathlib.Path(directory), 'x86_64', vm_only=True)
            self.assertEqual(struct.unpack_from('<H', image, 0x84)[0], 0x8664)
            self.assertIn(b'[NATIVE-SERVICES] instruction execution passed', image)
            self.assertIn(b'[NATIVE-SERVICES] virtual memory capture passed', image)
            self.assertIn(b'[NATIVE-SERVICES] PASS', image)
            self.assertNotIn(b'[NATIVE-SERVICES] sync delay passed', image)
            self.assertNotIn(b'[NATIVE-SERVICES] synchronous file completion passed', image)

    def test_shared_cases_compile_for_every_native_architecture(self):
        for arch, (prefix, machine) in RUNNER.ARCH_TOOLS.items():
            with self.subTest(architecture=arch):
                if not all(shutil.which(prefix + tool) for tool in ('gcc', 'ld', 'objcopy', 'objdump')):
                    self.skipTest(f'Cross compiler missing: {prefix}')
                with tempfile.TemporaryDirectory() as directory:
                    image = RUNNER.portable_fixture(pathlib.Path(directory), arch)
                    self.assertEqual(struct.unpack_from('<HH', image, 0x84), (machine, 2))
                    sections = 0x98 + 240
                    text = struct.unpack_from('<8sIIIIIIHHI', image, sections)
                    data = struct.unpack_from('<8sIIIIIIHHI', image, sections+40)
                    self.assertEqual(text[-1], 0x60000020)
                    self.assertEqual(data[-1], 0xc0000040)
                    self.assertEqual(text[2]+text[1], data[2])
                    self.assertEqual(data[4]+data[3], len(image))
                    self.assertIn(b'[NATIVE-SERVICES] PASS', image[data[4]:])
                    self.assertIn(b'font removal lifetime passed', image[data[4]:])
                    self.assertIn(b'instruction execution passed', image[data[4]:])
                    self.assertIn('Ring3 Fonts'.encode('utf-16-be'), image[data[4]:])

    def test_real_fixtures_keep_code_executable_and_data_writable(self):
        for name in ('native-sync', 'win32k-gdi', 'native-registry', 'win32k-text'):
            with self.subTest(fixture=name), tempfile.TemporaryDirectory() as directory:
                out = pathlib.Path(directory)
                image = RUNNER.fixture(out, ROOT / f'scripts/fixtures/{name}/x86_64.S')
                self.assertEqual(image[:2], b'MZ')
                optional = 0x98
                sections = optional + 240
                text = struct.unpack_from('<8sIIIIIIHHI', image, sections)
                data = struct.unpack_from('<8sIIIIIIHHI', image, sections + 40)
                text_size = (out / 'text.bin').stat().st_size
                self.assertEqual(text[2], 0x1000)
                self.assertGreaterEqual(text[1], text_size)
                self.assertEqual(text[1] % 0x1000, 0)
                self.assertEqual(text[2] + text[1], data[2])
                self.assertEqual(text[4] + text[3], data[4])
                self.assertEqual(data[4] + data[3], len(image))
                self.assertEqual(text[-1], 0x60000020)
                self.assertEqual(data[-1], 0xc0000040)
                size_of_image = struct.unpack_from('<I', image, optional + 56)[0]
                self.assertGreaterEqual(size_of_image, data[2] + data[1])
                if name == 'win32k-gdi':
                    self.assertGreater(text_size, 0x1000)
                    for marker in (b'stock objects passed', b'palettes passed', b'device caps passed'):
                        self.assertIn(marker, image[data[4]:])


if __name__ == '__main__':
    unittest.main()
