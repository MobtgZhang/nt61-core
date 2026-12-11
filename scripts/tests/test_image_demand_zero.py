"""Run the production prebuilt PE mapper with a bounded physical-page budget."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ImageDemandZero(unittest.TestCase):
    def test_process_image_lifecycle(self):
        process = (ROOT / 'crates/ntoskrnl/src/ps/process.rs').read_text()
        start = process.index('fn release_bootstrap_image(')
        end = process.index('/// Remove a terminated process', start)
        harness = (ROOT / 'scripts/tests/image_zero_lifecycle.rs').read_text()
        source = harness.replace('// PRODUCTION_LIFECYCLE', process[start:end])
        with tempfile.TemporaryDirectory(prefix='nt61-image-lifecycle-') as directory:
            path = pathlib.Path(directory) / 'tests.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-Awarnings', str(path),
                                    '-o', str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary), '--test-threads=1'], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_kernel_reservation_and_rollback(self):
        vas = (ROOT / 'crates/ntoskrnl/src/mm/vas.rs').read_text()
        start = vas.index('pub fn reserve_image_zero_page(')
        end = vas.index('/// Walk a user range', start)
        mapping = vas[start:end]
        start = vas.index('pub fn unmap_user_pages(pml4_phys:')
        end = vas.index('// ---------------------------------------------------------------------------', start)
        harness = (ROOT / 'scripts/tests/vas_image_zero.rs').read_text()
        self_map = (ROOT / 'crates/arch/src/arch/x86_64/self_map.rs').read_text()
        walker = self_map[self_map.index('pub unsafe fn force_writable_identity_map('):]
        # Only privileged CR0 save/restore is omitted; execute the production
        # table walk and permission changes before reserving the image pages.
        walker = re.sub(r'core::arch::asm!\(.*?\);', '', walker, flags=re.S)
        source = harness.replace('// PRODUCTION_VAS', mapping + vas[start:end] + walker)
        with tempfile.TemporaryDirectory(prefix='nt61-vas-image-zero-') as directory:
            path = pathlib.Path(directory) / 'tests.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-Awarnings', str(path),
                                    '-o', str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary), '--test-threads=1'], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_kernel_fault_path(self):
        with tempfile.TemporaryDirectory(prefix='nt61-image-zero-kernel-') as directory:
            binary = pathlib.Path(directory) / 'tests'
            access = (ROOT / 'crates/ntoskrnl/src/mm/access_fault.rs').read_text()
            start = access.index('pub fn try_image_zero(')
            end = access.index('// Native formats', start)
            source = (ROOT / 'scripts/tests/image_zero_kernel.rs').read_text()
            source = source.replace('// PRODUCTION_FAULT_ENTRY', access[start:end])
            source = source.replace('../../crates/ntoskrnl/src/mm/access_fault/image_zero.rs',
                                    str(ROOT / 'crates/ntoskrnl/src/mm/access_fault/image_zero.rs'))
            path = pathlib.Path(directory) / 'tests.rs'
            path.write_text(source)
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-Awarnings',
                                    str(path), '-o', str(binary)],
                                   capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary), '--test-threads=1'], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_prebuilt_mapper(self):
        loader = (ROOT / 'crates/loader/src/loader/mod.rs').read_text()
        start = loader.index('fn map_prebuilt_image_into_user_address_space(')
        end = loader.index('/// Map a fully-relocated', start)
        mapper = loader[start:end]
        # These are the production mapper and permission function, not copies.
        start = loader.index('fn determine_section_protection(')
        end = loader.index('// PE32 loader module', start)
        permissions = loader[start:end]
        harness = (ROOT / 'scripts/tests/image_demand_zero.rs').read_text()
        source = harness.replace('// PRODUCTION_MAPPER', mapper + permissions)
        with tempfile.TemporaryDirectory(prefix='nt61-image-zero-') as directory:
            path = pathlib.Path(directory) / 'tests.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-Awarnings', str(path),
                                    '-o', str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary), '--test-threads=1'], capture_output=True,
                                 text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == '__main__':
    unittest.main()
