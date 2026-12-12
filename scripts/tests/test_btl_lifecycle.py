"""Run translated PE, DLL, and thread tests without external captures."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[2]


class BinaryTranslationLifecycle(unittest.TestCase):
    def test_guest_lifecycle(self):
        modules = ROOT / 'crates/arch/src/arch/common/btl'
        module_names = ('abi', 'ir', 'memory', 'x86_decoder', 'exec', 'runtime', 'pe', 'nt61', 'io', 'dialog_wire')
        declarations = '\n'.join(f'#[path="{modules / (name + ".rs")}"] pub mod {name};' for name in module_names)
        source = '''extern crate alloc;
extern crate self as nt61_abi;
extern crate self as nt61_boot_types;
#[path="ABI_DIALOG_BRIDGE"] pub mod dialog_bridge;
#[path="ABI_ERROR"] pub mod error;
#[path="ABI_TYPES"] pub mod types;
#[path="BOOT_TYPES_UNICODE"] pub mod unicode;
mod arch {
    pub fn leaf_entry(_: u64) -> Option<u64> { None }
    pub fn page_user_accessible(_: u64, _: bool) -> bool { false }
    pub fn translate_virt(_: u64) -> Option<u64> { None }
    pub mod common { pub mod btl {
        MODULES
    }}
}
use arch::common::btl::{exec::*, ir::*, memory::*, x86_decoder::*};
'''.replace('MODULES', declarations)
        source = source.replace('ABI_DIALOG_BRIDGE', str(ROOT / 'crates/abi/src/dialog_bridge.rs'))
        source = source.replace('ABI_ERROR', str(ROOT / 'crates/abi/src/error.rs'))
        source = source.replace('ABI_TYPES', str(ROOT / 'crates/abi/src/types.rs'))
        source = source.replace('BOOT_TYPES_UNICODE', str(ROOT / 'crates/boot-types/src/unicode.rs'))
        for fixture in ('btl_execution', 'btl_linking', 'btl_win32', 'btl_threads', 'btl_win32_memory'):
            source += (ROOT / 'scripts/tests' / f'{fixture}.rs').read_text()
        with TemporaryDirectory(prefix='nt61-btl-lifecycle-') as directory:
            path = Path(directory) / 'lifecycle.rs'
            path.write_text(source)
            binary = path.with_suffix('')
            subprocess.run(
                ['rustc', '--edition=2021', '--test', '--cfg', 'lifecycle_only', str(path), '-o', str(binary)],
                check=True,
            )
            subprocess.run([binary, '--test-threads=1'], check=True, timeout=90)


if __name__ == '__main__':
    unittest.main()
