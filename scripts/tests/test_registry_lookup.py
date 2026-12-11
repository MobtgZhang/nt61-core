"""Check production hive/path parsing used by the guest REG QUERY preflight."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class RegistryLookup(unittest.TestCase):
    def test_hive_and_machine_root_lookup(self):
        directory = ROOT / 'crates/registry/src/registry'
        source = 'extern crate alloc;\n'
        for name in ('hive', 'path'):
            source += f'#[path="{directory / (name + ".rs")}"] pub mod {name};\n'
        # Compile the actual console formatter without the unrelated shell and
        # kernel devices. Its type dispatch caused a real REG_SZ to print as
        # a DWORD during the Firefox guest preflight.
        shell = (ROOT / 'crates/system/common/src/cmd_extensions.rs').read_text()
        source += 'mod registry {pub use crate::hive;}\n'
        source += shell[shell.index('fn format_registry_value('):shell.index('\nfn cmd_shutdown(')]
        source += r'''
#[test] fn console_registry_values_use_the_declared_type() {
    use hive::{Value, ValueType::*};
    let format = |kind, data| format_registry_value(&Value {name:"test".into(),value_type:kind,data});
    let wide = |text:&str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    assert_eq!(format(String,wide("Windows 7 Ultimate\0")),"Windows 7 Ultimate");
    assert_eq!(format(ExpandString,wide("%SystemRoot%\0")),"%SystemRoot%");
    assert_eq!(format(Binary,vec![0x57,0,0x69,0]),"57006900");
    assert_eq!(format(DWord,42u32.to_le_bytes().to_vec()),"0x2a (42)");
    assert_eq!(format(DWordBigEndian,42u32.to_be_bytes().to_vec()),"0x2a (42)");
    assert_eq!(format(QWord,0x123456789abcdef0u64.to_le_bytes().to_vec()),"0x123456789abcdef0");
    assert_eq!(format(QWord,vec![1,2,3,4]),"01020304");
    assert_eq!(format(MultiString,wide("one\0two\0\0")),"one\\0two");
    assert_eq!(format(String,vec![0xff]),"FF");
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-registry-') as temp:
            path = pathlib.Path(temp) / 'test.rs'
            path.write_text(source)
            executable = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(executable)],
                                   capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(executable)], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == '__main__':
    unittest.main()
