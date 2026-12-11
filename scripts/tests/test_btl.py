"""Run the shipping decoder/interpreter on guest machine code, without a kernel."""
import pathlib
import importlib.util
import os
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class BinaryTranslation(unittest.TestCase):
    def test_guest_execution(self):
        modules = ROOT / 'crates/arch/src/arch/common/btl'
        source = '''extern crate alloc;
mod arch {
 pub fn leaf_entry(_:u64)->Option<u64>{None}
 pub fn page_user_accessible(_:u64,_:bool)->bool{false}
 pub fn translate_virt(_:u64)->Option<u64>{None}
 pub mod common { pub mod btl {
 MODULES
 }}
}
use arch::common::btl::{exec::*,ir::*,memory::*,x86_decoder::*};
struct Hook;
impl SyscallHook for Hook {fn syscall(&mut self,_:&mut GuestState,_:&mut dyn GuestMemory){}}
#[test] fn real_x64_dword_overflow_and_register_destination(){
 let code=[0xb8,0xff,0xff,0xff,0xff,0x83,0xc0,1];
 let mut ir=[IrInst::empty();8];let n=decode_block(&code,0x1000,&mut ir);
 let mut state=GuestState::new();state.rip=0x1000;
 let mut backing=[0u8;128];let mut mem=GuestAddressSpace::new(FlatPaging{base:backing.as_mut_ptr(),len:128});
 let out=execute_block(&ir[..n],&mut state,&mut mem,&mut Hook);
 assert_eq!(out,ExecOutcome::Retired{next_rip:0x1008});
 assert_eq!(state.reg(X86Reg::Rax),0,"EAX must wrap at 32 bits");
 assert_ne!(state.rflags&1,0,"ADD must set CF");
 assert_ne!(state.rflags&0x40,0,"ADD must set ZF");
}
'''.replace('MODULES', '\n'.join(f'#[path="{modules / (name + ".rs")}"] pub mod {name};' for name in ('abi', 'ir', 'memory', 'x86_decoder', 'exec', 'runtime', 'pe', 'nt61', 'io', 'dialog_wire')))
        source += (ROOT / 'scripts/tests/btl_execution.rs').read_text()
        source = source.replace('BYTE_ALU_FIXTURE_PATH', str(ROOT / 'scripts/fixtures/x86-byte-alu.tsv'))
        source += (ROOT / 'scripts/tests/btl_linking.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_win32.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_threads.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_process.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_file_mapping.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_volume_space.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_file_security.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_runonce.rs').read_text().replace(
            'RUNONCE_FIXTURE_PATH', str(ROOT / 'scripts/fixtures/sp1-runonce.tsv'))
        source += (ROOT / 'scripts/tests/btl_shell.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_common_dialog.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_desktop_bridge.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_win32_memory.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_virtual_query.rs').read_text().replace(
            'MEMORY_QUERY_FIXTURE_PATH', str(ROOT / 'scripts/fixtures/sp1-memory.tsv'))
        source += (ROOT / 'scripts/tests/btl_xchg_memory.rs').read_text()
        source += (ROOT / 'scripts/tests/btl_bit_modify.rs').read_text()
        for family in ('registry', 'security', 'absolute', 'service', 'crypto', 'text'):
            source += (ROOT / f'scripts/tests/btl_advapi_{family}.rs').read_text()
        with tempfile.TemporaryDirectory(prefix='nt61-btl-') as directory:
            spec = importlib.util.spec_from_file_location('guest_fixtures', ROOT / 'scripts/test-guest-programs.py')
            fixtures = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fixtures)
            for x64 in (False, True):
                image = pathlib.Path(directory) / ('btl64.exe' if x64 else 'btl32.exe')
                image.write_bytes(fixtures.fixture(x64))
                source += f'''\n#[test] fn vfs_fixture_{int(x64)}() {{
                    use arch::common::btl::io::*;
                    struct FileHost {{ output: Vec<u8>, opens: usize, reads: usize }}
                    impl IoHost for FileHost {{
                        fn open_read(&mut self, path:&str)->Result<(),u32> {{assert_eq!(path,"C:\\\\tests\\\\btl-data.txt");self.opens+=1;Ok(())}}
                        fn read_at(&mut self, path:&str, offset:u64, len:usize)->Result<Vec<u8>,u32> {{
                            assert_eq!(path,"C:\\\\tests\\\\btl-data.txt");assert_eq!(offset,0);assert_eq!(len,16);
                            self.reads+=1;Ok(b"guest-file-bytes".to_vec())
                        }}
                        fn console_write(&mut self,b:&[u8])->Result<(),u32> {{self.output.extend_from_slice(b);Ok(())}}
                    }}
                    let mut image=GuestImage::load(include_bytes!("{image}")).unwrap();
                    let mut services=IoServices::new(FileHost{{output:Vec::new(),opens:0,reads:0}});
                    assert_eq!(image.run(1000,&mut services),ImageRunResult::Exited(37));
                    assert_eq!(services.host.output,b"guest-file-bytes");
                    assert_eq!(services.host.opens,1);assert_eq!(services.host.reads,1);
                }}\n'''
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
            build = subprocess.run(['rustc', '--edition=2021', '--test', *externs, str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            command = [str(binary), '--test-threads=1']
            if os.environ.get('NT61_BTL_TEST_FILTER'):
                command.append(os.environ['NT61_BTL_TEST_FILTER'])
            try:
                run = subprocess.run(command, capture_output=True, text=True, timeout=90)
            except subprocess.TimeoutExpired as error:
                self.fail(f'BTL suite exceeded 90s\n{error.stdout!r}\n{error.stderr!r}')
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            print(run.stdout, end='')
            if os.environ.get('NT61_MUI_SDK_FIXTURES'):
                run = subprocess.run([str(binary), '--ignored', 'microsoft_sdk_mui_packages'],
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                print(run.stdout, end='')


if __name__ == '__main__':
    unittest.main()
