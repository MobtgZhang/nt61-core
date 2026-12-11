"""Run production command UTF-8 expansion and cwd handling with API adapters."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

class CmdSessionChecks(unittest.TestCase):
    def test_profile_unicode_and_long_cwd(self):
        source = (ROOT / 'crates/system/common/src/cmd.rs').read_text()
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn ' + name + r'\(.*?^}', source)[0]
                              for name in ['expand_env_vars', 'get_env_var', 'execute_command_bytes'])
        cwd = re.search(r'(?ms)^struct Cwd \{.*?^}', source)[0]
        cwd_impl = re.search(r'(?ms)^impl Cwd \{.*?^}', source)[0]
        harness = r'''#![allow(dead_code)]
extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
mod libs {pub mod kernel32 {pub mod env {
    pub unsafe fn get_environment_variable_w(_: *const u16,_: *mut u16,_: u32)->u32 {0}
}}}
fn execute_command_line(line:&str)->bool {line.starts_with("exit")}
CWD
CWD_IMPL
FUNCTIONS
#[test] fn administrator_profile_and_unicode_survive_expansion() {
    assert_eq!(get_env_var("userprofile"), r"C:\Users\Administrator");
    assert_eq!(get_env_var("homepath"), r"\Users\Administrator");
    assert_eq!(expand_env_vars("中文😀 %USERNAME% ${OS}"), "中文😀 Administrator Windows_NT");
    assert_eq!(expand_env_vars("é %MISSING% 中"), "é  中");
}
#[test] fn long_working_directory_is_not_silently_cut_at_127_bytes() {
    let path=format!(r"C:\Users\Administrator\{}\leaf", "a".repeat(160));
    let mut cwd=Cwd::new();cwd.set_str(path.as_bytes());
    assert_eq!(cwd.as_cstr(),path.as_bytes());
    cwd.pop(); assert_eq!(cwd.as_cstr(),path.strip_suffix(r"\leaf").unwrap().as_bytes());
}
#[test] fn user_command_exit_status_comes_from_the_executed_chain() {
    assert!(execute_command_bytes(b"exit & echo unreachable\0").unwrap());
    assert!(!execute_command_bytes(b"echo exit").unwrap());
    assert!(execute_command_bytes(&[0xff]).is_err());
}
'''.replace('CWD_IMPL',cwd_impl).replace('CWD',cwd).replace('FUNCTIONS',functions)
        with tempfile.TemporaryDirectory(prefix='nt61-cmd-session-') as directory:
            src=pathlib.Path(directory)/'session.rs'; binary=src.with_suffix('')
            src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)
