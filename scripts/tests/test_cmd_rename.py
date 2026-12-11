"""Exercise production CMD parsing/path routing with only volume I/O adapted."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class CmdRenameChecks(unittest.TestCase):
    def test_quoted_paths_and_same_parent_rename(self):
        source = (ROOT / 'crates/system/common/src/cmd.rs').read_text()
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn ' + name + r'\(.*?^}', source)[0]
                              for name in ['file_command_arguments', 'command_path_utf16',
                                           'cmd_rename', 'cmd_move', 'rename_command'])
        normalize_source = (ROOT / 'crates/fs/src/fs/system_volume.rs').read_text()
        normalize = re.search(r'(?ms)^pub fn normalize\(.*?^}', normalize_source)[0]
        harness = r'''
#![allow(dead_code)]
extern crate alloc;
use std::sync::Mutex;
static CALLS:Mutex<Vec<(String,String)>>=Mutex::new(Vec::new());
static OUTPUT:Mutex<Vec<u8>>=Mutex::new(Vec::new());
struct Cwd(String);
impl Cwd{fn as_cstr(&self)->&[u8]{self.0.as_bytes()}}
fn serial_print(bytes:&[u8]){OUTPUT.lock().unwrap().extend_from_slice(bytes);}
mod fs{pub mod system_volume{
    const INVALID:u32=0xc000000d;const NOT_FOUND:u32=0xc0000034;
    NORMALIZE
    pub fn list(path:&str)->Result<(),u32>{if path==r"C:\Existing Folder"{Ok(())}else{Err(NOT_FOUND)}}
    pub fn rename(source:&str,destination:&str)->Result<(),u32>{
        let destination=normalize(destination)?;
        crate::CALLS.lock().unwrap().push((source.into(),destination));Ok(())
    }
}}
FUNCTIONS
#[test]fn actual_cmd_rename_routes_the_source_parent(){
    let cwd=Cwd(r"C:\Users\Administrator\Documents".into());
    cmd_rename(r#""sub folder\old name.txt" "new name.txt""#,&cwd);
    assert_eq!(CALLS.lock().unwrap().last().unwrap(),&(r"C:\Users\Administrator\Documents\sub folder\old name.txt".into(),r"C:\Users\Administrator\Documents\sub folder\new name.txt".into()));
    cmd_rename(r#""C:\Windows\Temp\old.txt" "NEW.TXT""#,&cwd);
    assert_eq!(CALLS.lock().unwrap().last().unwrap().1,r"C:\Windows\Temp\NEW.TXT");
    cmd_move(r#""old name.txt" "C:\Existing Folder""#,&cwd);
    assert_eq!(CALLS.lock().unwrap().last().unwrap().1,r"C:\Existing Folder\old name.txt");
    let count=CALLS.lock().unwrap().len();
    for args in [r#"old.txt "other\new.txt""#,r#"old.txt "D:\new.txt""#,r#""unclosed"#,r#"old.txt new.txt extra"#,r#"*.txt new.txt"#]{cmd_rename(args,&cwd);}
    assert_eq!(CALLS.lock().unwrap().len(),count,"invalid rename must not reach the volume");
}
'''.replace('NORMALIZE', normalize).replace('FUNCTIONS', functions)
        with tempfile.TemporaryDirectory(prefix='nt61-cmd-rename-') as directory:
            src = pathlib.Path(directory) / 'rename.rs'
            binary = pathlib.Path(directory) / 'rename'
            src.write_text(harness)
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(src), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
