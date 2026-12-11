"""Run the shared mounted-volume path validation, without a kernel adapter."""
import pathlib
import re
import subprocess
import tempfile
import unittest
ROOT = pathlib.Path(__file__).resolve().parents[2]

class SystemVolumePathChecks(unittest.TestCase):
    def test_paths_and_win32_leaf_names(self):
        source = (ROOT/'crates/fs/src/fs/system_volume.rs').read_text()
        functions = '\n'.join(re.search(r'(?ms)^(?:pub )?fn '+name+r'\(.*?^}',source)[0]
                              for name in ['normalize','parent_leaf'])
        harness = r'''
extern crate alloc;
const INVALID:u32=0xc000000d;const NOT_FOUND:u32=0xc0000034;
FUNCTIONS
#[test]fn actual_path_validation(){
    assert_eq!(normalize(r"c:/Users/Administrator/./Documents/child/../file.txt").unwrap(),r"C:\Users\Administrator\Documents\file.txt");
    for path in [r"D:\file",r"C:\..\file","C:\\nul\0name"]{assert!(normalize(path).is_err(),"{path}");}
    for name in ["CON","nul.txt","aux.log","PRN","COM1.txt","lpt9","COM¹.txt","LPT²","com³.dat","bad?name","bad:name","bad|name","trail.","trail ","control\nname"]{
        let path=format!("C:\\Documents\\{name}");assert!(parent_leaf(&path).is_err(),"{name}");
    }
    for name in ["中文😀.txt","With spaces.txt","COM0.txt","COM10.txt","nuldata.txt"]{
        let path=format!("C:\\Documents\\{name}");assert_eq!(parent_leaf(&path).unwrap(),(r"C:\Documents",name));
    }
    assert!(parent_leaf(&format!("C:\\{}","😀".repeat(128))).is_err(),"UTF-16 component limit");
    assert!(parent_leaf(&format!("C:\\{}","中".repeat(255))).is_ok());
}
'''.replace('FUNCTIONS',functions)
        with tempfile.TemporaryDirectory(prefix='nt61-volume-paths-') as directory:
            src=pathlib.Path(directory)/'paths.rs';binary=pathlib.Path(directory)/'paths';src.write_text(harness)
            built=subprocess.run(['rustc','--edition=2021','--test',str(src),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(built.returncode,0,built.stderr)
            ran=subprocess.run([str(binary)],capture_output=True,text=True,timeout=30)
            self.assertEqual(ran.returncode,0,ran.stdout+ran.stderr)
