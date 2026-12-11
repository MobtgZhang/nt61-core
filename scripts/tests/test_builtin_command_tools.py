"""Run production text utilities and the REGF BCD editor on the host."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class BuiltinCommandTools(unittest.TestCase):
    def test_production_models(self):
        with tempfile.TemporaryDirectory(prefix="nt61-tools-") as directory:
            source = pathlib.Path(directory) / "model.rs"
            # The exact shipping parser, hive writer and BCD image generator.
            source.write_text(r'''#![allow(dead_code)]
extern crate alloc;
#[path="ROOT/crates/system/common/src/command_tools.rs"] mod command_tools;
mod registry {
    #[path="ROOT/crates/registry/src/registry/hive.rs"] pub mod hive;
    #[path="ROOT/crates/registry/src/registry/hive_writer.rs"] pub mod hive_writer;
}
#[path="ROOT/crates/system/common/src/boot_config.rs"] mod boot_config;
#[path="ROOT/crates/tools/src/regf.rs"] mod regf;
#[path="ROOT/crates/tools/src/hive_gen.rs"] mod hive_gen;
fn text(cmd:&str,args:&str)->(u32,String){command_tools::execute(cmd,args,|path|match path {
    "one file.txt"=>Ok(b"Beta\r\nalpha\r\nBETA\r\n".to_vec()),
    "same.txt"=>Ok(b"Beta\r\nalpha\r\nBETA\r\n".to_vec()),
    "different.txt"=>Ok(b"Beta\r\nchanged\r\n".to_vec()),
    "wide.txt"=>Ok(vec![0xff,0xfe,0x2d,0x4e,13,0,10,0]),
    _=>Err(0xc0000034),
})}
#[test] fn quote_lexer_and_paths(){
    assert_eq!(command_tools::arguments(r#"/i "two words" "C:\one file.txt""#).unwrap(),["/i","two words","C:\\one file.txt"]);
    assert!(command_tools::arguments("\"bad").is_err());
    assert_eq!(command_tools::path("file.txt",b"C:\\Users\\Administrator\0"),"C:\\Users\\Administrator\\file.txt");
    assert_eq!(command_tools::path("\\Windows",b"C:\\Users"),"C:\\Windows");
}
#[test] fn find_exit_codes_and_switches(){
    let(code,out)=text("find",r#"/i /n beta "one file.txt""#);assert_eq!(code,0);assert!(out.contains("[1]Beta"));assert!(out.contains("[3]BETA"));
    assert_eq!(text("find",r#"missing "one file.txt""#).0,1);
    assert_eq!(text("find",r#"beta missing.txt"#).0,2);
    assert!(text("find",r#"/c /i beta "one file.txt""#).1.ends_with("2\r\n"));
    assert_eq!(text("findstr",r#"/l /i /v beta "one file.txt""#),(0,"alpha\r\n".into()));
    assert_eq!(text("findstr",r#"/r "b.*" "one file.txt""#).0,2);
}
#[test] fn sort_compare_and_bom_text(){
    assert_eq!(text("sort",r#""one file.txt""#),(0,"alpha\r\nBeta\r\nBETA\r\n".into()));
    assert_eq!(text("sort",r#"/r "one file.txt""#),(0,"BETA\r\nBeta\r\nalpha\r\n".into()));
    assert_eq!(text("fc",r#""one file.txt" same.txt"#).0,0);
    assert_eq!(text("fc",r#"/b "one file.txt" different.txt"#).0,1);
    assert_eq!(text("more","wide.txt"),(0,"中\r\n".into()));
}
#[test] fn bcd_actual_generated_store_round_trips_mutation(){
    let bytes=hive_gen::build_bcd();let mut store=boot_config::Store::parse(&bytes).unwrap();
    let before=store.enumerate(Some("all")).unwrap();assert!(before.contains("Windows 7"));assert!(before.contains("timeout                 5"));
    store.set("{bootmgr}","timeout","12").unwrap();
    let id="{9dea862d-5cdd-4e70-acc1-f32b344d4795}";
    store.set(id,"description","User 中😀 loader").unwrap();
    let saved=store.bytes().unwrap();assert_eq!(&saved[..4],b"regf");let loaded=boot_config::Store::parse(&saved).unwrap();
    assert!(loaded.enumerate(Some("{bootmgr}")).unwrap().contains("timeout                 12"));
    assert!(loaded.enumerate(Some(id)).unwrap().contains("User 中😀 loader"));
    let after=loaded.enumerate(Some("all")).unwrap();assert!(after.contains("Windows 7 (Safe Mode)"));
    assert!(store.set("{bootmgr}","timeout","-1").is_err());assert!(store.set(id,"device","invented").is_err());assert!(store.set("{current}","description","wrong alias").is_err());
    assert_eq!(store.bytes().unwrap(),saved,"rejected edits must not mutate the store");
}
'''.replace("ROOT", str(ROOT)))
            binary = source.with_suffix("")
            built = subprocess.run(["rustc", "--edition=2021", "--test", str(source), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)


if __name__ == "__main__":
    unittest.main()
