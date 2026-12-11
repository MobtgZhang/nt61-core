"""Exercise the production console chain/redirection loop with deterministic commands."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class CommandChainChecks(unittest.TestCase):
    def test_chain_control_flow_and_redirection_scope(self):
        source = (ROOT / 'crates/system/common/src/cmd.rs').read_text()
        start = source.index('fn process_command_chain(')
        end = source.index('fn execute_single_command(', start)
        implementation = source[start:end]
        implementation = re.sub(r'(?ms)^fn write_command_output\(.*?^}', '', implementation)
        structured = 'struct CommandResult' in source
        harness = r'''#![allow(dead_code)]
extern crate alloc;
use alloc::{string::String, vec::Vec};
use std::cell::RefCell;
thread_local! {
    static COMMANDS: RefCell<Vec<String>> = const {RefCell::new(Vec::new())};
    static WRITES: RefCell<Vec<(String,Vec<u8>,bool)>> = const {RefCell::new(Vec::new())};
    static SINKS: RefCell<Vec<Vec<u8>>> = const {RefCell::new(Vec::new())};
}
struct Cwd;
enum ShellMode {Ring3}
fn serial_print(bytes:&[u8]) { SINKS.with_borrow_mut(|s|if let Some(out)=s.last_mut(){out.extend_from_slice(bytes);}); }
fn begin_output_capture(){SINKS.with_borrow_mut(|s|s.push(Vec::new()));}
fn take_output_capture()->Option<Vec<u8>>{SINKS.with_borrow_mut(|s|s.pop())}
fn write_command_output(path:&str,bytes:&[u8],append:bool,_:&Cwd)->bool {
    WRITES.with_borrow_mut(|w|w.push((path.into(),bytes.into(),append)));path!="fail.txt"
}
fn execute_single_command(command:&str,_:&ShellMode,_:&mut Cwd)->RETURN_TYPE {
    COMMANDS.with_borrow_mut(|c|c.push(command.into()));
    serial_print(command.as_bytes());
    RESULT
}
IMPLEMENTATION
fn run(line:&str)->(bool,Vec<String>,Vec<(String,Vec<u8>,bool)>) {
    COMMANDS.with_borrow_mut(|c|c.clear());WRITES.with_borrow_mut(|w|w.clear());
    let exit=process_command_chain(line,&ShellMode::Ring3,&mut Cwd);
    (exit,COMMANDS.with_borrow(|c|c.clone()),WRITES.with_borrow(|w|w.clone()))
}
#[test] fn exit_stops_the_chain() {
    let (exit,commands,_)=run("exit & echo unreachable");
    assert!(exit);assert_eq!(commands,["exit"]);
}
#[test] fn conditional_operators_follow_exit_status_not_shell_exit() {
    assert_eq!(run("fail && skipped || fallback & ok && final").1,
        ["fail","fallback","ok","final"]);
    assert_eq!(run("ok || skipped && final").1,["ok","final"]);
}
#[test] fn operators_in_quotes_and_escapes_are_literal() {
    assert_eq!(run("echo \"a&b||c>d\" & echo a^&b").1,
        ["echo \"a&b||c>d\"","echo a&b"]);
}
#[test] fn redirection_belongs_to_each_command_and_retains_the_outer_sink() {
    begin_output_capture();
    let (_,commands,writes)=run("one > \"first file.txt\" & two >> second.txt & visible");
    assert_eq!(commands,["one","two","visible"]);
    assert_eq!(writes,[("first file.txt".into(),b"one".to_vec(),false),
        ("second.txt".into(),b"two".to_vec(),true)]);
    assert_eq!(take_output_capture().unwrap(),b"visible");
}
#[test] fn skipped_redirect_does_not_create_or_truncate_a_file() {
    assert!(run("fail && skipped > untouched.txt").2.is_empty());
    assert!(run("ok || skipped > untouched.txt").2.is_empty());
}
#[test] fn unsupported_chain_syntax_never_executes_a_partial_operation() {
    for command in ["one | two", "one &&", "one &&&& two", "one & \"unclosed"] {
        assert!(run(command).1.is_empty(),"{command}");
    }
    assert_eq!(run("echo a^>b").1,["echo a>b"]);
}
#[test] fn output_write_errors_feed_the_conditional_chain() {
    assert_eq!(run("one > fail.txt && skipped || fallback").1,["one","fallback"]);
}
'''.replace('RETURN_TYPE', 'CommandResult' if structured else 'bool')
        result = 'CommandResult {exit:command=="exit",error_level:if command=="fail"{1}else{0}}' if structured else 'command=="exit"'
        harness = harness.replace('RESULT', result).replace('IMPLEMENTATION', implementation)
        with tempfile.TemporaryDirectory(prefix='nt61-cmd-chains-') as directory:
            path = pathlib.Path(directory) / 'chains.rs'
            binary = path.with_suffix('')
            path.write_text(harness)
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)

    def test_null_device_and_append_use_the_production_output_writer(self):
        source = (ROOT / 'crates/system/common/src/cmd.rs').read_text()
        writer = re.search(r'(?ms)^fn write_command_output\(.*?^}', source)[0]
        harness = r'''#![allow(dead_code)]
use std::cell::RefCell;
thread_local! {static WRITTEN:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};}
struct Cwd;
fn command_path_utf16(path:&str,_:&Cwd)->Vec<u16>{path.encode_utf16().collect()}
fn expand_env_vars(path:&str)->String{path.replace("%TARGET%","append.txt")}
fn serial_print(_:&[u8]){}
mod fs {pub mod system_volume {
    pub fn read(path:&str)->Result<Vec<u8>,u32> {
        match path {"append.txt"=>Ok(b"first".to_vec()),"missing.txt"=>Err(0xc0000034),_=>panic!("unexpected read: {path}")}
    }
    pub fn write(path:&str,bytes:&[u8])->Result<(),u32> {
        assert!(!path.eq_ignore_ascii_case("nul")&&!path.eq_ignore_ascii_case("nul:"));
        crate::WRITTEN.with_borrow_mut(|v|*v=bytes.to_vec());Ok(())
    }
}}
WRITER
#[test]fn null_is_a_device_and_append_preserves_existing_bytes(){
    for name in ["NUL","nul:","NuL"]{assert!(write_command_output(name,b"ignored",true,&Cwd));}
    assert!(WRITTEN.with_borrow(|v|v.is_empty()));
    assert!(write_command_output("append.txt",b"second",true,&Cwd));
    assert_eq!(WRITTEN.with_borrow(|v|v.clone()),b"firstsecond");
    assert!(write_command_output("%TARGET%",b"expanded",true,&Cwd));
    assert_eq!(WRITTEN.with_borrow(|v|v.clone()),b"firstexpanded");
    assert!(write_command_output("missing.txt",b"created",true,&Cwd));
    assert_eq!(WRITTEN.with_borrow(|v|v.clone()),b"created");
}
'''.replace('WRITER', writer)
        with tempfile.TemporaryDirectory(prefix='nt61-cmd-output-') as directory:
            path = pathlib.Path(directory) / 'output.rs'
            binary = path.with_suffix('')
            path.write_text(harness)
            built = subprocess.run(['rustc', '--edition=2021', '--test', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
