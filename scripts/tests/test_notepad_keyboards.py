"""Exercise the production PS/2 and USB translators without privileged I/O."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def function(source, name):
    return re.search(r'(?ms)^(?:pub )?fn ' + name + r'\(.*?^}', source)[0]


class NotepadKeyboardChecks(unittest.TestCase):
    def run_rust(self, source):
        with tempfile.TemporaryDirectory(prefix='nt61-notepad-keys-') as temp:
            path = pathlib.Path(temp)
            (path / 'test.rs').write_text(source)
            built = subprocess.run(['rustc', '--edition=2021', str(path / 'test.rs'),
                                    '-o', str(path / 'test')], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run([str(path / 'test')], capture_output=True, text=True)
            self.assertEqual(ran.returncode, 0, ran.stderr)

    def test_ps2_modifiers_extended_navigation_and_function_keys(self):
        source = (ROOT / 'crates/hal/src/hal/x86_64/keyboard.rs').read_text()
        code = r'''
use std::sync::atomic::{AtomicBool, Ordering};
static SHIFT_DOWN: AtomicBool = AtomicBool::new(false);
static CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static ALT_DOWN: AtomicBool = AtomicBool::new(false);
static CAPS_LOCK: AtomicBool = AtomicBool::new(false);
static EXTENDED_PREFIX: AtomicBool = AtomicBool::new(false);
thread_local! { static OUTPUT: std::cell::RefCell<Vec<u8>> = Default::default(); }
fn push_byte(byte: u8) { OUTPUT.with(|v| v.borrow_mut().push(byte)); }
fn push_sequence(bytes: &[u8]) { for &b in bytes { push_byte(b); } }
fn push_ansi_escape(direction: u8) { push_sequence(&[27, b'[', direction]); }
fn expect(scan: &[u8], bytes: &[u8]) {
    for &b in scan { process_scancode(b); }
    OUTPUT.with(|v| assert_eq!(v.replace(Vec::new()), bytes));
}
FUNCTIONS
fn main() {
    expect(&[0x1d, 0x18, 0x98, 0x9d], b"\x0f"); // Ctrl+O
    expect(&[0x1d, 0x23, 0xa3, 0x9d], b"\x8e"); // Ctrl+H
    expect(&[0x0e, 0x8e], b"\x08"); // Backspace
    expect(&[0xe0, 0x1d, 0xe0, 0x47, 0xe0, 0xc7, 0xe0, 0x9d], b"\x1b[1;5H");
    expect(&[0x2a, 0xe0, 0x50, 0xe0, 0xd0, 0xaa], b"\x1b[1;2B");
    expect(&[0xe0, 0x48, 0xe0, 0xc8], b"\x1b[A");
    expect(&[0x3b, 0xbb, 0x3d, 0xbd], b"\x1bOP\x1bOR");
    expect(&[0x38, 0x21, 0xa1, 0xb8], b"\x1bf"); // Alt+F
    expect(&[0x1c, 0x9c], b"\r");
}
'''
        funcs = '\n'.join(function(source, name) for name in ('scancode_to_ascii', 'process_scancode'))
        self.run_rust(code.replace('FUNCTIONS', funcs))

    def test_usb_left_right_modifiers_and_notepad_shortcuts(self):
        source = (ROOT / 'crates/hal/src/hal/x86_64/keyboard_unified.rs').read_text()
        funcs = '\n'.join(function(source, name) for name in
                          ('hid_usage_to_ascii', 'hid_usage_shifted', 'hid_shift_state', 'hid_emit_modifiers'))
        self.run_rust(r'''
thread_local! { static OUTPUT: std::cell::RefCell<Vec<u8>> = Default::default(); }
fn inject_byte(byte: u8) { OUTPUT.with(|v| v.borrow_mut().push(byte)); }
fn expect(usage: u8, modifiers: u8, bytes: &[u8]) {
    hid_emit_modifiers(usage, modifiers, false);
    OUTPUT.with(|v| assert_eq!(v.replace(Vec::new()), bytes));
}
FUNCTIONS
fn main() {
    for ctrl in [1, 16] {
        expect(0x12, ctrl, b"\x0f"); // O
        expect(0x0b, ctrl, b"\x8e"); // H
        expect(0x4a, ctrl, b"\x1b[1;5H");
        expect(0x4d, ctrl, b"\x1b[1;5F");
    }
    for shift in [2, 32] { expect(0x52, shift, b"\x1b[1;2A"); }
    for alt in [4, 64] { expect(0x09, alt, b"\x1bf"); }
    expect(0x2a, 0, b"\x08");
    expect(0x28, 0, b"\r");
    expect(0x3a, 0, b"\x1bOP");
    expect(0x3c, 0, b"\x1bOR");
}
'''.replace('FUNCTIONS', funcs))
