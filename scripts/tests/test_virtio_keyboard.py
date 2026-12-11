"""Run the driver's real key translator with modifier state on a host."""
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]

class VirtioKeyboardChecks(unittest.TestCase):
    def test_raw_reports_survive_legacy_queue_backpressure(self):
        source = (ROOT / "crates/drivers/src/drivers/input/virtio_input.rs").read_text()
        decoder = re.search(r'(?ms)^fn decode_event\(.*?^}', source)[0]
        mouse_state = re.search(r'(?ms)^pub fn get_mouse_state\(.*?^}', source)[0]
        constants = re.findall(
            r'^const (?:EVENT_TYPE_\w+|KEY_VALUE_RELEASE|BTN_\w+|EVENT_SIZE|MOUSE_ABS_RANGE):[^\n]+',
            source, re.MULTILINE)
        state = re.findall(
            r'^static (?:RAW_MOUSE_\w+|MOUSE_\w+|CONTROL_KEYS|ALT_KEYS): Atomic(?:Bool|I16|I32|U8|U32) = [^\n]+;',
            source, re.MULTILINE)
        harness = r'''
use std::sync::atomic::{AtomicBool, AtomicI16, AtomicI32, AtomicU8, AtomicU32, Ordering};
use std::sync::Mutex;
type Pointer = (i32, i32, bool, i16, u8);
static POINTERS: Mutex<Vec<Pointer>> = Mutex::new(Vec::new());
static KEYS: Mutex<Vec<(u8, bool, bool)>> = Mutex::new(Vec::new());
static BLOCKED: AtomicBool = AtomicBool::new(false);
static QUEUE_AVAILABLE: AtomicBool = AtomicBool::new(false);
struct LegacyQueue;
impl LegacyQueue {
    fn push(&self, _: i16, _: i16, _: u8, _: i16) -> bool {
        QUEUE_AVAILABLE.load(Ordering::Relaxed)
    }
}
static MOUSE_REPORTS: LegacyQueue = LegacyQueue;
mod libs {
    pub mod win32k {
        pub mod input_services {
            pub fn hardware_allowed() -> bool {
                !crate::BLOCKED.load(std::sync::atomic::Ordering::Relaxed)
            }
            pub fn position_hardware_cursor(x: i32, y: i32) -> (i32, i32) { (x, y) }
        }
        pub mod raw_input {
            pub fn capture_pointer(x: i32, y: i32, absolute: bool, wheel: i16, buttons: u8) {
                crate::POINTERS.lock().unwrap().push((x, y, absolute, wheel, buttons));
            }
            pub fn capture_keyboard_extended(scan: u8, down: bool, extended: bool) {
                crate::KEYS.lock().unwrap().push((scan, down, extended));
            }
        }
    }
}
fn set_shift(_: bool) {}
fn set_caps_lock(_: bool) {}
fn caps_lock() -> bool { false }
fn translate_key(_: u16) -> &'static [u8] { b"" }
fn enqueue_byte(_: u8) {}
fn event(kind: u16, code: u16, value: i32) {
    let mut bytes = [0; 8];
    bytes[0..2].copy_from_slice(&kind.to_le_bytes());
    bytes[2..4].copy_from_slice(&code.to_le_bytes());
    bytes[4..8].copy_from_slice(&value.to_le_bytes());
    decode_event(&bytes);
}
fn main() {
    // Legacy queue is full. Raw input still receives one complete report.
    event(2, 0, -15);
    event(2, 1, 7);
    event(2, 8, 1);
    event(1, BTN_LEFT, 1);
    event(0, 0, 0);
    assert_eq!(*POINTERS.lock().unwrap(), [(-15, 7, false, 1, 1)]);
    event(0, 0, 0);
    assert_eq!(POINTERS.lock().unwrap().len(), 1, "retry must not duplicate raw input");
    event(2, 8, 1);
    event(0, 0, 0);
    assert_eq!(POINTERS.lock().unwrap()[1], (0, 0, false, 1, 1));
    assert_eq!(MOUSE_WHEEL.load(Ordering::Relaxed), 2, "legacy retries retain wheel data");
    QUEUE_AVAILABLE.store(true, Ordering::Relaxed);
    event(0, 0, 0);
    assert_eq!(POINTERS.lock().unwrap().len(), 2);
    assert_eq!(MOUSE_WHEEL.load(Ordering::Relaxed), 0);
    event(3, 0, MOUSE_ABS_RANGE);
    event(3, 1, 0);
    event(1, BTN_LEFT, 0);
    event(0, 0, 0);
    assert_eq!(POINTERS.lock().unwrap()[2], (65535, 0, true, 0, 0));
    event(1, 105, 1);
    event(1, 105, 0);
    assert_eq!(*KEYS.lock().unwrap(), [(0x4b, true, true), (0x4b, false, true)]);
    BLOCKED.store(true, Ordering::Relaxed);
    event(1, 105, 1);
    event(2, 8, 1);
    event(0, 0, 0);
    assert_eq!(KEYS.lock().unwrap().len(), 2);
    assert_eq!(POINTERS.lock().unwrap().len(), 3);
}
'''
        harness += '\n'.join(constants + state + [mouse_state, decoder])
        with tempfile.TemporaryDirectory(prefix="nt61-raw-producer-") as temp:
            src = pathlib.Path(temp) / "input.rs"
            binary = src.with_suffix('')
            src.write_text(harness)
            result = subprocess.run(
                ["rustc", "--edition=2021", "-Awarnings", str(src), "-o", str(binary)],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_control_shortcuts_and_shell_punctuation(self):
        source = (ROOT / "crates/drivers/src/drivers/input/virtio_input.rs").read_text()
        translator = re.search(r"(?ms)^fn translate_key\(.*?^}", source)[0]
        harness = r"""
static mut SHIFT: bool = false;
static mut CTRL: bool = false;
static mut CAPS: bool = false;
fn shift_state()->bool { unsafe { SHIFT } }
fn control_state()->bool { unsafe { CTRL } }
fn caps_lock()->bool { unsafe { CAPS } }
TRANSLATOR
fn main() {
    unsafe { CTRL=true; }
    assert_eq!(translate_key(38), b"\x0c", "Ctrl+L must focus Explorer address bar");
    assert_eq!(translate_key(19), b"\x12", "Ctrl+R must refresh Explorer");
    assert_eq!(translate_key(46), b"\x03", "Ctrl+C must preserve the command control byte");
    assert_eq!(translate_key(35), b"\x8e", "Ctrl+H must differ from Backspace");
    assert_eq!(translate_key(102), b"\x1b[1;5H");
    assert_eq!(translate_key(107), b"\x1b[1;5F");
    unsafe { CTRL=false; SHIFT=true; }
    assert_eq!(translate_key(103), b"\x1b[1;2A");
    assert_eq!(translate_key(107), b"\x1b[1;2F");
    assert_eq!(translate_key(2),b"!");
    assert_eq!(translate_key(11),b")");
    // CMD depends on quotes keeping & / | inside an argument literal.
    assert_eq!(translate_key(40),b"\"");
    assert_eq!(translate_key(8),b"&");
    assert_eq!(translate_key(43),b"|");
    assert_eq!(translate_key(7),b"^");
    assert_eq!(translate_key(51),b"<");
    assert_eq!(translate_key(52),b">");
    unsafe { CAPS=true; }
    assert_eq!(translate_key(40),b"\"", "Caps Lock cannot change punctuation");
    assert_eq!(translate_key(38),b"l");
    unsafe { SHIFT=false; }
    assert_eq!(translate_key(40),b"'");
    assert_eq!(translate_key(38),b"L");
    unsafe { CAPS=false; }
    assert_eq!(translate_key(38),b"l");
    assert_eq!(translate_key(28),b"\r");
    assert_eq!(translate_key(14),b"\x08");
    assert_eq!(translate_key(59),b"\x1bOP");
    assert_eq!(translate_key(61),b"\x1bOR");
}
""".replace("TRANSLATOR",translator)
        with tempfile.TemporaryDirectory(prefix="nt61-keyboard-") as temp:
            src=pathlib.Path(temp)/"input.rs"
            binary=pathlib.Path(temp)/"input"
            src.write_text(harness)
            result=subprocess.run(["rustc","--edition=2021",str(src),"-o",str(binary)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            result=subprocess.run([str(binary)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
