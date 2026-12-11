"""Execute the real Shadow SSDT with marker handlers, without a kernel boot."""
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class ShadowSyscalls(unittest.TestCase):
    def test_canonical_routes_arguments_and_table_boundaries(self):
        source_path = ROOT / 'crates/ntoskrnl/src/ke/shadow_ssdt.rs'
        source = source_path.read_text()
        handlers = sorted(set(re.findall(r'register!\(\s*"[^"]+",\s*(\w+),', source)))
        markers = '\n'.join(
            f'pub extern "C" fn {name}(_: &crate::arch::common::syscall_frame::SyscallFrame) -> u64 {{ {index + 1} }}'
            for index, name in enumerate(handlers)
        )
        program = f'''
extern crate self as nt61_abi;
#[path = "{ROOT / 'crates/abi/src/syscalls.rs'}"] pub mod syscalls;
#[path = "{ROOT / 'crates/abi/src/syscall_metadata.rs'}"] pub mod syscall_metadata;
pub mod arch {{ pub mod common {{ pub mod syscall_frame {{
    #[derive(Default)] pub struct SyscallFrame {{ pub args: [u64; 17] }}
}} }} }}
pub mod hal {{ pub mod serial {{ pub fn write_string(_: &str) {{}} }} }}
pub mod libs {{ pub mod win32k {{ pub mod syscall {{ {markers} }} }} }}
#[path = "{source_path}"] pub mod shadow;
#[test] fn actual_shadow_table() {{
    unsafe {{ shadow::init_shadow_services(); }}
    let frame = arch::common::syscall_frame::SyscallFrame::default();
    use libs::win32k::syscall;
    for (number, handler, count) in [
        (0x1000, syscall::nt_user_get_thread_state as *const (), 1),
        (0x1001, syscall::nt_user_peek_message as *const (), 5),
        (0x12bb, syscall::nt_user_get_mouse_move_points_ex as *const (), 5),
        (0x1008, syscall::nt_gdi_bit_blt as *const (), 11),
        (0x1110, syscall::nt_gdi_add_font_mem_resource_ex as *const (), 5),
        (0x1113, syscall::nt_gdi_remove_font_mem_resource_ex as *const (), 1),
        (0x1031, syscall::nt_gdi_stretch_blt as *const (), 12),
        (0x1076, syscall::nt_user_create_window_ex as *const (), 15),
        (0x106d, syscall::nt_gdi_create_bitmap as *const (), 5),
        (0x10fc, syscall::nt_gdi_get_bitmap_dimension as *const (), 2),
        (0x1117, syscall::nt_gdi_set_bitmap_dimension as *const (), 4),
        (0x10ad, syscall::nt_gdi_set_brush_org as *const (), 4),
        (0x101d, syscall::nt_user_select_palette as *const (), 3),
        (0x1035, syscall::nt_gdi_get_dc_object as *const (), 2),
        (0x1047, syscall::nt_gdi_do_palette as *const (), 6),
        (0x10ac, syscall::nt_gdi_create_palette_internal as *const (), 2),
        (0x10c4, syscall::nt_gdi_get_nearest_palette_index as *const (), 2),
        (0x10d0, syscall::nt_gdi_get_stock_object as *const (), 1),
        (0x120f, syscall::nt_gdi_get_device_caps as *const (), 2),
        (0x1210, syscall::nt_gdi_get_device_caps_all as *const (), 2),
        (0x1253, syscall::nt_gdi_resize_palette as *const (), 2),
        (0x10d4, syscall::nt_gdi_fill_rgn as *const (), 3),
        (0x10d6, syscall::nt_gdi_modify_world_transform as *const (), 3),
        (0x10da, syscall::nt_gdi_open_dc_w as *const (), 8),
        (0x10de, syscall::nt_gdi_get_bitmap_bits as *const (), 3),
        (0x1020, syscall::nt_gdi_intersect_clip_rect as *const (), 5),
        (0x102b, syscall::nt_gdi_get_random_rgn as *const (), 3),
        (0x10e4, syscall::nt_gdi_set_meta_rgn as *const (), 1),
        (0x10dc, syscall::nt_gdi_get_transform as *const (), 3),
        (0x10f0, syscall::nt_gdi_combine_transform as *const (), 3),
        (0x1242, syscall::nt_gdi_move_to as *const (), 4),
        (0x103f, syscall::nt_gdi_get_dc_dword as *const (), 3),
        (0x1068, syscall::nt_gdi_get_and_set_dc_dword as *const (), 4),
        (0x125a, syscall::nt_gdi_scale_viewport_ext_ex as *const (), 6),
        (0x125b, syscall::nt_gdi_scale_window_ext_ex as *const (), 6),
        (0x1206, syscall::nt_gdi_fullscreen_control as *const (), 5),
        (0x122d, syscall::nt_gdi_get_spool_message as *const (), 4),
        (0x1277, syscall::nt_gdi_unload_printer_driver as *const (), 2),
        (0x1109, syscall::nt_gdi_begin_path as *const (), 1),
        (0x110a, syscall::nt_gdi_end_path as *const (), 1),
        (0x1120, syscall::nt_gdi_abort_path as *const (), 1),
        (0x1100, syscall::nt_gdi_close_figure as *const (), 1),
        (0x1202, syscall::nt_gdi_flatten_path as *const (), 1),
        (0x110b, syscall::nt_gdi_fill_path as *const (), 1),
        (0x1273, syscall::nt_gdi_stroke_path as *const (), 1),
        (0x1272, syscall::nt_gdi_stroke_and_fill_path as *const (), 1),
        (0x1249, syscall::nt_gdi_path_to_region as *const (), 1),
        (0x125d, syscall::nt_gdi_select_clip_path as *const (), 2),
        (0x1227, syscall::nt_gdi_get_path as *const (), 4),
        (0x1221, syscall::nt_gdi_get_miter_limit as *const (), 2),
        (0x10e5, syscall::nt_gdi_set_miter_limit as *const (), 3),
        (0x124b, syscall::nt_gdi_poly_draw as *const (), 4),
        (0x1048, syscall::nt_gdi_poly_poly_draw as *const (), 5),
        (0x12f3, syscall::nt_user_register_hot_key as *const (), 4),
        (0x130b, syscall::nt_user_set_menu as *const (), 3),
    ] {{
        assert_eq!(shadow::get_shadow_service(number - 0x1000), Some(handler), "route {{number:#x}}");
        assert_eq!(shadow::get_argument_size(number - 0x1000), count * 8);
        let function: extern "C" fn(&arch::common::syscall_frame::SyscallFrame) -> u64 = unsafe {{ core::mem::transmute(handler) }};
        assert_eq!(shadow::dispatch_shadow_service(number, &frame), function(&frame));
    }}
    // These slots previously invoked unrelated handlers with side effects.
    for number in [0x1045, 0x104a] {{
        assert_eq!(shadow::get_shadow_service(number - 0x1000), None);
    }}
    let mut registered = 0;
    for entry in syscalls::WIN32K_SYSCALLS {{
        let index = u32::from(entry.number) - 0x1000;
        if shadow::get_shadow_service(index).is_some() {{
            registered += 1;
            assert_eq!((shadow::get_argument_size(index) / 8).saturating_sub(4),
                syscall_metadata::WIN32K_STACK_ARGUMENTS[index as usize], "{{}}", entry.name);
        }} else {{
            assert_eq!(shadow::dispatch_shadow_service(u32::from(entry.number), &frame), 0xc0000002);
        }}
    }}
    assert_eq!(registered, 431);
    assert_eq!(shadow::dispatch_shadow_service(0x133b, &frame), 0xc000001c);
    assert!(shadow::is_win32k_syscall(0x1000));
    assert!(shadow::is_win32k_syscall(0x1fff));
    for number in [0, 0x1008u32 - 0x1000, 0x2000, 0x11008, 0xffff1008] {{
        assert!(!shadow::is_win32k_syscall(number));
        assert_eq!(shadow::dispatch_shadow_service(number, &frame), 0xc000001c);
    }}
}}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-shadow-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(program)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_native_create_window_parameter_positions_and_counted_strings(self):
        source = (ROOT / 'crates/subsystems/win32k/src/win32k/syscall.rs').read_text()
        start = source.index('fn capture_user_large_unicode_string')
        end = source.index('/// NT_USER_DESTROY_WINDOW', start)
        implementation = source[start:end]
        program = r'''
extern crate alloc;
#[derive(Default)] pub struct SyscallFrame { args: [u64; 17] }
mod mm { pub mod user_copy {
    pub fn read_user_object<T: Copy>(src: u64) -> Result<T, i32> {
        if src == 0 { return Err(0xc0000005u32 as i32); }
        Ok(unsafe { core::ptr::read_unaligned(src as *const T) })
    }
    pub fn read_user<T: Copy>(src: u64, dst: &mut T) -> Result<(), i32> {
        *dst = read_user_object(src)?; Ok(())
    }
} }
static TITLE_LENGTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static CAPTURE: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
mod libs {
    pub mod ntdll { pub mod status {
        pub const STATUS_NO_MEMORY: i32 = 0xc0000017u32 as i32;
        pub const STATUS_INVALID_PARAMETER: i32 = 0xc000000du32 as i32;
        pub const STATUS_ACCESS_VIOLATION: i32 = 0xc0000005u32 as i32;
    } }
    pub mod win32k { pub mod window {
        pub fn create_window_internal(class: &[u16], title: &[u16], style: u32,
            ex_style: u32, x: i32, y: i32, width: i32, height: i32,
            parent: Option<u64>, procedure: u64, control: u32) -> Option<u64> {
            assert_eq!(&class[..4], &[65, 66, 67, 0]);
            assert_eq!(&title[..2], &[88, 89]);
            assert_eq!(title.last(), Some(&0));
            crate::TITLE_LENGTH.store(title.len() - 1, std::sync::atomic::Ordering::Relaxed);
            *crate::CAPTURE.lock().unwrap() = vec![style as u64, ex_style as u64,
                x as u64, y as u64, width as u64, height as u64,
                parent.unwrap_or(0), procedure, control as u64];
            Some(0x1234)
        }
    } }
}
''' + implementation + r'''
#[repr(C)] struct LargeString { length: u32, maximum: u32, buffer: u64 }
#[test] fn native_abi() {
    // No terminators: native LARGE_STRING buffers are counted.
    let class = [65u16, 66, 67]; let title = [88u16, 89];
    let mut class_header = LargeString { length: 6, maximum: 6, buffer: class.as_ptr() as u64 };
    let title_header = LargeString { length: 4, maximum: 4, buffer: title.as_ptr() as u64 };
    let mut frame = SyscallFrame::default();
    frame.args = [0x10, &class_header as *const _ as u64, 0,
        &title_header as *const _ as u64, 0x20, 11, 12, 640, 480,
        0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0];
    assert_eq!(nt_user_create_window_ex(&frame), 0x1234);
    assert_eq!(*CAPTURE.lock().unwrap(), [0x20, 0x10, 11, 12, 640, 480, 0x55, 0, 0x66]);
    CAPTURE.lock().unwrap().clear();
    assert_eq!(capture_user_large_unicode_string(&class_header as *const _ as u64, 3), Ok(vec![65, 66, 67, 0]));
    let mut long_title = vec![0x4e00u16; 600];
    long_title[..2].copy_from_slice(&[88, 89]);
    let mut long_header = LargeString { length: 1200, maximum: 1200, buffer: long_title.as_ptr() as u64 };
    frame.args[3] = &long_header as *const _ as u64;
    assert_eq!(nt_user_create_window_ex(&frame), 0x1234);
    assert_eq!(TITLE_LENGTH.load(std::sync::atomic::Ordering::Relaxed), 600);
    CAPTURE.lock().unwrap().clear();
    // The length limit must be checked before touching this tiny buffer.
    long_header.length = 65536; long_header.maximum = 65536;
    frame.args[3] = &long_header as *const _ as u64;
    assert_eq!(nt_user_create_window_ex(&frame), 0);
    assert!(CAPTURE.lock().unwrap().is_empty());
    frame.args[3] = &title_header as *const _ as u64;
    for (length, maximum, buffer) in [(5, 6, class.as_ptr() as u64),
        (6, 4, class.as_ptr() as u64), (6, 0x80000006, class.as_ptr() as u64),
        (128, 128, class.as_ptr() as u64), (6, 6, 0)] {
        class_header.length = length; class_header.maximum = maximum; class_header.buffer = buffer;
        frame.args[1] = &class_header as *const _ as u64;
        assert!(capture_user_large_unicode_string(&class_header as *const _ as u64, 3).is_err());
        assert_eq!(nt_user_create_window_ex(&frame), 0);
        assert!(CAPTURE.lock().unwrap().is_empty());
    }
    // Both an empty counted descriptor and a leading NUL must fail
    // before allocating a window, even with an otherwise valid frame.
    let empty = [0u16, 65];
    for (length, maximum, buffer) in [(0, 0, 0), (0, 0, class.as_ptr() as u64),
        (2, 2, empty.as_ptr() as u64), (4, 4, empty.as_ptr() as u64)] {
        class_header.length = length; class_header.maximum = maximum; class_header.buffer = buffer;
        frame.args[1] = &class_header as *const _ as u64;
        assert_eq!(nt_user_create_window_ex(&frame), 0);
        assert!(CAPTURE.lock().unwrap().is_empty());
    }
    frame.args[1] = 0x42; // Unsupported atom must not be dereferenced.
    assert_eq!(nt_user_create_window_ex(&frame), 0);
    assert!(CAPTURE.lock().unwrap().is_empty());
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-user-create-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(program)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_native_open_dc_display_only_and_rejected_calls_have_no_side_effects(self):
        source = (ROOT / 'crates/subsystems/win32k/src/win32k/syscall.rs').read_text()
        start = source.index('pub extern "C" fn nt_gdi_open_dc_w')
        implementation = source[start:source.index('/// NT_GDI_GET_BITMAP_BITS', start)]
        program = r'''
#[derive(Default, Clone)] pub struct SyscallFrame { args: [u64; 17] }
static CREATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
mod mm { pub mod user_copy {
    static READABLE: std::sync::Mutex<Vec<(u64, u64)>> = std::sync::Mutex::new(Vec::new());
    pub fn grant<T>(value: &T) {
        let start = value as *const T as u64;
        READABLE.lock().unwrap().push((start, start + core::mem::size_of::<T>() as u64));
    }
    pub fn read_user_object<T: Copy>(src: u64) -> Result<T, i32> {
        let end = src.checked_add(core::mem::size_of::<T>() as u64).ok_or(-1)?;
        if !READABLE.lock().unwrap().iter().any(|&(lo, hi)| lo <= src && end <= hi) {
            return Err(-1);
        }
        Ok(unsafe { core::ptr::read_unaligned(src as *const T) })
    }
    pub fn read_user<T: Copy>(src: u64, dst: &mut T) -> Result<(), i32> {
        *dst = read_user_object(src)?; Ok(())
    }
} }
mod libs { pub mod win32k { pub mod dc {
    pub fn gre_create_display_dc() -> u64 {
        crate::CREATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst); 0x1234
    }
} } }
''' + implementation + r'''
#[repr(C)] struct DeviceName { length: u16, maximum: u16, reserved: u32, buffer: u64 }
fn reject(frame: &SyscallFrame) {
    let before = CREATIONS.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(nt_gdi_open_dc_w(frame), 0);
    assert_eq!(CREATIONS.load(std::sync::atomic::Ordering::SeqCst), before);
}
#[test] fn native_display_dc() {
    let mut frame = SyscallFrame::default(); frame.args[4] = 1;
    assert_eq!(nt_gdi_open_dc_w(&frame), 0x1234); // Default display.
    for slot in [1, 2, 3, 5, 6, 7] {
        let mut unsupported = frame.clone(); unsupported.args[slot] = 1; reject(&unsupported);
    }
    for display in [0, 0xffff_ffff_0000_0000] {
        let mut unsupported = frame.clone(); unsupported.args[4] = display; reject(&unsupported);
    }
    // DWORD/BOOL parameters ignore the upper half of their ABI slots.
    frame.args[3] = 0x1234_5678_0000_0000;
    frame.args[4] = 0xabcd_efab_0000_0001;
    assert_eq!(nt_gdi_open_dc_w(&frame), 0x1234);
    frame.args[0] = 0xdead_beef; reject(&frame); // Descriptor is unreadable.
    let display = [68u16, 105, 83, 112, 76, 97, 89]; // Mixed-case, no terminator.
    let mut name = DeviceName { length: 14, maximum: 14, reserved: 0, buffer: display.as_ptr() as u64 };
    mm::user_copy::grant(&name); mm::user_copy::grant(&display);
    frame.args[0] = &name as *const _ as u64;
    assert_eq!(nt_gdi_open_dc_w(&frame), 0x1234);
    for (length, maximum, buffer) in [(0, 0, 0), (13, 14, display.as_ptr() as u64),
        (14, 12, display.as_ptr() as u64), (14, 14, 0), (14, 14, 0xdead_beef),
        (14, 14, u64::MAX - 1)] {
        name.length = length; name.maximum = maximum; name.buffer = buffer; frame.args[0] = &name as *const _ as u64; reject(&frame);
    }
    let printer = [80u16, 82, 73, 78, 84, 69, 82]; mm::user_copy::grant(&printer);
    name.length = 14; name.maximum = 14; name.buffer = printer.as_ptr() as u64; frame.args[0] = &name as *const _ as u64;
    reject(&frame); // A named non-display device must never allocate a display DC.
    let partial = [68u16]; mm::user_copy::grant(&partial);
    name.buffer = partial.as_ptr() as u64; frame.args[0] = &name as *const _ as u64; reject(&frame); // Buffer read crosses a denied range.
    assert_eq!(CREATIONS.load(std::sync::atomic::Ordering::SeqCst), 3);
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-open-dc-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(program)
            binary = path.with_suffix('')
            build = subprocess.run(['rustc', '--edition=2021', '--test', '-D', 'warnings', str(path), '-o', str(binary)], capture_output=True, text=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_production_gdi_and_native_bitblt(self):
        source = (ROOT / 'crates/subsystems/win32k/src/win32k/syscall.rs').read_text()
        bit = source[source.index('pub extern "C" fn nt_gdi_bit_blt'):source.index('/// NT_GDI_GET_CHAR_SET')]
        stretch = re.search(r'(?ms)^pub extern "C" fn nt_gdi_stretch_blt\(.*?^}', source)[0]
        harness = ROOT / 'crates/subsystems/win32k/tests/regions.rs'
        harness_source = harness.read_text()
        # Only this extracted native entry point needs the GDI module alias.
        harness_source = harness_source.replace(
            'pub use crate::{clipboard, dc, input_services, objects, surface, window};',
            'pub use crate::{clipboard, dc, gdi_ops, input_services, objects, surface, window};')
        # Cargo normally resolves implicit sibling modules beside regions.rs.
        # The temporary harness needs those locations made explicit as well.
        harness_source = re.sub(
            r'(?m)(?<!]\n)^((?:pub(?:\([^\n]+\))? )?mod (\w+);)$',
            lambda match: (f'#[path = "{harness.parent / (match[2] + ".rs")}"]\n'
                           if (harness.parent / (match[2] + '.rs')).is_file() else '') + match[1],
            harness_source)
        program = re.sub(r'#\[path = "([^"\n]+)"\]',
            lambda match: f'#[path = "{(harness.parent / match[1]).resolve()}"]', harness_source)
        accessors = '\n'.join(f'unsafe fn get_arg{i}(f: &SyscallFrame) -> u64 {{ f.args[{i}] }}' for i in range(8))
        program += '\nmod native { use crate::arch::common::syscall_frame::SyscallFrame;\n' + accessors + bit + stretch + "\n}\n"
        program += r'''
#[test] fn native_bitblt_arguments_and_pixels() {
    let mut source = DrawingFixture::new();
    let destination = DrawingFixture::new();
    source.surface.clear(0x00112233);
    let mut frame = SyscallFrame::default();
    frame.args = [destination.handle, 3, 4, 5, 6, source.handle, 1, 2,
        0x00cc0020, 0x12345678, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(native::nt_gdi_bit_blt(&frame), 1);
    assert_eq!(destination.pixel(3, 4), 0x00112233);
    assert_eq!(destination.pixel(7, 9), 0x00112233);
    assert_eq!(destination.pixel(8, 9), 0x00123456);
    frame.args[10] = 0xffff_ffff_0000_0000;
    assert_eq!(native::nt_gdi_bit_blt(&frame), 1);
    frame.args[10] = 1;
    assert_eq!(native::nt_gdi_bit_blt(&frame), 0);
    let mut invalid_stretch = SyscallFrame::default();
    invalid_stretch.args[0] = u64::MAX; // invalid destination DC
    assert_eq!(native::nt_gdi_stretch_blt(&invalid_stretch), 0);
    frame.args[10] = 0;
    frame.args[0] = source.handle; // Self blit must not lock the DC table twice.
    assert_eq!(native::nt_gdi_bit_blt(&frame), 1);
}
'''
        with tempfile.TemporaryDirectory(prefix='nt61-production-gdi-') as directory:
            path = pathlib.Path(directory) / 'test.rs'
            path.write_text(program)
            # The production renderer uses the local font library and libm.
            # Let Cargo resolve them rather than dropping those modules or
            # choosing arbitrary stale rlibs from the workspace build cache.
            manifest = pathlib.Path(directory) / 'Cargo.toml'
            manifest.write_text(
                '[package]\nname = "shadow-production-gdi-test"\n'
                'version = "0.0.0"\nedition = "2021"\n'
                '[[test]]\nname = "native"\npath = "test.rs"\n'
                '[dependencies]\nlibm = "0.2"\n'
                f'nt61-fonts = {{ path = {json.dumps(str(ROOT / "crates/fonts"))} }}\n')
            run = subprocess.run(
                ['cargo', 'test', '--offline', '--quiet', '--manifest-path', str(manifest),
                 '--target-dir', str(ROOT / 'target/shadow-harness'),
                 '--test', 'native', 'native_bitblt_arguments_and_pixels'],
                capture_output=True, text=True, timeout=180,
                env={**os.environ, 'RUSTFLAGS': '-D warnings'})
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)


if __name__ == '__main__':
    unittest.main()
