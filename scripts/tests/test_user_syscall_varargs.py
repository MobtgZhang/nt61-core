"""Execute the production x64 trampoline with only SYSCALL replaced by a probe."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class UserSyscallVarargs(unittest.TestCase):
    def test_all_seventeen_arguments_reach_native_shadow_and_private_frames(self):
        original = (ROOT / "crates/arch/src/arch/x86_64/user_syscall.rs").read_text()
        for number, stack_offset in [(0x18, 40), (0x1004, 40), (0x202, 8)]:
            with self.subTest(number=hex(number)), tempfile.TemporaryDirectory(prefix="nt61-user-abi-") as temporary:
                probe = [
                    '"mov [rip + CAPTURE], rax",',
                    '"mov [rip + CAPTURE + 8], r10",',
                    '"mov [rip + CAPTURE + 16], rdx",',
                    '"mov [rip + CAPTURE + 24], r8",',
                    '"mov [rip + CAPTURE + 32], r9",',
                ]
                for index in range(13):
                    probe += [
                        f'"mov r11, [rsp + {stack_offset + 8 * index}]",',
                        f'"mov [rip + CAPTURE + {40 + 8 * index}], r11",',
                    ]
                probe.append('"mov eax, 0x1234",')
                source = original.replace('"syscall",', "\n".join(probe))
                source += f'''
pub mod arch {{ pub mod common {{ pub mod syscall_frame {{
 pub const SYSCALL_ARGUMENT_COUNT: usize = 17;
}} }} }}
#[no_mangle] static mut CAPTURE: [u64;18] = [0;18];
#[test] fn actual_seventeen_argument_thunk() {{
 let args: [u64;17] = core::array::from_fn(|index| 0x1234567800000000 + index as u64);
 assert_eq!(unsafe {{ syscall_varargs({number}, &args) }}, 0x1234);
 let actual = unsafe {{ core::ptr::read(core::ptr::addr_of!(CAPTURE)) }};
 assert_eq!(actual[0], {number});
 assert_eq!(&actual[1..], &args);
 assert_eq!(unsafe {{ syscall_varargs({number}, &[1;18]) }}, 0xc000000du32 as i32 as i64);
}}
'''
                path = pathlib.Path(temporary) / "test.rs"
                path.write_text(source)
                binary = path.with_suffix("")
                build = subprocess.run(
                    ["rustc", "--edition=2021", "--test", "-C", "opt-level=2", str(path), "-o", str(binary)],
                    capture_output=True, text=True,
                )
                self.assertEqual(build.returncode, 0, build.stderr)
                result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
