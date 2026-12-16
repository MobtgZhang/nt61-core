use crate::arch::common::user_syscall::padded_arguments;
use crate::arch::common::{cmd_host as host, desktop_host as desktop};

pub unsafe fn dispatch_desktop(
    number: u32,
    [first, second, third, fourth, fifth]: [u64; 5],
) -> Option<u64> {
    let high = |value: u64| (value >> 32) as u32;
    Some(match number {
        host::SYS_EXIT_PROCESS => host::exit_process(first as u32),
        host::SYS_PUTCHAR => host::putchar(first as u8),
        host::SYS_GET_KEY => host::get_key() as u64,
        desktop::SYS_DESKTOP_INFO => unsafe { desktop::info(first as *mut _) },
        desktop::SYS_DESKTOP_FILL_RECT => desktop::fill_rect(
            first as u32,
            second as u32,
            third as u32,
            fourth as u32,
            fifth as u32,
        ),
        desktop::SYS_DESKTOP_DRAW_TEXT => unsafe {
            desktop::draw_text(
                first as *const u8,
                second as usize,
                third as u32,
                fourth as u32,
                high(fifth),
                fifth as u32,
            )
        },
        desktop::SYS_DESKTOP_DRAW_RGBA => unsafe {
            desktop::draw_rgba(
                first as *const u8,
                high(second),
                second as u32,
                high(third),
                third as u32,
                fourth as usize,
            )
        },
        desktop::SYS_DESKTOP_POLL_KEY => unsafe { desktop::poll_key(first as *mut u8) },
        desktop::SYS_DESKTOP_POLL_MOUSE => unsafe { desktop::poll_mouse(first as *mut _) },
        desktop::SYS_DESKTOP_TIME => desktop::shell_time(),
        desktop::SYS_DESKTOP_TICKS => desktop::shell_ticks(),
        desktop::SYS_DESKTOP_AUDIO => desktop::shell_audio(first, second),
        desktop::SYS_DESKTOP_DEVICES => desktop::shell_devices(),
        0x030a => unsafe { crate::arch::common::desktop_service::dispatch(first) },
        _ => return None,
    })
}

core::arch::global_asm!(
    ".text",
    ".set push",
    ".set noreorder",
    ".globl nt61_mips64el_syscall",
    ".type nt61_mips64el_syscall, @function",
    "nt61_mips64el_syscall:",
    "move $2, $4",
    "move $4, $5",
    "syscall",
    "jr $31",
    "nop",
    ".size nt61_mips64el_syscall, .-nt61_mips64el_syscall",
    ".set pop",
);

extern "C" {
    fn nt61_mips64el_syscall(number: u32, arguments: *const [u64; 17]) -> i64;
}

/// # Safety
/// The arguments must satisfy the selected service's pointer and lifetime contract.
pub unsafe fn syscall_varargs(number: u32, args: &[u64]) -> i64 {
    let Some(arguments) = padded_arguments(args) else {
        return 0xc000_000du32 as i32 as i64;
    };
    unsafe { nt61_mips64el_syscall(number, &arguments) }
}
