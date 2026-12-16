use super::{DesktopFramebufferInfo, DesktopMouseState};

pub fn syscall5(
    number: u32,
    arg0: usize,
    arg1: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
) -> u64 {
    let result: u64;
    unsafe {
        core::arch::asm!("syscall", inlateout("$2") number as u64 => result,
            in("$4") arg0, in("$5") arg1, in("$6") arg2, in("$7") arg3, in("$8") arg4,
            options(nostack));
    }
    result
}

pub fn desktop_info(info: &mut DesktopFramebufferInfo) -> u64 {
    syscall5(0x0300, core::ptr::from_mut(info) as usize, 0, 0, 0, 0)
}

#[allow(dead_code)]
pub fn fill_rect(x: u32, y: u32, width: u32, height: u32, color: u32) -> u64 {
    syscall5(
        0x0301,
        x as usize,
        y as usize,
        width as usize,
        height as usize,
        color as usize,
    )
}

#[allow(dead_code)]
pub unsafe fn draw_text(
    text: *const u8,
    length: usize,
    x: u32,
    y: u32,
    foreground: u32,
    background: u32,
) -> u64 {
    syscall5(
        0x0302,
        text as usize,
        length,
        x as usize,
        y as usize,
        pack(foreground, background),
    )
}

pub unsafe fn draw_rgba(
    pixels: *const u8,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    stride: usize,
) -> u64 {
    syscall5(
        0x0303,
        pixels as usize,
        pack(x, y),
        pack(width, height),
        stride,
        0,
    )
}

fn pack(high: u32, low: u32) -> usize {
    (high as usize) << 32 | low as usize
}

pub unsafe fn poll_key(key: *mut u8) -> u64 {
    syscall5(0x0304, key as usize, 0, 0, 0, 0)
}

pub unsafe fn poll_mouse(state: *mut DesktopMouseState) -> u64 {
    syscall5(0x0305, state as usize, 0, 0, 0, 0)
}

pub unsafe fn wait_key(key: *mut u8) -> u64 {
    syscall5(0x0204, key as usize, 0, 0, 0, 0)
}

pub fn exit_process(status: u32) -> ! {
    syscall5(0x0201, status as usize, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

pub fn debug_str(text: &str) {
    for byte in text.bytes() {
        syscall5(0x0202, byte as usize, 0, 0, 0, 0);
    }
}
