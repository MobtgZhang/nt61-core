const UART: *mut u8 = 0xffff_ffff_bfe0_01e0u64 as *mut u8;
static OUTPUT: spin::Mutex<()> = spin::Mutex::new(());

fn with_output(write: impl FnOnce()) {
    let interrupts = super::interrupts_enabled();
    crate::arch::disable_interrupts();
    {
        let _guard = OUTPUT.lock();
        write();
    }
    if interrupts {
        crate::arch::enable_interrupts();
    }
}

pub fn init() {
    unsafe { UART.add(1).write_volatile(0) };
}

pub fn data_available() -> bool {
    unsafe { UART.add(5).read_volatile() & 1 != 0 }
}

pub fn read_char() -> Option<u8> {
    data_available().then(|| unsafe { UART.read_volatile() })
}

fn write_byte(byte: u8) {
    unsafe {
        while UART.add(5).read_volatile() & 0x20 == 0 {
            core::hint::spin_loop();
        }
        UART.write_volatile(byte);
    }
}

pub fn write_char(byte: u8) {
    if !crate::hal::common::serial_disable::is_disabled() {
        with_output(|| write_byte(byte));
    }
}

pub fn write_string_always(text: &str) {
    with_output(|| text.bytes().for_each(write_byte));
}

pub fn write_string(text: &str) {
    if !crate::hal::common::serial_disable::is_disabled() {
        write_string_always(text);
    }
}

pub fn write_hex_u64_always(value: u64) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    with_output(|| {
        for nibble in (0..16).rev() {
            write_byte(HEX[((value >> (nibble * 4)) & 15) as usize]);
        }
    });
}

pub fn write_hex_u64(value: u64) {
    if !crate::hal::common::serial_disable::is_disabled() {
        write_hex_u64_always(value);
    }
}

pub use write_hex_u64 as write_u64_hex;

pub fn write_u32_hex(value: u32) {
    write_hex_u64(u64::from(value));
}
