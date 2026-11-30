use super::{LOW_RAM_END, PAGE, UNCACHED};

const DATA: *const u8 = (UNCACHED | 0x1008_0108) as *const u8;
const SELECTOR: *mut u16 = (UNCACHED | 0x1008_0100) as *mut u16;
const FW_CFG_SIGNATURE: u16 = 0;
const FW_CFG_RAM_SIZE: u16 = 3;
const FW_CFG_NB_CPUS: u16 = 5;
const FW_CFG_MACHINE_VERSION: u16 = 0x8000;
pub use super::super::platform::QEMU_HIGH_RAM_BASE as HIGH_RAM_BASE;

pub unsafe fn installed_ram_bytes() -> Option<u64> {
    if !is_loongson3_virt() {
        return None;
    }
    let bytes = u64::from_le_bytes(read(FW_CFG_RAM_SIZE));
    (bytes > LOW_RAM_END && bytes % PAGE == 0 && bytes <= (1 << 47)).then_some(bytes)
}

pub unsafe fn cpu_count() -> Option<u16> {
    is_loongson3_virt().then(|| u16::from_le_bytes(read(FW_CFG_NB_CPUS)))
}

unsafe fn is_loongson3_virt() -> bool {
    read::<4>(FW_CFG_SIGNATURE) == *b"QEMU"
        && u32::from_le_bytes(read(FW_CFG_MACHINE_VERSION)) == 1
}

unsafe fn read<const LENGTH: usize>(key: u16) -> [u8; LENGTH] {
    SELECTOR.write_volatile(key.to_be());
    core::array::from_fn(|_| DATA.read_volatile())
}
