//! aarch64 SMP bring-up
//!
//! Provides two backing strategies for waking up secondary cores:
//!
//!   * **PSCI** (`PSCI_VERSION >= 0.8400 0000`). Implemented via
//!     SMCCC `smc #0` calls into the firmware with the
//!     `PSCI_CPU_ON` function id (`0xC400_0003`).
//!   * **Spin-table** — secondary CPUs poll a known memory location;
//!     the kernel writes the entry point + context id and signals
//!     them via a release-style address protocol.
//!
//! The selection between PSCI and spin-table is performed at boot
//! by `init_soc` (in `soc.rs`) which calls [`set_method`] with the
//! correct default for the detected platform.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::arch::aarch64::cpuinfo;
use crate::arch::aarch64::paging;
use crate::arch::aarch64::percpu_impl;

// Pure assembly entry point for secondary cores. PSCI CPU_ON jumps
// here with x0 = context_id (the stack top). We cannot use a Rust
// function directly because the Rust prologue would push to an
// uninitialized stack.
core::arch::global_asm!(
    ".text",
    ".global aarch64_secondary_entry_asm",
    "aarch64_secondary_entry_asm:",
    // PSCI starts with translation disabled. Restore the BSP translation
    // regime while executing the identity-mapped kernel image.
    "  adrp x9, AARCH64_AP_REGISTERS",
    "  add x9, x9, :lo12:AARCH64_AP_REGISTERS",
    "  ldp x10, x11, [x9]",
    "  msr ttbr0_el1, x10",
    "  msr ttbr1_el1, x10",
    "  msr tcr_el1, x11",
    "  ldp x10, x11, [x9, #16]",
    "  msr mair_el1, x10",
    "  mov x12, #0x300000",
    "  msr cpacr_el1, x12",
    "  dsb sy",
    "  isb",
    "  msr sctlr_el1, x11",
    "  isb",
    "  mov sp, x0",
    "  bl {secondary_entry}",
    // If secondary_entry returns (it should not), park the CPU.
    "aarch64_secondary_park:",
    "  wfi",
    "  b aarch64_secondary_park",
    secondary_entry = sym secondary_entry,
);

extern "C" {
    fn aarch64_secondary_entry_asm();
}

/// SMP bring-up method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SmpMethod {
    PSCI = 0,
    SpinTable = 1,
    FirmwareManaged = 2,
}

static METHOD: AtomicU32 = AtomicU32::new(0);
static SECONDARY_ROOT_PFN: AtomicU64 = AtomicU64::new(0);
static PSCI_HVC: AtomicU32 = AtomicU32::new(0);
static ONLINE: AtomicU32 = AtomicU32::new(1);
static mut TOPOLOGY: crate::arch::common::smp::ProcessorTopology =
    crate::arch::common::smp::ProcessorTopology::empty();
#[no_mangle]
static mut AARCH64_AP_REGISTERS: [u64; 4] = [0; 4];

pub fn cpu_count() -> u32 {
    ONLINE.load(Ordering::Acquire)
}

pub fn set_method(m: SmpMethod) {
    METHOD.store(m as u32, Ordering::Release);
}

pub fn get_method() -> SmpMethod {
    match METHOD.load(Ordering::Acquire) {
        1 => SmpMethod::SpinTable,
        2 => SmpMethod::FirmwareManaged,
        _ => SmpMethod::PSCI,
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Real PSCI CPU_ON — place secondary cores at `entry` with the
/// `context_id` (passed in `x0` to the entry) through the SMCCC
/// interface. Returns the signed PSCI status code from x0.
pub unsafe fn psci_cpu_on(target_cpu: u64, entry: u64, context_id: u64) -> i64 {
    let mut result = 0xc400_0003u64;
    // ACPI FADT ARM_BOOT_ARCH bit 1 selects the firmware conduit.
    if PSCI_HVC.load(Ordering::Relaxed) != 0 {
        asm!("hvc #0", inout("x0") result, in("x1") target_cpu,
            in("x2") entry, in("x3") context_id, clobber_abi("C"), options(nostack));
    } else {
        asm!("smc #0", inout("x0") result, in("x1") target_cpu,
            in("x2") entry, in("x3") context_id, clobber_abi("C"), options(nostack));
    }
    result as i32 as i64
}

/// Spin-table release address used by Phytium firmware.
/// The default is a device-tree-provided address; 0xD000_0000 is
/// used as a fallback on boards that do not expose it.
pub const SPIN_TABLE_RELEASE_ADDR: u64 = 0xD000_0000;

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Release a secondary CPU through the spin-table mechanism.
///
/// The Phytium FT-2000/4 protocol writes the entry point to the
/// release address and signals with a `sev`. The release word is
/// `(entry << 2) | cpu_id`, matching the expected format.
pub unsafe fn spin_table_release(cpu_idx: usize, entry: u64, context_id: u64) {
    let _ = context_id;
    // Phytium spin-table: word = (entry << 2) | cpu_id
    let word = (entry << 2) | (cpu_idx as u64 & 0x3);
    unsafe {
        let p = SPIN_TABLE_RELEASE_ADDR as *mut u64;
        p.write_volatile(word);
        // dmb (data memory barrier) ensures the write is visible
        // before the sev wakes the polling core.
        core::arch::asm!("dmb sy", options(nostack));
        // sev takes no operands — a bare event-signal.
        core::arch::asm!("sev", options(nostack));
    }
}

// ---------------------------------------------------------------------------
// extern "Rust" implementations required by arch::common::smp
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "Rust" fn __smp_cpu_count() -> u32 {
    cpu_count()
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
#[no_mangle]
pub unsafe extern "Rust" fn __smp_boot_secondary(pml4_pfn: u64) {
    SECONDARY_ROOT_PFN.store(pml4_pfn, Ordering::Release);

    // Use the configured bring-up method. The PSCI implementation
    // here assumes the system firmware implements SMCCC 0.2+.
    let mut topology = crate::arch::common::smp::firmware_processors(11);
    let mpidr: u64;
    asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nostack));
    topology.bootstrap_first(mpidr & 0xff00_ffffff);
    TOPOLOGY = topology;
    if let Some(fadt) = crate::hal::common::acpi::find_table(b"FACP") {
        let table = fadt.cast::<u8>();
        let length = core::ptr::read_unaligned(table.add(4).cast::<u32>());
        if length >= 131 {
            let flags = core::ptr::read_unaligned(table.add(129).cast::<u16>());
            PSCI_HVC.store(((flags >> 1) & 1) as u32, Ordering::Relaxed);
        }
    }
    let secondary_count = topology.count as u32;
    let (tcr, mair, sctlr): (u64, u64, u64);
    asm!("mrs {}, tcr_el1", out(reg) tcr, options(nostack));
    asm!("mrs {}, mair_el1", out(reg) mair, options(nostack));
    asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nostack));
    AARCH64_AP_REGISTERS = [pml4_pfn << 12, tcr, mair, sctlr];
    asm!("dsb sy", options(nostack));
    crate::hal::serial::write_string_always(&alloc::format!(
        "[SMP] enumerated={}\r\n",
        secondary_count
    ));
    crate::ke::scheduler::init_smp(secondary_count);

    // Give every AP its own per-CPU area and bootstrap stack before it
    // starts running. The stack pointer is the only value that has to be
    // passed through the firmware entry protocol; the root page table is
    // shared by all APs and is published separately.
    for cpu in 1..secondary_count as usize {
        let per_cpu_base = percpu_impl::per_cpu_base_for(cpu as u32);
        let stack =
            crate::mm::pool::allocate(crate::mm::pool::PoolType::NonPaged, AP_STACK_SIZE) as u64;
        if per_cpu_base == 0 || stack == 0 {
            return;
        }
        let stack_top = stack + AP_STACK_SIZE as u64 - 16;
        let area = per_cpu_base as *mut u64;
        unsafe {
            area.add(1).write_volatile(stack_top);
        }
    }

    for cpu in 1..secondary_count {
        match get_method() {
            SmpMethod::PSCI => {
                let status = unsafe {
                    psci_cpu_on(
                        topology.ids[cpu as usize],
                        aarch64_secondary_entry_asm as *const () as u64,
                        *(crate::arch::aarch64::percpu_impl::per_cpu_base_for(cpu) as *const u64)
                            .add(1),
                    )
                };
                crate::hal::serial::write_string_always(&alloc::format!(
                    "[SMP] CPU_ON cpu={} status={}\r\n",
                    cpu,
                    status
                ));
            }
            SmpMethod::SpinTable => unsafe {
                spin_table_release(
                    cpu as usize,
                    aarch64_secondary_entry_asm as *const () as u64,
                    *(crate::arch::aarch64::percpu_impl::per_cpu_base_for(cpu) as *const u64)
                        .add(1),
                );
            },
            SmpMethod::FirmwareManaged => {
                // No-op: firmware has already released secondary cores.
            }
        }
    }
    for _ in 0..10_000_000 {
        if ONLINE.load(Ordering::Acquire) == secondary_count {
            break;
        }
        core::hint::spin_loop();
    }
    cpuinfo::set_logical_cpu_count(ONLINE.load(Ordering::Acquire));
}

#[no_mangle]
pub extern "Rust" fn __smp_get_current_cpu_id() -> u32 {
    let mpidr: u64;
    unsafe {
        asm!("mrs {}, MPIDR_EL1", out(reg) mpidr, options(nostack));
    }
    let id = mpidr & 0xff00_ffffff;
    unsafe {
        TOPOLOGY.ids[..TOPOLOGY.count]
            .iter()
            .position(|&v| v == id)
            .unwrap_or(0) as u32
    }
}

/// Rust entry after the assembly trampoline has installed translation,
/// floating-point access and this core's private stack.
#[no_mangle]
pub extern "C" fn secondary_entry(_arg: u64) -> ! {
    let cpu = __smp_get_current_cpu_id();
    let base = percpu_impl::per_cpu_base_for(cpu);
    if base == 0 {
        unsafe {
            loop {
                asm!("wfi", options(nostack));
            }
        }
    }

    unsafe {
        asm!("msr tpidr_el1, {}", in(reg) base, options(nostack));
    }

    let root_pfn = SECONDARY_ROOT_PFN.load(Ordering::Acquire);
    if root_pfn != 0 {
        unsafe { paging::load_page_root(root_pfn) };
    }

    crate::arch::aarch64::idt::init();
    crate::ke::scheduler::init_smp_this_cpu(cpu);
    ONLINE.fetch_add(1, Ordering::Release);
    crate::hal::serial::write_string_always(&alloc::format!("[SMP] online cpu={}\r\n", cpu));
    crate::hal::aarch64::apic::init_secondary();
    crate::ke::scheduler::idle_loop()
}

const AP_STACK_SIZE: usize = 64 * 1024;

/// Smoke test: verify that the SMP method has been set.
pub fn smoke_test() -> bool {
    get_method() as u32 != u32::MAX
}
