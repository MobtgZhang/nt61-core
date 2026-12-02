//! riscv64 per-CPU implementation.
//
//! Uses the `tp` (thread pointer) register, which is typically set by
//! the kernel to point to the per-CPU area. While user mode is running,
//! `sscratch` locates the supervisor stack slot carrying the saved kernel `tp`.
//
//! ## Memory layout (must match arch::common::percpu::PerCpuArea)
//
//! | offset | Field |
//! |--------|-------|
//! | 0x00 | `user_sp` (saved user stack pointer) |
//! | 0x08 | `kernel_sp` (kernel stack pointer) |
//! | 0x10 | `cpu_id` |
//! | 0x18 | `current_thread` |
//! | 0x20 | `current_process` |
//! | 0x28 | `irql` |
//! | 0x30 | `syscall_count` |
//! | 0x38 | `interrupt_count` |

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::common::percpu::{PerCpuArea, MAX_PER_CPU, PER_CPU_AREA_SIZE};
use crate::ps::process::Eprocess;
use crate::ps::thread::Ethread;

// =====================================================================
// Per-CPU storage
// =====================================================================

/// Per-CPU area storage. Each CPU has its own page.
static PER_CPU_PAGES: [AtomicU64; MAX_PER_CPU] = [const { AtomicU64::new(0) }; MAX_PER_CPU];

/// BSP per-CPU area. Static so it can be used during early boot
/// before the pool allocator is ready.
static mut PER_CPU_0: PerCpuArea = PerCpuArea::new(0);

// =====================================================================
// Exported functions (used by arch/common/percpu.rs via extern "Rust")
// =====================================================================

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Initialize the per-CPU area for `cpu_id` and install it as the `tp`
/// register. For BSP (cpu_id=0) uses the static `PER_CPU_0`; for APs
/// allocates a new page from the kernel pool.
#[no_mangle]
pub unsafe extern "Rust" fn __percpu_init(cpu_id: u32) -> u64 {
    let page = if cpu_id == 0 {
        core::ptr::addr_of_mut!(PER_CPU_0) as u64
    } else {
        allocate(cpu_id)
    };

    if page == 0 {
        crate::mm::fatal_alloc::<PerCpuArea>("riscv64 percpu init");
    }

    // Initialize fields
    let area = &mut *(page as *mut PerCpuArea);
    area.cpu_id = cpu_id;
    area.kernel_rsp = 0;
    area.current_thread = core::ptr::null_mut();
    area.current_process = core::ptr::null_mut();
    area.irql = 0;
    area.syscall_count = 0;
    area.interrupt_count = 0;

    // Install as tp for this CPU (write to tp CSR)
    set_tp(page);

    PER_CPU_PAGES[cpu_id as usize].store(page, Ordering::Release);
    page
}

/// Initialize the per-CPU storage (called during BSP boot before the pool
/// is ready). Sets up `PER_CPU_PAGES[0]` pointing to `PER_CPU_0`.
#[no_mangle]
pub fn init_storage() {
    PER_CPU_PAGES[0].store(core::ptr::addr_of_mut!(PER_CPU_0) as u64, Ordering::Release);
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Allocate and zero a per-CPU area page for the given CPU id.
pub unsafe fn allocate(cpu_id: u32) -> u64 {
    if cpu_id as usize >= MAX_PER_CPU {
        return 0;
    }
    let page =
        crate::mm::pool::allocate(crate::mm::pool::PoolType::NonPaged, PER_CPU_AREA_SIZE) as u64;
    if page == 0 {
        return 0;
    }
    core::ptr::write_bytes(page as *mut u8, 0, PER_CPU_AREA_SIZE);
    let area = &mut *(page as *mut PerCpuArea);
    area.cpu_id = cpu_id;
    PER_CPU_PAGES[cpu_id as usize].store(page, Ordering::Release);
    page
}

/// Set the `tp` CSR to the given value.
#[inline(always)]
fn set_tp(val: u64) {
    unsafe {
        core::arch::asm!("mv tp, {}", in(reg) val, options(nostack));
    }
}

/// Return the cached per-CPU base for `hart_id`, allocating one if
/// necessary.
///
/// Phase 1 implementation: BSP returns `PER_CPU_0`; secondary
/// harts call [`allocate`]. The secondary trampoline
/// (`__smp_secondary_entry`) calls this to install a per-hart
/// per-CPU area before waiting for the first IPI.
pub fn per_cpu_base_for(hart_id: u32) -> u64 {
    if hart_id == 0 {
        return core::ptr::addr_of_mut!(PER_CPU_0) as u64;
    }
    let cached = PER_CPU_PAGES[hart_id as usize].load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    unsafe { allocate(hart_id) }
}

/// read the `tp` CSR.
#[inline(always)]
fn get_tp() -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!("mv {}, tp", out(reg) val, options(nostack));
    }
    val
}

/// Return a mutable reference to the current CPU's PerCpuArea.
/// Reads `tp` to find the per-CPU base.
#[no_mangle]
pub fn __percpu_get_current() -> &'static mut PerCpuArea {
    let base = get_tp();
    if base == 0 {
        unsafe { &mut *core::ptr::addr_of_mut!(PER_CPU_0) }
    } else {
        unsafe { &mut *(base as *mut PerCpuArea) }
    }
}

/// Return the CPU id of the currently executing CPU.
#[no_mangle]
pub fn __percpu_get_current_cpu_id() -> u32 {
    let base = get_tp();
    if base == 0 {
        return 0;
    }
    let cpu_id: u32;
    unsafe {
        cpu_id = (*(base as *const PerCpuArea)).cpu_id;
    }
    cpu_id
}

/// Set the kernel stack pointer for the next user→kernel transition.
#[no_mangle]
pub fn __percpu_set_kernel_stack(sp: u64) {
    let base = get_tp();
    if base == 0 {
        return;
    }
    unsafe {
        let ptr = (base as *mut u64).add(1); // offset 0x08
        ptr.write(sp);
    }
}

/// Set the user-mode stack pointer for the next kernel→user return.
#[no_mangle]
pub fn __percpu_set_user_rsp(sp: u64) {
    let base = get_tp();
    if base == 0 {
        return;
    }
    unsafe {
        let ptr = base as *mut u64; // offset 0x00
        ptr.write(sp);
    }
}

/// Publish the ETHREAD pointer into the per-CPU `current_thread` slot.
#[no_mangle]
pub fn __percpu_set_current_thread(thread: *mut Ethread) {
    let base = get_tp();
    if base == 0 {
        return;
    }
    unsafe {
        let ptr = core::ptr::addr_of_mut!((*(base as *mut PerCpuArea)).current_thread);
        ptr.write(thread);
    }
}

/// read the ETHREAD pointer from the per-CPU `current_thread` slot.
#[no_mangle]
pub fn __percpu_get_current_thread() -> *mut Ethread {
    let base = get_tp();
    if base == 0 {
        return core::ptr::null_mut();
    }
    unsafe {
        let ptr = core::ptr::addr_of!((*(base as *const PerCpuArea)).current_thread);
        ptr.read()
    }
}

/// Publish the EPROCESS pointer into the per-CPU `current_process` slot.
#[no_mangle]
pub fn __percpu_set_current_process(process: *mut Eprocess) {
    let base = get_tp();
    if base == 0 {
        return;
    }
    unsafe {
        let ptr = core::ptr::addr_of_mut!((*(base as *mut PerCpuArea)).current_process);
        ptr.write(process);
    }
}

/// read the EPROCESS pointer from the per-CPU `current_process` slot.
#[no_mangle]
pub fn __percpu_get_current_process() -> *mut Eprocess {
    let base = get_tp();
    if base == 0 {
        return core::ptr::null_mut();
    }
    unsafe {
        let ptr = core::ptr::addr_of!((*(base as *const PerCpuArea)).current_process);
        ptr.read()
    }
}
