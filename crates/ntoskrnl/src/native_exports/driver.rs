use core::ffi::c_void;
use core::ptr::addr_of_mut;

use super::spin_lock::{self, LockQueueHandle};
use super::{ExportRoot, UnicodeString};
use crate::ke::irql::{lower_irql, raise_irql, Irql};

macro_rules! define_driver_exports {
    ($abi:literal) => {
        #[no_mangle]
        #[inline(never)]
        extern $abi fn nt61_export_KeBugCheck(code: u32) -> ! {
            nt61_export_KeBugCheckEx(code, 0, 0, 0, 0)
        }

        #[no_mangle]
        #[inline(never)]
        extern $abi fn nt61_export_KeBugCheckEx(
            code: u32,
            p1: usize,
            p2: usize,
            p3: usize,
            p4: usize,
        ) -> ! {
            crate::ke::bugcheck::driver_bugcheck(code, p1 as u64, p2 as u64, p3 as u64, p4 as u64)
        }

        #[no_mangle]
        #[inline(never)]
        extern $abi fn nt61_export_MmGetPhysicalAddress(address: *const c_void) -> i64 {
            // The caller must supply a valid nonpaged address. The existing
            // page-table walker includes the byte offset in the translation.
            crate::mm::virt_to_phys(address as u64).unwrap_or(0) as i64
        }

        /// The caller supplies a readable counted UTF-16 name at PASSIVE_LEVEL.
        #[no_mangle]
        #[inline(never)]
        unsafe extern $abi fn nt61_export_MmGetSystemRoutineAddress(
            name: *const UnicodeString,
        ) -> *mut c_void {
            let Some(name) = (unsafe { name.as_ref() }) else {
                return core::ptr::null_mut();
            };
            if name.length == 0
                || name.length % 2 != 0
                || name.length > name.maximum_length
                || name.buffer.is_null()
            {
                return core::ptr::null_mut();
            }

            // The Windows 7 kernel and HAL export names use ASCII.
            let units = unsafe {
                core::slice::from_raw_parts(name.buffer, usize::from(name.length / 2))
            };
            let mut name = alloc::string::String::new();
            if name.try_reserve_exact(units.len()).is_err() {
                return core::ptr::null_mut();
            }
            for &unit in units {
                if unit == 0 || unit > 0x7f {
                    return core::ptr::null_mut();
                }
                name.push(char::from(unit as u8));
            }
            crate::loader::lookup_kernel_export(&name)
                .map_or(core::ptr::null_mut(), |address| address as *mut c_void)
        }

        #[no_mangle]
        #[inline(never)]
        extern $abi fn nt61_export_PsGetCurrentProcessId() -> *mut c_void {
            let thread = crate::ps::thread::get_current_ethread();
            // The running thread owns this client ID even while attached to
            // another address space.
            if thread.is_null() {
                return core::ptr::null_mut();
            }
            unsafe { core::ptr::addr_of!((*thread).client_id.unique_process).read() as *mut c_void }
        }

        #[no_mangle]
        #[inline(never)]
        extern $abi fn nt61_export_PsGetCurrentThreadId() -> *mut c_void {
            let thread = crate::ps::thread::get_current_ethread();
            if thread.is_null() {
                return core::ptr::null_mut();
            }
            unsafe { core::ptr::addr_of!((*thread).client_id.unique_thread).read() as *mut c_void }
        }

        #[used]
        static BUGCHECK_CODE_ROOT: extern $abi fn(u32) -> ! = nt61_export_KeBugCheck;
        #[used]
        static BUGCHECK_ROOT: extern $abi fn(u32, usize, usize, usize, usize) -> ! =
            nt61_export_KeBugCheckEx;
        #[used]
        static PHYSICAL_ADDRESS_ROOT: extern $abi fn(*const c_void) -> i64 =
            nt61_export_MmGetPhysicalAddress;
        #[used]
        static SYSTEM_ROUTINE_ADDRESS_ROOT: unsafe extern $abi fn(*const UnicodeString) -> *mut c_void =
            nt61_export_MmGetSystemRoutineAddress;
        #[used]
        static PROCESS_ID_ROOT: extern $abi fn() -> *mut c_void =
            nt61_export_PsGetCurrentProcessId;
        #[used]
        static THREAD_ID_ROOT: extern $abi fn() -> *mut c_void =
            nt61_export_PsGetCurrentThreadId;
    };
}

macro_rules! define_spin_lock_exports {
    ($abi:literal) => {
        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeAcquireInStackQueuedSpinLock(
            lock: *mut usize,
            handle: *mut LockQueueHandle,
        ) {
            let old = raise_irql(Irql::DispatchLevel);
            unsafe { addr_of_mut!((*handle).old_irql).write(old.as_u8()) };
            unsafe { spin_lock::acquire_queued(lock, handle) };
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeAcquireInStackQueuedSpinLockAtDpcLevel(
            lock: *mut usize,
            handle: *mut LockQueueHandle,
        ) {
            unsafe { spin_lock::acquire_queued(lock, handle) };
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeAcquireSpinLockAtDpcLevel(lock: *mut usize) {
            unsafe { spin_lock::acquire(lock) };
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeAcquireSpinLockRaiseToDpc(lock: *mut usize) -> u8 {
            let old = raise_irql(Irql::DispatchLevel);
            unsafe { spin_lock::acquire(lock) };
            old.as_u8()
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeReleaseInStackQueuedSpinLock(
            handle: *mut LockQueueHandle,
        ) {
            let old = unsafe { addr_of_mut!((*handle).old_irql).read() };
            unsafe { spin_lock::release_queued(handle) };
            lower_irql(Irql::from(old));
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeReleaseInStackQueuedSpinLockFromDpcLevel(
            handle: *mut LockQueueHandle,
        ) {
            unsafe { spin_lock::release_queued(handle) };
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeReleaseSpinLock(lock: *mut usize, old_irql: u8) {
            unsafe { spin_lock::release(lock) };
            lower_irql(Irql::from(old_irql));
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeReleaseSpinLockFromDpcLevel(lock: *mut usize) {
            unsafe { spin_lock::release(lock) };
        }

        #[no_mangle]
        unsafe extern $abi fn nt61_export_KeTryToAcquireSpinLockAtDpcLevel(lock: *mut usize) -> u8 {
            u8::from(unsafe { spin_lock::try_acquire(lock) })
        }

        #[used]
        static SPIN_LOCK_ROOTS: [ExportRoot; 9] = [
            ExportRoot(nt61_export_KeAcquireInStackQueuedSpinLock as *const ()),
            ExportRoot(nt61_export_KeAcquireInStackQueuedSpinLockAtDpcLevel as *const ()),
            ExportRoot(nt61_export_KeAcquireSpinLockAtDpcLevel as *const ()),
            ExportRoot(nt61_export_KeAcquireSpinLockRaiseToDpc as *const ()),
            ExportRoot(nt61_export_KeReleaseInStackQueuedSpinLock as *const ()),
            ExportRoot(nt61_export_KeReleaseInStackQueuedSpinLockFromDpcLevel as *const ()),
            ExportRoot(nt61_export_KeReleaseSpinLock as *const ()),
            ExportRoot(nt61_export_KeReleaseSpinLockFromDpcLevel as *const ()),
            ExportRoot(nt61_export_KeTryToAcquireSpinLockAtDpcLevel as *const ()),
        ];
    };
}

#[cfg(not(target_arch = "mips64"))]
define_driver_exports!("efiapi");
#[cfg(target_arch = "mips64")]
define_driver_exports!("C");
#[cfg(not(target_arch = "mips64"))]
define_spin_lock_exports!("efiapi");
#[cfg(target_arch = "mips64")]
define_spin_lock_exports!("C");

#[cfg(target_arch = "x86_64")]
pub(super) fn boot_lookup_smoke(hal_base: u64, hal_size: u64) -> bool {
    use alloc::vec::Vec;

    let lookup = |name: &str| {
        let name: Vec<u16> = name.encode_utf16().collect();
        let length = (name.len() * 2) as u16;
        unsafe {
            nt61_export_MmGetSystemRoutineAddress(&UnicodeString {
                length,
                maximum_length: length,
                buffer: name.as_ptr(),
            })
        }
    };
    let kernel = lookup("MmGetSystemRoutineAddress");
    let hal = lookup("HalGetBusDataByOffset") as u64;
    kernel == nt61_export_MmGetSystemRoutineAddress as *mut c_void
        && hal_base != 0
        && hal.checked_sub(hal_base).is_some_and(|rva| rva < hal_size)
        && lookup("MmgetSystemRoutineAddress").is_null()
        && lookup("Nt61AbsentRoutine").is_null()
}

pub(super) fn retain() {
    unsafe {
        core::ptr::read_volatile(&BUGCHECK_CODE_ROOT);
        core::ptr::read_volatile(&BUGCHECK_ROOT);
        core::ptr::read_volatile(&PHYSICAL_ADDRESS_ROOT);
        core::ptr::read_volatile(&SYSTEM_ROUTINE_ADDRESS_ROOT);
        core::ptr::read_volatile(&PROCESS_ID_ROOT);
        core::ptr::read_volatile(&THREAD_ID_ROOT);
        for root in &SPIN_LOCK_ROOTS {
            core::ptr::read_volatile(&root.0);
        }
    }
}
