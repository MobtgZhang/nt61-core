//! I/O Dispatch
//
//! Private source-level IRP routing. Major function numbers follow NT 6.1,
//! but these object layouts and callbacks are not binary-compatible WDM.

use core::ptr::null_mut;

use super::{major, DeviceObject, DriverDispatch, IoParameters, Irp, ReadWriteParameters};
use crate::libs::ntdll::status::{
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_NO_SUCH_DEVICE,
};

/// Number of major function slots (wdm.h IRP_MJ_MAXIMUM_FUNCTION + 1).
pub const MAJOR_FUNCTION_COUNT: usize = 28;

/// Dispatch routine type re-exported for readability at use sites.
pub type DispatchRoutine = DriverDispatch;

/// Driver major-function dispatch table (wdm.h MajorFunction array).
pub struct DispatchTable {
    pub major_functions: [DispatchRoutine; MAJOR_FUNCTION_COUNT],
}

impl DispatchTable {
    /// An empty table: every major code is unhandled.
    pub const fn empty() -> Self {
        Self {
            major_functions: [None; MAJOR_FUNCTION_COUNT],
        }
    }

    /// Every major starts unimplemented. Lifecycle success requires a driver
    /// handler, just as data transfer success does.
    pub const fn new() -> Self {
        Self::empty()
    }

    /// # Safety
    ///
    /// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
    /// Install this table onto a driver object, merging over whatever
    /// handlers are already present (wdm.h IoSetDispatchTable semantics).
    pub unsafe fn install(&self, driver: *mut super::DriverObject) {
        if driver.is_null() {
            return;
        }
        unsafe {
            for (index, handler) in self.major_functions.iter().enumerate() {
                if let Some(routine) = handler {
                    (*driver).major_functions[index] = Some(*routine);
                }
            }
        }
    }
}

impl Default for DispatchTable {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Default handlers
// ---------------------------------------------------------------------------

unsafe extern "C" fn complete_irp_with(irp: *mut Irp, status: i32) -> i32 {
    if !irp.is_null() {
        (*irp).io_status.status = status as u32;
        (*irp).io_status.information = 0;
        super::io_complete_request(irp, 0);
    }
    status
}

// ---------------------------------------------------------------------------
// Dispatch core (IoCallDriver / IoForwardIrpToLower)
// ---------------------------------------------------------------------------

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// IoCallDriver: route an IRP to the device's driver using the current
/// stack location's major function code.
pub unsafe fn dispatch_irp(device: *mut DeviceObject, irp: *mut Irp) -> i32 {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if device.is_null() {
        return complete_irp_with(irp, STATUS_NO_SUCH_DEVICE);
    }

    let stack = (*irp).current_stack;
    if stack.is_null() {
        return complete_irp_with(irp, STATUS_INVALID_PARAMETER);
    }

    let major_code = (*stack).major_function as usize;
    if major_code >= MAJOR_FUNCTION_COUNT {
        return complete_irp_with(irp, STATUS_INVALID_DEVICE_REQUEST);
    }

    // A route owns pending-request lifetimes. This additional device/driver
    // guard lasts through callback return even if it synchronously frees IRP.
    let dispatch_guard = if let Some(route) = &(*irp).route {
        match route.retain_dispatch(device) {
            Ok(guard) => Some(guard),
            Err(status) => return complete_irp_with(irp, status),
        }
    } else {
        None
    };
    let driver = dispatch_guard
        .as_ref()
        .map_or_else(|| (*device).driver_object, |guard| guard.driver());
    if driver.is_null() {
        return complete_irp_with(irp, STATUS_NO_SUCH_DEVICE);
    }

    (*stack).device_object = device;
    if let Some(handler) = (*driver).major_functions[major_code] {
        handler(device, irp)
    } else {
        complete_irp_with(irp, STATUS_INVALID_DEVICE_REQUEST)
    }
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// The caller serializes attachment and device-list mutation. An existing
/// attachment is never replaced; cyclic or overlong chains are rejected.
/// Attach a lower device object onto a device stack
/// (wdm.h IoAttachDeviceToDeviceStack).
pub unsafe fn attach_device(device: *mut DeviceObject, lower: *mut DeviceObject) {
    let _graph = super::device_lifecycle::DEVICE_GRAPH_LOCK.lock();
    if device.is_null()
        || lower.is_null()
        || device == lower
        || !(*device).attached_device.is_null()
        || (*lower).attached_to.is_some()
    {
        return;
    }
    let mut current = lower;
    let mut terminated = false;
    for _ in 0..super::MAX_DEVICES {
        if current.is_null() {
            terminated = true;
            break;
        }
        if current == device {
            return;
        }
        current = (*current).attached_device;
    }
    if !terminated {
        return;
    }
    (*device).attached_device = lower;
    (*lower).attached_to = Some(device);
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// IoForwardIrpToLower: forward the IRP to the next lower device in
/// the stack, keeping the same stack location parameters.
pub unsafe fn forward_irp_to_lower(device: *mut DeviceObject, irp: *mut Irp) -> i32 {
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    if device.is_null() {
        return complete_irp_with(irp, STATUS_NO_SUCH_DEVICE);
    }
    let lower = if let Some(route) = &(*irp).route {
        match route.lower(device) {
            Ok(lower) => lower,
            Err(status) => return complete_irp_with(irp, status),
        }
    } else {
        // Legacy issuers must still serialize topology changes. Routed
        // requests never consult mutable attachment links after capture.
        (*device).attached_device
    };
    if lower.is_null() {
        return complete_irp_with(irp, STATUS_INVALID_DEVICE_REQUEST);
    }
    if super::irp_stack::get_next_stack_location(irp).is_null() {
        return complete_irp_with(irp, STATUS_INVALID_DEVICE_REQUEST);
    }
    // IoForwardIrpToLower hands the IRP to the next driver using the
    // NEXT stack location. Copy this driver's major/minor/parameters
    // down (wdm.h IoCopyCurrentStackLocationToNext) and advance the
    // current slot, otherwise the lower driver re-reads this driver's
    // stack location and layering silently breaks.
    super::irp_stack::copy_current_irp_stack_location_to_next(irp);
    super::irp_stack::skip_current_stack_location(irp);
    dispatch_irp(lower, irp)
}

// ---------------------------------------------------------------------------
// Storage request helpers
// ---------------------------------------------------------------------------

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Allocate and populate an IRP for a storage read/write request.
/// The data buffer pointer is carried in Irp::user_buffer, matching
/// NT's UserBuffer slot for buffered I/O requests.
pub unsafe fn build_storage_request(
    major_code: u8,
    device: *mut DeviceObject,
    byte_offset: u64,
    byte_count: u32,
    buffer: *mut u8,
) -> *mut Irp {
    let irp = super::allocate_irp(1);
    if irp.is_null() {
        return null_mut();
    }

    let stack = (*irp).current_stack;
    if stack.is_null() {
        super::free_irp(irp);
        return null_mut();
    }

    (*stack).major_function = major_code;
    (*stack).minor_function = 0;
    (*stack).device_object = device;
    (*stack).parameters = IoParameters {
        read_write: ReadWriteParameters {
            byte_offset,
            byte_count,
            key: 0,
        },
    };
    (*irp).user_buffer = buffer as *mut ();
    irp
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Read the parameters of a storage read/write IRP from its stack
/// location: (byte offset, byte count, data buffer).
pub unsafe fn storage_request_parameters(irp: *mut Irp) -> (u64, u32, *mut u8) {
    if irp.is_null() {
        return (0, 0, null_mut());
    }
    let stack = (*irp).current_stack;
    if stack.is_null() {
        return (0, 0, null_mut());
    }
    let params = (*stack).parameters.read_write;
    (
        params.byte_offset,
        params.byte_count,
        (*irp).user_buffer as *mut u8,
    )
}

/// # Safety
///
/// Caller must ensure every raw-pointer argument is valid and that the accessed memory obeys the kernel aliasing and lifetime rules.
/// Send a sector read/write through the dispatcher to the device
/// stack rooted at device. Storage handlers must not complete the IRP
/// themselves; this function completes it exactly once. Returns the
/// final NTSTATUS.
pub unsafe fn dispatch_storage_request(
    device: *mut DeviceObject,
    is_write: bool,
    byte_offset: u64,
    byte_count: u32,
    buffer: *mut u8,
) -> i32 {
    let major_code = if is_write {
        major::IRP_MJ_WRITE
    } else {
        major::IRP_MJ_READ
    };
    let irp = build_storage_request(major_code, device, byte_offset, byte_count, buffer);
    if irp.is_null() {
        return STATUS_INVALID_PARAMETER;
    }

    let status = if device.is_null() {
        STATUS_NO_SUCH_DEVICE
    } else {
        let driver = (*device).driver_object;
        let stack = (*irp).current_stack;
        let handler = if driver.is_null() {
            None
        } else {
            (*driver).major_functions[(*stack).major_function as usize]
        };
        if let Some(routine) = handler {
            (*stack).device_object = device;
            routine(device, irp)
        } else {
            STATUS_NO_SUCH_DEVICE
        }
    };

    (*irp).io_status.status = status as u32;
    if status >= 0 {
        (*irp).io_status.information = byte_count as usize;
    }
    super::io_complete_request(irp, 0);
    status
}
