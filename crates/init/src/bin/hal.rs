#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;

use nt61::hal;

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: nt61::mm::heap::KernelHeap = nt61::mm::heap::KernelHeap::new();

#[unsafe(no_mangle)]
pub extern "C" fn kernel_entry() -> ! {
    init_hal()
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    kernel_entry()
}

ntoskrnl::define_firmware_entry!(|_, _| init_hal());

fn init_hal() -> ! {
    hal::native_exports::retain();
    hal::init();
    loop {
        nt61::arch::halt();
    }
}
