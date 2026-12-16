use core::ptr::addr_of_mut;

use crate::{
    arch::common::percpu::PerCpuArea,
    ps::{process::Eprocess, Ethread},
};

#[export_name = "nt61_mips64el_percpu"]
static mut AREAS: [PerCpuArea; super::smp::MAX_CPUS] = [
    PerCpuArea::new(0),
    PerCpuArea::new(1),
    PerCpuArea::new(2),
    PerCpuArea::new(3),
];

fn current() -> *mut PerCpuArea {
    unsafe {
        addr_of_mut!(AREAS)
            .cast::<PerCpuArea>()
            .add(super::smp::current_cpu())
    }
}

#[no_mangle]
pub extern "Rust" fn __percpu_init(cpu_id: u32) -> u64 {
    assert_eq!(cpu_id as usize, super::smp::current_cpu());
    current() as u64
}

#[no_mangle]
pub unsafe extern "Rust" fn __percpu_get_current() -> &'static mut PerCpuArea {
    &mut *current()
}

#[no_mangle]
pub extern "Rust" fn __percpu_get_current_cpu_id() -> u32 {
    super::smp::current_cpu() as u32
}

#[no_mangle]
pub extern "Rust" fn __percpu_set_kernel_stack(stack: u64) {
    unsafe { addr_of_mut!((*current()).kernel_rsp).write(stack) };
}

#[no_mangle]
pub extern "Rust" fn __percpu_set_user_rsp(stack: u64) {
    unsafe { addr_of_mut!((*current()).user_rsp).write(stack) };
}

#[no_mangle]
pub extern "Rust" fn __percpu_set_current_thread(thread: *mut Ethread) {
    unsafe { addr_of_mut!((*current()).current_thread).write(thread) };
}

#[no_mangle]
pub extern "Rust" fn __percpu_get_current_thread() -> *mut Ethread {
    unsafe { addr_of_mut!((*current()).current_thread).read() }
}

#[no_mangle]
pub extern "Rust" fn __percpu_set_current_process(process: *mut Eprocess) {
    unsafe { addr_of_mut!((*current()).current_process).write(process) };
}

#[no_mangle]
pub extern "Rust" fn __percpu_get_current_process() -> *mut Eprocess {
    unsafe { addr_of_mut!((*current()).current_process).read() }
}
