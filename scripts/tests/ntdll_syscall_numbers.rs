//! Standalone host regression for the shipping runtime service constants.
extern crate self as nt61_abi;
#[path = "../../crates/userland/runtime/src/userspace/ntdll/syscalls.rs"]
mod runtime_numbers;
#[path = "../../crates/abi/src/syscalls.rs"]
pub mod syscalls;
