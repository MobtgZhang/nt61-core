//! Architecture policy for the boot manager.

/// Architecture-specific boot dispatch surface.
///
/// Callers may only use this facade; machine encodings and register
/// conventions belong in the per-architecture modules.
#[cfg(target_arch = "x86_64")]
#[path = "x86_64.rs"]
pub mod current;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64.rs"]
pub mod current;

#[cfg(target_arch = "riscv64")]
#[path = "riscv64.rs"]
pub mod current;

#[cfg(target_arch = "loongarch64")]
#[path = "loongarch64.rs"]
pub mod current;

#[cfg(all(target_arch = "mips64", target_endian = "little"))]
#[path = "mips64el.rs"]
pub mod current;
