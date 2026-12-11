//! Standalone cross compilation probe for the production 17-argument stubs.
//! Compile with --crate-type lib --emit=obj,asm for each bare-metal target.
#![no_std]
#[path = "../../crates/arch/src/arch/common/user_syscall.rs"]
pub mod common_user_syscall;
#[cfg(target_arch = "x86_64")]
#[path = "../../crates/arch/src/arch/x86_64/user_syscall.rs"]
pub mod x64_user_syscall;
pub mod arch {
    pub mod common {
        pub use crate::common_user_syscall as user_syscall;
        pub mod syscall_frame {
            pub const SYSCALL_ARGUMENT_COUNT: usize = 17;
        }
    }
    #[cfg(target_arch = "x86_64")]
    pub mod x86_64 {
        pub use crate::x64_user_syscall as user_syscall;
    }
}
/// # Safety
/// Invoke only in an NT61 process with arguments valid for the selected service.
#[no_mangle]
pub unsafe fn send_seventeen(number: u32, arguments: &[u64; 17]) -> i64 {
    common_user_syscall::syscall_varargs(number, arguments)
}
