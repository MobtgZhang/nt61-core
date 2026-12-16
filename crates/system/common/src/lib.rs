//! Shared Ring 3 system-process support.

#![allow(unexpected_cfgs)]
#![allow(dead_code)]

extern crate alloc;

#[cfg(feature = "standalone")]
extern crate ntoskrnl;
#[cfg(feature = "standalone")]
extern crate self as servers;

#[cfg(not(feature = "standalone"))]
pub use crate::{
    arch, boot_debug_println, boot_milestone, boot_print, boot_println, crypto, drivers, fs, hal,
    io, ke, kernel_main, kprintln, kprintln_debug, kprintln_error, kprintln_info, kprintln_warn,
    libs, loader, lpc, mm, netstack, ob, ps, registry, rtl, se, userspace,
};
pub use nt61_boot_types::boot_types;
#[cfg(feature = "standalone")]
pub use ntoskrnl::{
    arch, boot_debug_println, boot_milestone, boot_print, boot_println, crypto, drivers, fs, hal,
    io, ke, kernel_main, kprintln, kprintln_debug, kprintln_error, kprintln_info, kprintln_warn,
    libs, loader, lpc, mm, netstack, ob, ps, registry, rtl, se, userspace,
};

pub mod boot_config;
pub mod cmd;
pub mod cmd_extensions;
pub mod command_tools;
#[path = "../../csrss/src/csrss.rs"]
pub mod csrss;
pub mod guest_program;
pub mod libs_smoke;
pub mod pid1;
pub mod pid2;
pub mod server;
#[path = "../../services/src/services.rs"]
pub mod services;
#[path = "../../smss/src/smss.rs"]
pub mod smss;
#[path = "../../sshd/src/sshd/mod.rs"]
pub mod sshd;
pub mod telnet_client;
mod web_service;
#[path = "../../wininit/src/wininit.rs"]
pub mod wininit;
#[path = "../../winlogon/src/winlogon.rs"]
pub mod winlogon;

pub use guest_program::start_optional_services;

/// Initialise the NT 6.1 system-server set.
pub fn init() {
    smss::init();
    csrss::init();
    wininit::init();
    winlogon::init();
    pid1::init();
    pid2::init();
    services::register_backend(web_service::BACKEND);
    services::init();
    services::start();
    if let Err(error) = guest_program::restore_firewall_policy() {
        crate::kprintln!(subsystem: "WFP", "Unable to restore firewall policy: {}", error);
    }
    if let Err(status) = guest_program::restore_optional_services() {
        crate::kprintln!(subsystem: "SCM", "Unable to restore optional services: {:#010x}", status);
    }
}
pub mod smoke;
pub mod test_csrss_services;
