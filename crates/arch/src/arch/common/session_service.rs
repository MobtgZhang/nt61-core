//! Authorized session and Task Manager service boundary.
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use nt61_abi::desktop_bridge::*;
#[path = "disk_management.rs"]
mod disk_management;
static SECURE: AtomicBool = AtomicBool::new(false);
static LOCKED: AtomicBool = AtomicBool::new(false);
fn desktop() -> Result<(), u32> {
    let thread = crate::ps::thread::get_current_ethread();
    if thread.is_null() {
        return Err(STATUS_ACCESS_DENIED);
    }
    // SAFETY: the executing ETHREAD retains its owning process.
    let valid = unsafe {
        !(*thread).threads_process.is_null()
            && (*(*thread).threads_process).unique_process_id == crate::servers::smss::PID_EXPLORER
    };
    if valid {
        Ok(())
    } else {
        Err(STATUS_ACCESS_DENIED)
    }
}
fn user() -> Result<String, u32> {
    let (sid, _) = crate::ps::process::explorer_identity().ok_or(STATUS_ACCESS_DENIED)?;
    crate::se::users::account_name(&sid).ok_or(STATUS_ACCESS_DENIED)
}
fn admin() -> bool {
    crate::ps::process::explorer_identity().is_some_and(|(_, admin)| admin)
}
pub fn session(action: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    let thread = crate::ps::thread::get_current_ethread();
    let logonui = unsafe {
        !thread.is_null()
            && !(*thread).threads_process.is_null()
            && (*(*thread).threads_process).unique_process_id == crate::servers::smss::PID_LOGONUI
    };
    if !logonui {
        desktop()?;
    } else if !matches!(
        action,
        "shutdown" | "restart" | "sleep" | "logon-wallpaper-get"
    ) {
        return Err(STATUS_ACCESS_DENIED);
    }
    match action {
        "user" => Ok(user()?.into_bytes()),
        "logon-wallpaper-get" => {
            let path = crate::fs::system_volume::read(
                "C:\\Windows\\System32\\config\\current-logon-wallpaper.bin",
            )
            .ok()
            .and_then(|bytes| {
                core::str::from_utf8(&bytes)
                    .ok()
                    .map(alloc::string::ToString::to_string)
            })
            .unwrap_or_else(|| "C:\\Windows\\Web\\Wallpaper\\login-1024.png".into());
            crate::fs::system_volume::read(&path)
        }
        "font-get" | "font-name-get" => {
            let path =
                crate::fs::system_volume::read("C:\\Windows\\System32\\config\\current-font.bin")
                    .ok()
                    .and_then(|bytes| {
                        core::str::from_utf8(&bytes)
                            .ok()
                            .map(alloc::string::ToString::to_string)
                    })
                    .unwrap_or_else(|| "C:\\Windows\\Fonts\\OpenSans-Regular.ttf".into());
            if action == "font-name-get" {
                Ok(path.into_bytes())
            } else {
                crate::fs::system_volume::read(&path)
            }
        }
        "font-set" => {
            if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let path = core::str::from_utf8(input).map_err(|_| STATUS_INVALID_PARAMETER)?;
            if path.len() > 260
                || !path
                    .get(..16)
                    .is_some_and(|p| p.eq_ignore_ascii_case("C:\\Windows\\Fonts"))
                || !path.get(16..).is_some_and(|p| p.starts_with('\\'))
                || !path.to_ascii_lowercase().ends_with(".ttf")
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let path = crate::fs::system_volume::normalize(path)?;
            if !path
                .get(..17)
                .is_some_and(|p| p.eq_ignore_ascii_case("C:\\Windows\\Fonts\\"))
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let bytes = crate::fs::system_volume::read(&path)?;
            if bytes.get(..4) != Some(&[0, 1, 0, 0]) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            crate::fs::system_volume::write(
                "C:\\Windows\\System32\\config\\current-font.bin",
                path.as_bytes(),
            )?;
            crate::fs::system_volume::flush()?;
            Ok(Vec::new())
        }
        "theme-set" => {
            if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            if input.len() < 10 || &input[..4] != b"THM1" {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let scheme = input[4];
            let position = input[5];
            let wallpaper_len = u16::from_le_bytes([input[6], input[7]]) as usize;
            let logon_len = u16::from_le_bytes([input[8], input[9]]) as usize;
            let expected = 10usize
                .checked_add(wallpaper_len)
                .and_then(|n| n.checked_add(logon_len))
                .ok_or(STATUS_INVALID_PARAMETER)?;
            if expected != input.len() || wallpaper_len > 260 || logon_len > 260 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let (wallpaper, logon) = input[10..].split_at(wallpaper_len);
            let wallpaper =
                core::str::from_utf8(wallpaper).map_err(|_| STATUS_INVALID_PARAMETER)?;
            let logon = core::str::from_utf8(logon).map_err(|_| STATUS_INVALID_PARAMETER)?;
            if !wallpaper
                .get(..3)
                .is_some_and(|p| p.eq_ignore_ascii_case("C:\\"))
                || !logon
                    .get(..3)
                    .is_some_and(|p| p.eq_ignore_ascii_case("C:\\"))
                || usize::from(scheme) >= crate::drivers::audio::system_sounds::SCHEMES.len()
                || position > 4
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let wallpaper = crate::fs::system_volume::normalize(wallpaper)?;
            let logon = crate::fs::system_volume::normalize(logon)?;
            crate::fs::system_volume::read(&wallpaper)?;
            crate::fs::system_volume::read(&logon)?;
            let identity = crate::ps::effective_token::get_current_thread_token()
                .snapshot_for_worker()
                .map_err(|_| STATUS_ACCESS_DENIED)?;
            use crate::se::token::ImpersonationLevel;
            if matches!(
                identity.level,
                ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
            ) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let token = identity.token.token();
            let positions: &[(&str, &str)] =
                &[("10", "0"), ("6", "0"), ("2", "0"), ("0", "1"), ("0", "0")];
            let (style, tile) = positions
                .get(usize::from(position))
                .copied()
                .ok_or(STATUS_INVALID_PARAMETER)?;
            crate::fs::system_volume::update_profile_hive(token, |previous| {
                crate::registry::desktop_profile::apply_theme(
                    previous, nt61_abi::session_bridge::VISUAL_STYLES[0], &wallpaper, style, tile,
                    &crate::libs::win32k::system_colors::VISUAL_STYLE_COLORS[0],
                ).ok_or(STATUS_INVALID_PARAMETER)
            })?;
            crate::libs::win32k::system_colors::apply_visual_style(0);
            let mut config = crate::drivers::audio::system_sounds::configuration();
            config.scheme = scheme;
            let account =
                crate::se::users::account_name(&token.user).ok_or(STATUS_ACCESS_DENIED)?;
            crate::drivers::audio::system_sounds::save_for(&account, config)?;
            crate::fs::system_volume::write(
                "C:\\Windows\\System32\\config\\current-logon-wallpaper.bin",
                logon.as_bytes(),
            )?;
            crate::fs::system_volume::flush()?;
            Ok(Vec::new())
        }
        "logon-wallpaper-set" => {
            if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let path = core::str::from_utf8(input).map_err(|_| STATUS_INVALID_PARAMETER)?;
            if path.len() > 260
                || !path
                    .get(..3)
                    .is_some_and(|p| p.eq_ignore_ascii_case("C:\\"))
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let path = crate::fs::system_volume::normalize(path)?;
            crate::fs::system_volume::read(&path)?;
            crate::fs::system_volume::write(
                "C:\\Windows\\System32\\config\\current-logon-wallpaper.bin",
                path.as_bytes(),
            )?;
            crate::fs::system_volume::flush()?;
            Ok(Vec::new())
        }
        "wallpaper-get" | "wallpaper-set" | "visual-style-get" | "visual-style-set"
        | "desktop-icons-get" | "desktop-icons-set" | "colors-get" | "colors-set" => {
            if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let identity = crate::ps::effective_token::get_current_thread_token()
                .snapshot_for_worker()
                .map_err(|_| STATUS_ACCESS_DENIED)?;
            use crate::se::token::ImpersonationLevel;
            if matches!(
                identity.level,
                ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
            ) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let token = identity.token.token();
            use nt61_abi::session_bridge::{DESKTOP_ICONS_UNCONFIGURED, VISUAL_STYLES};
            use crate::libs::win32k::system_colors;
            if action == "colors-get" {
                return Ok(system_colors::current_palette().into_iter().flat_map(u32::to_le_bytes).collect());
            }
            if action == "colors-set" {
                let mut colors = nt61_abi::session_bridge::decode_system_colors(input)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                colors[25] = system_colors::get_sys_color(25);
                crate::fs::system_volume::update_profile_hive(token, |previous| {
                    crate::registry::desktop_profile::update_colors(previous, &colors)
                        .ok_or(STATUS_INVALID_PARAMETER)
                })?;
                system_colors::apply_palette(&colors);
                return Ok(Vec::new());
            }
            if action == "desktop-icons-get" {
                let previous = crate::fs::system_volume::read_profile_hive(token)?;
                let mask = match previous.as_deref() {
                    Some(hive) => crate::registry::desktop_profile::read_icons(hive)
                        .ok_or(STATUS_INVALID_PARAMETER)?,
                    None => DESKTOP_ICONS_UNCONFIGURED,
                };
                return Ok(alloc::vec![mask]);
            }
            if action == "desktop-icons-set" {
                let &[mask] = input else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                crate::fs::system_volume::update_profile_hive(token, |previous| {
                    crate::registry::desktop_profile::update_icons(previous, mask)
                        .ok_or(STATUS_INVALID_PARAMETER)
                })?;
                return Ok(Vec::new());
            }
            if action == "visual-style-get" {
                let previous = crate::fs::system_volume::read_profile_hive(token)?;
                let index = match previous.as_deref() {
                    Some(hive) => crate::registry::desktop_profile::read_theme(hive)
                        .ok_or(STATUS_INVALID_PARAMETER)?
                        .and_then(|path| {
                            VISUAL_STYLES.iter().position(|p| p.eq_ignore_ascii_case(&path))
                        })
                        .unwrap_or(0),
                    None => 0,
                };
                let defaults = system_colors::VISUAL_STYLE_COLORS[index];
                let colors = match previous.as_deref() {
                    Some(hive) => crate::registry::desktop_profile::read_colors(hive, defaults)
                        .ok_or(STATUS_INVALID_PARAMETER)?,
                    None => defaults,
                };
                system_colors::apply_palette(&colors);
                return Ok(alloc::vec![index as u8]);
            }
            if action == "visual-style-set" {
                let &[index] = input else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                let path = VISUAL_STYLES
                    .get(usize::from(index))
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                let wallpaper = if index == 0 { nt61_abi::session_bridge::DEFAULT_WALLPAPER } else { "" };
                let colors = &system_colors::VISUAL_STYLE_COLORS[usize::from(index)];
                crate::fs::system_volume::update_profile_hive(token, |previous| {
                    crate::registry::desktop_profile::apply_theme(previous, path, wallpaper, "10", "0", colors)
                        .ok_or(STATUS_INVALID_PARAMETER)
                })?;
                system_colors::apply_palette(colors);
                return Ok(Vec::new());
            }
            const POSITIONS: &[(&str, &str)] =
                &[("10", "0"), ("6", "0"), ("2", "0"), ("0", "1"), ("0", "0")];
            if action == "wallpaper-get" {
                let previous = crate::fs::system_volume::read_profile_hive(token)?;
                let (path, style, tile) = match previous.as_deref() {
                    Some(bytes) => crate::registry::desktop_profile::read(bytes)
                        .ok_or(STATUS_INVALID_PARAMETER)?,
                    None => (
                        "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg".into(),
                        "10".into(),
                        "0".into(),
                    ),
                };
                let position = POSITIONS
                    .iter()
                    .position(|&(s, t)| s == style && t == tile)
                    .unwrap_or(0);
                let mut response = alloc::vec![position as u8];
                response.extend_from_slice(path.as_bytes());
                return Ok(response);
            }
            let (&position, path) = input.split_first().ok_or(STATUS_INVALID_PARAMETER)?;
            let &(style, tile) = POSITIONS
                .get(position as usize)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            let path = core::str::from_utf8(path).map_err(|_| STATUS_INVALID_PARAMETER)?;
            if path.len() > 260
                || !path
                    .get(..3)
                    .is_some_and(|p| p.eq_ignore_ascii_case("C:\\"))
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let path = crate::fs::system_volume::normalize(path)?;
            // Validate the target before changing the user's durable setting.
            crate::fs::system_volume::read(&path)?;
            crate::fs::system_volume::update_profile_hive(token, |previous| {
                crate::registry::desktop_profile::update(previous, &path, style, tile)
                    .ok_or(STATUS_INVALID_PARAMETER)
            })?;
            Ok(Vec::new())
        }
        "secure" => {
            SECURE.store(true, Ordering::Release);
            crate::drivers::audio::hda_pcm::capture::stop();
            Ok(Vec::new())
        }
        "unsecure" => {
            if LOCKED.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            SECURE.store(false, Ordering::Release);
            Ok(Vec::new())
        }
        "lock" => {
            LOCKED.store(true, Ordering::Release);
            crate::drivers::audio::hda_pcm::capture::stop();
            Ok(Vec::new())
        }
        "logoff" => {
            let caller = user()?;
            crate::ps::process::iterate_processes(|id, p| {
                let process = unsafe { &*p };
                let owner = unsafe { process.get_token().as_ref() }
                    .and_then(|t| crate::se::users::account_name(&t.user));
                if process.session_id != 0
                    && id > 1024
                    && id != crate::servers::smss::PID_EXPLORER
                    && id != crate::servers::smss::PID_LOGONUI
                    && owner.as_deref() == Some(caller.as_str())
                {
                    unsafe {
                        (*p).exit_status = 0;
                        (*p).exit_time = crate::hal::pit::get_system_time_ms().max(1);
                        crate::ps::process::request_process_members_termination(p);
                    }
                }
                true
            });
            let _ = crate::drivers::audio::system_sounds::play("logoff");
            LOCKED.store(true, Ordering::Release);
            crate::drivers::audio::hda_pcm::capture::stop();
            Ok(Vec::new())
        }
        "unlock" => {
            let name = user()?;
            if !crate::se::users::verify_interactive_password(&name, input) {
                return Err(STATUS_ACCESS_DENIED);
            }
            LOCKED.store(false, Ordering::Release);
            Ok(Vec::new())
        }
        "switch" => {
            let split = input
                .iter()
                .position(|b| *b == 0)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            let name =
                core::str::from_utf8(&input[..split]).map_err(|_| STATUS_INVALID_PARAMETER)?;
            let token = crate::se::logon::interactive_logon(name, &input[split + 1..], 1)
                .ok_or(STATUS_ACCESS_DENIED)?;
            if !unsafe { crate::ps::process::install_explorer_token(token) } {
                unsafe { crate::mm::pool::free(token.cast()) };
                return Err(STATUS_NOT_FOUND);
            }
            crate::drivers::audio::hda_pcm::capture::stop();
            crate::drivers::audio::system_sounds::load_for(name);
            LOCKED.store(false, Ordering::Release);
            let _ = crate::drivers::audio::system_sounds::play("logon");
            Ok(Vec::new())
        }
        "password" => {
            let split = input
                .iter()
                .position(|b| *b == 0)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            if crate::se::users::change_interactive_password(
                &user()?,
                &input[..split],
                &input[split + 1..],
            ) {
                Ok(Vec::new())
            } else {
                Err(STATUS_ACCESS_DENIED)
            }
        }
        "sleep" => Err(STATUS_NOT_SUPPORTED), // Never call the unimplemented S3 save/restore path.
        "memory-diagnostic" => {
            if !admin() || LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            #[cfg(target_arch = "x86_64")]
            {
                crate::fs::schedule_memory_diagnostic()?;
                Ok(Vec::new())
            }
            #[cfg(not(target_arch = "x86_64"))]
            Err(STATUS_NOT_SUPPORTED)
        }
        "shutdown" | "restart" | "restart-memory-diagnostic" | "restart-system-restore" => {
            if !logonui && !admin() {
                return Err(STATUS_ACCESS_DENIED);
            }
            // Explorer commits the restart after entering the secure progress
            // screen. The caller must still be the signed-in administrator.
            if action == "restart-memory-diagnostic" && LOCKED.load(Ordering::Acquire) {
                return Err(STATUS_ACCESS_DENIED);
            }
            let restore = if action == "restart-system-restore" {
                desktop_admin()?;
                let id =
                    u64::from_le_bytes(input.try_into().map_err(|_| STATUS_INVALID_PARAMETER)?);
                Some(id)
            } else {
                None
            };
            let restart = action != "shutdown";
            crate::hal::serial::write_string_always("[SESSION] writing pending changes\r\n");
            let _ = crate::registry::flush::flush_sam_hive();
            if let Err(status) = crate::fs::system_volume::flush_pending() {
                crate::hal::serial::write_string_always(&alloc::format!(
                    "[SESSION] disk writeback failed: {status:#010X}\r\n"
                ));
                return Err(status);
            }
            if action == "restart-memory-diagnostic" {
                #[cfg(target_arch = "x86_64")]
                crate::fs::schedule_memory_diagnostic()?;
                #[cfg(not(target_arch = "x86_64"))]
                return Err(STATUS_NOT_SUPPORTED);
            }
            crate::hal::serial::write_string_always(if restart {
                "[SESSION] restarting\r\n"
            } else {
                "[SESSION] shutting down\r\n"
            });
            // Let the real DMA drain before cutting power. A missing output
            // device must not prevent a shutdown.
            crate::drivers::audio::hda_pcm::stop();
            crate::drivers::audio::hda_pcm::capture::stop();
            if let Ok(ms) = crate::drivers::audio::system_sounds::play("shutdown") {
                let start = crate::hal::pit::get_system_time_ms();
                while crate::hal::pit::get_system_time_ms().saturating_sub(start) < ms + 200 {
                    crate::drivers::audio::hda_pcm::poll();
                    core::hint::spin_loop();
                }
            }
            if let Some(id) = restore {
                return crate::servers::guest_program::apply_for_restart(id);
            }
            crate::hal::common::power::return_to_firmware(if restart {
                crate::hal::common::power::FirmwareAction::Reboot
            } else {
                crate::hal::common::power::FirmwareAction::Shutdown
            })
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}
pub fn hotkeys() -> Result<Vec<u8>, u32> {
    desktop()?;
    Ok(crate::hal::common::desktop_hotkeys::take()
        .to_le_bytes()
        .to_vec())
}
pub fn monitor() -> Result<Vec<u8>, u32> {
    let (total, idle) = crate::ke::scheduler::activity_ticks();
    let values = [
        crate::hal::pit::get_system_time_ms(),
        crate::mm::get_total_physical(),
        crate::mm::get_free_physical(),
        crate::ps::thread::THREAD_COUNT.load(Ordering::Relaxed) as u64,
        crate::mm::pool::get_stats(crate::mm::pool::PoolType::NonPaged).total_bytes,
        total,
        idle,
    ];
    let mut bytes: Vec<u8> = values.into_iter().flat_map(u64::to_le_bytes).collect();
    let interfaces = crate::drivers::net::tcpip::get_interfaces();
    bytes.extend_from_slice(&(interfaces.len() as u32).to_le_bytes());
    for n in interfaces {
        for v in [
            u64::from(n.interface_index),
            u64::from(n.up),
            n.link_speed,
            n.bytes_sent,
            n.bytes_received,
        ] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
    }
    let cpus = crate::ke::scheduler::cpu_activity();
    bytes.extend(b"CPU1");
    bytes.extend((cpus.len() as u32).to_le_bytes());
    for (total, idle, kernel) in cpus {
        for value in [total, idle, kernel] {
            bytes.extend(value.to_le_bytes());
        }
    }
    bytes.extend(b"RAM1");
    bytes.extend(crate::mm::get_installed_physical().to_le_bytes());
    Ok(bytes)
}
pub fn services(format: &str) -> Result<Vec<u8>, u32> {
    let extended = match format {
        "" => false,
        "console" => true,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let records = crate::servers::services::service_snapshot();
    let mut bytes = if extended { b"SVC3" } else { b"SVC2" }.to_vec();
    bytes.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for (name, display, group, status, pid, start, account, delayed) in records {
        // Indirect resource names remain in the SCM baseline. Until the resource
        // loader resolves them, show the stable service name in this UI.
        let display = if display.starts_with('@') {
            name.clone()
        } else {
            display
        };
        let extra = if extended { 8 + account.len() } else { 0 };
        if [name.len(), display.len(), group.len(), account.len()]
            .iter()
            .any(|n| *n > MAX_PATH)
            || bytes.len() + 32 + name.len() + display.len() + group.len() + extra > MAX_TRANSFER
        {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        for word in [
            name.len() as u32,
            display.len() as u32,
            group.len() as u32,
            status.current_state as u32,
            pid,
            start as u32,
            status.controls_accepted,
            status.win32_exit_code,
        ] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        if extended {
            bytes.extend_from_slice(&(account.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&u32::from(delayed).to_le_bytes());
        }
        for text in [&name, &display, &group] {
            bytes.extend_from_slice(text.as_bytes());
        }
        if extended {
            bytes.extend_from_slice(account.as_bytes());
        }
    }
    Ok(bytes)
}
pub fn boot_menu() -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let hive = crate::registry::cm::export_hive_by_id(5).ok_or(STATUS_NOT_FOUND)?;
    let store =
        crate::servers::boot_config::Store::parse(&hive).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let menu = store.boot_menu().map_err(|_| STATUS_INVALID_PARAMETER)?;
    let mut bytes = menu
        .timeout_seconds
        .unwrap_or(u64::MAX)
        .to_le_bytes()
        .to_vec();
    bytes.extend_from_slice(&(menu.entries.len() as u32).to_le_bytes());
    for entry in menu.entries {
        if bytes.len() + 12 + entry.description.len() + entry.system_root.len() > MAX_TRANSFER {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        for value in [
            u32::from(entry.is_default),
            entry.description.len() as u32,
            entry.system_root.len() as u32,
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(entry.description.as_bytes());
        bytes.extend_from_slice(entry.system_root.as_bytes());
    }
    Ok(bytes)
}

pub fn startup_registry() -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let identity = crate::ps::effective_token::get_current_thread_token()
        .snapshot_for_worker()
        .map_err(|_| STATUS_ACCESS_DENIED)?;
    use crate::se::token::ImpersonationLevel;
    if matches!(
        identity.level,
        ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
    ) {
        return Err(STATUS_ACCESS_DENIED);
    }
    crate::servers::guest_program::startup_registry(identity.token.token())
}

pub fn service_query(name: &str) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let info = crate::servers::services::query_service_info(name).ok_or(STATUS_NOT_FOUND)?;
    let key = alloc::format!(
        "\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\{}",
        info.name
    );
    let description = crate::registry::cm::query_string(&key, "Description").unwrap_or_default();
    let description = if description.starts_with('@') {
        ""
    } else {
        &description
    };
    let dependencies = info.dependencies.join("\n");
    let groups = info.dependency_groups.join("\n");
    let mut bytes = Vec::new();
    for field in [&info.image_path, description, &dependencies, &groups] {
        if field.len() > MAX_PATH {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        bytes.extend_from_slice(&(field.len() as u32).to_le_bytes());
        bytes.extend_from_slice(field.as_bytes());
    }
    Ok(bytes)
}
pub fn disk_management(action: &str) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let rescan = match action {
        "" => false,
        "rescan" => true,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    Ok(crate::fs::diskpart::with_partition_snapshot(
        rescan,
        disk_management::snapshot,
    ))
}

pub fn event_log(name: &str) -> Result<Vec<u8>, u32> {
    use crate::rtl::eventlog::{self, EventChannel};
    use nt61_abi::session_bridge::{EVENT_LOG_CHANNELS, EVENT_LOG_CLASSIC_RECORD, EVENT_LOG_LIMIT};

    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    if name == "clock" {
        return Ok(eventlog::current_filetime().to_le_bytes().to_vec());
    }
    if name == "counts" {
        let counts = [
            (eventlog::application_log_count() + eventlog::classic::count()) as u32,
            if admin() {
                eventlog::security_log_count() as u32
            } else {
                u32::MAX
            },
            eventlog::setup_log_count() as u32,
            eventlog::system_log_count() as u32,
            0,
        ];
        return Ok(counts.into_iter().flat_map(u32::to_le_bytes).collect());
    }
    let channel = match EVENT_LOG_CHANNELS
        .iter()
        .position(|&channel| channel == name)
    {
        Some(0) => EventChannel::Application,
        Some(1) if !admin() => return Err(STATUS_ACCESS_DENIED),
        Some(1) => EventChannel::Security,
        Some(2) => EventChannel::Setup,
        Some(3) => EventChannel::System,
        Some(4) => EventChannel::ForwardedEvents,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    let mut records: Vec<_> = eventlog::channel_snapshot(channel)
        .into_iter()
        .take(EVENT_LOG_LIMIT)
        .map(|record| {
            let source = String::from_utf8_lossy(&record.source[..record.source_len as usize]);
            let user = String::from_utf8_lossy(&record.user[..record.user_len as usize]);
            let computer =
                String::from_utf8_lossy(&record.computer[..record.computer_len as usize]);
            let data =
                String::from_utf16_lossy(&record.event_data[..record.event_data_len as usize]);
            (
                record.timestamp,
                record.record_id,
                record.event_id as u32,
                record.level as u32,
                record.task as u32,
                [
                    source.into_owned(),
                    user.into_owned(),
                    computer.into_owned(),
                    data,
                ],
            )
        })
        .collect();
    if channel == EventChannel::Application {
        use crate::rtl::eventlog::EventLevel;
        use alloc::fmt::Write as _;

        for entry in eventlog::classic::latest(EVENT_LOG_LIMIT) {
            let event = entry.event;
            let level = match event.event_type {
                1 => EventLevel::Error,
                2 => EventLevel::Warning,
                4 => EventLevel::Information,
                _ => EventLevel::LogAlways,
            };
            let source = String::from_utf16_lossy(&event.source[..event.source.len().min(64)]);
            let mut user = crate::registry::security::Sid::parse(&event.sid)
                .map(|sid| alloc::format!("{sid}"))
                .unwrap_or_default();
            user.truncate(user.floor_char_boundary(384));
            let mut data = String::new();
            for value in event.strings {
                if data.len() >= 768 {
                    break;
                }
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(&String::from_utf16_lossy(&value[..value.len().min(256)]));
            }
            if !event.data.is_empty() && data.len() < 768 {
                if !data.is_empty() {
                    data.push('\n');
                }
                for byte in event.data.iter().take((768 - data.len()) / 3) {
                    let _ = write!(data, "{byte:02X} ");
                }
            }
            data.truncate(data.floor_char_boundary(768));
            records.push((
                entry.timestamp,
                entry.record_number | EVENT_LOG_CLASSIC_RECORD,
                event.event_id & 0xffff,
                level as u32,
                event.category as u32,
                [source, user, String::new(), data],
            ));
        }
        records.sort_by(|a, b| (b.0, b.1).cmp(&(a.0, a.1)));
        records.truncate(EVENT_LOG_LIMIT);
    }
    let mut bytes = b"EVL1".to_vec();
    bytes.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for (timestamp, record_id, event_id, level, task, fields) in records {
        bytes.extend_from_slice(&timestamp.to_le_bytes());
        bytes.extend_from_slice(&record_id.to_le_bytes());
        for field in [event_id, level, task] {
            bytes.extend_from_slice(&field.to_le_bytes());
        }
        for field in &fields {
            bytes.extend_from_slice(&(field.len() as u32).to_le_bytes());
        }
        for field in fields {
            bytes.extend_from_slice(field.as_bytes());
        }
    }
    Ok(bytes)
}

pub fn service_control(name: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    use crate::servers::services::{self, ServiceControl};
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || !admin() {
        return Err(STATUS_ACCESS_DENIED);
    }
    let result = match input {
        b"start" => services::start_service_result(name),
        b"stop" => services::stop_service_result(name),
        b"pause" => services::control_service_result(name, ServiceControl::Pause),
        b"continue" => services::control_service_result(name, ServiceControl::Continue),
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    result
        .map(|()| Vec::new())
        .map_err(|code| 0xC0070000 | code)
}
pub fn task_control(pid: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let pid = pid.parse::<u64>().map_err(|_| STATUS_INVALID_PARAMETER)?;
    let command = core::str::from_utf8(input).map_err(|_| STATUS_INVALID_PARAMETER)?;
    let priority = if let Some(p) = command.strip_prefix("priority:") {
        let p = p.parse::<i8>().map_err(|_| STATUS_INVALID_PARAMETER)?;
        if ![4, 6, 8, 10, 13].contains(&p) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Some(p)
    } else {
        None
    };
    let cpus = crate::ke::scheduler::get_cpu_count().clamp(1, 64);
    let all = u64::MAX.checked_shr(64 - cpus).unwrap_or(u64::MAX);
    let affinity = match command {
        "affinity:all" => Some(all),
        "affinity:1" => Some(1),
        _ => None,
    };
    if !matches!(command, "end" | "tree") && priority.is_none() && affinity.is_none() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let caller = user()?;
    let administrator = admin();
    let mut targets = alloc::vec![pid];
    if command == "tree" {
        let mut parents = Vec::new();
        crate::ps::process::iterate_processes(|id, p| {
            parents.push((id, unsafe { (*p).spare5 }));
            true
        });
        loop {
            let before = targets.len();
            for (child, parent) in &parents {
                if targets.contains(parent) && !targets.contains(child) {
                    targets.push(*child);
                }
            }
            if before == targets.len() {
                break;
            }
        }
    }
    // Validate every tree member before changing any target.
    let mut found = 0;
    let mut denied = false;
    crate::ps::process::iterate_processes(|id, p| {
        if !targets.contains(&id) {
            return true;
        }
        found += 1;
        let process = unsafe { &*p };
        let owner = unsafe { process.get_token().as_ref() }
            .and_then(|t| crate::se::users::account_name(&t.user));
        if process.session_id == 0
            || id <= 1024
            || id == crate::servers::smss::PID_EXPLORER
            || id == crate::servers::smss::PID_LOGONUI
            || (!administrator && owner.as_deref() != Some(caller.as_str()))
        {
            denied = true;
        }
        true
    });
    if denied {
        return Err(STATUS_ACCESS_DENIED);
    }
    if found != targets.len() {
        return Err(STATUS_NOT_FOUND);
    }
    crate::ps::process::iterate_processes(|id, p| {
        if !targets.contains(&id) {
            return true;
        }
        // SAFETY: registry ownership pins all process and member allocations.
        unsafe {
            if matches!(command, "end" | "tree") {
                (*p).exit_status = 1;
                (*p).exit_time = crate::hal::pit::get_system_time_ms().max(1);
                crate::ps::process::request_process_members_termination(p);
            } else {
                if let Some(priority) = priority {
                    (*p).base_priority = priority;
                }
                crate::ps::process::configure_process_members(p, priority, affinity);
            }
        }
        true
    });
    Ok(Vec::new())
}

/// The trusted shell owns the framebuffer/input while credentials or security
/// options are visible. Foreign native applications cannot steal those events.
pub fn desktop_io_allowed() -> bool {
    let t = crate::ps::thread::get_current_ethread();
    if t.is_null() {
        return false;
    }
    let p = unsafe { (*t).threads_process };
    if p.is_null() {
        return false;
    }
    let process = unsafe { &*p };
    if matches!(
        process.unique_process_id,
        crate::servers::smss::PID_EXPLORER | crate::servers::smss::PID_LOGONUI
    ) {
        return true;
    }
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return false;
    }
    // Disconnected users keep their processes but cannot paint the active desktop
    // or consume another user's keyboard/mouse events after a switch.
    let owner = unsafe { process.get_token().as_ref() }
        .and_then(|token| crate::se::users::account_name(&token.user));
    owner.is_some() && owner == user().ok()
}

/// Modesetting is restricted to the unlocked desktop session.
pub fn display_set(path: &str) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    const SAVED: &str = "C:\\Windows\\System32\\config\\display-mode.bin";
    if path == "keep" {
        let info = crate::hal::common::framebuffer_impl::info();
        let bytes = [info.width.to_le_bytes(), info.height.to_le_bytes()].concat();
        match crate::fs::system_volume::read(SAVED) {
            Ok(_) => crate::fs::system_volume::write(SAVED, &bytes)?,
            Err(_) => crate::fs::system_volume::create(SAVED, &bytes)?,
        }
        crate::fs::system_volume::flush()?;
        crate::hal::serial::write_string_always("[DISPLAY] saved mode persisted\r\n");
        return Ok(Vec::new());
    }
    if path == "restore" {
        let bytes = crate::fs::system_volume::read(SAVED)?;
        if bytes.len() != 8 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let w = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let h = u32::from_le_bytes(bytes[4..].try_into().unwrap());
        return if crate::drivers::bootvid::win7::change_display_mode(w, h) {
            crate::hal::serial::write_string_always("[DISPLAY] saved mode restored\r\n");
            Ok(Vec::new())
        } else {
            Err(nt61_abi::desktop_bridge::STATUS_NOT_SUPPORTED)
        };
    }
    let (w, h) = path.split_once('x').ok_or(STATUS_INVALID_PARAMETER)?;
    let w = w.parse().map_err(|_| STATUS_INVALID_PARAMETER)?;
    let h = h.parse().map_err(|_| STATUS_INVALID_PARAMETER)?;
    if !crate::drivers::bootvid::win7::change_display_mode(w, h) {
        return Err(nt61_abi::desktop_bridge::STATUS_NOT_SUPPORTED);
    }
    Ok(Vec::new())
}

pub fn accounts() -> Result<Vec<u8>, u32> {
    let t = crate::ps::thread::get_current_ethread();
    let trusted = unsafe {
        !t.is_null()
            && !(*t).threads_process.is_null()
            && matches!(
                (*(*t).threads_process).unique_process_id,
                crate::servers::smss::PID_EXPLORER | crate::servers::smss::PID_LOGONUI
            )
    };
    if !trusted {
        return Err(STATUS_ACCESS_DENIED);
    }
    let rows = crate::se::users::interactive_accounts();
    let mut out = b"USR1".to_vec();
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    for (rid, name, enabled, admin, picture, password_protected) in rows {
        if out.len() + 16 + name.len() > MAX_TRANSFER {
            return Err(STATUS_BUFFER_TOO_SMALL);
        }
        let flags =
            u32::from(enabled) | (u32::from(admin) << 1) | (u32::from(password_protected) << 2);
        for v in [rid, flags, picture, name.len() as u32] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(name.as_bytes());
    }
    Ok(out)
}
pub fn account_control(name: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let caller = user()?;
    let (command, value) =
        input.split_at(input.iter().position(|b| *b == 0).unwrap_or(input.len()));
    let value = if value.is_empty() { value } else { &value[1..] };
    let own = caller.eq_ignore_ascii_case(name);
    if !admin() && !(own && command == b"picture") {
        return Err(STATUS_ACCESS_DENIED);
    }
    match command {
        b"create" => {
            if !crate::se::users::valid_account_name(name) || value.len() > 32 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if crate::se::users::lookup_by_name(name).is_some() {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if value.is_empty() && !crate::registry::cm::allow_blank_interactive_password() {
                return Err(0xC000_006C);
            }
            crate::fs::system_volume::create_interactive_profile_directories(name)?;
            crate::se::users::create_user(name, value, true).map_err(|error| {
                use crate::se::users::CreateUserError;
                match error {
                    CreateUserError::DuplicateName => 0xC000_0063, // STATUS_USER_EXISTS
                    CreateUserError::PasswordRequired => 0xC000_006C, // STATUS_PASSWORD_RESTRICTION
                    CreateUserError::RidExhausted | CreateUserError::OutOfMemory => 0xC000_009A,
                    CreateUserError::PersistenceFailure => 0xC000_0185, // STATUS_IO_DEVICE_ERROR
                    _ => STATUS_INVALID_PARAMETER,
                }
            })?;
        }
        b"picture" | b"type" | b"enabled" => {
            let n = core::str::from_utf8(value)
                .map_err(|_| STATUS_INVALID_PARAMETER)?
                .parse::<u32>()
                .map_err(|_| STATUS_INVALID_PARAMETER)?;
            if command != b"picture" && n > 1 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            if command == b"enabled" && n == 0 && own {
                return Err(STATUS_ACCESS_DENIED);
            }
            if !crate::se::users::configure_account(
                name,
                if command == b"type" {
                    Some(n != 0)
                } else {
                    None
                },
                if command == b"enabled" {
                    Some(n != 0)
                } else {
                    None
                },
                if command == b"picture" { Some(n) } else { None },
            ) {
                return Err(STATUS_ACCESS_DENIED);
            }
        }
        _ => return Err(STATUS_NOT_SUPPORTED),
    }
    Ok(Vec::new())
}

/// Sound playback is limited to the trusted shell / credential UI; callers
/// choose a known event, never an arbitrary filesystem path.
pub fn set_audio_output(volume: u8, muted: bool) -> Result<(), u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    if volume > 100 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    use crate::drivers::audio::system_sounds;
    let mut config = system_sounds::configuration();
    if config.volume == volume && config.muted == muted {
        return Ok(());
    }
    config.volume = volume;
    config.muted = muted;
    system_sounds::save_for(&user()?, config)
}
pub fn sound(event: &str) -> Result<Vec<u8>, u32> {
    let thread = crate::ps::thread::get_current_ethread();
    let allowed = unsafe {
        !thread.is_null()
            && !(*thread).threads_process.is_null()
            && matches!(
                (*(*thread).threads_process).unique_process_id,
                crate::servers::smss::PID_EXPLORER | crate::servers::smss::PID_LOGONUI
            )
    };
    if !allowed {
        return Err(STATUS_ACCESS_DENIED);
    }
    use crate::drivers::audio::{hda_pcm, system_sounds};
    if event == "settings" {
        let mut b = system_sounds::configuration().bytes().to_vec();
        b.push(u8::from(hda_pcm::ready()));
        return Ok(b);
    }
    if let Some((key, value)) = event.split_once(':') {
        desktop()?;
        if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
            return Err(STATUS_ACCESS_DENIED);
        }
        let n = value.parse::<u8>().map_err(|_| STATUS_INVALID_PARAMETER)?;
        let mut config = system_sounds::configuration();
        if key == "startup" && n <= 1 {
            if !admin() {
                return Err(STATUS_ACCESS_DENIED);
            }
            system_sounds::save_startup(n != 0)?;
            return Ok(Vec::new());
        }
        match key {
            "volume" if n <= 100 => config.volume = n,
            "mute" if n <= 1 => config.muted = n != 0,
            "enabled" if n <= 1 => config.enabled = n != 0,
            "scheme" if usize::from(n) < system_sounds::SCHEMES.len() => config.scheme = n,
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        system_sounds::save_for(&user()?, config)?;
        return Ok(Vec::new());
    }
    Ok(system_sounds::play(event)?.to_le_bytes().to_vec())
}

/// Report physical adapters even before DHCP has supplied an IPv4 address.
/// Address configuration is not evidence of Internet reachability.
pub fn network(action: &str) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    if action == "flush-dns" {
        if !admin() {
            return Err(STATUS_ACCESS_DENIED);
        }
        crate::netstack::dns::flush_cache();
        return Ok(Vec::new());
    }
    if !action.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let adapters = crate::netstack::ethif::get_all_interfaces();
    if adapters.len() > 32 {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let addresses = crate::netstack::ipif::get_all_interfaces();
    let mut bytes = b"NET1".to_vec();
    bytes.extend_from_slice(&(adapters.len() as u32).to_le_bytes());
    for adapter in adapters {
        let ip = addresses.iter().find(|ip| ip.eth_if == adapter.if_index);
        for value in [
            adapter.if_index,
            u32::from(adapter.link_up) | (u32::from(ip.is_some()) << 1),
            adapter.mtu,
            ip.map_or(0, |ip| ip.address),
            ip.map_or(0, |ip| ip.netmask),
            ip.map_or(0, |ip| ip.gateway),
            crate::netstack::dns::get_dns_server(),
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&adapter.mac);
        bytes.extend_from_slice(&adapter.name);
    }
    Ok(bytes)
}

pub fn media(action: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let length = u32::from_le_bytes(
        input
            .get(..4)
            .ok_or(STATUS_INVALID_PARAMETER)?
            .try_into()
            .map_err(|_| STATUS_INVALID_PARAMETER)?,
    ) as usize;
    let input = input
        .get(4..4usize.checked_add(length).ok_or(STATUS_INVALID_PARAMETER)?)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    Ok(crate::drivers::audio::hda_pcm::media(action, input)?
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect())
}

pub fn recording(action: &str) -> Result<Vec<u8>, u32> {
    use crate::drivers::audio::hda_pcm::capture;
    desktop()?;
    if action == "stop" {
        capture::stop();
        return Ok(Vec::new());
    }
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    match action {
        "start" => capture::start().map(|()| Vec::new()),
        "read" => capture::read(),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

/// Export registered device identities only, never kernel object addresses.
pub fn devices() -> Result<Vec<u8>, u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let mut bytes = b"DEV1".to_vec();
    bytes.extend_from_slice(&0u32.to_le_bytes());
    let mut count = 0u32;
    for node in crate::drivers::bus::pnp::enumerate().take(64) {
        for value in [
            node.bus,
            node.address,
            node.function,
            node.state,
            0,
            u32::from(!node.driver.is_null()),
        ] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&node.hw_id);
        bytes.extend_from_slice(&node.compatible_id);
        count += 1;
    }
    bytes[4..8].copy_from_slice(&count.to_le_bytes());
    Ok(bytes)
}

pub fn disk_fragmentation(path: &str) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    let counts = crate::fs::system_volume::fragmentation(path)?;
    Ok(counts.into_iter().flat_map(u64::to_le_bytes).collect())
}

pub fn local_security_policy() -> Result<Vec<u8>, u32> {
    available_desktop()?;
    Ok(alloc::vec![u8::from(
        crate::registry::cm::allow_blank_interactive_password()
    )])
}

pub(super) fn available_desktop() -> Result<(), u32> {
    desktop()?;
    if LOCKED.load(Ordering::Acquire) || SECURE.load(Ordering::Acquire) {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(())
}

fn desktop_admin() -> Result<(), u32> {
    use crate::se::{
        seaccess::token_sid_is_enabled, sid::SID_ADMINISTRATORS, token::ImpersonationLevel,
    };
    desktop()?;
    let identity = crate::ps::effective_token::get_current_thread_token()
        .snapshot_for_worker()
        .map_err(|_| STATUS_ACCESS_DENIED)?;
    let token = identity.token.token();
    if LOCKED.load(Ordering::Acquire)
        || matches!(
            identity.level,
            ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
        )
        || !(token.is_local_system() || token_sid_is_enabled(token, &SID_ADMINISTRATORS))
    {
        return Err(STATUS_ACCESS_DENIED);
    }
    Ok(())
}

pub fn restore_points(action: &str) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    desktop_admin()?;
    crate::servers::guest_program::restore_points(action)
}

pub fn uac_settings(action: &str) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    if action == "get" {
        return Ok(alloc::vec![crate::servers::guest_program::uac_level()?]);
    }
    let [level @ b'0'..=b'3'] = action.as_bytes() else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    desktop_admin()?;
    crate::servers::guest_program::set_uac_level(level - b'0')?;
    Ok(Vec::new())
}

pub fn firewall_settings(action: &str) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    let enabled = match action {
        "get" => {
            return Ok(alloc::vec![u8::from(
                crate::netstack::wfp::firewall_enabled()
            )])
        }
        "on" => true,
        "off" => false,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    desktop_admin()?;
    crate::servers::guest_program::update_firewall_policy(|policy| {
        policy.enabled = enabled;
        Ok(())
    })
    .map_err(firewall_status)?;
    Ok(Vec::new())
}

fn firewall_status(error: u32) -> u32 {
    match error {
        8 => 0xC000_009A, // STATUS_INSUFFICIENT_RESOURCES
        50 => STATUS_NOT_SUPPORTED,
        87 => STATUS_INVALID_PARAMETER,
        1015 => 0xC000_014C, // STATUS_REGISTRY_CORRUPT
        1168 => STATUS_NOT_FOUND,
        _ => 0xC000_0185, // STATUS_IO_DEVICE_ERROR
    }
}

pub fn firewall_rules(action: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    match action {
        "list" if input.is_empty() => {
            crate::servers::guest_program::firewall_rules().map_err(firewall_status)
        }
        "add" | "remove" => {
            desktop_admin()?;
            crate::servers::guest_program::change_firewall_rule(action == "add", input)
                .map_err(firewall_status)?;
            Ok(Vec::new())
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub fn session_credentials(action: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    use crate::arch::common::btl::nt61::CredentialRequest;
    use crate::se::{logonsession, token::ImpersonationLevel};
    use nt61_abi::session_bridge::{CREDENTIAL_PAGE_SIZE, CREDENTIAL_TARGET_LIMIT};

    available_desktop()?;
    let identity = crate::ps::effective_token::get_current_thread_token()
        .snapshot_for_worker()
        .map_err(|_| STATUS_ACCESS_DENIED)?;
    if matches!(
        identity.level,
        ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
    ) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let token = identity.token.token();
    let error = |error| match error {
        1168 => STATUS_NOT_FOUND,
        1312 => STATUS_ACCESS_DENIED,
        183 => STATUS_OBJECT_NAME_COLLISION,
        8 => 0xC000_009A,
        _ => STATUS_INVALID_PARAMETER,
    };
    if let Some(offset) = action.strip_prefix("list:").filter(|_| input.is_empty()) {
        let offset = offset
            .parse::<usize>()
            .map_err(|_| STATUS_INVALID_PARAMETER)?;
        let (more, rows) =
            logonsession::session_credential_names(token, offset, CREDENTIAL_PAGE_SIZE)
                .map_err(error)?;
        let mut output = alloc::vec![u8::from(more)];
        for (target, username) in rows {
            output.extend_from_slice(&(target.len() as u16).to_le_bytes());
            output.extend_from_slice(&(username.len() as u16).to_le_bytes());
            output.extend(
                target
                    .into_iter()
                    .chain(username)
                    .flat_map(u16::to_le_bytes),
            );
        }
        return Ok(output);
    }
    if action == "save" {
        let credential = decode_session_credential(input).ok_or(STATUS_INVALID_PARAMETER)?;
        logonsession::create_session_credential(token, credential).map_err(error)?;
        return Ok(Vec::new());
    }
    if action != "remove"
        || input.is_empty()
        || input.len() > CREDENTIAL_TARGET_LIMIT * 2
        || input.len() % 2 != 0
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let target: Vec<_> = input
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    logonsession::session_credential(token, CredentialRequest::Delete(&target)).map_err(error)?;
    Ok(Vec::new())
}

fn decode_session_credential(
    bytes: &[u8],
) -> Option<crate::arch::common::btl::nt61::SessionCredential> {
    use crate::arch::common::btl::nt61::SessionCredential;
    use nt61_abi::session_bridge::{
        CREDENTIAL_PASSWORD_LIMIT, CREDENTIAL_TARGET_LIMIT, CREDENTIAL_USERNAME_LIMIT,
    };

    let (&[a, b, c, d, e, f], bytes) = bytes.split_first_chunk::<6>()?;
    let target_len = u16::from_le_bytes([a, b]) as usize;
    let username_len = u16::from_le_bytes([c, d]) as usize;
    let password_len = u16::from_le_bytes([e, f]) as usize;
    if !(1..=CREDENTIAL_TARGET_LIMIT).contains(&target_len)
        || !(1..=CREDENTIAL_USERNAME_LIMIT).contains(&username_len)
        || password_len > CREDENTIAL_PASSWORD_LIMIT
        || bytes.len() != 2 * (target_len + username_len + password_len)
    {
        return None;
    }
    let (target, bytes) = bytes.split_at(target_len * 2);
    let (username, password) = bytes.split_at(username_len * 2);
    let decode_name = |name: &[u8]| {
        let units: Vec<_> = name
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        (!units.contains(&0)).then_some(units)
    };
    Some(SessionCredential {
        target: decode_name(target)?,
        username: decode_name(username)?,
        comment: Vec::new(),
        alias: Vec::new(),
        blob: password.to_vec(),
        last_written: 0,
    })
}

pub fn tftp_client_feature(action: &str) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    let enabled = match action {
        "get" => {
            return Ok(alloc::vec![u8::from(
                crate::servers::guest_program::tftp_client_enabled()?
            )])
        }
        "on" => true,
        "off" => false,
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    desktop_admin()?;
    crate::servers::guest_program::set_tftp_client_enabled(enabled)?;
    Ok(Vec::new())
}

pub fn optional_windows_features(action: &str, input: &[u8]) -> Result<Vec<u8>, u32> {
    match (action, input) {
        // These machine-wide settings are also read by standalone desktop applications.
        ("get", []) => Ok(alloc::vec![
            crate::servers::guest_program::optional_features()?
        ]),
        ("set", [changed, enabled]) => {
            available_desktop()?;
            desktop_admin()?;
            crate::servers::guest_program::set_optional_features(*changed, *enabled)?;
            Ok(Vec::new())
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub fn desktop_registry(path: &str, input: Option<&[u8]>) -> Result<Vec<u8>, u32> {
    available_desktop()?;
    let identity = crate::ps::effective_token::get_current_thread_token()
        .snapshot_for_worker()
        .map_err(|_| STATUS_ACCESS_DENIED)?;
    use crate::se::token::ImpersonationLevel;
    if matches!(
        identity.level,
        ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
    ) {
        return Err(STATUS_ACCESS_DENIED);
    }
    let edit = input
        .map(|input| {
            let invalid = STATUS_INVALID_PARAMETER;
            let (action, body) = input.split_at_checked(4).ok_or(invalid)?;
            let (length, body) = body.split_at_checked(4).ok_or(invalid)?;
            let (name, body) = body
                .split_at_checked(u32::from_le_bytes(length.try_into().unwrap()) as usize)
                .ok_or(invalid)?;
            let (length, body) = body.split_at_checked(4).ok_or(invalid)?;
            if body.len() != u32::from_le_bytes(length.try_into().unwrap()) as usize {
                return Err(invalid);
            }
            Ok((
                u32::from_le_bytes(action.try_into().unwrap()),
                core::str::from_utf8(name).map_err(|_| invalid)?,
                body,
            ))
        })
        .transpose()?;
    crate::servers::guest_program::desktop_registry(identity.token.token(), path, edit)
}
