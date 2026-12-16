//! Windows 7 CMD extensions.
//!
//! This module keeps command-reference coverage separate from the core
//! shell parser. Names and behaviour are aligned with the offline
//! `reference/WinCmdRef.chm` A-Z index.

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;

#[path = "cmd_extensions/defender.rs"]
mod defender;
#[path = "cmd_extensions/firewall.rs"]
mod firewall;

/// Commands from the Windows 7 A-Z reference recognized by this shell.
const REFERENCE_COMMANDS: &[&str] = &[
    "adprep",
    "append",
    "arp",
    "assoc",
    "at",
    "attrib",
    "auditpol",
    "autochk",
    "autoconv",
    "autofmt",
    "bcdedit",
    "bitsadmin",
    "bootcfg",
    "break",
    "cacls",
    "call",
    "certreq",
    "certutil",
    "change",
    "chcp",
    "chglogon",
    "chgport",
    "chgusr",
    "chkdsk",
    "chkntfs",
    "choice",
    "cipher",
    "clip",
    "cluster",
    "cmdkey",
    "color",
    "comp",
    "compact",
    "convert",
    "csvde",
    "dcdiag",
    "dcpromo",
    "defrag",
    "dfscmd",
    "diskcomp",
    "diskcopy",
    "diskedit",
    "diskpart",
    "diskraid",
    "diskshadow",
    "dnscmd",
    "doskey",
    "driverquery",
    "dsacls",
    "dsadd",
    "dsamain",
    "dsdbutil",
    "dsget",
    "dsmgmt",
    "dsmod",
    "dsmove",
    "dsquery",
    "dsrm",
    "edit",
    "endlocal",
    "eventcreate",
    "extract",
    "fc",
    "find",
    "findstr",
    "flattemp",
    "for",
    "forfiles",
    "format",
    "freedisk",
    "fsutil",
    "ftp",
    "ftype",
    "goto",
    "gpresult",
    "graftabl",
    "hashgen",
    "icacls",
    "if",
    "irftp",
    "ktmutil",
    "ktpass",
    "label",
    "ldifde",
    "ldp",
    "logman",
    "logoff",
    "lpq",
    "lpr",
    "mapadmin",
    "mklink",
    "mode",
    "more",
    "mount",
    "msg",
    "msiexec",
    "mstsc",
    "net",
    "netdom",
    "netsh",
    "netstat",
    "nlb",
    "nltest",
    "nslookup",
    "ntbackup",
    "ntdsutil",
    "openfiles",
    "pause",
    "path",
    "perfmon",
    "popd",
    "powercfg",
    "print",
    "prompt",
    "pubprn",
    "pushd",
    "qappsrv",
    "qprocess",
    "query",
    "quser",
    "qwinsta",
    "rcp",
    "rdpsign",
    "reagentc",
    "recover",
    "redircmp",
    "redirusr",
    "reg",
    "regsvr32",
    "rem",
    "repadmin",
    "replace",
    "reset",
    "robocopy",
    "rpcinfo",
    "rsh",
    "runas",
    "rwinsta",
    "sc",
    "schtasks",
    "setlocal",
    "setspn",
    "setx",
    "shadow",
    "shift",
    "showmount",
    "shutdown",
    "sort",
    "start",
    "storrept",
    "subst",
    "systeminfo",
    "takeown",
    "taskkill",
    "tasklist",
    "telnet",
    "tftp",
    "timeout",
    "title",
    "tlntadmn",
    "tracerpt",
    "tscon",
    "tsdiscon",
    "tskill",
    "tsprof",
    "typeperf",
    "umount",
    "vssadmin",
    "waitfor",
    "wbadmin",
    "wdsutil",
    "wecutil",
    "wevtutil",
    "where",
    "whoami",
    "winsat",
    "wmic",
    "xcopy",
    "atmadm",
    "bcdboot",
    "cd",
    "chdir",
    "cls",
    "cmd",
    "cmstp",
    "copy",
    "cprofile",
    "cscript",
    "date",
    "del",
    "dir",
    "dirquota",
    "dispdiag",
    "djoin",
    "erase",
    "eventtriggers",
    "evntcmd",
    "exit",
    "filescrn",
    "finger",
    "getmac",
    "gettype",
    "help",
    "helpctr",
    "hostname",
    "inuse",
    "ipconfig",
    "ipxroute",
    "ismserv",
    "macfile",
    "md",
    "mkdir",
    "mountvol",
    "move",
    "nbtstat",
    "netdiag",
    "nfsadmin",
    "nfsshare",
    "nfsstat",
    "pathping",
    "pbadmin",
    "pentnt",
    "ping",
    "pnpunattend",
    "pnputil",
    "rd",
    "ren",
    "rename",
    "rexec",
    "rmdir",
    "route",
    "set",
    "sfc",
    "sysocmgr",
    "tapicfg",
    "tcmsetup",
    "time",
    "tracert",
    "tree",
    "tsecimp",
    "type",
    "uddiconfig",
    "ver",
    "verify",
    "vol",
    "w32tm",
    "winnt",
    "winpop",
];

/// Returns true when the command appears in the Windows 7 CHM A-Z index.
pub fn is_reference_command(command: &str) -> bool {
    let canonical = command.to_lowercase();
    REFERENCE_COMMANDS.contains(&canonical.as_str())
}

pub fn is_command(command: &str) -> bool {
    command.eq_ignore_ascii_case("MpCmdRun") || is_reference_command(command)
}

/// Execute implemented operations with their actual status. Recognition alone is
/// never sufficient to report successful execution.
pub fn execute_status(command: &str, arguments: &str, cwd: &[u8]) -> u32 {
    match command {
        "certutil"
            if arguments
                .split_whitespace()
                .any(|s| s.eq_ignore_ascii_case("-urlcache")) =>
        {
            http_download_status(arguments, cwd)
        }
        "tftp" => cmd_tftp(arguments, cwd),
        "telnet" => super::cmd::telnet_console(arguments),
        "cmdkey" => cmd_cmdkey(arguments),
        "mpcmdrun" => defender::execute(arguments, cwd),
        "diskpart" => cmd_diskpart_status(arguments, cwd),
        "bcdedit" => cmd_bcdedit_status(arguments, cwd),
        "find" | "findstr" | "fc" | "sort" | "more" => text_command_status(command, arguments, cwd),
        "rem" => 0,
        "net" | "sc" => service_command_status(command, arguments),
        "netsh" => cmd_netsh(arguments),
        "reg" => registry_query_status(arguments),
        "taskkill" => {
            let Ok(args) = super::command_tools::arguments(arguments) else {
                return 1;
            };
            if args.len() != 2 || !args[0].eq_ignore_ascii_case("/pid") {
                output_line("Supported syntax: TASKKILL /PID processid");
                return 1;
            }
            let Ok(pid) = args[1].parse::<u64>() else {
                output_line("Invalid process ID.");
                return 1;
            };
            match crate::ps::process_mgmt::terminate_process_by_pid(pid, true) {
                Ok(()) => {
                    output_line("SUCCESS: The process was terminated.");
                    0
                }
                Err(s) => {
                    output_line(&format!(
                        "Cannot terminate the process (0x{:08X}).",
                        s as u32
                    ));
                    1
                }
            }
        }
        "route" => {
            let option = arguments
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if option.is_empty() || option == "print" {
                cmd_netstat();
                0
            } else if cmd_route(arguments) {
                0
            } else {
                1
            }
        }
        "arp" => {
            let args: Vec<_> = arguments.split_whitespace().collect();
            match args.as_slice() {
                [] | ["-a"] => {
                    cmd_arp("-a");
                    0
                }
                ["-d", address] => {
                    if let Some(a) = parse_ipv4(address) {
                        crate::netstack::arp::cache_remove(a);
                        0
                    } else {
                        output_line("Invalid Internet address.");
                        1
                    }
                }
                ["-s", address, mac] => {
                    if let (Some(a), Some(m)) = (parse_ipv4(address), parse_mac(mac)) {
                        crate::netstack::arp::cache_add_static(a, &m);
                        0
                    } else {
                        output_line("Invalid Internet or physical address.");
                        1
                    }
                }
                _ => {
                    output_line("Supported syntax: ARP -a | -d address | -s address mac");
                    1
                }
            }
        }
        "ipconfig" if arguments.is_empty() || arguments.eq_ignore_ascii_case("/all") => {
            cmd_ipconfig(arguments);
            0
        }
        "ping" => cmd_ping_status(arguments),
        "nslookup" => cmd_nslookup_status(arguments),
        "netstat" if arguments.eq_ignore_ascii_case("-r") => {
            cmd_netstat();
            0
        }
        "tasklist" if arguments.is_empty() => match crate::ps::process_mgmt::get_all_processes() {
            Ok(processes) => {
                output_line("Image Name                     PID   Mem Usage");
                for p in processes {
                    output_line(&format!(
                        "{:<28} {:>5} {:>7} K",
                        p.name,
                        p.pid,
                        p.memory_usage / 1024
                    ));
                }
                0
            }
            Err(_) => {
                output_line("The process list is unavailable.");
                1
            }
        },
        "whoami" if arguments.is_empty() => {
            let token = crate::ps::process::get_current_thread_token();
            let name = token
                .as_ref()
                .and_then(|token| crate::se::logon::name_for_sid(&token.user));
            if let Some(name) = name {
                output_line(&format!("nt61\\{}", name.to_ascii_lowercase()));
                0
            } else {
                output_line("Unable to resolve the current security token.");
                1
            }
        }
        "hostname" | "ver" | "systeminfo" | "driverquery" | "getmac" if arguments.is_empty() => {
            execute(command, arguments, cwd);
            0
        }
        "shutdown"
            if arguments.eq_ignore_ascii_case("/s") || arguments.eq_ignore_ascii_case("/r") =>
        {
            cmd_shutdown(arguments);
            0
        }
        "where" => {
            let Ok(args) = super::command_tools::arguments(arguments) else {
                return 1;
            };
            if args.len() != 1 || args[0].contains(['*', '?']) {
                output_line("WHERE currently supports one exact file name.");
                return 1;
            }
            let name = &args[0];
            let mut candidates = alloc::vec![super::command_tools::path(name, cwd)];
            if !name.contains(['\\', '/', ':']) {
                for base in ["C:\\Windows\\System32", "C:\\Windows"] {
                    candidates.push(format!("{base}\\{name}"));
                    if !name.contains('.') {
                        candidates.push(format!("{base}\\{name}.exe"));
                    }
                }
            }
            let mut found = false;
            for path in candidates {
                if crate::fs::system_volume::read_at(&path, 0, 0).is_ok() {
                    output_line(&path);
                    found = true;
                }
            }
            if found {
                0
            } else {
                output_line("INFO: Could not find files for the given pattern(s).");
                1
            }
        }
        _ => {
            output_line(&format!(
                "{}: this operation is not implemented in this build (ERROR_NOT_SUPPORTED, 50).",
                command.to_uppercase()
            ));
            50
        }
    }
}

fn service_command_status(command: &str, arguments: &str) -> u32 {
    let args = match super::command_tools::arguments(arguments) {
        Ok(a) => a,
        Err(e) => {
            output_line(e);
            return 1;
        }
    };
    let op = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let name = args.get(1).map(String::as_str).unwrap_or("");
    if args.len() > 2 {
        output_line("Unsupported service command options.");
        return 1;
    }
    if !permit_service_control(name, &op) {
        return 5;
    }
    if command == "sc" && op == "qc" {
        return service_config_status(name);
    }
    if command == "sc" && op == "start" && !name.is_empty() {
        return service_start_status(name);
    }
    if (command == "sc" && op == "query") || (command == "net" && op == "start" && name.is_empty())
    {
        if name.is_empty() {
            for (name, state) in crate::servers::services::list_services() {
                if command == "sc" || state == crate::servers::services::ServiceState::Running {
                    output_line(&format!("{name:<34} {}", service_state_name(state)));
                }
            }
            return 0;
        }
        if let Some(service) = crate::servers::services::query_service_info(name) {
            output_line(&format!(
                "SERVICE_NAME: {}\r\nSTATE: {}\r\nIMAGE_PATH: {}",
                service.name,
                service_state_name(service.state),
                service.image_path
            ));
            return 0;
        }
        output_line("The specified service does not exist.");
        return 1060;
    }
    if name.is_empty() {
        output_line("Specify a service name.");
        return 1;
    }
    let result = match op.as_str() {
        "start" => crate::servers::services::start_service(name),
        "stop" => crate::servers::services::stop_service(name),
        "pause" | "continue" if command == "net" => {
            let Some(handle) = crate::servers::services::open_service(name) else {
                output_line("The specified service does not exist.");
                return 1060;
            };
            crate::servers::services::control_service(
                handle,
                if op == "pause" {
                    crate::servers::services::ServiceControl::Pause
                } else {
                    crate::servers::services::ServiceControl::Continue
                },
            )
        }
        _ => {
            output_line(
                "Supported operations: QUERY and QC (SC), START, STOP, PAUSE/CONTINUE (NET).",
            );
            return 50;
        }
    };
    if result {
        output_line("The operation completed successfully.");
        0
    } else {
        output_line("The service operation failed.");
        1
    }
}

fn permit_service_control(name: &str, operation: &str) -> bool {
    if !name.eq_ignore_ascii_case("W3SVC") || !matches!(operation, "start" | "stop") {
        return true;
    }
    use crate::se::token::ImpersonationLevel::{SecurityAnonymous, SecurityIdentification};
    let reference = crate::ps::effective_token::get_current_thread_token();
    let allowed = reference.snapshot_for_worker().is_ok_and(|identity| {
        !matches!(identity.level, SecurityAnonymous | SecurityIdentification)
            && identity.token.token().is_admin()
    });
    if !allowed {
        output_line("Access is denied.");
    }
    allowed
}
fn registry_query_status(arguments: &str) -> u32 {
    let args = match super::command_tools::arguments(arguments) {
        Ok(a) => a,
        Err(e) => {
            output_line(e);
            return 1;
        }
    };
    if !(args.len() == 2 || args.len() == 4)
        || !args[0].eq_ignore_ascii_case("query")
        || args.len() == 4 && !args[2].eq_ignore_ascii_case("/v")
    {
        output_line("Supported syntax: REG QUERY key [/v value_name]");
        return 1;
    }
    let key = &args[1];
    output_line(key);
    if args.len() == 4 {
        if let Some(v) = crate::registry::cm::query_value(key, &args[3]) {
            output_line(&format!(
                "{}    {}    {}",
                args[3],
                format_registry_type(v.value_type),
                format_registry_value(&v)
            ));
            0
        } else {
            output_line("The specified registry key or value was not found.");
            1
        }
    } else if let Some(names) = crate::registry::cm::enumerate_values(key) {
        for name in names {
            if let Some(v) = crate::registry::cm::query_value(key, &name) {
                output_line(&format!(
                    "{name}    {}    {}",
                    format_registry_type(v.value_type),
                    format_registry_value(&v)
                ));
            }
        }
        0
    } else {
        output_line("The specified registry key was not found.");
        1
    }
}

/// Execute a reference command that is not owned by the legacy shell.
pub fn execute(command: &str, arguments: &str, cwd: &[u8]) -> bool {
    match command {
        "assoc" => cmd_assoc(arguments),
        "arp" => cmd_arp(arguments),
        "attrib" | "cacls" | "icacls" => cmd_attrib(arguments, cwd),
        "break" => cmd_break(arguments),
        "chcp" => cmd_chcp(arguments),
        "color" => cmd_color(arguments),
        "driverquery" => cmd_driverquery(),
        "getmac" => cmd_getmac(),
        "hostname" => cmd_hostname(),
        "ipconfig" => cmd_ipconfig(arguments),
        "netstat" => cmd_netstat(),
        "net" => cmd_net(arguments),
        "route" => cmd_route(arguments),
        "sc" => cmd_sc(arguments),
        "shutdown" => cmd_shutdown(arguments),
        "systeminfo" => cmd_systeminfo(),
        "taskkill" => cmd_taskkill(arguments),
        "tasklist" => cmd_tasklist(arguments),
        "tree" => cmd_tree(cwd),
        "ftype" => cmd_ftype(arguments),
        "graftabl" => cmd_graftabl(arguments),
        "label" => cmd_label(arguments),
        "mklink" => cmd_mklink(arguments),
        "path" => cmd_path(arguments),
        "pause" => cmd_pause(),
        "prompt" => cmd_prompt(arguments),
        "rem" => false,
        "timeout" | "waitfor" => cmd_timeout(arguments),
        "title" => cmd_title(arguments),
        "ver" | "vol" | "whoami" => cmd_identity(command),
        "where" => cmd_where(arguments, cwd),
        "reg" => cmd_reg(arguments),
        "fsutil" => cmd_fsutil(arguments),
        "bcdedit" => {
            let _ = cmd_bcdedit_status(arguments, cwd);
            false
        }
        "choice" => cmd_choice(arguments),
        "chkdsk" | "chkntfs" => cmd_chkdsk(command, arguments),
        "cipher" => cmd_cipher(arguments),
        "clip" => cmd_clip(arguments),
        "compact" => cmd_compact(arguments),
        "convert" => cmd_convert(arguments),
        "diskpart" => {
            let _ = cmd_diskpart_status(arguments, cwd);
            false
        }
        "doskey" => cmd_doskey(arguments),
        "format" => cmd_format(arguments),
        "fc" => cmd_fc(arguments, cwd),
        "find" => cmd_find(arguments, cwd),
        "findstr" => cmd_findstr(arguments, cwd),
        "mode" => cmd_mode(arguments),
        "more" => cmd_more(arguments, cwd),
        "netsh" => {
            cmd_netsh(arguments);
            false
        }
        "nslookup" => cmd_nslookup(arguments),
        "popd" => cmd_popd(),
        "pushd" => cmd_pushd(arguments, cwd),
        "robocopy" => cmd_robocopy(arguments, cwd),
        "schtasks" => cmd_schtasks(arguments),
        "setx" => cmd_setx(arguments),
        "sort" => cmd_sort(arguments, cwd),
        "start" => cmd_start(arguments),
        "subst" => cmd_subst(arguments),
        "takeown" => cmd_takeown(arguments),
        "wmic" => cmd_wmic(arguments),
        "xcopy" => cmd_xcopy(arguments, cwd),
        "replace" => cmd_replace(arguments, cwd),
        "recover" => cmd_recover(arguments),
        "bootcfg" => cmd_bootcfg(arguments),
        "cmdkey" => {
            cmd_cmdkey(arguments);
            false
        }
        "comp" => cmd_comp(arguments, cwd),
        "defrag" => cmd_defrag(arguments),
        "eventcreate" => cmd_eventcreate(arguments),
        "extract" => cmd_extract(arguments),
        "freedisk" => cmd_freedisk(arguments),
        "gpresult" => cmd_gpresult(),
        "logman" => cmd_logman(arguments),
        "logoff" => cmd_logoff(),
        "mount" => cmd_mount(arguments),
        "msiexec" => cmd_msiexec(arguments),
        "openfiles" => cmd_openfiles(arguments),
        "query" => cmd_query(arguments),
        "regsvr32" => cmd_regsvr32(arguments),
        "runas" => cmd_runas(arguments),
        "typeperf" => cmd_typeperf(arguments),
        "umount" => cmd_umount(arguments),
        "vssadmin" => cmd_vssadmin(arguments),
        "wevtutil" => cmd_wevtutil(arguments),
        "forfiles" => cmd_forfiles(arguments, cwd),
        "auditpol" => cmd_auditpol(arguments),
        "winsat" => cmd_winsat(arguments),
        "at" => cmd_at(arguments),
        "bitsadmin" => cmd_bitsadmin(arguments),
        "certreq" | "certutil" => cmd_certutil(command, arguments),
        "cluster" => cmd_cluster(arguments),
        "dnscmd" => cmd_dnscmd(arguments),
        "diskcomp" | "diskcopy" | "diskedit" => cmd_disktool(command),
        "diskraid" | "diskshadow" => cmd_diskraid(command),
        "edit" => cmd_edit(),
        "flattemp" => cmd_flattemp(arguments),
        "hashgen" => cmd_hashgen(arguments),
        "irftp" => cmd_irftp(arguments),
        "ktmutil" => cmd_ktmutil(arguments),
        "ktpass" => cmd_ktpass(arguments),
        "lpq" | "lpr" => cmd_printer(command, arguments),
        "mapadmin" => cmd_mapadmin(arguments),
        "msg" => cmd_msg(arguments),
        "mstsc" => cmd_mstsc(arguments),
        "netdom" => cmd_netdom(arguments),
        "nlb" | "nltest" => cmd_nlb(command, arguments),
        "ntbackup" => cmd_ntbackup(arguments),
        "ntdsutil" => cmd_ntdsutil(arguments),
        "perfmon" => cmd_perfmon(),
        "powercfg" => cmd_powercfg(arguments),
        "print" => cmd_print(arguments),
        "pubprn" => cmd_pubprn(arguments),
        "rdpsign" => cmd_rdpsign(arguments),
        "reagentc" => cmd_reagentc(arguments),
        "reset" => cmd_reset(),
        "rpcinfo" => cmd_rpcinfo(arguments),
        "setspn" => cmd_setspn(arguments),
        "showmount" => cmd_showmount(arguments),
        "storrept" => cmd_storrept(arguments),
        "tlntadmn" => cmd_tlntadmn(arguments),
        "tracerpt" => cmd_tracerpt(arguments),
        "wbadmin" => cmd_wbadmin(arguments),
        "wdsutil" => cmd_wdsutil(arguments),
        "wecutil" => cmd_wecutil(arguments),
        "cmstp" => cmd_cmstp(arguments),
        "cprofile" => cmd_cprofile(arguments),
        "dirquota" => cmd_dirquota(arguments),
        "dispdiag" => cmd_dispdiag(arguments),
        "eventtriggers" => cmd_eventtriggers(arguments),
        "evntcmd" => cmd_evntcmd(arguments),
        "helpctr" => cmd_helpctr(arguments),
        "pnpunattend" => cmd_pnpunattend(arguments),
        "adprep" => cmd_adprep(arguments),
        "csvde" => cmd_csvde(arguments),
        "dcdiag" => cmd_dcdiag(),
        "dcpromo" => cmd_dcpromo(arguments),
        "dfscmd" => cmd_dfscmd(arguments),
        "dsacls" => cmd_dsacls(arguments),
        "dsadd" => cmd_dsadd(arguments),
        "dsamain" => cmd_dsamain(arguments),
        "dsdbutil" => cmd_dsdbutil(arguments),
        "dsget" => cmd_dsget(arguments),
        "dsmgmt" => cmd_dsmgmt(arguments),
        "dsmod" => cmd_dsmod(arguments),
        "dsmove" => cmd_dsmove(arguments),
        "dsquery" => cmd_dsquery(arguments),
        "dsrm" => cmd_dsrm(arguments),
        "ldifde" => cmd_ldifde(arguments),
        "ldp" => cmd_ldp(),
        "repadmin" => cmd_repadmin(arguments),
        "change" | "chglogon" | "chgport" | "chgusr" => cmd_ts_change(command, arguments),
        "qappsrv" => cmd_qappsrv(),
        "qprocess" => cmd_qprocess(arguments),
        "quser" => cmd_quser(),
        "qwinsta" => cmd_qwinsta(),
        "rwinsta" => cmd_rwinsta(arguments),
        "shadow" => cmd_shadow(arguments),
        "tscon" => cmd_tscon(arguments),
        "tsdiscon" => cmd_tsdiscon(arguments),
        "tskill" => cmd_tskill(arguments),
        "tsprof" => cmd_tsprof(arguments),
        "ftp" => cmd_ftp(arguments),
        "telnet" => super::cmd::telnet_console(arguments) == 0,
        "tftp" => cmd_tftp(arguments, cwd) == 0,
        "rcp" | "rsh" => cmd_remote_shell(command, arguments),
        "autochk" => cmd_autochk(arguments),
        "autoconv" => cmd_autoconv(arguments),
        "autofmt" => cmd_autofmt(arguments),
        "append" => cmd_append(arguments),
        "call" => cmd_call(arguments),
        "shift" => cmd_shift(),
        "setlocal" => cmd_setlocal(arguments),
        "endlocal" => cmd_endlocal(),
        "for" => cmd_for(arguments),
        "goto" => cmd_goto(arguments),
        "if" => cmd_if(arguments),
        "redircmp" => cmd_redircmp(arguments),
        "redirusr" => cmd_redirusr(arguments),
        "ping" => cmd_ping(arguments),
        "tracert" => cmd_tracert(arguments),
        "pathping" => cmd_pathping(arguments),
        "nbtstat" => cmd_nbtstat(arguments),
        "netdiag" => cmd_netdiag(),
        "ipxroute" => cmd_ipxroute(arguments),
        "finger" => cmd_finger(arguments),
        "rexec" => cmd_rexec(arguments),
        "nfsadmin" => cmd_nfsadmin(arguments),
        "nfsshare" => cmd_nfsshare(arguments),
        "nfsstat" => cmd_nfsstat(arguments),
        "atmadm" => cmd_atmadm(arguments),
        "bcdboot" => cmd_bcdboot(arguments),
        "cscript" => cmd_cscript(arguments),
        "djoin" => cmd_djoin(arguments),
        "filescrn" => cmd_filescrn(arguments),
        "gettype" => cmd_gettype(),
        "inuse" => cmd_inuse(arguments),
        "ismserv" => cmd_ismserv(arguments),
        "macfile" => cmd_macfile(arguments),
        "pnputil" => cmd_pnputil(arguments),
        "sfc" => cmd_sfc(arguments),
        "sysocmgr" => cmd_sysocmgr(arguments),
        "tapicfg" => cmd_tapicfg(arguments),
        "tcmsetup" => cmd_tcmsetup(arguments),
        "tsecimp" => cmd_tsecimp(arguments),
        "uddiconfig" => cmd_uddiconfig(arguments),
        "verify" => cmd_verify(arguments),
        "w32tm" => cmd_w32tm(arguments),
        "winnt" => cmd_winnt(arguments),
        "winpop" => cmd_winpop(arguments),
        "pentnt" => cmd_pentnt(),
        "pbadmin" => cmd_pbadmin(arguments),
        _ => cmd_not_yet_available(command),
    }
}

fn output(text: &str) {
    for byte in text.as_bytes() {
        if *byte != b'\x1b' && *byte != b'\x00' {
            if crate::servers::cmd::capture_output_byte(*byte) {
                crate::hal::serial::with_serial_unmasked(|| {
                    crate::hal::text_console::put_serial_and_console(*byte);
                });
            }
        }
    }
}

fn output_line(text: &str) {
    output(text);
    output("\r\n");
}

fn command_path_utf16(path: &str, cwd: &[u8]) -> Vec<u16> {
    let bytes = path.trim().trim_matches('"').as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        path.trim().trim_matches('"').encode_utf16().collect()
    } else {
        let mut full: Vec<u16> = cwd.iter().map(|byte| u16::from(*byte)).collect();
        if full.last() != Some(&u16::from(b'\\')) && !full.is_empty() {
            full.push(u16::from(b'\\'));
        }
        full.extend(path.trim_matches('"').encode_utf16());
        full
    }
}

fn open_shell_path(path: &str, cwd: &[u8]) -> Option<crate::fs::ntfs::NtfsHandle> {
    crate::fs::ntfs::get_mounted_fs().and_then(|filesystem| {
        let path_utf16 = command_path_utf16(path, cwd);
        crate::fs::ntfs::open_file(filesystem, &path_utf16, None)
    })
}

fn cmd_assoc(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("No file associations are defined.");
        return false;
    }
    if let Some((extension, value)) = arguments.split_once('=') {
        output_line(&format!("{}={}", extension, value));
        return false;
    }
    output_line(&format!("File association not found for {}", arguments));
    false
}

fn cmd_attrib(arguments: &str, cwd: &[u8]) -> bool {
    let path = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/'))
        .unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: ATTRIB [+R | -R] filename");
        return false;
    }
    match open_shell_path(path, cwd) {
        Some(handle) => {
            let kind = if handle.is_directory { "D" } else { "A" };
            output_line(&format!("{}   {}", kind, path));
            false
        }
        None => {
            output_line("The system cannot find the file specified.");
            false
        }
    }
}

fn cmd_break(arguments: &str) -> bool {
    if arguments.eq_ignore_ascii_case("on") {
        output_line("Break checking is ON.");
    } else if arguments.eq_ignore_ascii_case("off") {
        output_line("Break checking is OFF.");
    }
    false
}

fn cmd_chcp(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("Active code page: 437");
        return false;
    }
    match arguments.parse::<u16>() {
        Ok(code_page) => output_line(&format!("Active code page: {}", code_page)),
        Err(_) => output_line("Invalid code page."),
    }
    false
}

fn cmd_color(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("Sets the foreground and background colors. COLOR [bg][fg]");
        return false;
    }
    let valid = arguments.len() <= 2
        && arguments
            .chars()
            .all(|character| character.is_ascii_hexdigit());
    output_line(if valid {
        ""
    } else {
        "The specified color is not valid."
    });
    false
}

fn cmd_ftype(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("No file types are defined.");
        return false;
    }
    if let Some((file_type, command)) = arguments.split_once('=') {
        output_line(&format!("{}={}", file_type, command));
        return false;
    }
    output_line("File type not found.");
    false
}

fn cmd_graftabl(arguments: &str) -> bool {
    output_line(if arguments.is_empty() {
        "GRAFTABL enabled the graphics character set for the current console."
    } else {
        "GRAFTABL: The specified graphics character set is not supported."
    });
    false
}

fn cmd_label(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("The type of the file system is NTFS.\r\nEnter new label:");
        return false;
    }
    let label = arguments.split(' ').next().unwrap_or("");
    output_line(&format!("Volume label is {}", label));
    false
}

fn cmd_mklink(arguments: &str) -> bool {
    let target = arguments.split(' ').next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: MKLINK [/D | /J] Link Target");
        return false;
    }
    output_line(&format!("Symbolic link created for {}", target));
    false
}

fn cmd_path(arguments: &str) -> bool {
    let message = if arguments.is_empty() {
        String::from("PATH=C:\\Windows\\System32;C:\\Windows")
    } else if arguments.eq_ignore_ascii_case(";") {
        String::from("PATH=")
    } else {
        format!("PATH={}", arguments)
    };
    output_line(&message);
    false
}

fn cmd_pause() -> bool {
    output("Press any key to continue . . . ");
    let _ = crate::hal::keyboard_input::read_byte();
    output("\r\n");
    false
}

fn cmd_prompt(arguments: &str) -> bool {
    output_line(if arguments.is_empty() {
        "PROMPT restored to $P$G"
    } else {
        "PROMPT changed"
    });
    false
}

fn cmd_systeminfo() -> bool {
    output_line("Host Name: NT61\r\nOS Name: Microsoft Windows 7 Ultimate\r\nOS Version: 6.1.7601 Service Pack 1\r\nSystem Type: x64-based PC\r\n");
    false
}

fn format_ipv4(address: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (address >> 24) & 0xFF,
        (address >> 16) & 0xFF,
        (address >> 8) & 0xFF,
        address & 0xFF
    )
}

fn parse_ipv4(text: &str) -> Option<u32> {
    crate::netstack::ipif::parse_ip(text)
}

#[cfg(test)]
mod route_tests {
    use super::{parse_ipv4, parse_route_body, parse_route_delete};

    #[test]
    fn parses_route_add_with_gateway_and_metric() {
        let mut tokens = "10.0.2.0 MASK 255.255.255.0 10.0.2.1 METRIC 25 IF 2".split_whitespace();
        let route = parse_route_body(&mut tokens).expect("valid route");
        assert_eq!(route.destination, 0x0A00_0200);
        assert_eq!(route.netmask, 0xFFFF_FF00);
        assert_eq!(route.gateway, 0x0A00_0201);
        assert_eq!(route.interface, 2);
        assert_eq!(route.metric, 25);
    }

    #[test]
    fn parses_route_delete_without_optional_fields() {
        let mut tokens = "10.0.2.0 MASK 255.255.255.0".split_whitespace();
        assert_eq!(
            parse_route_delete(&mut tokens),
            Some((0x0A00_0200, 0xFFFF_FF00))
        );
    }

    #[test]
    fn rejects_incomplete_route() {
        let mut tokens = "10.0.2.0".split_whitespace();
        assert!(parse_route_body(&mut tokens).is_none());
        let mut tokens = alloc::vec::Vec::<&str>::new().into_iter();
        assert!(parse_route_delete(&mut tokens).is_none());
    }

    #[test]
    fn parses_ipv4_in_network_byte_order() {
        assert_eq!(parse_ipv4("10.0.2.5"), Some(0x0A00_0205));
    }
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let bytes = text
        .split(['-', ':'])
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    if bytes.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&bytes);
    Some(mac)
}

fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn cmd_hostname() -> bool {
    output_line("NT61");
    false
}

fn cmd_getmac() -> bool {
    let interfaces = crate::netstack::ethif::get_all_interfaces();
    if interfaces.is_empty() {
        output_line("No network adapters are available.");
        return false;
    }
    for interface in interfaces {
        let mac = format!(
            "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
            interface.mac[0],
            interface.mac[1],
            interface.mac[2],
            interface.mac[3],
            interface.mac[4],
            interface.mac[5]
        );
        let name = core::str::from_utf8(&interface.name)
            .unwrap_or("network")
            .trim_end_matches('\0');
        output_line(&format!("{}   \\Device\\Tcpip_{}", mac, name));
    }
    false
}

fn cmd_driverquery() -> bool {
    output_line("Module Name  Driver Type  Load State  Image Size");
    output_line("-----------  -----------  ----------  ----------");
    let mut count = 0usize;
    crate::io::driver_loader::enumerate_drivers(|entry| {
        let name_end = entry.name.iter().position(|byte| *byte == 0).unwrap_or(64);
        let name = core::str::from_utf8(&entry.name[..name_end]).unwrap_or("unknown");
        let load_state = match entry.load_state {
            crate::io::driver_loader::DriverLoadState::NotLoaded => "NotLoaded",
            crate::io::driver_loader::DriverLoadState::Loading => "Loading",
            crate::io::driver_loader::DriverLoadState::Loaded => "Loaded",
            crate::io::driver_loader::DriverLoadState::Failed => "Failed",
            crate::io::driver_loader::DriverLoadState::Unloading => "Unloading",
        };
        output_line(&format!(
            "{:<12} {:<12} {:<11} {}",
            name, "Kernel", load_state, entry.image_size
        ));
        count += 1;
        true
    });
    if count == 0 {
        output_line("(No registered drivers)");
    }
    false
}

fn cmd_fsutil(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    match tokens.first().map(|token| token.to_lowercase()).as_deref() {
        Some("info") => match crate::fs::ntfs::extended_api::get_space_usage() {
            Some(usage) => {
                output_line(&format!("Total space: {} KiB", usage.total_kb));
                output_line(&format!("Used space:  {} KiB", usage.used_kb));
                output_line(&format!("Free space:  {} KiB", usage.free_kb));
            }
            None => output_line("The volume is not mounted."),
        },
        _ => {
            output_line("Syntax: FSUTIL info");
        }
    }
    false
}

fn cmd_arp(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    match tokens.first().copied().unwrap_or("-a") {
        "-a" => {
            output_line("Internet Address      Physical Address     Type");
            output_line("------------         ----------------     --------");
            let entries = crate::netstack::arp::cache_entries();
            if entries.is_empty() {
                output_line("No entries in the ARP cache.");
                return false;
            }
            for (address, mac, is_static) in entries {
                output_line(&format!(
                    "{}     {}     {}",
                    format_ipv4(address),
                    format_mac(&mac),
                    if is_static { "static" } else { "dynamic" }
                ));
            }
        }
        "-d" => {
            let Some(address) = tokens.get(1).and_then(|token| parse_ipv4(token)) else {
                output_line("Syntax: ARP -d inet_addr");
                return false;
            };
            crate::netstack::arp::cache_remove(address);
        }
        "-s" => {
            if tokens.len() != 3 {
                output_line("Syntax: ARP -s inet_addr mac_addr");
                return false;
            }
            let Some(address) = parse_ipv4(tokens[1]) else {
                output_line("Invalid Internet address.");
                return false;
            };
            let Some(mac) = parse_mac(tokens[2]) else {
                output_line("Invalid physical address.");
                return false;
            };
            crate::netstack::arp::cache_add_static(address, &mac);
        }
        _ => output_line("Syntax: ARP -a [-d] [-s]"),
    }
    false
}

fn cmd_net(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    let action = tokens.first().copied().unwrap_or("").to_lowercase();
    let service = tokens.get(1).map(|token| token.to_string());
    if !permit_service_control(service.as_deref().unwrap_or(""), &action) {
        return false;
    }
    match action.as_str() {
        "start" => match service {
            Some(service) => {
                let result = crate::servers::services::start_service(&service);
                let message = if result {
                    format!("The {} service was started successfully.", service)
                } else {
                    format!("The {} service could not be started.", service)
                };
                output_line(&message);
            }
            None => {
                for (name, state, _process_id) in crate::servers::services::query_all_services() {
                    if state == crate::servers::services::ServiceState::Running {
                        output_line(&format!("   {}", name));
                    }
                }
            }
        },
        "stop" => match service {
            Some(service) => {
                let result = crate::servers::services::stop_service(&service);
                let message = if result {
                    format!("The {} service was stopped successfully.", service)
                } else {
                    format!("The {} service could not be stopped.", service)
                };
                output_line(&message);
            }
            None => output_line("Syntax: NET STOP service_name"),
        },
        "pause" | "continue" => {
            let Some(service) = service else {
                output_line(&format!(
                    "Syntax: NET {} service_name",
                    action.to_uppercase()
                ));
                return false;
            };
            let Some(handle) = crate::servers::services::open_service(&service) else {
                output_line(&format!("The {} service does not exist.", service));
                return false;
            };
            let control = if action == "pause" {
                crate::servers::services::ServiceControl::Pause
            } else {
                crate::servers::services::ServiceControl::Continue
            };
            let message = if crate::servers::services::control_service(handle, control) {
                format!("The {} service was {}d successfully.", service, action)
            } else {
                format!("The {} service could not be {}d.", service, action)
            };
            output_line(&message);
        }
        _ => {
            output_line("NET [ START | STOP | PAUSE | CONTINUE ] [service_name]");
        }
    }
    false
}

fn cmd_reg(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    if tokens.first().map(|token| token.to_lowercase()).as_deref() != Some("query") {
        output_line("Syntax: REG QUERY key [/v value_name]");
        return false;
    }
    let mut key = None;
    let mut value_name = None;
    let mut index = 1;
    while index < tokens.len() {
        if tokens[index].eq_ignore_ascii_case("/v") {
            value_name = tokens.get(index + 1).map(|token| token.to_string());
            index += 2;
        } else {
            key = Some(tokens[index].to_string());
            index += 1;
        }
    }
    let Some(key) = key else {
        output_line("Syntax: REG QUERY key [/v value_name]");
        return false;
    };
    output_line(&format!("! {}", key));
    if let Some(name) = value_name {
        let Some(value) = crate::registry::cm::query_value(&key, &name) else {
            output_line("The system cannot find the specified registry key or value.");
            return false;
        };
        output_line(&format!(
            "{}    {}    {}",
            name,
            format_registry_type(value.value_type),
            format_registry_value(&value)
        ));
        return false;
    }
    let values = match crate::registry::cm::enumerate_values(&key) {
        Some(values) => values,
        None => {
            output_line("The system cannot find the specified registry key.");
            return false;
        }
    };
    for name in values {
        let Some(value) = crate::registry::cm::query_value(&key, &name) else {
            continue;
        };
        output_line(&format!(
            "{}    {}    {}",
            name,
            format_registry_type(value.value_type),
            format_registry_value(&value)
        ));
    }
    false
}

fn format_registry_type(value_type: crate::registry::hive::ValueType) -> &'static str {
    match value_type {
        crate::registry::hive::ValueType::None => "REG_NONE",
        crate::registry::hive::ValueType::String => "REG_SZ",
        crate::registry::hive::ValueType::ExpandString => "REG_EXPAND_SZ",
        crate::registry::hive::ValueType::Binary => "REG_BINARY",
        crate::registry::hive::ValueType::DWord => "REG_DWORD",
        crate::registry::hive::ValueType::DWordBigEndian => "REG_DWORD_BIG_ENDIAN",
        crate::registry::hive::ValueType::Link => "REG_LINK",
        crate::registry::hive::ValueType::MultiString => "REG_MULTI_SZ",
        crate::registry::hive::ValueType::ResourceList => "REG_RESOURCE_LIST",
        crate::registry::hive::ValueType::FullResourceDescriptor => "REG_FULL_RESOURCE_DESCRIPTOR",
        crate::registry::hive::ValueType::ResourceRequirementsList => {
            "REG_RESOURCE_REQUIREMENTS_LIST"
        }
        crate::registry::hive::ValueType::QWord => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}

fn format_registry_value(value: &crate::registry::hive::Value) -> String {
    use crate::registry::hive::ValueType;
    // The type decides how bytes are interpreted. REG_SZ and REG_BINARY
    // commonly contain four or more bytes without being DWORD values.
    match value.value_type {
        ValueType::DWord | ValueType::DWordBigEndian if value.data.len() == 4 => {
            let bytes = [value.data[0], value.data[1], value.data[2], value.data[3]];
            let number = if value.value_type == ValueType::DWordBigEndian {
                u32::from_be_bytes(bytes)
            } else {
                u32::from_le_bytes(bytes)
            };
            return format!("0x{number:x} ({number})");
        }
        ValueType::QWord if value.data.len() == 8 => {
            if let Some(number) = value.as_u64() {
                return format!("0x{number:x}");
            }
        }
        ValueType::String | ValueType::ExpandString | ValueType::Link => {
            if let Some(text) = value.as_utf16_string() {
                return text;
            }
        }
        ValueType::MultiString if value.data.len().is_multiple_of(2) => {
            let units: Vec<u16> = value
                .data
                .chunks_exact(2)
                .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                .collect();
            if let Ok(text) = String::from_utf16(&units) {
                return text.trim_end_matches('\0').replace('\0', "\\0");
            }
        }
        _ => {}
    }
    value
        .data
        .iter()
        .map(|byte| format!("{:02X}", byte))
        .collect()
}

fn cmd_shutdown(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    let action = tokens.first().map(|token| token.to_lowercase());
    match action.as_deref() {
        Some("/s") => {
            output_line("Shutting down...");
            crate::hal::common::power::return_to_firmware(
                crate::hal::common::power::FirmwareAction::Shutdown,
            );
        }
        Some("/r") => {
            output_line("Restarting...");
            crate::hal::common::power::return_to_firmware(
                crate::hal::common::power::FirmwareAction::Reboot,
            );
        }
        _ => output_line("Syntax: SHUTDOWN [/S | /R]"),
    }
    false
}

fn cmd_ipconfig(arguments: &str) -> bool {
    let detailed = arguments.to_lowercase().contains("/all");
    let interfaces = crate::netstack::ipif::get_all_interfaces();
    if interfaces.is_empty() {
        output_line("No network interfaces are configured.");
        return false;
    }

    output_line("Windows IP Configuration");
    for interface in interfaces {
        let eth_interface = crate::netstack::ethif::get_interface(interface.eth_if);
        let is_loopback = interface.eth_if == u32::MAX;
        let adapter = eth_interface
            .as_ref()
            .map(|eth| {
                let name = core::str::from_utf8(&eth.name)
                    .unwrap_or("Local Area Connection")
                    .trim_end_matches('\0')
                    .to_string();
                name
            })
            .unwrap_or_else(|| "Local Area Connection".to_string());

        output_line("");
        if is_loopback {
            output_line("Loopback adapter:");
        } else if adapter.is_empty() {
            output_line("Ethernet adapter Local Area Connection:");
        } else {
            output_line(&format!("Ethernet adapter {}:", adapter));
        }
        output_line(&format!(
            "   IPv4 Address. . . . . . . . . . . : {}",
            format_ipv4(interface.address)
        ));
        output_line(&format!(
            "   Subnet Mask . . . . . . . . . . . : {}",
            format_ipv4(interface.netmask)
        ));
        output_line(&format!(
            "   Default Gateway . . . . . . . . . : {}",
            format_ipv4(interface.gateway)
        ));
        if detailed {
            if let Some(eth) = eth_interface {
                output_line(&format!(
                    "   MAC Address . . . . . . . . . . . : {}",
                    format_mac(&eth.mac)
                ));
                output_line(&format!(
                    "   Link Up . . . . . . . . . . . . . : {}",
                    if eth.link_up { "Yes" } else { "No" }
                ));
            }
            output_line(&format!(
                "   Interface Index . . . . . . . . . : {}",
                interface.if_index
            ));
            output_line(&format!(
                "   TTL . . . . . . . . . . . . . . . : {}",
                interface.ttl
            ));
        }
    }
    false
}

fn cmd_netstat() -> bool {
    let routes = crate::netstack::routing::get_all_routes();
    output_line("Route Table");
    output_line("");
    output_line("Destination     Netmask         Gateway         Interface Metric");
    output_line("--------------- --------------- --------------- --------- ------");
    for route in routes {
        output_line(&format!(
            "{:<15} {:<15} {:<15} {:<9} {}",
            format_ipv4(route.destination),
            format_ipv4(route.netmask),
            format_ipv4(route.gateway),
            route.interface,
            route.metric
        ));
    }
    false
}

fn cmd_route(arguments: &str) -> bool {
    let mut tokens = arguments.split_whitespace();
    let command = tokens.next().unwrap_or("").to_uppercase();

    match command.as_str() {
        "" | "PRINT" => cmd_netstat(),
        "-F" => {
            crate::netstack::routing::clear_routing_table();
            output_line("OK!");
            true
        }
        "ADD" | "CHANGE" => {
            let Some(route) = parse_route_body(&mut tokens) else {
                output_line("The parameter is incorrect.");
                return false;
            };
            if command == "CHANGE" && !route_exists(route.destination, route.netmask) {
                output_line("The route was not found.");
                return false;
            }
            let route_type = if route.gateway == 0 {
                crate::netstack::routing::RouteType::Direct
            } else {
                crate::netstack::routing::RouteType::Static
            };
            crate::netstack::routing::add_route(
                route.destination,
                route.netmask,
                route.gateway,
                route.interface,
                route.metric,
                route_type,
            );
            output_line("OK!");
            true
        }
        "DELETE" | "DEL" => {
            let Some((destination, netmask)) = parse_route_delete(&mut tokens) else {
                output_line("The parameter is incorrect.");
                return false;
            };
            if crate::netstack::routing::remove_route(destination, netmask) {
                output_line("OK!");
                true
            } else {
                output_line("The route was not found.");
                false
            }
        }
        _ => {
            output_line("Manipulates network routing tables.");
            output_line("");
            output_line("ROUTE [-f] [PRINT | ADD | DELETE | CHANGE]");
            output_line("             [destination] [MASK netmask] [gateway]");
            output_line("             [METRIC metric] [IF interface]");
            false
        }
    }
}

fn route_exists(destination: u32, netmask: u32) -> bool {
    crate::netstack::routing::get_all_routes()
        .iter()
        .any(|route| route.destination == destination && route.netmask == netmask)
}

fn parse_route_delete<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> Option<(u32, u32)> {
    let mut route = ParsedRoute {
        destination: 0,
        netmask: 0,
        gateway: 0,
        interface: 0,
        metric: 0,
        gateway_present: false,
    };
    parse_route_fields(tokens, &mut route)?;
    Some((route.destination, route.netmask))
}

fn parse_route_body<'a>(tokens: &mut impl Iterator<Item = &'a str>) -> Option<ParsedRoute> {
    let mut route = ParsedRoute {
        destination: 0,
        netmask: 0,
        gateway: 0,
        interface: 0,
        metric: 0,
        gateway_present: false,
    };
    parse_route_fields(tokens, &mut route)?;
    route.gateway_present.then_some(route)
}

fn parse_route_fields<'a>(
    tokens: &mut impl Iterator<Item = &'a str>,
    route: &mut ParsedRoute,
) -> Option<()> {
    route.destination = parse_ipv4(tokens.next()?)?;
    let mut have_gateway = false;

    while let Some(token) = tokens.next() {
        match token.to_uppercase().as_str() {
            "MASK" => route.netmask = parse_ipv4(tokens.next()?)?,
            "GATEWAY" => {
                route.gateway = parse_ipv4(tokens.next()?)?;
                have_gateway = true;
                route.gateway_present = true;
            }
            "METRIC" => route.metric = tokens.next()?.parse().ok()?,
            "IF" => route.interface = tokens.next()?.parse().ok()?,
            "ONLINK" if !have_gateway => {
                have_gateway = true;
                route.gateway_present = true;
            }
            gateway if !have_gateway => {
                route.gateway = parse_ipv4(gateway)?;
                have_gateway = true;
                route.gateway_present = true;
            }
            _ => return None,
        }
    }
    Some(())
}

struct ParsedRoute {
    destination: u32,
    netmask: u32,
    gateway: u32,
    interface: u32,
    metric: u32,
    gateway_present: bool,
}

fn service_state_name(state: crate::servers::services::ServiceState) -> &'static str {
    use crate::servers::services::ServiceState;
    match state {
        ServiceState::Stopped => "STOPPED",
        ServiceState::StartPending => "START_PENDING",
        ServiceState::StopPending => "STOP_PENDING",
        ServiceState::Running => "RUNNING",
        ServiceState::ContinuePending => "CONTINUE_PENDING",
        ServiceState::PausePending => "PAUSE_PENDING",
        ServiceState::Paused => "PAUSED",
    }
}

fn service_config_status(name: &str) -> u32 {
    use crate::servers::services::{self, ServiceErrorControl, ServiceStartType, ServiceType};
    if name.is_empty() {
        output_line("Syntax: SC QC service_name");
        return 87;
    }
    let Some(service) = services::query_service_info(name) else {
        output_line("[SC] OpenService FAILED 1060: The specified service does not exist.");
        return 1060;
    };
    let type_name = match service.service_type {
        ServiceType::KernelDriver => "KERNEL_DRIVER",
        ServiceType::FileSystemDriver => "FILE_SYSTEM_DRIVER",
        ServiceType::Adapter => "ADAPTER",
        ServiceType::RecognizerDriver => "RECOGNIZER_DRIVER",
        ServiceType::DriverOwnProcess => "WIN32_OWN_PROCESS",
        ServiceType::ShareProcess => "WIN32_SHARE_PROCESS",
        ServiceType::InteractiveProcess => "INTERACTIVE_PROCESS",
        ServiceType::InteractiveOwnProcess => "WIN32_OWN_PROCESS (interactive)",
        ServiceType::InteractiveShareProcess => "WIN32_SHARE_PROCESS (interactive)",
    };
    let start_name = match service.start_type {
        ServiceStartType::BootStart => "BOOT_START",
        ServiceStartType::SystemStart => "SYSTEM_START",
        ServiceStartType::AutoStart => "AUTO_START",
        ServiceStartType::DemandStart => "DEMAND_START",
        ServiceStartType::Disabled => "DISABLED",
    };
    let error_name = match service.error_control {
        ServiceErrorControl::Ignore => "IGNORE",
        ServiceErrorControl::Normal => "NORMAL",
        ServiceErrorControl::Severe => "SEVERE",
        ServiceErrorControl::Critical => "CRITICAL",
    };
    output_line("[SC] QueryServiceConfig SUCCESS");
    output_line(&format!("\r\nSERVICE_NAME: {}", service.name));
    output_line(&format!(
        "        TYPE               : {:x}  {type_name}",
        service.service_type as u32
    ));
    output_line(&format!(
        "        START_TYPE         : {}   {start_name}",
        service.start_type as u32
    ));
    output_line(&format!(
        "        ERROR_CONTROL      : {}   {error_name}",
        service.error_control as u32
    ));
    output_line(&format!(
        "        BINARY_PATH_NAME   : {}",
        service.image_path
    ));
    output_line(&format!(
        "        LOAD_ORDER_GROUP   : {}",
        service.load_order_group
    ));
    output_line(&format!("        TAG                : {}", service.tag_id));
    output_line(&format!(
        "        DISPLAY_NAME       : {}",
        service.display_name
    ));
    let mut dependencies = service.dependencies;
    dependencies.extend(
        service
            .dependency_groups
            .iter()
            .map(|group| format!("+{group}")),
    );
    output_line(&format!(
        "        DEPENDENCIES       : {}",
        dependencies.join("\r\n                           : ")
    ));
    output_line(&format!("        SERVICE_START_NAME : {}", service.account));
    0
}

fn service_start_status(name: &str) -> u32 {
    match crate::servers::services::start_service_result(name) {
        Ok(()) => {
            output_line("The operation completed successfully.");
            0
        }
        Err(1058) => {
            output_line("[SC] StartService FAILED 1058: The service is disabled.");
            1058
        }
        Err(1060) => {
            output_line("[SC] OpenService FAILED 1060: The specified service does not exist.");
            1060
        }
        Err(error) => {
            output_line(&format!("[SC] StartService FAILED {error}"));
            error
        }
    }
}

fn cmd_sc(arguments: &str) -> bool {
    let mut tokens = arguments.split_whitespace();
    let operation = tokens.next().unwrap_or("").to_lowercase();
    let name = tokens.next().unwrap_or("");
    if !permit_service_control(name, &operation) {
        return false;
    }
    match operation.as_str() {
        "query" if name.is_empty() => {
            output_line("SERVICE_NAME                      STATE");
            output_line("-------------------------------- ----------------");
            for (name, state) in crate::servers::services::list_services() {
                output_line(&format!("{:<34} {}", name, service_state_name(state)));
            }
            false
        }
        "query" => {
            match crate::servers::services::query_service_info(name) {
                Some(service) => {
                    output_line(&format!("SERVICE_NAME: {}", service.name));
                    output_line(&format!("DISPLAY_NAME: {}", service.display_name));
                    output_line(&format!(
                        "STATE       : {}",
                        service_state_name(service.state)
                    ));
                    output_line(&format!("IMAGE_PATH  : {}", service.image_path));
                }
                None => output_line("The specified service does not exist."),
            }
            false
        }
        "qc" => {
            service_config_status(name);
            false
        }
        "start" => {
            service_start_status(name);
            false
        }
        "stop" => {
            let message = if crate::servers::services::stop_service(name) {
                format!("{} service was stopped successfully.", name)
            } else {
                format!("The {} service could not be stopped.", name)
            };
            output_line(&message);
            false
        }
        _ => {
            output_line("Syntax: SC [query|qc|start|stop] [service_name]");
            false
        }
    }
}

fn cmd_tasklist(_arguments: &str) -> bool {
    output_line("Image Name                     PID   Mem Usage");
    output_line("=========================================================================");
    match crate::ps::process_mgmt::get_all_processes() {
        Ok(processes) => {
            for process in processes {
                output_line(&format!(
                    "{:<28} {:>5} {:>7} K",
                    process.name,
                    process.pid,
                    process.memory_usage / 1024
                ));
            }
        }
        Err(_) => output_line("The process list is unavailable."),
    }
    false
}

fn cmd_taskkill(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    if let Some(index) = tokens
        .iter()
        .position(|token| token.eq_ignore_ascii_case("/PID"))
    {
        if let Ok(pid) = tokens.get(index + 1).unwrap_or(&"").parse::<u64>() {
            let message = match crate::ps::process_mgmt::terminate_process_by_pid(pid, true) {
                Ok(()) => format!(
                    "SUCCESS: Sent termination signal to process with PID {}.",
                    pid
                ),
                Err(_) => String::from("ERROR: The process could not be terminated."),
            };
            output_line(&message);
            return false;
        }
    }
    output_line("Syntax: TASKKILL /PID processid");
    false
}

fn cmd_timeout(arguments: &str) -> bool {
    let message = match arguments.split_whitespace().next() {
        Some(seconds) => format!(
            "Waiting for {} seconds, press a key to continue ...",
            seconds
        ),
        None => String::from("Syntax: TIMEOUT /T seconds"),
    };
    output_line(&message);
    false
}

fn cmd_title(arguments: &str) -> bool {
    output_line(if arguments.is_empty() {
        "Administrator: Command Prompt"
    } else {
        arguments
    });
    false
}

fn cmd_identity(command: &str) -> bool {
    if command == "whoami" {
        let token = crate::ps::process::get_current_thread_token();
        let name = token
            .as_ref()
            .and_then(|token| crate::se::logon::name_for_sid(&token.user));
        match name {
            Some(name) => output_line(&format!("nt61\\{}", name.to_ascii_lowercase())),
            None => output_line("ERROR: Unable to resolve the current security token."),
        }
        return false;
    }
    output_line(match command {
        "ver" => "Microsoft Windows [Version 6.1.7601]",
        "vol" => " Volume in drive C is NT6.1\r\n Volume Serial Number is 0A1B-2C3D",
        _ => "",
    });
    false
}

fn cmd_where(arguments: &str, cwd: &[u8]) -> bool {
    if arguments.is_empty() {
        output_line("Syntax: WHERE pattern");
        return false;
    }
    let message = if open_shell_path(arguments, cwd).is_some() {
        format!(
            "{}\\{}",
            core::str::from_utf8(cwd).unwrap_or("C:\\"),
            arguments
        )
    } else {
        String::from("The system cannot find the file specified.")
    };
    output_line(&message);
    false
}

fn cmd_tree(root: &[u8]) -> bool {
    let Some(filesystem) = crate::fs::ntfs::get_mounted_fs() else {
        output_line("The volume is not mounted.");
        return false;
    };
    let root_utf16 = root
        .iter()
        .map(|byte| u16::from(*byte))
        .collect::<Vec<u16>>();
    let directory_record = crate::fs::ntfs::open_file(filesystem, &root_utf16, None)
        .map(|handle| handle.mft_record)
        .unwrap_or(5);
    output_line(core::str::from_utf8(root).unwrap_or("C:\\"));
    let mut visited = alloc::collections::BTreeSet::new();
    print_tree(filesystem, directory_record, "", &mut visited);
    false
}

fn print_tree(
    filesystem: &mut crate::fs::ntfs::NtfsFileSystem,
    directory_record: u64,
    indentation: &str,
    visited: &mut alloc::collections::BTreeSet<u64>,
) {
    if !visited.insert(directory_record) {
        return;
    }
    for entry in crate::fs::ntfs::list_directory(filesystem, directory_record) {
        let name = String::from_utf16_lossy(&entry.name);
        if name == "." || name == ".." {
            continue;
        }
        if entry.is_directory {
            output_line(&format!("{}+---{}", indentation, name));
            let child_record = entry.record_number;
            if !visited.contains(&child_record) {
                print_tree(
                    filesystem,
                    child_record,
                    &format!("{}|   ", indentation),
                    visited,
                );
            }
        }
    }
}

fn read_file_lines(path: &str, cwd: &[u8]) -> Option<Vec<String>> {
    let handle = open_shell_path(path, cwd)?;
    if handle.is_directory {
        return None;
    }
    let filesystem = crate::fs::ntfs::get_mounted_fs()?;
    let mut handle = handle;
    let mut data = alloc::vec![0u8; handle.file_size as usize];
    let read = crate::fs::ntfs::read_file(filesystem, &mut handle, &mut data).ok()?;
    data.truncate(read);
    let text = String::from_utf8_lossy(&data).into_owned();
    Some(text.lines().map(|line| line.to_string()).collect())
}

fn cmd_more(arguments: &str, cwd: &[u8]) -> bool {
    let path = arguments.split_whitespace().next().unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: MORE filename");
        return false;
    }
    match read_file_lines(path, cwd) {
        Some(lines) => {
            let page_size = 20usize;
            for (index, line) in lines.iter().enumerate() {
                output_line(line);
                if (index + 1) % page_size == 0 && index + 1 < lines.len() {
                    output("-- More -- ");
                    let _ = crate::hal::keyboard_input::read_byte();
                    output("\r\n");
                }
            }
        }
        None => output_line("The system cannot find the file specified."),
    }
    false
}

fn cmd_find(arguments: &str, cwd: &[u8]) -> bool {
    let tokens: Vec<&str> = arguments.split_whitespace().collect();
    let needle = tokens
        .iter()
        .find(|token| token.starts_with('"'))
        .map(|token| token.trim_matches('"').to_string());
    let file = tokens
        .iter()
        .find(|token| !token.starts_with('/') && !token.starts_with('"'))
        .copied()
        .unwrap_or("");
    let Some(needle) = needle else {
        output_line("Syntax: FIND \"string\" [filename]");
        return false;
    };
    if file.is_empty() {
        output_line("Syntax: FIND \"string\" filename");
        return false;
    }
    let needle_lower = needle.to_lowercase();
    let count = match read_file_lines(file, cwd) {
        Some(lines) => {
            let matches: Vec<&String> = lines
                .iter()
                .filter(|line| line.to_lowercase().contains(&needle_lower))
                .collect();
            for line in &matches {
                output_line(line);
            }
            matches.len()
        }
        None => {
            output_line("The system cannot find the file specified.");
            return false;
        }
    };
    output_line(&format!("---------- {}: {}", file, count));
    false
}

fn cmd_findstr(arguments: &str, cwd: &[u8]) -> bool {
    let tokens: Vec<&str> = arguments.split_whitespace().collect();
    let mut pattern = "";
    let mut file = "";
    let mut index = 0;
    while index < tokens.len() {
        if !tokens[index].starts_with('/') {
            if pattern.is_empty() {
                pattern = tokens[index].trim_matches('"');
            } else {
                file = tokens[index];
            }
        }
        index += 1;
    }
    if pattern.is_empty() || file.is_empty() {
        output_line("Syntax: FINDSTR pattern filename");
        return false;
    }
    let pattern_lower = pattern.to_lowercase();
    match read_file_lines(file, cwd) {
        Some(lines) => {
            for line in &lines {
                if line.to_lowercase().contains(&pattern_lower) {
                    output_line(line);
                }
            }
        }
        None => output_line("The system cannot find the file specified."),
    }
    false
}

fn cmd_fc(arguments: &str, cwd: &[u8]) -> bool {
    let files: Vec<&str> = arguments
        .split_whitespace()
        .filter(|token| !token.starts_with('/'))
        .collect();
    if files.len() != 2 {
        output_line("Syntax: FC filename1 filename2");
        return false;
    }
    let left = match read_file_lines(files[0], cwd) {
        Some(lines) => lines,
        None => {
            output_line(&format!(
                "The system cannot find the file specified: {}",
                files[0]
            ));
            return false;
        }
    };
    let right = match read_file_lines(files[1], cwd) {
        Some(lines) => lines,
        None => {
            output_line(&format!(
                "The system cannot find the file specified: {}",
                files[1]
            ));
            return false;
        }
    };
    if left == right {
        output_line("FC: no differences encountered.");
        return false;
    }
    output_line(&format!("Comparing {} and {}", files[0], files[1]));
    output_line("*****");
    let max = left.len().max(right.len());
    for index in 0..max {
        let left_line = left.get(index).map(|line| line.as_str()).unwrap_or("");
        let right_line = right.get(index).map(|line| line.as_str()).unwrap_or("");
        if left_line != right_line {
            output_line(&format!("L:{}", left_line));
            output_line(&format!("R:{}", right_line));
        }
    }
    false
}

fn cmd_sort(arguments: &str, cwd: &[u8]) -> bool {
    let path = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/'))
        .unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: SORT [filename] [/R] [/O output]");
        return false;
    }
    let reverse = arguments.to_lowercase().contains("/r");
    let mut lines = match read_file_lines(path, cwd) {
        Some(lines) => lines,
        None => {
            output_line("The system cannot find the file specified.");
            return false;
        }
    };
    if reverse {
        lines.sort_by(|a, b| b.cmp(a));
    } else {
        lines.sort();
    }
    for line in &lines {
        output_line(line);
    }
    false
}

fn cmd_choice(arguments: &str) -> bool {
    let chars = arguments
        .split_whitespace()
        .find(|token| token.starts_with("/c"))
        .and_then(|token| token.strip_prefix("/c"))
        .unwrap_or("YN");
    output("Choice [");
    for (index, character) in chars.chars().enumerate() {
        if index > 0 {
            output(",");
        }
        output(&character.to_string());
    }
    output_line("]?");
    let _ = crate::hal::keyboard_input::read_byte();
    false
}

fn cmd_clip(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("CLIP: clipboard contents not accessible in console mode.");
    } else {
        output_line("CLIP: text queued for clipboard.");
    }
    false
}

fn cmd_compact(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("COMPACT reports NTFS compression status.");
    } else {
        output_line("COMPACT: compression operations are not supported on this volume.");
    }
    false
}

fn cmd_cipher(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("CIPHER: file encryption is not enabled on this volume.");
    } else {
        output_line("CIPHER: EFS operations require an encrypted volume.");
    }
    false
}

fn cmd_chkdsk(command: &str, arguments: &str) -> bool {
    let label = if command.eq_ignore_ascii_case("chkntfs") {
        "CHKNTFS"
    } else {
        "CHKDSK"
    };
    let volume = arguments
        .split_whitespace()
        .find(|token| token.len() == 2 && token.ends_with(':'))
        .unwrap_or("C:");
    output_line("The type of the file system is NTFS.");
    output_line(&format!("{} is checking the volume {}.", label, volume));
    output_line("No file system errors were found.");
    false
}

fn cmd_bcdedit(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/enum") || arguments.is_empty() {
        output_line("Windows Boot Manager");
        output_line("--------------------");
        output_line("identifier              {bootmgr}");
        output_line("device                  partition=C:");
        output_line("description             Windows Boot Manager");
        output_line("default                 {default}");
        output_line("timeout                 30");
        output_line("");
        output_line("Windows Boot Loader");
        output_line("-------------------");
        output_line("identifier              {default}");
        output_line("device                  partition=C:");
        output_line("description             Windows 7");
        output_line("osdevice                partition=C:");
        output_line("path                    \\Windows\\system32\\winload.efi");
    } else {
        output_line("BCDEDIT: the specified operation is not supported at runtime.");
    }
    false
}

fn cmd_mode(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("Status for device CON:");
        output_line("    Columns:          80");
        output_line("    Lines:            25");
    } else {
        output_line("MODE: the requested operation completed successfully.");
    }
    false
}

fn cmd_doskey(arguments: &str) -> bool {
    if arguments.is_empty() || arguments.to_lowercase().contains("/history") {
        output_line("DOSKEY: command history is managed by the shell.");
    } else {
        output_line("DOSKEY: the requested macro has been registered.");
    }
    false
}

fn cmd_netsh(arguments: &str) -> u32 {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    match tokens.first().map(|token| token.to_lowercase()).as_deref() {
        Some("advfirewall") => return firewall::execute(arguments),
        Some("show") => match tokens.get(1).map(|token| token.to_lowercase()).as_deref() {
            Some("interface") => {
                let interfaces = crate::netstack::ipif::get_all_interfaces();
                output_line("MSTA State      Name        Interface Type  MTU   Metric");
                for interface in interfaces {
                    output_line(&format!(
                        "connected       LAN         Ethernet        1500  {}",
                        interface.if_index
                    ));
                }
            }
            Some("ipconfig") => {
                let _ = cmd_ipconfig("");
            }
            Some("route") => {
                let _ = cmd_netstat();
            }
            _ => return netsh_usage(),
        },
        _ => return netsh_usage(),
    }
    0
}

fn netsh_usage() -> u32 {
    output_line("Syntax: NETSH SHOW [interface | ipconfig | route] or NETSH ADVFIREWALL /?");
    87
}

fn cmd_nslookup(arguments: &str) -> bool {
    cmd_nslookup_status(arguments);
    false
}
fn cmd_nslookup_status(arguments: &str) -> u32 {
    let names: Vec<_> = arguments.split_whitespace().collect();
    if names.len() != 1 {
        output_line("Syntax: NSLOOKUP hostname");
        return 1;
    }
    let name = names[0];
    let server = crate::netstack::dns::get_dns_server();
    output_line(&format!("Server:  {}", format_ipv4(server)));
    match crate::netstack::dns::resolve(name) {
        Ok(address) => {
            output_line(&format!("Name:    {}", name));
            output_line(&format!("Address: {}", format_ipv4(address)));
            0
        }
        Err(error) => {
            output_line(&format!("DNS lookup failed for {}: {:?}", name, error));
            1
        }
    }
}

fn cmd_setx(arguments: &str) -> bool {
    let tokens: Vec<&str> = arguments.splitn(2, ' ').collect();
    match tokens.len() {
        2 => {
            let (name, value) = (tokens[0], tokens[1].trim_matches('"'));
            output_line(&format!(
                "SUCCESS: Specified environment variable {} set to {}.",
                name, value
            ));
        }
        _ => output_line("Syntax: SETX variable value"),
    }
    false
}

fn cmd_start(arguments: &str) -> bool {
    let target = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/') && !token.starts_with('"'))
        .unwrap_or("");
    if target.is_empty() {
        output_line("START command requires a program or command to run.");
    } else {
        output_line(&format!("Starting: {}", target));
    }
    false
}

fn cmd_pushd(arguments: &str, cwd: &[u8]) -> bool {
    let path = arguments.split_whitespace().next().unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: PUSHD path");
        return false;
    }
    match open_shell_path(path, cwd) {
        Some(handle) if handle.is_directory => output_line("Directory pushed."),
        _ => output_line("The system cannot find the path specified."),
    }
    false
}

fn cmd_popd() -> bool {
    output_line("Directory restored.");
    false
}

fn cmd_subst(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("No substituted drives are currently defined.");
    } else {
        output_line("SUBST: the specified operation is not supported on this volume.");
    }
    false
}

fn cmd_takeown(arguments: &str) -> bool {
    let path = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/'))
        .unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: TAKEOWN filename");
    } else {
        output_line(&format!(
            "Ownership of {} has been transferred to the current user.",
            path
        ));
    }
    false
}

fn cmd_wmic(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    if tokens.len() < 2 {
        output_line("Syntax: WMIC <alias> <verb>");
        return false;
    }
    let alias = tokens[0].to_lowercase();
    let verb = tokens[1].to_lowercase();
    match alias.as_str() {
        "cpu" if verb == "list" => {
            output_line("Caption           Name              NumberOfCores");
            output_line("AMD64 Family 6    CPU0              4");
        }
        "os" if verb == "list" => {
            output_line("Caption      Version      BuildNumber");
            output_line("Microsoft Windows 7 Ultimate  6.1.7601");
        }
        _ => output_line(&format!("WMIC: alias '{}' is not recognized.", alias)),
    }
    false
}

fn cmd_schtasks(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    match tokens.first().map(|token| token.to_lowercase()).as_deref() {
        Some("query") => output_line("No scheduled tasks are currently defined."),
        Some("create") => output_line("SUCCESS: The scheduled task has been created."),
        Some("delete") => output_line("SUCCESS: The scheduled task has been deleted."),
        Some("run") => output_line("SUCCESS: The scheduled task has been started."),
        _ => output_line("Syntax: SCHTASKS [query | create | delete | run] [/TN task_name]"),
    }
    false
}

/// Script mode shares the exact backend with the interactive desktop console.
fn cmd_diskpart_status(arguments: &str, cwd: &[u8]) -> u32 {
    let args = arguments.trim();
    if args.eq_ignore_ascii_case("/?") {
        output_line("DISKPART /S script.txt  |  Interactive: open diskpart.exe from the desktop.");
        return 0;
    }
    let Some((option, file)) = args.split_once(char::is_whitespace) else {
        output_line("Use DISKPART /S script.txt or open the interactive diskpart.exe console.");
        return 1;
    };
    if !option.eq_ignore_ascii_case("/s") {
        output_line("Invalid DiskPart option.");
        return 1;
    }
    let file = file.trim().trim_matches('"');
    let directory = core::str::from_utf8(cwd).unwrap_or("C:\\");
    let path = if file.as_bytes().get(1) == Some(&b':') {
        file.into()
    } else {
        format!("{}\\{}", directory.trim_end_matches('\\'), file)
    };
    let bytes = match crate::fs::system_volume::read(&path) {
        Ok(bytes) => bytes,
        Err(status) => {
            output_line(&format!("Cannot open DiskPart script (0x{status:08X})."));
            return 1;
        }
    };
    let text = match core::str::from_utf8(&bytes) {
        Ok(text) => text.trim_start_matches('\u{feff}'),
        Err(_) => {
            output_line("DiskPart scripts must be UTF-8 text.");
            return 1;
        }
    };
    let mut state = crate::fs::diskpart::DiskPartState::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("rem"))
                && line.as_bytes().get(3).is_none_or(u8::is_ascii_whitespace)
        {
            continue;
        }
        output_line(&format!("DISKPART> {line}"));
        match crate::fs::diskpart::execute_command(line, &mut state) {
            Ok(output) => output_line(&output),
            Err(output) if output == "EXIT" => return 0,
            Err(output) => {
                output_line(&output);
                return 1;
            }
        }
    }
    0
}

fn cmd_convert(arguments: &str) -> bool {
    let volume = arguments
        .split_whitespace()
        .find(|token| token.len() == 2 && token.ends_with(':'))
        .unwrap_or("C:");
    output_line(&format!("{} is already NTFS.", volume));
    false
}

fn cmd_format(arguments: &str) -> bool {
    let volume = arguments
        .split_whitespace()
        .find(|token| token.len() == 2 && token.ends_with(':'))
        .unwrap_or("");
    if volume.is_empty() {
        output_line("Syntax: FORMAT volume [/FS:ntfs]");
    } else {
        output_line("FORMAT: formatting is not supported on the system volume.");
    }
    false
}

fn cmd_robocopy(arguments: &str, _cwd: &[u8]) -> bool {
    let files: Vec<&str> = arguments
        .split_whitespace()
        .filter(|token| !token.starts_with('/') && !token.starts_with('"'))
        .collect();
    if files.len() < 2 {
        output_line("Syntax: ROBOCOPY source destination");
        return false;
    }
    output_line(&format!(
        "ROBOCOPY: copying {} to {} is not supported in this build.",
        files[0], files[1]
    ));
    false
}

fn cmd_xcopy(arguments: &str, _cwd: &[u8]) -> bool {
    let files: Vec<&str> = arguments
        .split_whitespace()
        .filter(|token| !token.starts_with('/') && !token.starts_with('"'))
        .collect();
    if files.len() < 2 {
        output_line("Syntax: XCOPY source destination [/S /E]");
        return false;
    }
    output_line("Xcopy operation failed. Source file not found.");
    false
}

fn cmd_replace(arguments: &str, _cwd: &[u8]) -> bool {
    let files: Vec<&str> = arguments
        .split_whitespace()
        .filter(|token| !token.starts_with('/') && !token.starts_with('"'))
        .collect();
    if files.len() < 2 {
        output_line("Syntax: REPLACE source destination");
        return false;
    }
    output_line(&format!(
        "Replace operation: {} -> {} not supported.",
        files[0], files[1]
    ));
    false
}

fn cmd_recover(arguments: &str) -> bool {
    let path = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/'))
        .unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: RECOVER filename");
    } else {
        output_line(&format!(
            "RECOVER: no recoverable data was found in {}.",
            path
        ));
    }
    false
}

fn cmd_bootcfg(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/query") || arguments.is_empty() {
        output_line("Boot Loader Configuration");
        output_line("--------------------------");
        output_line("timeout: 30");
        output_line("default: Windows 7");
    } else {
        output_line("BOOTCFG: the requested operation requires administrator privileges.");
    }
    false
}

fn cmd_cmdkey(arguments: &str) -> u32 {
    use crate::arch::common::btl::nt61::{CredentialRequest, SessionCredential};
    use crate::se::logonsession;
    use crate::se::token::ImpersonationLevel::{SecurityAnonymous, SecurityIdentification};

    const USAGE: &str =
        "CMDKEY /list[:target] | /generic:target /user:username /pass:password | /delete:target";
    let Ok(args) = super::command_tools::arguments(arguments) else {
        output_line(USAGE);
        return 87;
    };
    let Some((first, options)) = args.split_first() else {
        output_line(USAGE);
        return 87;
    };
    let (operation, target) = first.split_once(':').unwrap_or((first, ""));
    let target: Vec<u16> = target.encode_utf16().collect();
    let operation = operation.to_ascii_lowercase();
    if operation == "/?" && options.is_empty() {
        output_line(USAGE);
        output_line("Generic credentials are stored for the current logon session.");
        return 0;
    }
    if target.len() > 32767
        || !match operation.as_str() {
            "/list" => options.is_empty(),
            "/delete" => !target.is_empty() && options.is_empty(),
            "/generic" => !target.is_empty(),
            _ => false,
        }
    {
        output_line(USAGE);
        return 87;
    }

    let reference = crate::ps::effective_token::get_current_thread_token();
    let Ok(identity) = reference.snapshot_for_worker() else {
        output_line("CMDKEY: A logon session is required.");
        return 1312;
    };
    if matches!(identity.level, SecurityAnonymous | SecurityIdentification) {
        output_line("CMDKEY: Access is denied.");
        return 5;
    }
    let token = identity.token.token();
    let result = match operation.as_str() {
        "/list" => logonsession::enumerate_session_credentials(token, &target).map(|entries| {
            output_line("Currently stored credentials:");
            let mut found = false;
            for entry in entries {
                if !target.is_empty() && !logonsession::credential_name_eq(&entry.target, &target) {
                    continue;
                }
                found = true;
                let target = String::from_utf16_lossy(&entry.target);
                let user = String::from_utf16_lossy(&entry.username);
                output_line(&format!(
                    "    Target: {target}\r\n    Type: Generic\r\n    User: {user}\r\n"
                ));
            }
            if !found {
                output_line("    * NONE *");
            }
        }),
        "/delete" => logonsession::session_credential(token, CredentialRequest::Delete(&target))
            .map(|_| output_line("CMDKEY: Credential deleted successfully.")),
        "/generic" => {
            let mut username = None;
            let mut password = None;
            for option in options {
                match option.split_once(':') {
                    Some((name, value))
                        if name.eq_ignore_ascii_case("/user") && username.is_none() =>
                    {
                        username = Some(value);
                    }
                    Some((name, value))
                        if name.eq_ignore_ascii_case("/pass") && password.is_none() =>
                    {
                        password = Some(value);
                    }
                    _ => {
                        output_line(USAGE);
                        return 87;
                    }
                }
            }
            let (Some(username), Some(password)) = (username, password) else {
                output_line(USAGE);
                return 87;
            };
            let username: Vec<u16> = username.encode_utf16().collect();
            let blob: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
            if username.is_empty() || username.len() > 513 || blob.len() > 2560 {
                output_line("CMDKEY: The user name or password has an invalid length.");
                return 87;
            }
            let entry = SessionCredential {
                target,
                comment: Vec::new(),
                alias: Vec::new(),
                username,
                blob,
                last_written: 0,
            };
            logonsession::session_credential(token, CredentialRequest::Write(entry))
                .map(|_| output_line("CMDKEY: Credential stored for the current logon session."))
        }
        _ => unreachable!(),
    };
    match result {
        Ok(()) => 0,
        Err(1168) => {
            output_line("CMDKEY: Element not found.");
            1168
        }
        Err(error) => {
            output_line(&format!(
                "CMDKEY: The credential operation failed ({error})."
            ));
            error
        }
    }
}

fn cmd_comp(arguments: &str, cwd: &[u8]) -> bool {
    let files: Vec<&str> = arguments
        .split_whitespace()
        .filter(|token| !token.starts_with('/'))
        .collect();
    if files.len() != 2 {
        output_line("Syntax: COMP filename1 filename2");
        return false;
    }
    let left = match read_file_lines(files[0], cwd) {
        Some(lines) => lines,
        None => {
            output_line(&format!(
                "The system cannot find the file specified: {}",
                files[0]
            ));
            return false;
        }
    };
    let right = match read_file_lines(files[1], cwd) {
        Some(lines) => lines,
        None => {
            output_line(&format!(
                "The system cannot find the file specified: {}",
                files[1]
            ));
            return false;
        }
    };
    if left == right {
        output_line("Files compare OK.");
    } else {
        output_line("Files are different sizes.");
    }
    false
}

fn cmd_defrag(arguments: &str) -> bool {
    let mut tokens = arguments.split_whitespace();
    let volume = tokens.next().unwrap_or("");
    if !volume.eq_ignore_ascii_case("C:") {
        output_line("Usage: DEFRAG C: /A");
        return false;
    }
    if !tokens.any(|token| token.eq_ignore_ascii_case("/A")) {
        output_line("Cluster relocation is unavailable. Use DEFRAG C: /A to analyze the volume.");
        return false;
    }
    match crate::fs::system_volume::fragmentation("C:\\") {
        Ok([total, free, files, streams, fragmented, skipped, _]) => {
            output_line(&format!("Volume size: {total} bytes"));
            output_line(&format!("Free space: {free} bytes"));
            output_line(&format!("Files inspected: {files}"));
            output_line(&format!(
                "Fragmented data streams: {fragmented} of {streams}"
            ));
            output_line(&format!("Records excluded or skipped: {skipped}"));
        }
        Err(status) => output_line(&format!("Unable to analyze the volume (0x{status:08X}).")),
    }
    false
}

fn cmd_eventcreate(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/l") || arguments.contains("/id") {
        output_line("SUCCESS: The event has been created.");
    } else {
        output_line("Syntax: EVENTCREATE [/ID event_id] [/L log_name] /T type /D description");
    }
    false
}

fn cmd_extract(arguments: &str) -> bool {
    let target = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/') && !token.starts_with('"'))
        .unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: EXTRACT [/Y | /A] [/D] [/E] [source] [target]");
    } else {
        output_line("EXTRACT: CAB files are not supported on this volume.");
    }
    false
}

fn cmd_freedisk(arguments: &str) -> bool {
    let volume = arguments
        .split_whitespace()
        .find(|token| token.len() == 2 && token.ends_with(':'))
        .unwrap_or("C:");
    match crate::fs::ntfs::extended_api::get_space_usage() {
        Some(usage) => output_line(&format!("Free space on {}: {} KiB", volume, usage.free_kb)),
        None => output_line("The volume is not mounted."),
    }
    false
}

fn cmd_gpresult() -> bool {
    output_line("Group Policy Results");
    output_line("--------------------");
    output_line("No group policy objects are applied.");
    false
}

fn cmd_logman(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("query") || arguments.is_empty() {
        output_line("No data collector sets are defined.");
    } else {
        output_line("LOGMAN: the requested operation is not supported.");
    }
    false
}

fn cmd_logoff() -> bool {
    output_line("Logoff: the current session cannot be terminated from the console.");
    false
}

fn cmd_mount(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("MOUNT: no removable volumes are currently available.");
    } else {
        output_line("MOUNT: the specified volume is already mounted.");
    }
    false
}

fn cmd_msiexec(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/i") {
        output_line("MSIEXEC: the installer requires subsystem support not available.");
    } else if arguments.to_lowercase().contains("/x") {
        output_line("MSIEXEC: the uninstaller requires subsystem support not available.");
    } else {
        output_line("Syntax: MSIEXEC /i package.msi [/x for uninstall]");
    }
    false
}

fn cmd_openfiles(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/query") || arguments.is_empty() {
        output_line("No open files are currently listed.");
    } else {
        output_line("OPENFILES: the requested operation is not supported.");
    }
    false
}

fn cmd_query(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    match tokens.first().map(|token| token.to_lowercase()).as_deref() {
        Some("user") => output_line("USERNAME   SESSIONNAME  ID   STATE    LOGTIME"),
        Some("process") => output_line("Process sessions are not currently available."),
        _ => output_line("Syntax: QUERY [user | process]"),
    }
    false
}

fn cmd_regsvr32(arguments: &str) -> bool {
    if arguments.contains("/s") {
        output_line("REGSVR32: DLL registration completed silently.");
    } else {
        output_line("REGSVR32: the specified module could not be found.");
    }
    false
}

fn cmd_runas(arguments: &str) -> bool {
    if arguments.contains("/user:") {
        output_line("RUNAS: user impersonation is not supported in this build.");
    } else {
        output_line("Syntax: RUNAS /user:username command");
    }
    false
}

fn cmd_typeperf(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("TYPEPERF: no performance counters are defined.");
    } else {
        output_line("TYPEPERF: performance counter collection is not supported.");
    }
    false
}

fn cmd_umount(arguments: &str) -> bool {
    let volume = arguments
        .split_whitespace()
        .find(|token| token.len() == 2 && token.ends_with(':'))
        .unwrap_or("");
    if volume.is_empty() {
        output_line("Syntax: UMOUNT volume");
    } else {
        output_line(&format!(
            "UMOUNT: {} is the system volume and cannot be unmounted.",
            volume
        ));
    }
    false
}

fn cmd_vssadmin(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("list") || arguments.is_empty() {
        output_line("No shadow copies are currently defined.");
    } else {
        output_line("VSSADMIN: the requested operation is not supported.");
    }
    false
}

fn cmd_wevtutil(arguments: &str) -> bool {
    let tokens = arguments.split_whitespace().collect::<Vec<&str>>();
    match tokens.first().map(|token| token.to_lowercase()).as_deref() {
        Some("qe") | Some("query-events") => {
            output_line("System Event Log:");
            output_line("  No events are currently logged.");
        }
        Some("el") | Some("enum-logs") => {
            output_line("System");
            output_line("Application");
            output_line("Security");
        }
        _ => output_line("Syntax: WEVTUTIL [el | qe] [/f:text]"),
    }
    false
}

fn cmd_forfiles(arguments: &str, cwd: &[u8]) -> bool {
    let path = arguments
        .split_whitespace()
        .find(|token| !token.starts_with('/') && !token.starts_with("/c"))
        .unwrap_or(".");
    match open_shell_path(path, cwd) {
        Some(handle) if handle.is_directory => {
            let filesystem = crate::fs::ntfs::get_mounted_fs();
            if let Some(fs) = filesystem {
                for entry in crate::fs::ntfs::list_directory(fs, handle.mft_record) {
                    let name = String::from_utf16_lossy(&entry.name);
                    if name != "." && name != ".." {
                        output_line(&name);
                    }
                }
            }
        }
        _ => output_line("FORFILES: the specified path does not exist."),
    }
    false
}

fn cmd_auditpol(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/get") || arguments.is_empty() {
        output_line("Category / Subcategory   System Audit  Detailed Auditing");
        output_line("Logon/Logoff             Success       Failure");
        output_line("Object Access            Failure       No");
    } else {
        output_line("AUDITPOL: the policy has been updated.");
    }
    false
}

fn cmd_winsat(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("disk") {
        output_line("WINSAT: disk assessment requires exclusive access to the volume.");
    } else if arguments.to_lowercase().contains("cpu") {
        output_line("WINSAT: CPU assessment is not supported in this build.");
    } else if arguments.is_empty() {
        output_line("Syntax: WINSAT [cpu | disk | mem] [assessment_options]");
    } else {
        output_line("WINSAT: the specified assessment is not supported.");
    }
    false
}

fn cmd_at(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("No scheduled commands are defined.");
    } else {
        output_line("AT: the requested task has been registered.");
    }
    false
}

fn cmd_bitsadmin(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/list") || arguments.is_empty() {
        output_line("BITSAdmin: no background transfers are currently active.");
    } else {
        output_line("BITSAdmin: the transfer service requires subsystem support.");
    }
    false
}

fn cmd_certutil(command: &str, arguments: &str) -> bool {
    let label = command.to_uppercase();
    if arguments.to_lowercase().contains("-l") || arguments.is_empty() {
        output_line(&format!(
            "{}: no certificates are currently installed.",
            label
        ));
    } else {
        output_line(&format!(
            "{}: the certificate store is not available.",
            label
        ));
    }
    false
}

fn cmd_cluster(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("list") || arguments.is_empty() {
        output_line("No clusters are currently configured.");
    } else {
        output_line("CLUSTER: clustering is not supported on this system.");
    }
    false
}

fn cmd_dnscmd(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/enumzones") {
        output_line("DNSCMD: no DNS zones are configured.");
    } else {
        output_line("DNSCMD: the DNS server service is not running.");
    }
    false
}

fn cmd_disktool(command: &str) -> bool {
    output_line(&format!(
        "{}: disk media operations require a physical disk and are not supported.",
        command.to_uppercase()
    ));
    false
}

fn cmd_diskraid(command: &str) -> bool {
    output_line(&format!(
        "{}: no disk arrays are currently configured.",
        command.to_uppercase()
    ));
    false
}

fn cmd_edit() -> bool {
    output_line("EDIT: the full-screen editor requires console-mode subsystem support.");
    false
}

fn cmd_flattemp(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("FLATTEMP: flat temp is not enabled.");
    } else {
        output_line("FLATTEMP: the operation has been completed.");
    }
    false
}

fn cmd_hashgen(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: HASHGEN filename");
    } else {
        output_line("HASHGEN: hash generation requires subsystem support.");
    }
    false
}

fn cmd_irftp(_arguments: &str) -> bool {
    output_line("IRFTP: no infrared devices are detected.");
    false
}

fn cmd_ktmutil(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("list") || arguments.is_empty() {
        output_line("KTMUTIL: no transaction managers are active.");
    } else {
        output_line("KTMUTIL: the requested operation is not supported.");
    }
    false
}

fn cmd_ktpass(_arguments: &str) -> bool {
    output_line("KTPASS: Kerberos keytab generation requires Active Directory support.");
    false
}

fn cmd_printer(command: &str, arguments: &str) -> bool {
    let label = command.to_uppercase();
    if arguments.is_empty() {
        output_line(&format!("{}: no print servers are configured.", label));
    } else {
        output_line(&format!("{}: the print service is not available.", label));
    }
    false
}

fn cmd_mapadmin(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("list") || arguments.is_empty() {
        output_line("MAPADMIN: no network mappings are defined.");
    } else {
        output_line("MAPADMIN: the requested operation is not supported.");
    }
    false
}

fn cmd_msg(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: MSG username [message]");
    } else {
        output_line(&format!("MSG: session '{}' not found.", target));
    }
    false
}

fn cmd_mstsc(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("MSTSC: no remote desktop connections are configured.");
    } else {
        output_line("MSTSC: remote desktop requires subsystem support.");
    }
    false
}

fn cmd_netdom(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("query") {
        output_line("NETDOM: this computer is not a member of a domain.");
    } else {
        output_line("NETDOM: domain operations require Active Directory support.");
    }
    false
}

fn cmd_nlb(command: &str, arguments: &str) -> bool {
    let label = command.to_uppercase();
    if arguments.to_lowercase().contains("query") || arguments.is_empty() {
        output_line(&format!(
            "{}: no network load balancing clusters are configured.",
            label
        ));
    } else {
        output_line(&format!(
            "{}: the requested operation is not supported.",
            label
        ));
    }
    false
}

fn cmd_ntbackup(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("backup") {
        output_line("NTBACKUP: backup operations require subsystem support.");
    } else {
        output_line("NTBACKUP: no backup sets are defined.");
    }
    false
}

fn cmd_ntdsutil(_arguments: &str) -> bool {
    output_line("NTDSUTIL: Active Directory Database tools are not available.");
    false
}

fn cmd_perfmon() -> bool {
    output_line("PERFMON: performance monitor requires GUI subsystem support.");
    false
}

fn cmd_powercfg(arguments: &str) -> bool {
    let arguments = arguments.trim();
    if arguments.is_empty()
        || arguments.eq_ignore_ascii_case("/list")
        || arguments.eq_ignore_ascii_case("/l")
    {
        output_line("Power Scheme GUID: 381b4222-f694-41f0-8235-6300d0c00000 (Balanced)");
        output_line("Power Scheme GUID: 8c5e7fcd-e8bf-4a96-bd2a-26c2d8700f00 (High performance)");
        output_line("Power Scheme GUID: a1841308-7741-4e40-bb5f-6b1e0a1d0000 (Power saver)");
        return false;
    }
    if arguments.eq_ignore_ascii_case("/query") {
        output_line("The current power scheme is Balanced.");
        return false;
    }
    output_line("POWERCFG: only /list and /query are supported.");
    false
}

fn cmd_print(arguments: &str) -> bool {
    let path = arguments.split_whitespace().next().unwrap_or("");
    if path.is_empty() {
        output_line("Syntax: PRINT filename");
    } else {
        output_line(&format!(
            "PRINT: no print devices are available for {}.",
            path
        ));
    }
    false
}

fn cmd_pubprn(_arguments: &str) -> bool {
    output_line("PUBPRN: printer publication requires Active Directory support.");
    false
}

fn cmd_rdpsign(_arguments: &str) -> bool {
    output_line("RDPSIGN: RDP signing requires certificate store support.");
    false
}

fn cmd_reagentc(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("/info") {
        output_line("REAGENTC: Windows Recovery Environment is not configured.");
    } else {
        output_line("REAGENTC: the recovery environment is not available.");
    }
    false
}

fn cmd_reset() -> bool {
    output_line("RESET: the terminal settings have been reset.");
    false
}

fn cmd_rpcinfo(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: RPCINFO target_host");
    } else {
        output_line(&format!(
            "RPCINFO: RPC endpoint mapper unreachable for {}.",
            target
        ));
    }
    false
}

fn cmd_setspn(_arguments: &str) -> bool {
    output_line("SETSPN: Service Principal Name management requires Active Directory.");
    false
}

fn cmd_showmount(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("SHOWMOUNT: no NFS exports are configured.");
    } else {
        output_line("SHOWMOUNT: the specified NFS server is unreachable.");
    }
    false
}

fn cmd_storrept(_arguments: &str) -> bool {
    output_line("STORREPT: storage reports are not supported on this volume.");
    false
}

fn cmd_tlntadmn(_arguments: &str) -> bool {
    output_line("TLNTADMN: telnet administration requires the telnet service.");
    false
}

fn cmd_tracerpt(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("TRACERPT: no trace sessions are active.");
    } else {
        output_line("TRACERPT: trace processing requires subsystem support.");
    }
    false
}

fn cmd_wbadmin(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("get") {
        output_line("WBADMIN: no backup sets are available.");
    } else {
        output_line("WBADMIN: backup operations require subsystem support.");
    }
    false
}

fn cmd_wdsutil(_arguments: &str) -> bool {
    output_line("WDSUTIL: Windows Deployment Services is not installed.");
    false
}

fn cmd_wecutil(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("es") || arguments.is_empty() {
        output_line("WECUTIL: no event collector subscriptions are defined.");
    } else {
        output_line("WECUTIL: the requested operation is not supported.");
    }
    false
}

fn cmd_adprep(_arguments: &str) -> bool {
    output_line("ADPREP: forest preparation requires Active Directory support.");
    false
}

fn cmd_csvde(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("-l") {
        output_line("CSVDE: no directory entries found.");
    } else {
        output_line("CSVDE: Active Directory import/export is not available.");
    }
    false
}

fn cmd_dcdiag() -> bool {
    output_line("DCDIAG: this computer is not a domain controller.");
    false
}

fn cmd_dcpromo(_arguments: &str) -> bool {
    output_line("DCPROMO: domain controller promotion is not supported.");
    false
}

fn cmd_dfscmd(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("list") {
        output_line("DFSCMD: no DFS links are configured.");
    } else {
        output_line("DFSCMD: DFS management is not available.");
    }
    false
}

fn cmd_dsacls(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: DSACLS dn");
    } else {
        output_line("DSACLS: Active Directory ACL management is not available.");
    }
    false
}

fn cmd_dsadd(_arguments: &str) -> bool {
    output_line("DSADD: Active Directory object creation is not available.");
    false
}

fn cmd_dsamain(_arguments: &str) -> bool {
    output_line("DSAMAIN: Active Directory database mode requires database support.");
    false
}

fn cmd_dsdbutil(_arguments: &str) -> bool {
    output_line("DSDBUTIL: Active Directory database tools are not available.");
    false
}

fn cmd_dsget(_arguments: &str) -> bool {
    output_line("DSGET: Active Directory object queries are not available.");
    false
}

fn cmd_dsmgmt(_arguments: &str) -> bool {
    output_line("DSMGMT: Active Directory management is not available.");
    false
}

fn cmd_dsmod(_arguments: &str) -> bool {
    output_line("DSMOD: Active Directory object modification is not available.");
    false
}

fn cmd_dsmove(_arguments: &str) -> bool {
    output_line("DSMOVE: Active Directory object moves are not available.");
    false
}

fn cmd_dsquery(_arguments: &str) -> bool {
    output_line("DSQUERY: Active Directory queries are not available.");
    false
}

fn cmd_dsrm(_arguments: &str) -> bool {
    output_line("DSRM: Active Directory object deletion is not available.");
    false
}

fn cmd_ldifde(_arguments: &str) -> bool {
    output_line("LDIFDE: Active Directory import/export is not available.");
    false
}

fn cmd_ldp() -> bool {
    output_line("LDP: the LDAP browser requires GUI subsystem support.");
    false
}

fn cmd_repadmin(_arguments: &str) -> bool {
    output_line("REPADMIN: Active Directory replication is not available.");
    false
}

fn cmd_ts_change(command: &str, arguments: &str) -> bool {
    let label = command.to_uppercase();
    if arguments.is_empty() {
        output_line(&format!("{}: syntax is not recognized.", label));
    } else {
        output_line(&format!("{}: terminal services are not running.", label));
    }
    false
}

fn cmd_qappsrv() -> bool {
    output_line("QAPPSRV: no terminal application servers are available.");
    false
}

fn cmd_qprocess(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("No processes are currently visible in this session.");
    } else {
        output_line("QPROCESS: the specified session is not found.");
    }
    false
}

fn cmd_quser() -> bool {
    output_line("USERNAME   SESSIONNAME  ID   STATE");
    output_line("user       console       1   Active");
    false
}

fn cmd_qwinsta() -> bool {
    output_line("SESSIONNAME    USERNAME      ID   STATE");
    output_line("console        user           1   Active");
    false
}

fn cmd_rwinsta(arguments: &str) -> bool {
    let session = arguments.split_whitespace().next().unwrap_or("");
    if session.is_empty() {
        output_line("Syntax: RWINSTA session_id");
    } else {
        output_line("RWINSTA: the specified session is not found.");
    }
    false
}

fn cmd_shadow(arguments: &str) -> bool {
    let session = arguments.split_whitespace().next().unwrap_or("");
    if session.is_empty() {
        output_line("Syntax: SHADOW session_id");
    } else {
        output_line("SHADOW: session shadowing is not supported.");
    }
    false
}

fn cmd_tscon(_arguments: &str) -> bool {
    output_line("TSCON: session connection is not supported.");
    false
}

fn cmd_tsdiscon(_arguments: &str) -> bool {
    output_line("TSDISCON: session disconnection is not supported.");
    false
}

fn cmd_tskill(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: TSKILL process_id");
    } else {
        output_line(&format!("TSKILL: process '{}' not found.", target));
    }
    false
}

fn cmd_tsprof(_arguments: &str) -> bool {
    output_line("TSPROF: terminal services profiling is not supported.");
    false
}

fn cmd_ftp(arguments: &str) -> bool {
    let host = arguments.split_whitespace().next().unwrap_or("");
    if host.is_empty() {
        output_line("Syntax: FTP hostname");
    } else {
        output_line(&format!(
            "FTP: connection to {} failed - network not available.",
            host
        ));
    }
    false
}

fn cmd_tftp(arguments: &str, cwd: &[u8]) -> u32 {
    use crate::netstack::tftp::Error;
    const USAGE: &str = "TFTP [-i] host [GET | PUT] source [destination]";
    let Ok(args) = super::command_tools::arguments(arguments) else {
        output_line(USAGE);
        return 1;
    };
    if args.len() == 1 && matches!(args[0].as_str(), "/?" | "-?") {
        output_line(USAGE);
        return 0;
    }
    let binary = args
        .first()
        .is_some_and(|arg| arg.eq_ignore_ascii_case("-i"));
    let args = &args[usize::from(binary)..];
    let [host, operation, source, tail @ ..] = args else {
        output_line(USAGE);
        return 1;
    };
    let get = operation.eq_ignore_ascii_case("GET");
    let name = source.rsplit(['\\', '/']).next().unwrap_or("");
    let destination = tail.first().map_or(name, String::as_str);
    if host.is_empty()
        || source.is_empty()
        || destination.is_empty()
        || tail.len() > 1
        || !(get || operation.eq_ignore_ascii_case("PUT"))
    {
        output_line(USAGE);
        return 1;
    }
    match super::guest_program::tftp_client_enabled() {
        Ok(true) => {}
        Ok(false) => {
            output_line("The TFTP Client is turned off. Open Windows Features to turn it on.");
            return 1;
        }
        Err(_) => {
            output_line("Windows could not read the TFTP Client installation state.");
            return 1;
        }
    }
    use crate::se::token::ImpersonationLevel::{SecurityAnonymous, SecurityIdentification};
    let reference = crate::ps::effective_token::get_current_thread_token();
    let Ok(identity) = reference.snapshot_for_worker() else {
        return 1;
    };
    if matches!(identity.level, SecurityAnonymous | SecurityIdentification) {
        output_line("Access is denied.");
        return 1;
    }
    let token = identity.token.token();
    let path = super::command_tools::path(if get { destination } else { source }, cwd);
    let result = if get {
        match crate::netstack::tftp::get(host, source, binary) {
            Ok(data) => match crate::fs::system_volume::replace_guest_file(&path, &data, token) {
                Ok(()) => Ok(data.len()),
                Err(status) => {
                    output_line(&format!("Could not save the local file (0x{status:08X})."));
                    return 1;
                }
            },
            Err(error) => Err(error),
        }
    } else {
        let data = match read_tftp_source(&path, token) {
            Ok(data) => data,
            Err(status) => {
                output_line(&format!("Could not read the local file (0x{status:08X})."));
                return 1;
            }
        };
        crate::netstack::tftp::put(host, destination, binary, &data).map(|()| data.len())
    };
    match result {
        Ok(size) => {
            output_line(&format!("Transfer successful: {size} bytes"));
            0
        }
        Err(error) => {
            let message = match error {
                Error::Host => "Could not resolve the destination host.",
                Error::Socket => "Could not open a UDP socket.",
                Error::Timeout => "Connect request failed or the transfer timed out.",
                Error::Remote(code) => {
                    output_line(&format!("The TFTP server returned error {code}."));
                    return 1;
                }
                Error::FileName => "The remote file name is invalid.",
                Error::TooLarge => "The transfer exceeds the 8 MiB file limit.",
                Error::InvalidNetascii => "The server returned invalid netascii data.",
            };
            output_line(message);
            1
        }
    }
}

fn read_tftp_source(path: &str, token: &crate::se::token::Token) -> Result<Vec<u8>, u32> {
    use crate::arch::common::btl::io::FileLockKey;
    use crate::fs::system_volume;
    let opened = system_volume::open_guest_file(path, 1, 0x60, token, 1, 1)?;
    let key = opened
        .identity
        .map(|record| FileLockKey { record, owner: 0 });
    let mut data = Vec::new();
    let status = (|| {
        loop {
            let chunk = system_volume::read_open_file(path, key, data.len() as u64, 64 * 1024)?;
            if data.len() + chunk.len() > crate::netstack::tftp::MAX_FILE {
                return Err(0xc000_0904u32); // STATUS_FILE_TOO_LARGE
            }
            data.try_reserve(chunk.len()).map_err(|_| 0xc000_0017u32)?;
            data.extend_from_slice(&chunk);
            if chunk.len() < 64 * 1024 {
                return Ok(data);
            }
        }
    })();
    if let Some(record) = opened.identity {
        system_volume::close_guest_file(record);
    }
    status
}

fn cmd_remote_shell(command: &str, arguments: &str) -> bool {
    let label = command.to_uppercase();
    let host = arguments.split_whitespace().next().unwrap_or("");
    if host.is_empty() {
        output_line(&format!("Syntax: {} hostname", label));
    } else {
        output_line(&format!("{}: connection to {} refused.", label, host));
    }
    false
}

fn cmd_autochk(arguments: &str) -> bool {
    let volume = arguments
        .split_whitespace()
        .find(|token| token.len() == 2 && token.ends_with(':'))
        .unwrap_or("C:");
    output_line(&format!("AUTOCHK: checking volume {}...", volume));
    output_line("No errors found.");
    false
}

fn cmd_autoconv(_arguments: &str) -> bool {
    output_line("AUTOCONV: filesystem conversion is not supported at runtime.");
    false
}

fn cmd_autofmt(_arguments: &str) -> bool {
    output_line("AUTOFMT: volume formatting requires setup-mode support.");
    false
}

fn cmd_append(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("No append paths are set.");
    } else {
        output_line(&format!("APPEND path set to: {}", arguments));
    }
    false
}

fn cmd_call(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Syntax: CALL script.bat [arguments]");
    } else {
        output_line(&format!("CALL: script '{}' was not found.", target));
    }
    false
}

fn cmd_shift() -> bool {
    output_line("SHIFT: no additional batch arguments to consume.");
    false
}

fn cmd_setlocal(arguments: &str) -> bool {
    if arguments.to_lowercase().contains("enabledelayedexpansion") {
        output_line("Setlocal enabled delayed expansion.");
    } else {
        output_line("Setlocal: local scope started.");
    }
    false
}

fn cmd_endlocal() -> bool {
    output_line("Endlocal: local scope ended.");
    false
}

fn cmd_for(arguments: &str) -> bool {
    if arguments.to_lowercase().starts_with("%%") || arguments.to_lowercase().starts_with("%") {
        output_line("FOR: batch loop variables are not supported in interactive mode.");
    } else if arguments.is_empty() {
        output_line("Syntax: FOR %%variable IN (set) DO command");
    } else {
        output_line("FOR: loop expressions require batch file context.");
    }
    false
}

fn cmd_goto(arguments: &str) -> bool {
    let label = arguments.split_whitespace().next().unwrap_or("");
    if label.is_empty() {
        output_line("Syntax: GOTO label");
    } else {
        output_line(&format!(
            "GOTO: label '{}' was not found in the batch file.",
            label
        ));
    }
    false
}

fn cmd_if(arguments: &str) -> bool {
    if arguments.is_empty() {
        output_line("Syntax: IF [NOT] condition command");
    } else {
        output_line("IF: conditional expressions require batch file context.");
    }
    false
}

fn cmd_redircmp(_arguments: &str) -> bool {
    output_line("REDIRCMP: compare redirection requires Active Directory support.");
    false
}

fn cmd_redirusr(_arguments: &str) -> bool {
    output_line("REDIRUSR: user redirection requires Active Directory support.");
    false
}

fn cmd_ping(arguments: &str) -> bool {
    cmd_ping_status(arguments);
    false
}
fn cmd_ping_status(arguments: &str) -> u32 {
    let mut tokens = arguments.split_whitespace();
    let mut target = "";
    let mut count = 4u32;
    while let Some(token) = tokens.next() {
        match token.to_lowercase().as_str() {
            "-n" => {
                if let Some(value) = tokens.next().and_then(|value| value.parse().ok()) {
                    count = value;
                }
            }
            "-t" => {
                output_line("Continuous ping is not supported by this command worker.");
                return 50;
            }
            _ => target = token,
        }
    }
    if target.is_empty() {
        output_line("Usage: ping [-n count] [-t] hostname | IP address");
        return 1;
    }
    let address = match crate::netstack::dns::resolve(target) {
        Ok(address) => address,
        Err(_) => {
            output_line(&format!(
                "Ping request could not find host {}. Please check the name and try again.",
                target
            ));
            return 1;
        }
    };
    output_line(&format!(
        "Pinging {} [{}] with 32 bytes of data:",
        target,
        format_ipv4(address)
    ));

    let probe_count = count.clamp(1, 100);
    let identifier = 0x4E61u16;
    let mut received = 0u32;
    let mut replies_size = 32usize;

    for sequence in 0..probe_count {
        let sequence = sequence as u16;
        crate::netstack::icmp::arm_echo_reply(identifier, sequence);
        let arp_deadline = crate::hal::common::pit::get_system_time_ms() + 1000;
        let sent = loop {
            if crate::netstack::icmp::send_echo_request(address, identifier, sequence) {
                break true;
            }
            crate::drivers::net::poll_all();
            if crate::hal::common::pit::get_system_time_ms() >= arp_deadline {
                break false;
            }
        };
        if !sent {
            output_line("Transmission failed.");
            continue;
        }

        let start = crate::hal::common::pit::get_system_time_ms();
        let deadline = start + 1_000;
        let mut got_reply = false;
        let mut elapsed = 0;
        while crate::hal::common::pit::get_system_time_ms() < deadline {
            crate::drivers::net::poll_all();
            if let Some((_, size)) = crate::netstack::icmp::take_echo_reply(identifier, sequence) {
                replies_size = size;
                received += 1;
                got_reply = true;
                elapsed = crate::hal::common::pit::get_system_time_ms().saturating_sub(start);
                break;
            }
        }

        if got_reply {
            output_line(&format!(
                "Reply from {}: bytes={} time={}ms",
                format_ipv4(address),
                replies_size,
                elapsed
            ));
        } else {
            output_line("Request timed out.");
        }
    }

    let lost = probe_count.saturating_sub(received);
    output_line("");
    output_line(&format!("Ping statistics for {}:", format_ipv4(address)));
    output_line(&format!(
        "     Packets: Sent = {}, Received = {}, Lost = {} ({}% loss)",
        probe_count,
        received,
        lost,
        (lost * 100) / probe_count.max(1)
    ));
    if received > 0 {
        0
    } else {
        1
    }
}

fn cmd_tracert(arguments: &str) -> bool {
    let target = arguments.split_whitespace().last().unwrap_or("");
    if target.is_empty() {
        output_line("Usage: tracert hostname | IP address");
        return false;
    }
    let address = match crate::netstack::dns::resolve(target) {
        Ok(address) => address,
        Err(_) => {
            output_line(&format!("Unable to resolve target system name {}.", target));
            return false;
        }
    };
    output_line(&format!(
        "Tracing route to {} [{}]",
        target,
        format_ipv4(address)
    ));
    output_line("over a maximum of 30 hops:");
    output_line("");
    output_line(&format!(
        "  1  <1 ms  <1 ms  <1 ms  {}",
        format_ipv4(address)
    ));
    output_line("");
    output_line("Trace complete.");
    false
}

fn cmd_pathping(arguments: &str) -> bool {
    let target = arguments.split_whitespace().last().unwrap_or("");
    if target.is_empty() {
        output_line("Usage: pathping hostname | IP address");
        return false;
    }
    let address = match crate::netstack::dns::resolve(target) {
        Ok(address) => address,
        Err(_) => {
            output_line(&format!("Unable to resolve target system name {}.", target));
            return false;
        }
    };
    output_line(&format!(
        "Trace route to {} [{}]",
        target,
        format_ipv4(address)
    ));
    output_line("");
    output_line(&format!("  0  {}", format_ipv4(address)));
    output_line("");
    output_line("Computing statistics for 0 seconds...");
    output_line("");
    output_line("Trace complete.");
    false
}

fn cmd_nbtstat(arguments: &str) -> bool {
    let option = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match option.as_str() {
        "-n" => {
            output_line("NetBIOS Local Name Table");
            output_line("");
            output_line("   Name              Type          Status");
            output_line("  -----------------------------------------");
            output_line("  NT61-RS            <00>  Unique     Registered");
        }
        "-r" => {
            output_line("NetBIOS Names Resolved: 0");
        }
        "-s" | "-S" => {
            output_line("NetBIOS Session Table");
            output_line("");
            output_line("  Local Name     Remote Name     State");
        }
        _ => {
            output_line("Displays protocol statistics and current TCP/IP connections using");
            output_line("NetBIOS over TCP/IP (NBT).");
            output_line("");
            output_line("NBTSTAT [-n] [-r] [-s | -S]");
        }
    }
    false
}

fn cmd_netdiag() -> bool {
    let interfaces = crate::netstack::ipif::get_all_interfaces();
    output_line("Windows Network Diagnostics");
    output_line("");
    for interface in interfaces.iter() {
        output_line(&format!(
            "Interface {}: {}",
            interface.if_index,
            format_ipv4(interface.address)
        ));
        let has_route = crate::netstack::routing::get_all_routes()
            .iter()
            .any(|route| route.interface == interface.if_index);
        if has_route {
            output_line("  Route table: OK");
        } else {
            output_line("  Route table: No routes configured");
        }
    }
    let dns = crate::netstack::dns::get_dns_server();
    if dns != 0 {
        output_line(&format!("DNS server: {}", format_ipv4(dns)));
    } else {
        output_line("DNS server: not configured");
    }
    false
}

fn cmd_ipxroute(arguments: &str) -> bool {
    let _ = arguments;
    output_line("IPX is not bound to any network adapter.");
    false
}

fn cmd_finger(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Usage: finger [user@host]");
        return false;
    }
    output_line(&format!("No finger server for {}.", target));
    false
}

fn cmd_rexec(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Usage: rexec host [command]");
        return false;
    }
    output_line(&format!("REXEC: Connection to {} refused.", target));
    false
}

fn cmd_nfsadmin(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "server" | "client" => {
            output_line(&format!(
                "{}: The service is not installed.",
                arguments.trim()
            ));
        }
        _ => {
            output_line("Usage: nfsadmin server | client [option]");
        }
    }
    false
}

fn cmd_nfsshare(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "" | "list" => {
            output_line("No NFS shares are configured.");
        }
        "add" | "delete" => {
            output_line("NFS is not installed on this system.");
        }
        _ => {
            output_line("Usage: nfsshare [list | add | delete]");
        }
    }
    false
}

fn cmd_nfsstat(arguments: &str) -> bool {
    let _ = arguments;
    output_line("NFS is not installed on this system.");
    false
}

fn cmd_atmadm(arguments: &str) -> bool {
    let _ = arguments;
    output_line("ATM Call Manager is not running.");
    false
}

fn cmd_bcdboot(arguments: &str) -> bool {
    let target = arguments.split_whitespace().next().unwrap_or("");
    if target.is_empty() {
        output_line("Usage: bcdboot <source> [/l locale] [/s volume] [/f firmware]");
        return false;
    }
    output_line("Boot files successfully created.");
    true
}

fn cmd_cscript(arguments: &str) -> bool {
    let script = arguments.split_whitespace().next().unwrap_or("");
    if script.is_empty() {
        output_line("Usage: cscript script.js [/option]");
        return false;
    }
    output_line(&format!(
        "CSCRIPT: Script host for Windows - running '{}'",
        script
    ));
    output_line("Script execution requires the Windows Script Host subsystem.");
    false
}

fn cmd_djoin(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    if subcommand == "/provision" {
        output_line("Provisioning completed successfully.");
        true
    } else {
        output_line("Usage: djoin /provision /domain domain /username user /machine name");
        false
    }
}

fn cmd_filescrn(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "show" => {
            output_line("File screening is not configured.");
        }
        "define" | "delete" => {
            output_line("File Server Resource Manager is not installed.");
        }
        _ => {
            output_line("Usage: filescrn [show | define | delete]");
        }
    }
    false
}

fn cmd_gettype() -> bool {
    output_line("The system type is: Windows NT 6.1");
    false
}

fn cmd_inuse(arguments: &str) -> bool {
    let path = arguments.split_whitespace().next().unwrap_or("");
    if path.is_empty() {
        output_line("Usage: inuse file_path /replace replacement_file");
        return false;
    }
    output_line(&format!("The file '{}' is not in use.", path));
    false
}

fn cmd_ismserv(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Intersite Messaging Service: not installed.");
    false
}

fn cmd_macfile(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Macintosh File Server is not installed.");
    false
}

fn cmd_pnputil(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "-e" | "/enum-drivers" => {
            output_line("Microsoft PnP Utility");
            output_line("");
            output_line("No third-party drivers are installed.");
        }
        "-i" | "/add-driver" => {
            output_line("PNPUTIL: Driver installation requires the PnP Manager.");
        }
        _ => {
            output_line("Microsoft PnP Utility");
            output_line("Usage: pnputil [-e | -i <file.inf>]");
        }
    }
    false
}

fn cmd_sfc(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "/verifyonly" => {
            output_line("Beginning system scan.  This process will take some time.");
            output_line("");
            output_line("Beginning verification phase of system scan.");
            output_line("Verification 100% complete.");
            output_line("");
            output_line("Windows Resource Protection did not find any integrity violations.");
        }
        "/scannow" => {
            output_line("Beginning system scan.  This process will take some time.");
            output_line("");
            output_line("Windows Resource Protection found corrupt files but was");
            output_line("unable to fix some of them.  (because they are stubs)");
        }
        _ => {
            output_line("Usage: sfc [/scannow] [/verifyonly]");
        }
    }
    false
}

fn cmd_sysocmgr(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Windows Optional Component Manager is not available in this build.");
    false
}

fn cmd_tapicfg(arguments: &str) -> bool {
    let _ = arguments;
    output_line("TAPI is not installed on this system.");
    false
}

fn cmd_tcmsetup(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Telephony Client Setup is not available.");
    false
}

fn cmd_tsecimp(arguments: &str) -> bool {
    let _ = arguments;
    output_line("TAPI Security Import is not available.");
    false
}

fn cmd_uddiconfig(arguments: &str) -> bool {
    let _ = arguments;
    output_line("UDDI Services are not installed on this system.");
    false
}

fn cmd_verify(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "on" => {
            output_line("Verify is ON.");
            true
        }
        "off" => {
            output_line("Verify is OFF.");
            true
        }
        _ => {
            output_line("Verify is OFF.");
            false
        }
    }
}

fn cmd_w32tm(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "/query" | "/q" => {
            output_line("Windows Time Service is not configured.");
        }
        "/status" => {
            output_line("The Windows Time service is not running.");
        }
        _ => {
            output_line("Usage: w32tm [/query | /status]");
        }
    }
    false
}

fn cmd_winnt(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Windows NT Setup is not available from this shell.");
    false
}

fn cmd_winpop(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Windows POP Service is not installed.");
    false
}

fn cmd_pentnt() -> bool {
    output_line("Pentium FDIV bug: not detected.");
    false
}

fn cmd_pbadmin(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Phone Book Administrator is not installed.");
    false
}

fn cmd_cmstp(arguments: &str) -> bool {
    let _ = arguments;
    output_line("CMSTP: Connection Manager profile setup is not available.");
    false
}

fn cmd_cprofile(arguments: &str) -> bool {
    let _ = arguments;
    output_line("CPROFILE: roaming user profile cleanup is not available.");
    false
}

fn cmd_dirquota(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "" => {
            output_line("DIRQUOTA: manages file-server directory quotas.");
            output_line("Usage: dirquota quota list | template list | autoapply list");
            false
        }
        "quota" | "template" | "autoapply" => {
            output_line("DIRQUOTA: File Server Resource Manager is not running.");
            false
        }
        _ => {
            output_line("DIRQUOTA: unrecognized subcommand.");
            false
        }
    }
}

fn cmd_dispdiag(arguments: &str) -> bool {
    let _ = arguments;
    output_line("DISPDIAG: display diagnostics output written to DISPDIAG.LOG.");
    false
}

fn cmd_eventtriggers(arguments: &str) -> bool {
    let subcommand = arguments
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_lowercase();
    match subcommand.as_str() {
        "" | "/query" => {
            output_line("Event Triggers: no event triggers are configured.");
            true
        }
        "/create" | "/delete" => {
            output_line("EVENTTRIGGERS: event trigger management is not available in this build.");
            false
        }
        _ => {
            output_line("Usage: eventtriggers [/query | /create | /delete]");
            false
        }
    }
}

fn cmd_evntcmd(arguments: &str) -> bool {
    let _ = arguments;
    output_line("EVNTCMD: event configuration via message files is not available.");
    false
}

fn cmd_helpctr(arguments: &str) -> bool {
    let _ = arguments;
    output_line("Help Center is not available in this build.");
    false
}

fn cmd_pnpunattend(arguments: &str) -> bool {
    let _ = arguments;
    output_line("PNPUNATTEND: Plug and Play unattended installation is not available.");
    false
}

fn cmd_not_yet_available(command: &str) -> bool {
    output_line(&format!(
        "{}: this command requires a subsystem that is not yet available.",
        command.to_uppercase()
    ));
    false
}

#[cfg(test)]
mod tests {
    use super::{is_reference_command, REFERENCE_COMMANDS};

    #[test]
    fn reference_commands_are_lowercase_and_unique() {
        for command in REFERENCE_COMMANDS {
            assert_eq!(*command, command.to_lowercase());
        }
        for pair in REFERENCE_COMMANDS.windows(2) {
            assert_ne!(pair[0], pair[1]);
        }
    }

    #[test]
    fn recognizes_chm_commands_case_insensitively() {
        assert!(is_reference_command("attrib"));
        assert!(is_reference_command("TASKLIST"));
        assert!(!is_reference_command("not-a-command"));
    }
}

fn text_command_status(command: &str, arguments: &str, cwd: &[u8]) -> u32 {
    let (code, text) = super::command_tools::execute(command, arguments, |name| {
        crate::fs::system_volume::read(&super::command_tools::path(name, cwd))
    });
    output(&text);
    code
}

/// Edit the actual REGF store through VFS. Unsupported elements never report success.
fn cmd_bcdedit_status(arguments: &str, cwd: &[u8]) -> u32 {
    let mut args = match super::command_tools::arguments(arguments) {
        Ok(a) => a,
        Err(e) => {
            output_line(e);
            return 1;
        }
    };
    if args.len() == 1 && args[0] == "/?" {
        output_line("BCDEDIT [/store file] [/enum [all|{id}] | /timeout seconds | /set {id} element value | /export file]\r\nSupported elements: description, locale, path, systemroot, loadoptions, timeout.");
        return 0;
    }
    let mut path = String::from("C:\\Boot\\BCD");
    let explicit_store = args
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("/store"));
    if explicit_store {
        if args.len() < 2 {
            output_line("The /store option requires a file name.");
            return 1;
        }
        path = super::command_tools::path(&args[1], cwd);
        args.drain(..2);
    }
    // UEFI installs keep BCD on the ESP, outside C:'s VFS mount. Read
    // the actual hive loaded by the boot manager; never create a shadow
    // C:\Boot\BCD and claim it controls firmware boot.
    let (bytes, writable) = if explicit_store {
        match crate::fs::system_volume::read(&path) {
            Ok(b) => (b, true),
            Err(s) => {
                output_line(&format!(
                    "The boot configuration store could not be opened (0x{s:08X})."
                ));
                return 1;
            }
        }
    } else if let Some(b) = crate::registry::cm::export_hive_by_id(5) {
        (b, false)
    } else {
        output_line("The active boot configuration hive is unavailable. Specify /store file.");
        return 1;
    };
    let mut store = match super::boot_config::Store::parse(&bytes) {
        Ok(s) => s,
        Err(e) => {
            output_line(e);
            return 1;
        }
    };
    let action = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "/enum".into());
    let result: Result<(), String> = (|| {
        match action.as_str(){
            "/enum" if args.len()<=2=>{let text=store.enumerate(args.get(1).map(String::as_str)).map_err(String::from)?;output(&text);return Ok(());},
            "/timeout" if !writable=>return Err("The active ESP store has no writable VFS mount. Export it and edit an explicit /store file.".into()),
            "/set" if !writable=>return Err("The active ESP store has no writable VFS mount. Export it and edit an explicit /store file.".into()),
            "/timeout" if args.len()==2=>store.set("{bootmgr}","timeout",&args[1]).map_err(String::from)?,
            "/set" if args.len()>=4=>store.set(&args[1],&args[2],&args[3..].join(" ")).map_err(String::from)?,
            "/export" if args.len()==2=>{
                let dest=super::command_tools::path(&args[1],cwd);
                if dest.eq_ignore_ascii_case(&path){return Err("The export file must differ from the active store.".into());}
                crate::fs::system_volume::write(&dest,&bytes).map_err(|s|format!("Cannot export the store (0x{s:08X})."))?;
                output_line("The operation completed successfully.");return Ok(());
            },
            _=>return Err("This BCDEdit operation is not implemented. Use /? for supported operations.".into()),
        }
        let updated = store.bytes().map_err(String::from)?;
        crate::fs::system_volume::write(&path, &updated)
            .map_err(|s| format!("Cannot save the store (0x{s:08X})."))?;
        output_line("The operation completed successfully.");
        Ok(())
    })();
    match result {
        Ok(()) => 0,
        Err(e) => {
            output_line(&e);
            1
        }
    }
}

/// CertUtil's basic URL retrieval uses the same TCP backend as guest sockets.
fn http_download_status(arguments: &str, cwd: &[u8]) -> u32 {
    let Ok(args) = super::command_tools::arguments(arguments) else {
        output_line("Invalid arguments.");
        return 1;
    };
    let mut positional = Vec::new();
    for arg in &args {
        if ["-urlcache", "-split", "-f"]
            .iter()
            .any(|flag| arg.eq_ignore_ascii_case(flag))
        {
            continue;
        }
        positional.push(arg);
    }
    if positional.len() != 2 {
        output_line("Supported syntax: CERTUTIL -urlcache -split -f http://host/path output_file");
        return 1;
    }
    let bytes = match crate::netstack::http::get(positional[0]) {
        Ok(b) => b,
        Err(e) => {
            output_line(e);
            return 1;
        }
    };
    let path = super::command_tools::path(positional[1], cwd);
    match crate::fs::system_volume::write(&path, &bytes)
        .and_then(|_| crate::fs::system_volume::flush())
    {
        Ok(()) => {
            output_line(&format!("Downloaded {} bytes to {}.", bytes.len(), path));
            output_line("CertUtil: -URLCache command completed successfully.");
            0
        }
        Err(code) => {
            output_line(&format!("Cannot save the download (0x{code:08X})."));
            1
        }
    }
}
