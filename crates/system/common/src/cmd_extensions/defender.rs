//! Read-only Windows Defender custom scans over the mounted system volume.

use crate::arch::common::btl::io::FileLockKey;
use crate::crypto::hash::Sha256;
use crate::fs::system_volume;
use crate::se::token::{ImpersonationLevel, Token};
use alloc::{format, string::String};

use super::{super::command_tools, output_line};

const USAGE: &str = "MpCmdRun -Scan -ScanType 3 -File <file> [-DisableRemediation]";
const CHUNK_SIZE: usize = 64 * 1024;
const SCAN_FAILED: u32 = 0x8000_4005; // E_FAIL

// SHA-256 digests for the EICAR test file and the WhisperGate samples
// published by CISA in advisory AA22-057A. This is a fixed signature set.
const SIGNATURES: &[(&[u8; 32], &str)] = &[
    (b"\x27\x5a\x02\x1b\xbf\xb6\x48\x9e\x54\xd4\x71\x89\x9f\x7d\xb9\xd1\x66\x3f\xc6\x95\xec\x2f\xe2\xa2\xc4\x53\x8a\xab\xf6\x51\xfd\x0f", "Virus:DOS/EICAR_Test_File"),
    (b"\xa1\x96\xc6\xb8\xff\xcb\x97\xff\xb2\x76\xd0\x4f\x35\x46\x96\xe2\x39\x13\x11\xdb\x38\x41\xae\x16\xc8\xc9\xf5\x6f\x36\xa3\x8e\x92", "WhisperGate stage 1"),
    (b"\xdc\xbb\xae\x5a\x1c\x61\xdb\xbb\xb7\xdc\xd6\xdc\x5d\xd1\xeb\x11\x69\xf5\x32\x99\x58\xd3\x8b\x58\xc3\xfd\x93\x84\x08\x1c\x9b\x78", "WhisperGate stage 2"),
];

pub(super) fn execute(arguments: &str, cwd: &[u8]) -> u32 {
    let Ok(args) = command_tools::arguments(arguments) else {
        output_line(USAGE);
        return 87;
    };
    let scan_arguments = match args.as_slice() {
        [] => {
            show_help();
            return 0;
        }
        [arg] if matches!(arg.as_str(), "-?" | "/?") => {
            show_help();
            return 0;
        }
        [scan, rest @ ..] if scan.eq_ignore_ascii_case("-Scan") => rest,
        _ => &[],
    };
    let Some(file) = scan_file_argument(scan_arguments) else {
        output_line(USAGE);
        return 87;
    };

    let reference = crate::ps::effective_token::get_current_thread_token();
    let Ok(identity) = reference.snapshot_for_worker() else {
        output_line("Windows Defender: could not establish the caller's security context.");
        return SCAN_FAILED;
    };
    if matches!(
        identity.level,
        ImpersonationLevel::SecurityAnonymous | ImpersonationLevel::SecurityIdentification
    ) {
        output_line("Windows Defender: access is denied.");
        return SCAN_FAILED;
    }

    let path = command_tools::path(file, cwd);
    output_line(&format!(
        "Scanning {path} using a limited SHA-256 signature set."
    ));
    match scan_file(&path, identity.token.token()) {
        Ok((bytes, Some(name))) => {
            output_line(&format!("Detected {name} ({bytes} bytes scanned)."));
            output_line("The file was left in place for review.");
            2
        }
        Ok((bytes, None)) => {
            output_line(&format!(
                "Scan finished. No signature matches ({bytes} bytes scanned)."
            ));
            0
        }
        Err(status) => {
            output_line(&format!("Scan failed (0x{status:08X})."));
            SCAN_FAILED
        }
    }
}

fn show_help() {
    output_line(USAGE);
    output_line("Scans one file against a limited SHA-256 signature set. Scans are read-only.");
}

fn scan_file_argument(mut args: &[String]) -> Option<&str> {
    let mut scan_type = false;
    let mut report_only = false;
    let mut file = None;
    while let Some((option, rest)) = args.split_first() {
        args = rest;
        if option.eq_ignore_ascii_case("-ScanType") && !scan_type {
            let (value, rest) = rest.split_first()?;
            if value != "3" {
                return None;
            }
            scan_type = true;
            args = rest;
        } else if option.eq_ignore_ascii_case("-File") && file.is_none() {
            let (value, rest) = rest.split_first()?;
            if value.is_empty() {
                return None;
            }
            file = Some(value.as_str());
            args = rest;
        } else if option.eq_ignore_ascii_case("-DisableRemediation") && !report_only {
            report_only = true;
        } else {
            return None;
        }
    }
    if scan_type {
        file
    } else {
        None
    }
}

fn scan_file(path: &str, token: &Token) -> Result<(u64, Option<&'static str>), u32> {
    const FILE_OPEN: u32 = 1;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
    const FILE_READ_DATA: u32 = 1;
    const FILE_SHARE_READ: u32 = 1;
    let opened = system_volume::open_guest_file(
        path,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        token,
        FILE_READ_DATA,
        FILE_SHARE_READ,
    )?;
    let key = opened
        .identity
        .map(|record| FileLockKey { record, owner: 0 });
    let result = (|| {
        let bytes = system_volume::open_file_size(path, opened.identity)?;
        let mut hash = Sha256::new();
        let mut offset = 0;
        while offset < bytes {
            let count = (bytes - offset).min(CHUNK_SIZE as u64) as usize;
            let data = system_volume::read_open_file(path, key, offset, count)?;
            if data.len() != count {
                return Err(0xc000_0011); // STATUS_END_OF_FILE
            }
            hash.update(&data);
            offset += count as u64;
        }
        let digest = hash.finalize();
        let detected = SIGNATURES
            .iter()
            .find_map(|(known, name)| (*known == &digest).then_some(*name));
        Ok((bytes, detected))
    })();
    if let Some(record) = opened.identity {
        system_volume::close_guest_file(record);
    }
    result
}
