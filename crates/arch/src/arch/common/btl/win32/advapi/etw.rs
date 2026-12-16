//! ETW provider registration for guests with no active trace sessions.
use super::{put, word, GuestImage, GuestMemory, NOACCESS};
use crate::arch::common::btl::ir::DecodeMode;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub(super) struct State {
    manifest_providers: Vec<u64>,
    classic_providers: Vec<u64>,
}

fn read_guid(memory: &mut dyn GuestMemory, address: u64) -> Result<(), u32> {
    if address == 0 {
        return Err(87);
    }
    let mut guid = [0; 16];
    if memory.read_virt(address, &mut guid) != guid.len() {
        return Err(NOACCESS);
    }
    Ok(())
}

fn reserve_handle(providers: &mut Vec<u64>) -> Result<u64, u32> {
    const MAX_PROVIDERS: usize = 1024;
    static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1 << 32);

    if providers.len() >= MAX_PROVIDERS {
        return Err(8);
    }
    providers.try_reserve(1).map_err(|_| 8u32)?;
    NEXT_HANDLE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(1)
        })
        .map_err(|_| 8u32)
}

fn register(image: &mut GuestImage, provider: u64, output: u64) -> Result<(), u32> {
    if !image.memory.probe_write(output, 8) {
        return Err(NOACCESS);
    }
    let valid_provider = read_guid(&mut image.memory, provider);
    put(&mut image.memory, output, 0, 8)?;
    valid_provider?;
    let providers = &mut image.win32.advapi.etw.manifest_providers;
    let handle = reserve_handle(providers)?;
    put(&mut image.memory, output, handle, 8)?;
    providers.push(handle);
    Ok(())
}

fn register_classic(image: &mut GuestImage, args: &[u64], width: usize) -> Result<(), u32> {
    const MAX_CLASSES: u32 = 1024;
    static NEXT_CLASS: AtomicU64 = AtomicU64::new(1);

    let output = args[7];
    let count = args[3] as u32;
    let registrations = args[4];
    if args[0] == 0 || output == 0 || count > MAX_CLASSES || (count != 0 && registrations == 0) {
        return Err(87);
    }
    if !image.memory.probe_write(output, 8) {
        return Err(NOACCESS);
    }
    read_guid(&mut image.memory, args[2])?;
    let stride = (2 * width) as u64;
    let entry = |index| {
        registrations
            .checked_add(u64::from(index) * stride)
            .ok_or(NOACCESS)
    };
    for index in 0..count {
        let address = entry(index)?;
        let guid = word(&mut image.memory, address, width)?;
        read_guid(&mut image.memory, guid)?;
        let class_output = address.checked_add(width as u64).ok_or(NOACCESS)?;
        if !image.memory.probe_write(class_output, width) {
            return Err(NOACCESS);
        }
    }
    let providers = &mut image.win32.advapi.etw.classic_providers;
    let provider = reserve_handle(providers)?;
    let class_base = NEXT_CLASS
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            next.checked_add(u64::from(count))
                .filter(|end| *end <= 1 << 32)
        })
        .map_err(|_| 8u32)?;
    for index in 0..count {
        put(
            &mut image.memory,
            entry(index)? + width as u64,
            class_base + u64::from(index),
            width,
        )?;
    }
    put(&mut image.memory, output, provider, 8)?;
    providers.push(provider);
    Ok(())
}

pub(in super::super) fn invoke(image: &mut GuestImage, name: &str, args: &[u64]) -> Option<u64> {
    let x86 = image.thread.context.mode == DecodeMode::X86;
    match name {
        "EventRegister" => {
            return Some(u64::from(
                register(image, args[0], args[3]).err().unwrap_or(0),
            ));
        }
        "RegisterTraceGuidsA" | "RegisterTraceGuidsW" => {
            return Some(u64::from(
                register_classic(image, args, if x86 { 4 } else { 8 })
                    .err()
                    .unwrap_or(0),
            ));
        }
        "GetTraceLoggerHandle" => {
            let mut buffer_size = [0; 4];
            let status = if args[0] == 0 {
                87
            } else if image.memory.read_virt(args[0], &mut buffer_size) != buffer_size.len() {
                NOACCESS
            } else {
                6
            };
            // Only ETW enable callbacks supply buffers associated with a session.
            super::super::error(image, status);
            return Some(u64::MAX);
        }
        "EventUnregister" | "EventWrite" | "TraceEvent" | "UnregisterTraceGuids" => {}
        _ => return None,
    }
    let handle = if x86 {
        args[0] | (args[1] << 32)
    } else {
        args[0]
    };
    if name == "TraceEvent" {
        let event = args[usize::from(x86) + 1];
        return Some(if handle == 0 || event == 0 { 87 } else { 6 });
    }
    if name == "UnregisterTraceGuids" {
        let providers = &mut image.win32.advapi.etw.classic_providers;
        return Some(
            match providers
                .iter()
                .position(|registered| *registered == handle)
            {
                Some(index) => {
                    providers.swap_remove(index);
                    0
                }
                None => 87,
            },
        );
    }
    // A failed registration leaves a zero handle that can be passed to either API.
    if handle == 0 {
        return Some(0);
    }
    let handles = &mut image.win32.advapi.etw.manifest_providers;
    let Some(index) = handles.iter().position(|registered| *registered == handle) else {
        return Some(6);
    };
    if name == "EventUnregister" {
        handles.swap_remove(index);
        return Some(0);
    }
    let descriptor = usize::from(x86) + 1;
    if args[descriptor] == 0 || args[descriptor + 1] as u32 > 128 {
        return Some(87);
    }
    // Without a session there is no subscriber and no payload to capture.
    Some(0)
}
