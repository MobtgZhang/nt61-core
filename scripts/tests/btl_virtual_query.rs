// Exercise the actual gateway, not a host-side reconstruction of the query.
#[test]
fn native_memory_query_reads_the_actual_mapped_image_in_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.image_base;
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let returned = output + 0x100;
        assert!(image.memory.write_virt(output, &[0xa5; 64]));
        assert!(image.memory.write_virt(returned, &[0xa5; 8]));
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x7654]);
        assert_eq!(win32_value(&mut image, "ntdll.dll", "NtQueryVirtualMemory",
            &[if x64 { u64::MAX } else { u32::MAX as u64 }, base,
              0, output, if x64 { 48 } else { 28 }, returned]), 0);
        let bytes = memory_read(&mut image, output, 64);
        let width = if x64 { 8 } else { 4 };
        assert_eq!(&bytes[..width], &base.to_le_bytes()[..width]);
        assert_eq!(&bytes[width..width*2], &base.to_le_bytes()[..width]);
        assert_eq!(win32_u32(&mut image, output + if x64 { 40 } else { 24 }), 0x1000000);
        assert_eq!(win32_u32(&mut image, returned), if x64 { 48 } else { 28 });
        assert_eq!(&bytes[if x64 {48} else {28}..], &[0xa5;64][if x64 {48} else {28}..]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x7654);
    }
}

fn memory_fixture_hex(value: &str) -> Vec<u8> {
    value.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

// Replay observations made by the original kernel in three process modes.
// All calls below pass through the shipping guest syscall instructions.
#[test]
fn virtual_query_replays_sp1_native_and_wow64_memory_observations() {
    let mut total = 0;
    for mode in ["32", "32laa", "64"] {
        let x64 = mode == "64";
        let mut image = win32_address_model_image(x64, mode == "32laa");
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let returned = output + 0x100;
        let pseudo = if x64 { u64::MAX } else { u32::MAX as u64 };
        for line in include_str!("MEMORY_QUERY_FIXTURE_PATH").lines() {
            if line.starts_with('#') { continue; }
            let f: Vec<_> = line.split('\t').collect();
            if f[0] != mode { continue; }
            if f[1] == "query" {
                match f[2] {
                    "reserve-first" => assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc",
                        &[0x30000000, 0x5000, 0x2000, 4]), 0x30000000),
                    "commit-0" => {
                        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc",
                            &[0x30001000, 0x2000, 0x1000, 4]), 0x30001000);
                        assert!(image.memory.write_virt(0x30001000, &[0x5a; 16]));
                    }
                    "protect-0" => assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect",
                        &[0x30002001, 1, 2, returned]), 1),
                    "duplicate-commit-first" => {
                        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc",
                            &[0x30001000, 0x2000, 0x1000, 0x40]), 0x30001000);
                        assert_eq!(memory_read(&mut image, 0x30001000, 16), [0x5a;16]);
                    }
                    "decommit-0" => assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualFree",
                        &[0x30001000, 0x1000, 0x4000]), 1),
                    "recommit" => {
                        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualAlloc",
                            &[0x30001000, 0x1000, 0x1000, 0x40]), 0x30001000);
                        assert_eq!(memory_read(&mut image, 0x30001000, 16), [0;16]);
                    }
                    _ => {}
                }
            }
            assert!(image.memory.write_virt(output, &[0xa5; 80]));
            assert!(image.memory.write_virt(returned, &[0xa5; 8]));
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x7654]);
            if f[1] == "query" {
                let address = u64::from_str_radix(f[3],16).unwrap();
                let handle = f[4].parse::<i64>().unwrap() as u64;
                let class = f[5].parse::<i32>().unwrap() as u32 as u64;
                let length = f[6].parse().unwrap();
                let shift = f[7].parse::<i64>().unwrap();
                let pointer = if shift < 0 { 0 } else { output + shift as u64 };
                let status = win32_value(&mut image,"ntdll.dll","NtQueryVirtualMemory",
                    &[handle,address,class,pointer,length,returned]);
                let expected = u64::from_str_radix(f[8],16).unwrap();
                assert_eq!(status,expected,"{mode}: {}",f[2]);
                assert_eq!(memory_read(&mut image, returned, 8),memory_fixture_hex(f[9]),"{mode}: {} returned",f[2]);
                let actual = memory_read(&mut image,output,80);
                let mut expected_bytes = memory_fixture_hex(f[10]);
                if x64 && status == 0 {
                    for range in [20..24,44..48] {
                        for i in range { expected_bytes[shift as usize+i] = 0xa5; }
                    }
                }
                assert_eq!(actual,expected_bytes,"{mode}: {} buffer",f[2]);
                assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),f[11].parse::<u64>().unwrap());
            } else if f[1] == "wrapper" {
                let length = f[2].parse().unwrap();
                // VirtualQueryEx with the current process is checked against
                // the same original VirtualQuery result as well.
                for (name,args) in [("VirtualQuery",vec![0x30001000,output,length]),
                    ("VirtualQueryEx",vec![pseudo,0x30001000,output,length])] {
                    assert!(image.memory.write_virt(output,&[0xa5;80]));
                    win32_value(&mut image,"kernel32.dll","SetLastError",&[0x7654]);
                    assert_eq!(win32_value(&mut image,"kernel32.dll",name,&args),f[3].parse::<u64>().unwrap());
                    assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),f[4].parse::<u64>().unwrap());
                    let mut expected = memory_fixture_hex(f[5]);
                    if x64 && f[3] != "0" { expected[20..24].fill(0xa5);expected[44..48].fill(0xa5); }
                    assert_eq!(memory_read(&mut image,output,80),expected,"{mode}: {name} length {length}");
                }
            } else {
                assert_eq!(f[1],"flush");
                let args=[f[2].parse::<i64>().unwrap() as u64,
                    u64::from_str_radix(f[3],16).unwrap(),f[4].parse().unwrap()];
                assert_eq!(win32_value(&mut image,"kernel32.dll","FlushInstructionCache",&args),f[5].parse::<u64>().unwrap(),"{mode}: {line}");
                assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),f[6].parse::<u64>().unwrap(),"{mode}: {line}");
            }
            total += 1;
        }
    }
    assert_eq!(total,532);
}

#[test]
fn virtual_query_reports_image_section_permissions_from_loader_metadata() {
    for x64 in [false,true] {
        let mut bytes = pe_fixture(x64,&[0x90]);
        bytes.resize(0x800,0);
        put16(&mut bytes,0x86,3);
        put32(&mut bytes,0x98+56,0x4000);
        let first = 0x98 + if x64 {240} else {224};
        for (i, flags) in [0x60000020,0xc0000040,0x40].into_iter().enumerate() {
            let s = first + 40*i;
            put32(&mut bytes,s+8,0x1000);put32(&mut bytes,s+12,(i as u32+1)*0x1000);
            put32(&mut bytes,s+16,0x200);put32(&mut bytes,s+20,0x200+i as u32*0x200);
            put32(&mut bytes,s+36,flags);
        }
        // win32_call expects the syscall loop of win32_image, not a NOP.
        let code: &[u8] = if x64 { &[0x49,0x89,0xca,0x0f,0x05,0xeb,0xfe] }
            else { &[0x8d,0x54,0x24,0x04,0xcd,0x2e,0xeb,0xfe] };
        bytes[0x200..0x200+code.len()].copy_from_slice(code);
        let mut image = GuestImage::load(&bytes).unwrap();
        let output = image.thread.context.reg(X86Reg::Rsp)-0x1000;
        let base = image.image_base;
        for (i,protection) in [2,0x20,8,1].into_iter().enumerate() {
            assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualQuery",
                &[base+i as u64*0x1000,output,64]),if x64 {48} else {28});
            assert_eq!(win32_u32(&mut image,output+if x64 {16} else {8}),0x80);
            assert_eq!(win32_u32(&mut image,output+if x64 {32} else {16}),0x1000);
            assert_eq!(win32_u32(&mut image,output+if x64 {36} else {20}),protection);
            assert_eq!(win32_u32(&mut image,output+if x64 {40} else {24}),0x1000000);
        }
        // Guest header changes cannot turn an allocation into MEM_PRIVATE.
        assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[base,4096,4,output]),1);
        assert!(image.memory.write_virt(base,b"xx"));
        assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualQuery",&[base,output,64]),if x64 {48} else {28});
        assert_eq!(win32_u32(&mut image,output+if x64 {40} else {24}),0x1000000);
    }
}
