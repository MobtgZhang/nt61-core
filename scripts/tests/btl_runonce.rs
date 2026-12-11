// Source-generated callback executes through the shipping guest interpreter.
#[test]
fn runonce_executes_guest_callback_and_reuses_its_context_in_both_abis() {
    for x64 in [false, true] {
        // callback(once, parameter, context) { *context=0x1234; return TRUE; }
        let callback: &[u8] = if x64 {
            &[0x49,0xc7,0x00,0x34,0x12,0,0,0xb8,1,0,0,0,0xc3]
        } else {
            &[0x8b,0x44,0x24,12,0xc7,0x00,0x34,0x12,0,0,0xb8,1,0,0,0,0xc2,12,0]
        };
        let mut image = thread_test_image(x64, callback);
        let sp = image.thread.context.reg(X86Reg::Rsp);
        let once = sp - 0x200;
        let output = once + 16;
        assert!(image.memory.write_virt(once, &[0; 32]));
        let entry = image.image_base + 0x1040;
        assert_eq!(win32_call(&mut image, "ntdll.dll", "RtlRunOnceExecuteOnce", &[once, entry, 0, output]), ImageRunResult::Yielded);
        assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax), 0);
        assert_eq!(image.thread.context.reg(X86Reg::Rsp), sp);
        assert_eq!(win32_u32(&mut image, once), 0x1236);
        assert_eq!(win32_u32(&mut image, output), 0x1234);
        // A completed once must not try to call this invalid callback address.
        assert_eq!(win32_value(&mut image, "ntdll.dll", "RtlRunOnceExecuteOnce", &[once, 1, 0, output]), 0);
    }
}

#[test]
fn runonce_replays_original_sp1_native_and_win32_results_in_both_abis() {
    for x64 in [false, true] {
        // Save args, count invocations, copy context and return a DWORD.
        let callback: &[u8] = if x64 {
            &[0x8b,2,0xff,0x42,4,0x48,0x89,0x4a,16,0x4c,0x89,0x42,24,
              0x4d,0x85,0xc0,0x74,7,0x4c,0x8b,0x4a,8,0x4d,0x89,8,0xc3]
        } else {
            &[0x8b,0x54,0x24,8,0x8b,2,0xff,0x42,4,0x8b,0x4c,0x24,4,0x89,0x4a,16,
              0x8b,0x4c,0x24,12,0x89,0x4a,24,0x85,0xc9,0x74,5,0x8b,0x52,8,0x89,0x11,0xc2,12,0]
        };
        let mut image = thread_test_image(x64, callback);
        let sp = image.thread.context.reg(X86Reg::Rsp);
        let address = sp - 0x200;
        let output = address + 16;
        let pending = address + 32;
        let parameter = address + 64;
        let entry = image.image_base + 0x1040;
        let width = if x64 {8} else {4};
        for line in include_str!("RUNONCE_FIXTURE_PATH").lines().filter(|line| !line.starts_with('#')) {
            let f: Vec<_> = line.split('\t').collect();
            if (f[0] == "x64") != x64 {continue;}
            let n = |i:usize| f[i].parse::<u64>().unwrap();
            let name = f[1];
            let native = name.starts_with("Rtl");
            assert!(image.memory.write_virt(address, &n(2).to_le_bytes()[..width]));
            assert!(image.memory.write_virt(output, &[0xa5;16]));
            assert!(image.memory.write_virt(pending, &[0xa5;4]));
            assert!(image.memory.write_virt(parameter, &[0;40]));
            assert!(image.memory.write_virt(parameter, &(n(6)as u32).to_le_bytes()));
            assert!(image.memory.write_virt(parameter+8, &n(4).to_le_bytes()[..width]));
            win32_value(&mut image,"kernel32.dll","SetLastError",&[0x7654]);
            let out = if n(5) != 0 {output} else {0};
            let args = if name.ends_with("ExecuteOnce") {vec![address,entry,parameter,out]}
                else if name.ends_with("Complete") {vec![address,n(3),n(4)]}
                else if native {vec![address,n(3),out]} else {vec![address,n(3),pending,out]};
            assert_eq!(win32_call(&mut image,if native{"ntdll.dll"}else{"kernel32.dll"},name,&args),ImageRunResult::Yielded,"{line}");
            assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded,"{line}");
            assert_eq!(image.thread.context.reg(X86Reg::Rax),n(8),"result: {line}");
            assert_eq!(image.thread.context.reg(X86Reg::Rsp),sp,"stack: {line}");
            let mut b=[0;8];assert_eq!(image.memory.read_virt(address,&mut b[..width]),width);
            assert_eq!(u64::from_le_bytes(b),n(9),"state: {line}");
            assert_eq!(win32_u32(&mut image,parameter+4)as u64,n(7),"calls: {line}");
            if n(7)!=0 {
                let mut b=[0;8];image.memory.read_virt(parameter+16,&mut b[..width]);assert_eq!(u64::from_le_bytes(b),address);
                let mut b=[0;8];image.memory.read_virt(parameter+24,&mut b[..width]);assert_eq!(u64::from_le_bytes(b),out);
            }
            assert_eq!(win32_u32(&mut image,pending)as u64,n(11),"pending: {line}");
            let mut actual=[0;16];assert_eq!(image.memory.read_virt(output,&mut actual),16);
            let expected:Vec<_>=(0..32).step_by(2).map(|i|u8::from_str_radix(&f[12][i..i+2],16).unwrap()).collect();
            assert_eq!(&actual[..],expected,"output: {line}");
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),n(10),"LastError: {line}");
        }
    }
}

#[test]
fn contended_runonce_waits_then_retries_after_owner_success_or_failure() {
    for x64 in [false,true] {
        for owner_failed in [false,true] {
            let callback: &[u8]=if x64 {
                &[0xff,2,0x49,0xc7,0,0x34,0x12,0,0,0xb8,1,0,0,0,0xc3]
            }else{
                &[0x8b,0x44,0x24,8,0xff,0,0x8b,0x44,0x24,12,0xc7,0,0x34,0x12,0,0,0xb8,1,0,0,0,0xc2,12,0]
            };
            let mut image=thread_test_image(x64,callback);
            let once=image.thread.context.reg(X86Reg::Rsp)-0x200;
            let pending=once+16;
            let output=once+32;
            let calls=once+48;
            let result=once+64;
            assert!(image.memory.write_virt(once,&[0;80]));
            assert_eq!(win32_value(&mut image,"kernel32.dll","InitOnceBeginInitialize",&[once,0,pending,0]),1);
            assert_eq!(win32_u32(&mut image,pending),1);
            let callback=image.image_base+0x1040;
            let mut code=vec![];
            thread_inline_api(&mut code,x64,"InitOnceExecuteOnce",&[once,callback,calls,output]);
            code.push(0xba);code.extend_from_slice(&(result as u32).to_le_bytes());
            code.extend_from_slice(&[0x89,2]);
            code.extend_from_slice(if x64 {&[0xc3]}else{&[0xc2,4,0]});
            let worker=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,4096,0x3000,0x40]);
            assert!(image.memory.write_virt(worker,&code));
            let handle=win32_value(&mut image,"kernel32.dll","CreateThread",&[0,0,worker,0,0,0]);
            assert_ne!(handle,0);
            assert_eq!(image.run(9000,&mut BasicServices),ImageRunResult::Yielded);
            assert_eq!(image.thread_id(),1);
            assert_eq!(win32_u32(&mut image,calls),0);
            assert_eq!(win32_u32(&mut image,result),0);
            let (flags,context)=if owner_failed{(4,0)}else{(0,0x5678)};
            assert_eq!(win32_value(&mut image,"kernel32.dll","InitOnceComplete",&[once,flags,context]),1);
            win32_call(&mut image,"kernel32.dll","WaitForSingleObject",&[handle,u32::MAX as u64]);
            assert_eq!(image.run(1000,&mut BasicServices),ImageRunResult::Yielded);
            assert_eq!(image.thread_id(),1);
            assert_eq!(win32_u32(&mut image,result),1);
            assert_eq!(win32_u32(&mut image,calls),u32::from(owner_failed));
            assert_eq!(win32_u32(&mut image,output),if owner_failed{0x1234}else{0x5678});
        }
    }
}

#[test]
fn runonce_callback_false_preserves_callback_last_error_and_allows_retry() {
    for x64 in [false,true] {
        let mut callback=Vec::new();
        thread_inline_api(&mut callback,x64,"SetLastError",&[0x4321]);
        callback.extend_from_slice(if x64 {&[0x31,0xc0,0xc3]}else{&[0x31,0xc0,0xc2,12,0]});
        let mut image=thread_test_image(x64,&callback);
        let once=image.thread.context.reg(X86Reg::Rsp)-0x200;
        let entry=image.image_base+0x1040;
        image.memory.write_virt(once,&[0;8]);
        for _ in 0..2 {
            assert_eq!(win32_call(&mut image,"kernel32.dll","InitOnceExecuteOnce",&[once,entry,0,0]),ImageRunResult::Yielded);
            assert_eq!(image.run(100,&mut BasicServices),ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax),0);
            assert_eq!(win32_u32(&mut image,once),0);
            assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x4321);
        }
    }
}

#[test]
fn runonce_invalid_callback_completion_stops_explicitly_in_both_abis() {
    for x64 in [false, true] {
        for native in [false, true] {
            // A TRUE callback with misaligned context causes original SP1
            // ExecuteOnce to raise a status exception. Do not fake success.
            let callback: &[u8] = if x64 {
                &[0x49,0xc7,0x00,3,0,0,0,0xb8,1,0,0,0,0xc3]
            } else {
                &[0x8b,0x44,0x24,12,0xc7,0,3,0,0,0,0xb8,1,0,0,0,0xc2,12,0]
            };
            let mut image = thread_test_image(x64, callback);
            let once = image.thread.context.reg(X86Reg::Rsp) - 0x200;
            assert!(image.memory.write_virt(once, &[0;32]));
            let entry = image.image_base + 0x1040;
            let (dll, name, id) = if native {("ntdll.dll", "RtlRunOnceExecuteOnce", 1048)}
                else {("kernel32.dll", "InitOnceExecuteOnce", 139)};
            assert_eq!(win32_call(&mut image,dll,name,&[once,entry,0,once+16]), ImageRunResult::Yielded);
            assert_eq!(image.run(100, &mut BasicServices), ImageRunResult::Fault(
                arch::common::btl::runtime::StopReason::UnsupportedApi{id}));
            assert_eq!(win32_u32(&mut image, once), 1);
        }
    }
}
