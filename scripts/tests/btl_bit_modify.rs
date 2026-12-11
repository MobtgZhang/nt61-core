// Execute the original failing Firefox instruction, then its operand variants.
#[test]
fn firefox_bts_rcx_32_executes_and_returns_original_bit_in_carry() {
    for initial in [0,1u64<<32,u64::MAX] {
        let mut memory=XchgMemory::new(&[0x48,0x0f,0xba,0xe9,0x20]);
        let mut guest=xchg_thread(DecodeMode::X64);
        guest.context.set_reg(X86Reg::Rcx,initial);
        guest.context.rflags=0x202;
        assert_eq!(guest.run(&mut memory,1).retired,1);
        assert_eq!(guest.context.reg(X86Reg::Rcx),initial|(1<<32));
        assert_eq!(guest.context.rflags&1,(initial>>32)&1);
    }
}

#[test]
fn bit_immediate_modifications_cover_widths_memory_and_failed_writes() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for width in [2u8,4,8] {
            if width==8 && mode==DecodeMode::X86 {continue;}
            for (extension,action) in [(5,1),(6,2),(7,3)] {
                for register in [false,true] {
                    let mut code=vec![];
                    if width==2 {code.push(0x66);}
                    if width==8 {code.push(0x48);}
                    code.extend_from_slice(&[0x0f,0xba,(if register {0xc0} else {0})|(extension<<3)|3,0xff]);
                    let mut memory=XchgMemory::new(&code);
                    let mut guest=xchg_thread(mode);
                    let initial=if register {
                        if mode==DecodeMode::X86 {0x55667788} else {0x1122334455667788}
                    } else {0x8877665544332211};
                    guest.context.set_reg(X86Reg::Rbx,if register {initial} else {0x800});
                    memory.bytes[0x800..0x808].copy_from_slice(&initial.to_le_bytes());
                    guest.context.rflags=0x202;
                    let bit=1u64<<(255%(width*8));
                    let mask=u64::MAX>>((8-width)*8);
                    let expected=match action {1=>initial|bit,2=>initial&!bit,_=>initial^bit};
                    assert_eq!(guest.run(&mut memory,1).retired,1,"{code:x?}");
                    assert_eq!(guest.context.rflags&1,u64::from(initial&bit!=0));
                    if register {
                        let expected=if width==2 {(initial&!mask)|(expected&mask)} else {expected&mask};
                        assert_eq!(guest.context.reg(X86Reg::Rbx),expected);
                    } else {
                        assert_eq!(&memory.bytes[0x800..0x800+width as usize],&expected.to_le_bytes()[..width as usize]);
                        // A faulting write leaves CF, memory and RIP unchanged.
                        let mut bad=XchgMemory::new(&code);
                        bad.bytes[0x800..0x808].copy_from_slice(&initial.to_le_bytes());
                        bad.reject_write=true;
                        let before=bad.bytes.clone();
                        let mut thread=xchg_thread(mode);
                        thread.context.set_reg(X86Reg::Rbx,0x800);thread.context.rflags=0x203;
                        assert_eq!(thread.run(&mut bad,1).retired,0);
                        assert_eq!(thread.context.rflags,0x203);assert_eq!(thread.context.rip,0x100);
                        assert_eq!(bad.bytes,before);
                    }
                }
            }
        }
    }
}

#[test]
fn flush_instruction_cache_runs_after_writing_guest_code_in_both_abis() {
    for x64 in [false,true] {
        let mut image=win32_image(x64);
        let pseudo=if x64 {u64::MAX} else {u32::MAX as u64};
        let allocation=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,4096,0x3000,0x40]);
        assert_ne!(allocation,0);
        assert!(image.memory.write_virt(allocation,&[0xb8,37,0,0,0]));
        image.thread.context.rip=allocation;
        assert_eq!(image.run(1,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax),37);
        assert!(image.memory.write_virt(allocation,&[0xb8,42,0,0,0]));
        win32_value(&mut image,"kernel32.dll","SetLastError",&[0x7654]);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FlushInstructionCache",&[pseudo,allocation,5]),1);
        assert_eq!(win32_value(&mut image,"kernel32.dll","GetLastError",&[]),0x7654);
        image.thread.context.rip=allocation;
        assert_eq!(image.run(1,&mut BasicServices),ImageRunResult::Yielded);
        assert_eq!(image.thread.context.reg(X86Reg::Rax),42);
        assert_eq!(win32_value(&mut image,"kernel32.dll","FlushInstructionCache",&[pseudo,0,0]),1);
    }
}
