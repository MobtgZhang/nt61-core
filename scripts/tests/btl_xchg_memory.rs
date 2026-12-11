// Memory XCHG semantics for the isolated, single-thread guest interpreter.
// These tests do not establish interprocessor/LOCK atomicity.
struct XchgMemory {
    bytes: Vec<u8>,
    readable: bool,
    writable: bool,
    reject_write: bool,
    writes: usize,
}
impl XchgMemory {
    fn new(code: &[u8]) -> Self {
        let mut bytes = vec![0; 0x2000];
        bytes[0x100..0x100 + code.len()].copy_from_slice(code);
        Self { bytes, readable: true, writable: true, reject_write: false, writes: 0 }
    }
    fn range(&self, va: u64, len: usize) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(va).ok()?;
        let end = start.checked_add(len)?;
        (end <= self.bytes.len()).then_some(start..end)
    }
}
impl GuestMemory for XchgMemory {
    fn read_virt(&mut self, va: u64, out: &mut [u8]) -> usize {
        if !self.readable { return 0; }
        let Some(range) = self.range(va, out.len()) else { return 0; };
        out.copy_from_slice(&self.bytes[range]); out.len()
    }
    fn probe_write(&mut self, va: u64, len: usize) -> bool {
        self.writable && self.range(va, len).is_some()
    }
    fn write_virt(&mut self, va: u64, data: &[u8]) -> bool {
        self.writes += 1;
        if !self.writable || self.reject_write { return false; }
        let Some(range) = self.range(va, data.len()) else { return false; };
        self.bytes[range].copy_from_slice(data); true
    }
    fn fetch_virt(&mut self, va: u64, out: &mut [u8]) -> usize {
        let Some(range) = self.range(va, out.len()) else { return 0; };
        out.copy_from_slice(&self.bytes[range]); out.len()
    }
}
fn xchg_thread(mode: DecodeMode) -> GuestThread { GuestThread::new(mode, 0x100, 0x1800) }

#[test]
fn xadd_and_cmpxchg_handle_subregisters_and_aliasing() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        let mut memory = XchgMemory::new(&[0x0f, 0xc0, 0xc4, 0x0f, 0xb0, 0xe4, 0x0f, 0xc1, 0xc0]);
        let mut guest = xchg_thread(mode);
        guest.context.set_reg(X86Reg::Rax, 0x1234_0203);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(X86Reg::Rax), 0x1234_0502);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(X86Reg::Rax), 0x1234_0505);
        assert_eq!(guest.context.rflags & 0x41, 1);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(X86Reg::Rax), 0x2468_0a0a);
    }

    let mut memory = XchgMemory::new(&[0x44, 0x0f, 0xb1, 0xcb]);
    let mut guest = xchg_thread(DecodeMode::X64);
    guest.context.set_reg(X86Reg::Rax, 0xaaaa_bbbb_0000_0001);
    guest.context.set_reg(X86Reg::Rbx, 0x1111_2222_0000_0001);
    guest.context.set_reg(X86Reg::R9, 0x3333_4444_aabb_ccdd);
    assert_eq!(guest.run(&mut memory, 1).retired, 1);
    assert_eq!(guest.context.reg(X86Reg::Rax), 0xaaaa_bbbb_0000_0001);
    assert_eq!(guest.context.reg(X86Reg::Rbx), 0xaabb_ccdd);
    assert_eq!(guest.context.rflags & 0x40, 0x40);
}

#[test]
fn unlocked_memory_exchange_instructions_require_a_write_even_on_compare_failure() {
    for (opcode, result, register, flags) in [
        (0xb1, 5u64, 5, 1),
        (0xc1, 8u64, 5, 0),
    ] {
        let mut memory = XchgMemory::new(&[0x48, 0x0f, opcode, 0x03]);
        memory.bytes[0x800..0x808].copy_from_slice(&5u64.to_le_bytes());
        let mut guest = xchg_thread(DecodeMode::X64);
        guest.context.set_reg(X86Reg::Rax, 3);
        guest.context.set_reg(X86Reg::Rbx, 0x800);
        memory.writable = false;
        let before = guest.context;
        assert_eq!(guest.run(&mut memory, 1).reason, StopReason::DataFault { pc: 0x100 });
        assert_eq!(guest.context.rip, before.rip);
        assert_eq!(guest.context.regs, before.regs);
        assert_eq!(guest.context.rflags, before.rflags);
        assert_eq!(memory.writes, 1);
        memory.writable = true;
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(X86Reg::Rax), register);
        assert_eq!(guest.context.rflags & 0x41, flags);
        assert_eq!(&memory.bytes[0x800..0x808], &result.to_le_bytes());
    }
    for opcode in [0xb1, 0xc1] {
        let mut memory = XchgMemory::new(&[0xf0, 0x0f, opcode, 0xc3]);
        let mut guest = xchg_thread(DecodeMode::X64);
        assert_eq!(guest.run(&mut memory, 1).retired, 0);
        assert_eq!(memory.writes, 0);
    }
}

#[test]
fn bswap_covers_legacy_and_extended_register_encodings() {
    for (mode, code, register, expected) in [
        (DecodeMode::X86, &[0x0f, 0xc8][..], X86Reg::Rax, 0xefcd_ab89),
        (DecodeMode::X64, &[0x41, 0x0f, 0xc8][..], X86Reg::R8, 0xefcd_ab89),
        (DecodeMode::X64, &[0x49, 0x0f, 0xcf][..], X86Reg::R15, 0xefcd_ab89_6745_2301),
    ] {
        let mut memory = XchgMemory::new(code);
        let mut guest = xchg_thread(mode);
        guest.context.set_reg(register, 0x0123_4567_89ab_cdef);
        guest.context.rflags = 0x8d7;
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(register), expected);
        assert_eq!(guest.context.rflags, 0x8d7);
    }
}

#[test]
fn xchg_memory_original_firefox_opcode_retires_and_exchanges_dword() {
    let mut memory = XchgMemory::new(&[0x87, 0x01]); // xchg [ecx],eax
    memory.bytes[0x800..0x804].copy_from_slice(&0x11223344u32.to_le_bytes());
    let mut guest = xchg_thread(DecodeMode::X86);
    guest.context.set_reg(X86Reg::Rcx, 0x800);
    guest.context.set_reg(X86Reg::Rax, 0xaabbccdd);
    guest.context.rflags = 0x8d7;
    let result = guest.run(&mut memory, 1);
    assert_eq!(result.retired, 1, "actual Firefox 87 01 must execute");
    assert_eq!(guest.context.reg(X86Reg::Rax), 0x11223344);
    assert_eq!(&memory.bytes[0x800..0x804], &0xaabbccddu32.to_le_bytes());
    assert_eq!(guest.context.rflags, 0x8d7);
    assert_eq!(memory.writes, 1);
}

#[test]
fn xchg_memory_all_widths_preserve_other_bytes_and_flags_in_both_abis() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, width) in [(&[0x86, 0x03][..], 1), (&[0x66, 0x87, 0x03][..], 2),
                              (&[0x87, 0x03][..], 4), (&[0x48, 0x87, 0x03][..], 8)] {
            if mode == DecodeMode::X86 && width == 8 { continue; }
            let mut memory = XchgMemory::new(code);
            memory.bytes[0x800..0x810].fill(0x5a);
            let mut guest = xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx, 0x800);
            guest.context.set_reg(X86Reg::Rax, 0x11223344aabbccdd);
            guest.context.rflags = 0x8d7;
            let before = guest.context.reg(X86Reg::Rax);
            assert_eq!(guest.run(&mut memory, 1).retired, 1);
            let mask = u64::MAX >> ((8-width)*8);
            let value = 0x5a5a5a5a5a5a5a5a & mask;
            assert_eq!(guest.context.reg(X86Reg::Rax), if width < 4 { (before & !mask) | value } else { value });
            assert_eq!(&memory.bytes[0x800..0x800+width], &before.to_le_bytes()[..width]);
            assert_eq!(&memory.bytes[0x800+width..0x810], vec![0x5a; 16-width]);
            assert_eq!(guest.context.rflags, 0x8d7);
        }
    }
}

#[test]
fn xchg_memory_high_bytes_and_rex_byte_registers_are_distinct() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (field, reg) in [(4, X86Reg::Rax), (5, X86Reg::Rcx), (6, X86Reg::Rdx), (7, X86Reg::Rbx)] {
            let mut memory = XchgMemory::new(&[0x86, (field << 3) | 6]); // [esi], AH/CH/DH/BH
            memory.bytes[0x800] = 0x5a;
            let mut guest = xchg_thread(mode); guest.context.set_reg(X86Reg::Rsi, 0x800);
            guest.context.set_reg(reg, 0x1234ab56); guest.context.rflags = 0x8d7;
            assert_eq!(guest.run(&mut memory, 1).retired, 1);
            assert_eq!(guest.context.reg(reg), 0x12345a56); assert_eq!(memory.bytes[0x800], 0xab);
            assert_eq!(guest.context.rflags, 0x8d7);
        }
    }
    for (code, reg) in [(&[0x40, 0x86, 0x23][..], X86Reg::Rsp), // SPL, [rbx]
                         (&[0x44, 0x86, 0x03][..], X86Reg::R8), // R8B, [rbx]
                         (&[0x45, 0x86, 0x0b][..], X86Reg::R9)] { // R9B, [r11]
        let mut memory = XchgMemory::new(code); memory.bytes[0x800] = 0x5a;
        let mut guest = xchg_thread(DecodeMode::X64);
        guest.context.set_reg(X86Reg::Rbx, 0x800); guest.context.set_reg(X86Reg::R11, 0x800);
        guest.context.set_reg(reg, 0x123456781234ab56); guest.context.rflags = 0x8d7;
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(reg), 0x123456781234ab5a); assert_eq!(memory.bytes[0x800], 0x56);
        assert_eq!(guest.context.rflags, 0x8d7);
    }
}

#[test]
fn xchg_memory_samples_original_base_index_and_stack_before_register_update() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, reg, address) in [(&[0x87, 0x00][..], X86Reg::Rax, 0x800),
                                    (&[0x87, 0x04, 0x43][..], X86Reg::Rax, 0x1800), // [ebx+eax*2]
                                    (&[0x87, 0x24, 0x24][..], X86Reg::Rsp, 0x800)] {
            let mut memory = XchgMemory::new(code);
            memory.bytes[address..address+4].copy_from_slice(&0x11223344u32.to_le_bytes());
            let mut guest = xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx, 0x800); guest.context.set_reg(reg, 0x800);
            assert_eq!(guest.run(&mut memory, 1).retired, 1);
            assert_eq!(guest.context.reg(reg), 0x11223344);
            assert_eq!(&memory.bytes[address..address+4], &0x800u32.to_le_bytes());
        }
    }
}

#[test]
fn xchg_memory_fs_gs_rip_relative_and_x64_address_override() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (prefix, address) in [(0x64, 0x800), (0x65, 0x900)] {
            let code = if mode == DecodeMode::X86 { vec![prefix, 0x87, 0x05, 0, 0, 0, 0] }
                       else { vec![prefix, 0x87, 0x04, 0x25, 0, 0, 0, 0] };
            let mut memory = XchgMemory::new(&code);
            memory.bytes[address..address+4].copy_from_slice(&0x11223344u32.to_le_bytes());
            let mut guest = xchg_thread(mode); guest.context.fs_base = 0x800; guest.context.gs_base = 0x900;
            guest.context.set_reg(X86Reg::Rax, 0xaabbccdd);
            assert_eq!(guest.run(&mut memory, 1).retired, 1);
            assert_eq!(guest.context.reg(X86Reg::Rax), 0x11223344);
            assert_eq!(&memory.bytes[address..address+4], &0xaabbccddu32.to_le_bytes());
        }
    }
    for (code, address, base) in [(&[0x87, 0x05, 2, 0, 0, 0][..], 0x108, 0),
                                (&[0x67, 0x87, 0x03][..], 0x800, 0x100000800)] {
        let mut memory = XchgMemory::new(code);
        memory.bytes[address..address+4].copy_from_slice(&0x11223344u32.to_le_bytes());
        let mut guest = xchg_thread(DecodeMode::X64);
        guest.context.set_reg(X86Reg::Rbx, base); guest.context.set_reg(X86Reg::Rax, 0xaabbccdd);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.reg(X86Reg::Rax), 0x11223344);
        assert_eq!(&memory.bytes[address..address+4], &0xaabbccddu32.to_le_bytes());
    }
}

#[test]
fn xchg_memory_read_write_permission_and_boundary_faults_preserve_entire_state() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, width) in [(&[0x86, 0x03][..], 1), (&[0x66, 0x87, 0x03][..], 2),
                             (&[0x87, 0x03][..], 4), (&[0x48, 0x87, 0x03][..], 8)] {
            if mode == DecodeMode::X86 && width == 8 { continue; }
            for failure in 0..4 {
                let mut memory = XchgMemory::new(code);
                let address = if failure == 3 { 0x2001-width } else { 0x800 };
                if failure == 0 { memory.readable = false; }
                if failure == 1 { memory.writable = false; }
                if failure == 2 { memory.reject_write = true; }
                let mut guest = xchg_thread(mode);
                guest.context.set_reg(X86Reg::Rbx, address as u64);
                guest.context.set_reg(X86Reg::Rax, 0x12345678aabbccdd); guest.context.rflags = 0x8d7;
                let before = guest.context; let bytes = memory.bytes.clone();
                let result = guest.run(&mut memory, 1);
                assert_eq!(result.reason, StopReason::DataFault { pc: 0x100 }); assert_eq!(result.retired, 0);
                assert_eq!(guest.context.regs, before.regs); assert_eq!(guest.context.rflags, before.rflags);
                assert_eq!(guest.context.rip, before.rip); assert_eq!(memory.bytes, bytes);
                if failure != 2 { assert_eq!(memory.writes, 0); }
            }
        }
    }
}

#[test]
fn xchg_memory_real_image_cross_page_readonly_fault_does_not_partially_write() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let page = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 8192, 0x3000, 4]);
        assert_ne!(page, 0);
        let address = page + 4094;
        assert!(image.memory.write_virt(address, &[0x5a; 4]));
        let old = image.thread.context.reg(X86Reg::Rsp) - 0x100;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[page + 4096, 4096, 2, old]), 1);
        let pc = image.image_base + 0x1000;
        assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[pc, 4096, 0x40, old]), 1);
        assert!(image.memory.write_virt(pc, &[0x87, 0x03]));
        image.thread.context.set_reg(X86Reg::Rbx, address);
        image.thread.context.set_reg(X86Reg::Rax, 0xaabbccdd);
        image.thread.context.rip = pc; image.thread.context.rflags = 0x8d7;
        let before = image.thread.context;
        assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Fault(StopReason::DataFault { pc }));
        assert_eq!(image.thread.context.regs, before.regs);
        assert_eq!(image.thread.context.rflags, before.rflags);
        assert_eq!(image.thread.context.rip, before.rip);
        let mut bytes = [0; 4]; assert_eq!(image.memory.read_virt(address, &mut bytes), 4);
        assert_eq!(bytes, [0x5a; 4]);
    }
}

#[test]
fn firefox_memory_increment_and_decrement_preserve_carry_and_fault_state() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, width, decrement) in [
            (&[0xff, 0x03][..], 4, false), (&[0xff, 0x0b][..], 4, true),
            (&[0x66, 0xff, 0x03][..], 2, false), (&[0xfe, 0x03][..], 1, false),
            (&[0xfe, 0x0b][..], 1, true), (&[0x48, 0xff, 0x03][..], 8, false),
        ] {
            if mode == DecodeMode::X86 && width == 8 { continue; }
            let mut memory = XchgMemory::new(code);
            memory.bytes[0x800..0x810].fill(0);
            let mut guest = xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx, 0x800);
            guest.context.rflags = 0x203;
            assert_eq!(guest.run(&mut memory, 1).retired, 1, "mode={mode:?} code={code:x?}");
            assert_eq!(&memory.bytes[0x800..0x800+width], if decrement { vec![255; width] } else { let mut v=vec![0; width]; v[0]=1; v });
            assert_eq!(guest.context.rflags & 1, 1);
            let mut memory = XchgMemory::new(code);
            memory.reject_write = true;
            let mut guest = xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx, 0x800);
            guest.context.rflags = 0x8d7;
            assert_eq!(guest.run(&mut memory, 1).retired, 0);
            assert_eq!(guest.context.rip, 0x100);
            assert_eq!(guest.context.rflags, 0x8d7);
        }
    }
}

#[test]
fn rep_stos_restarts_per_element_and_preserves_progress_on_write_fault() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, width) in [(&[0xf3,0xab][..],4), (&[0xf3,0xaa][..],1), (&[0xf3,0x66,0xab][..],2), (&[0xf3,0x48,0xab][..],8)] {
            if mode == DecodeMode::X86 && width == 8 { continue; }
            let mut memory = XchgMemory::new(code);
            let mut guest = xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rdi,0x800);
            guest.context.set_reg(X86Reg::Rcx,3);
            guest.context.set_reg(X86Reg::Rax,0x11223344aabbccdd);
            guest.context.rflags=0x203;
            assert_eq!(guest.run(&mut memory,1).retired,1);
            assert_eq!(guest.context.rip,0x100);
            assert_eq!(guest.context.reg(X86Reg::Rdi),0x800+width as u64);
            assert_eq!(guest.context.reg(X86Reg::Rcx),2);
            assert_eq!(&memory.bytes[0x800..0x800+width],&0x11223344aabbccddu64.to_le_bytes()[..width]);
            memory.reject_write=true;
            assert_eq!(guest.run(&mut memory,1).retired,0);
            assert_eq!(guest.context.reg(X86Reg::Rcx),2);
            assert_eq!(guest.context.reg(X86Reg::Rdi),0x800+width as u64);
            memory.reject_write=false;
            assert_eq!(guest.run(&mut memory,2).retired,2);
            assert_eq!(guest.context.rip,0x100+code.len() as u64);
            assert_eq!(guest.context.reg(X86Reg::Rcx),0);
            assert_eq!(guest.context.rflags,0x203);
            memory.reject_write=true;
            guest.context.rip=0x100;
            assert_eq!(guest.run(&mut memory,1).retired,1,"zero count must not access memory");
        }
    }
}

#[test]
fn rep_movs_copies_elements_with_direction_and_resumes_at_fault() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code,width) in [(&[0xf3,0xa5][..],4),(&[0xf3,0xa4][..],1),(&[0xf3,0x66,0xa5][..],2),(&[0xf3,0x48,0xa5][..],8)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for backwards in [false,true] {
                let mut memory=XchgMemory::new(code);
                for i in 0..32 {memory.bytes[0x800+i]=i as u8+1;}
                let mut guest=xchg_thread(mode);
                let offset=if backwards {2*width} else {0};
                let src=0x800+offset as u64;
                let dst=0xa00+offset as u64;
                let step=if backwards {-(width as i64)} else {width as i64};
                guest.context.set_reg(X86Reg::Rsi,src);
                guest.context.set_reg(X86Reg::Rdi,dst);
                guest.context.set_reg(X86Reg::Rcx,3);
                guest.context.rflags=0x203|if backwards {1<<10} else {0};
                let flags=guest.context.rflags;
                assert_eq!(guest.run(&mut memory,1).retired,1);
                assert_eq!(guest.context.rip,0x100);
                assert_eq!(guest.context.reg(X86Reg::Rsi),src.wrapping_add_signed(step));
                assert_eq!(&memory.bytes[dst as usize..dst as usize+width],&memory.bytes[src as usize..src as usize+width]);
                memory.reject_write=true;
                assert_eq!(guest.run(&mut memory,1).retired,0);
                assert_eq!(guest.context.reg(X86Reg::Rcx),2);
                assert_eq!(guest.context.reg(X86Reg::Rsi),src.wrapping_add_signed(step));
                assert_eq!(guest.context.reg(X86Reg::Rdi),dst.wrapping_add_signed(step));
                memory.reject_write=false;
                assert_eq!(guest.run(&mut memory,2).retired,2);
                assert_eq!(&memory.bytes[0xa00..0xa00+3*width],&memory.bytes[0x800..0x800+3*width]);
                assert_eq!(guest.context.reg(X86Reg::Rcx),0);
                assert_eq!(guest.context.rflags,flags);
                guest.context.rip=0x100;guest.context.set_reg(X86Reg::Rsi,u64::MAX);guest.context.set_reg(X86Reg::Rdi,u64::MAX);
                assert_eq!(guest.run(&mut memory,1).retired,1,"zero count must not access either address");
            }
        }
    }
}

#[test]
fn movs_source_segment_override_and_overlap_follow_instruction_order() {
    let mut memory=XchgMemory::new(&[0x64,0xf3,0xa4]);
    memory.bytes[0x800..0x804].copy_from_slice(b"abcd");
    let mut guest=xchg_thread(DecodeMode::X64);
    guest.context.fs_base=0x700;
    guest.context.set_reg(X86Reg::Rsi,0x100);
    guest.context.set_reg(X86Reg::Rdi,0x801);
    guest.context.set_reg(X86Reg::Rcx,3);
    assert_eq!(guest.run(&mut memory,3).retired,3);
    assert_eq!(&memory.bytes[0x800..0x804],b"aaaa","REP MOVS is elementwise, not memmove");
    assert_eq!(guest.context.reg(X86Reg::Rdi),0x804,"destination must ignore FS override");
}

#[test]
fn movzx_movsx_extend_source_width_independently_of_destination() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (prefix,dst_width) in [(&[][..],4),(&[0x66][..],2),(&[0x48][..],8)] {
            if mode==DecodeMode::X86 && dst_width==8 {continue;}
            for opcode in [0xb6,0xb7,0xbe,0xbf] {
                let src_width=if opcode&1==0 {1} else {2};
                for memory_source in [false,true] {
                    let mut code=prefix.to_vec();code.extend_from_slice(&[0x0f,opcode,if memory_source {0x03} else {0xc3}]);
                    let mut memory=XchgMemory::new(&code);
                    memory.bytes[0x800..0x802].copy_from_slice(&0x80feu16.to_le_bytes());
                    let mut guest=xchg_thread(mode);
                    guest.context.set_reg(X86Reg::Rbx,if memory_source {0x800} else {0x80fe});
                    guest.context.set_reg(X86Reg::Rax,0x1122334455667788);
                    let original=guest.context.reg(X86Reg::Rax);
                    guest.context.rflags=0x8d7;
                    assert_eq!(guest.run(&mut memory,1).retired,1);
                    let signed=opcode>=0xbe;
                    let value=if signed {if src_width==1 {(-2i64) as u64} else {(-32514i64) as u64}} else {if src_width==1 {0xfe} else {0x80fe}};
                    let expected=match dst_width {2=>(original&!0xffff)|(value&0xffff),4=>value as u32 as u64,_=>value};
                    assert_eq!(guest.context.reg(X86Reg::Rax),expected);
                    assert_eq!(guest.context.rflags,0x8d7);
                }
            }
        }
        for (code,high) in [(&[0x0f,0xb6,0xc4][..],true),(&[0x40,0x0f,0xb6,0xc4][..],false)] {
            if mode==DecodeMode::X86 && !high {continue;}
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rax,0xab12);guest.context.set_reg(X86Reg::Rsp,0x1876);
            assert_eq!(guest.run(&mut memory,1).retired,1);
            assert_eq!(guest.context.reg(X86Reg::Rax),if high {0xab} else {0x76});
        }
    }
}

#[test]
fn setcc_all_conditions_write_one_byte_and_preserve_flags_in_both_abis() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for bits in 0u64..32 {
            let (c,p,z,s,o) = (bits&1!=0,bits&2!=0,bits&4!=0,bits&8!=0,bits&16!=0);
            let flags = 0x202 | c as u64 | ((p as u64)<<2) | ((z as u64)<<6)
                | ((s as u64)<<7) | ((o as u64)<<11);
            let expected = [o,!o,c,!c,z,!z,c||z,!c&&!z,s,!s,p,!p,s!=o,s==o,z||s!=o,!z&&s==o];
            for cc in 0..16 {
                // AL, AH and byte memory; ModR/M's ignored reg bits are nonzero.
                for target in [0xc0,0xfc,0x3b] {
                    let mut memory = XchgMemory::new(&[0x0f,0x90+cc as u8,target]);
                    memory.bytes[0x7ff..0x802].fill(0xa5);
                    let mut guest = xchg_thread(mode);
                    guest.context.set_reg(X86Reg::Rax,0x12345678aabbccdd);
                    guest.context.set_reg(X86Reg::Rbx,0x800);
                    guest.context.rflags=flags;
                    assert_eq!(guest.run(&mut memory,1).retired,1,"mode={mode:?} cc={cc} target={target:x}");
                    let value=expected[cc] as u64;
                    let rax=match target {
                        0xc0 => 0x12345678aabbcc00|value,
                        0xfc => 0x12345678aabb00dd|(value<<8),
                        _ => 0x12345678aabbccdd,
                    };
                    assert_eq!(guest.context.reg(X86Reg::Rax),if mode==DecodeMode::X86 {rax as u32 as u64} else {rax});
                    if target==0x3b { assert_eq!(&memory.bytes[0x7ff..0x802],&[0xa5,value as u8,0xa5]); }
                    assert_eq!(guest.context.rflags,flags);
                }
            }
        }
    }
    for (code,reg) in [(&[0x40,0x0f,0x95,0xc4][..],X86Reg::Rsp),
                       (&[0x41,0x0f,0x95,0xc0][..],X86Reg::R8)] {
        let mut memory=XchgMemory::new(code);
        let mut guest=xchg_thread(DecodeMode::X64);
        guest.context.set_reg(reg,0x12345678aabbccdd);
        assert_eq!(guest.run(&mut memory,1).retired,1);
        assert_eq!(guest.context.reg(reg),0x12345678aabbcc01);
    }
}

#[test]
fn setcc_memory_is_write_only_and_write_fault_preserves_state() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for fail in [false,true] {
            let mut memory=XchgMemory::new(&[0x0f,0x95,0x03]);
            memory.readable=false;
            memory.reject_write=fail;
            let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx,0x800);
            let before=guest.context;
            let result=guest.run(&mut memory,1);
            assert_eq!(result.retired,if fail {0} else {1});
            assert_eq!(guest.context.regs,before.regs);
            assert_eq!(guest.context.rflags,before.rflags);
            assert_eq!(guest.context.rip,if fail {0x100} else {0x103});
            assert_eq!(memory.bytes[0x800],if fail {0} else {1});
        }
    }
}

#[test]
fn unsigned_division_uses_double_width_dividend_and_preserves_state_on_error() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (code,width) in [(&[0xf6,0xf3][..],1),(&[0x66,0xf7,0xf3][..],2),
                             (&[0xf7,0xf3][..],4),(&[0x48,0xf7,0xf3][..],8)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            let bits=width*8;
            let mask=u64::MAX>>(64-bits);
            for (divisor,high,low) in [(7,1,23),(1,0,mask),(0,0,12),(1,1,0)] {
                let mut memory=XchgMemory::new(code);
                let mut guest=xchg_thread(mode);
                guest.context.set_reg(X86Reg::Rbx,divisor);
                guest.context.set_reg(X86Reg::Rax,if width==1 {(high<<8)|low} else {low});
                guest.context.set_reg(X86Reg::Rdx,high);
                guest.context.rflags=0x8d7;
                let before=guest.context;
                let dividend=((high as u128)<<bits)|low as u128;
                let invalid=divisor==0 || dividend/(divisor.max(1) as u128)>mask as u128;
                let result=guest.run(&mut memory,1);
                assert_eq!(result.retired,if invalid {0} else {1},"mode={mode:?}, width={width}");
                if invalid {
                    // Arithmetic exceptions must not masquerade as illegal opcodes or memory faults.
                    assert!(format!("{:?}",result.reason).starts_with("DivideError"));
                    assert_eq!(guest.context.regs,before.regs);
                    assert_eq!(guest.context.rip,before.rip);
                } else {
                    let q=(dividend/divisor as u128) as u64;
                    let r=(dividend%divisor as u128) as u64;
                    assert_eq!(guest.context.reg(X86Reg::Rax),if width==1 {q|(r<<8)} else {q});
                    if width!=1 {assert_eq!(guest.context.reg(X86Reg::Rdx),r);}
                }
                // DIV flags are architecturally undefined; retaining them is permitted.
                assert_eq!(guest.context.rflags,before.rflags);
            }
        }
    }
}

#[test]
fn imul_two_operand_sign_overflow_and_memory_faults() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (code,width) in [(&[0x66,0x0f,0xaf,0x03][..],2),(&[0x0f,0xaf,0x03][..],4),
                             (&[0x48,0x0f,0xaf,0x03][..],8)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            let mask=u64::MAX>>((8-width)*8);
            for (left,right,overflow,result) in [(mask-2,7,false,mask-20),(mask>>1,2,true,mask-1)] {
                let mut memory=XchgMemory::new(code);
                memory.bytes[0x800..0x808].copy_from_slice(&(right as u64).to_le_bytes());
                let mut guest=xchg_thread(mode);
                guest.context.set_reg(X86Reg::Rbx,0x800);
                guest.context.set_reg(X86Reg::Rax,left);
                guest.context.rflags=0x202;
                assert_eq!(guest.run(&mut memory,1).retired,1);
                assert_eq!(guest.context.reg(X86Reg::Rax)&mask,result);
                assert_eq!(guest.context.rflags&0x801,if overflow {0x801} else {0});
                guest.context.rip=0x100;
                let before=guest.context;
                memory.readable=false;
                assert_eq!(guest.run(&mut memory,1).reason,StopReason::DataFault{pc:0x100});
                assert_eq!(guest.context.regs,before.regs);
                assert_eq!(guest.context.rflags,before.rflags);
            }
        }
    }
}

#[test]
fn firefox_imul_immediate_sign_extends_and_reads_memory_source() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (code,width) in [(&[0x6b,0x03,0xf9][..],4),(&[0x69,0x03,0xf9,0xff,0xff,0xff][..],4),
                             (&[0x66,0x6b,0x03,0xf9][..],2),(&[0x48,0x69,0x03,0xf9,0xff,0xff,0xff][..],8)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            let mut memory=XchgMemory::new(code);
            memory.bytes[0x800..0x808].copy_from_slice(&3u64.to_le_bytes());
            let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx,0x800);
            guest.context.set_reg(X86Reg::Rax,1234);
            assert_eq!(guest.run(&mut memory,1).retired,1);
            assert_eq!(guest.context.reg(X86Reg::Rax),(-21i64 as u64)&(u64::MAX>>((8-width)*8)));
            assert_eq!(guest.context.rflags&0x801,0);
        }
    }
}

#[test]
fn locked_inc_dec_executes_in_owned_images_and_faults_before_cross_page_write() {
    for x64 in [false,true] {
        for (code,width,dec) in [(&[0xf0,0xff,0x03][..],4,false),(&[0xf0,0xfe,0x0b][..],1,true),
                                 (&[0xf0,0x66,0xff,0x03][..],2,false),(&[0xf0,0x48,0xff,0x03][..],8,false)] {
            if !x64 && width==8 {continue;}
            for fault in [false,true] {
                let mut image=win32_image(x64);
                let page=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,8192,0x3000,4]);
                let old=image.thread.context.reg(X86Reg::Rsp)-0x100;
                let pc=image.image_base+0x1000;
                assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[pc,4096,0x40,old]),1);
                let address=page+4096-1;
                assert!(image.memory.write_virt(address,&[0;8]));
                if fault {assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[page+4096,4096,2,old]),1);}
                assert!(image.memory.write_virt(pc,code));
                image.thread.context.rip=pc;
                image.thread.context.set_reg(X86Reg::Rbx,address);
                image.thread.context.rflags=0x203;
                let result=image.run(1,&mut BasicServices);
                let mut data=[0;8];assert_eq!(image.memory.read_virt(address,&mut data),8);
                if fault && width>1 {
                    assert_eq!(result,ImageRunResult::Fault(StopReason::DataFault{pc}));
                    assert_eq!(data,[0;8]);
                    assert_eq!(image.thread.context.rflags,0x203);
                } else {
                    assert_eq!(result,ImageRunResult::Yielded);
                    assert_eq!(&data[..width],if dec {vec![255;width]} else {let mut v=vec![0;width];v[0]=1;v});
                    assert_eq!(image.thread.context.rflags&1,1);
                }
            }
        }
        for code in [&[0xf0,0xff,0xc0][..],&[0xf0,0x90][..]] {
            let mut memory=XchgMemory::new(code);
            let mut guest=xchg_thread(if x64 {DecodeMode::X64} else {DecodeMode::X86});
            assert_eq!(guest.run(&mut memory,1).reason,StopReason::IllegalInstruction{pc:0x100});
        }
    }
    // Ordinary guest-memory adapters have no atomic contract: fail closed.
    let mut memory=XchgMemory::new(&[0xf0,0xff,0x03]);
    let mut guest=xchg_thread(DecodeMode::X86);
    guest.context.set_reg(X86Reg::Rbx,0x800);
    assert_eq!(guest.run(&mut memory,1).retired,0);
    assert_eq!(memory.writes,0);
}

#[test]
fn bt_immediate_reads_bit_without_writes_and_preserves_defined_flags() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for width in [2u8,4,8] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for memory_operand in [false,true] {
                for bit in [0u8,1,15,31,63,255] {
                    let mut code=Vec::new();
                    if width==2 {code.push(0x66);} else if width==8 {code.push(0x48);}
                    code.extend_from_slice(&[0x0f,0xba,if memory_operand {0x23} else {0xe0},bit]);
                    let mut memory=XchgMemory::new(&code);
                    let value=0x8000000080008002u64;
                    memory.bytes[0x800..0x808].copy_from_slice(&value.to_le_bytes());
                    memory.writable=false;
                    let mut guest=xchg_thread(mode);
                    guest.context.set_reg(X86Reg::Rbx,0x800);
                    guest.context.set_reg(X86Reg::Rax,value);
                    guest.context.rflags=0xad7;
                    let before=guest.context;
                    assert_eq!(guest.run(&mut memory,1).retired,1,"mode={mode:?} width={width} mem={memory_operand} bit={bit}");
                    assert_eq!(guest.context.regs,before.regs);
                    assert_eq!(guest.context.rflags&1,(value>>(bit%(width*8)))&1);
                    // ZF and non-arithmetic flags are defined as unchanged.
                    assert_eq!(guest.context.rflags&0x640,before.rflags&0x640);
                    assert_eq!(memory.writes,0);
                }
            }
        }
        let mut memory=XchgMemory::new(&[0x0f,0xba,0x23,1]);
        memory.readable=false;
        let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rbx,0x800);
        let before=guest.context;
        assert_eq!(guest.run(&mut memory,1).retired,0);
        assert_eq!(guest.context.regs,before.regs);
        assert_eq!(guest.context.rflags,before.rflags);
        assert_eq!(guest.context.rip,before.rip);
        for code in [&[0xf0,0x0f,0xba,0x23,1][..],&[0x0f,0xba,0x1b,1][..]] {
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx,0x800);
            assert_eq!(guest.run(&mut memory,1).retired,0);
            assert_eq!(memory.writes,0);
        }
    }
}

#[test]
fn test_immediate_handles_byte_high_byte_word_dword_and_sign_extended_qword() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (prefix,opcode,immediate,width) in [(&[][..],0xf6,&[0x80][..],1),(&[0x66][..],0xf7,&[0,0x80][..],2),(&[][..],0xf7,&[0,0,0,0x80][..],4),(&[0x48][..],0xf7,&[0,0,0,0x80][..],8)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for target in [0xc0u8,0xc4,0x03,0xff] {
                if width!=1 && target==0xc4 {continue;}
                for value in [0u64,1,0x8000000080008080,u64::MAX] {
                    let mut code=prefix.to_vec();
                    if target==0xff {code.push(if width==1 {0xa8} else {0xa9});} else {code.extend_from_slice(&[opcode,target]);}
                    code.extend_from_slice(immediate);
                    let mut memory=XchgMemory::new(&code);
                    memory.bytes[0x800..0x808].copy_from_slice(&value.to_le_bytes());memory.writable=false;
                    let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rbx,0x800);
                    guest.context.set_reg(X86Reg::Rax,value);guest.context.rflags=0xed7;
                    let before=guest.context;
                    assert_eq!(guest.run(&mut memory,1).retired,1,"width={width} target={target:x}");
                    assert_eq!(guest.context.regs,before.regs);
                    let operand=if target==0xc4 {value>>8} else {value};
                    let mask=if width==8 {0xffffffff80000000} else {1u64<<(width*8-1)};
                    let result=operand&mask;
                    let flags=guest.context.rflags;
                    assert_eq!(flags&0x801,0,"TEST clears OF and CF");
                    assert_eq!(flags&0x40,if result==0 {0x40} else {0});
                    assert_eq!(flags&0x80,if result&(1u64<<(width*8-1))!=0 {0x80} else {0});
                    assert_eq!(flags&4,if (result as u8).count_ones()%2==0 {4} else {0});
                    assert_eq!(flags&0x600,0x600);
                    assert_eq!(memory.writes,0);
                }
            }
        }
    }
}

#[test]
fn locked_xadd_firefox_opcode_is_atomic_in_owned_images_and_faults_preserve_state() {
    for x64 in [false,true] {
        for (code,width) in [(&[0xf0,0x0f,0xc0,0x03][..],1usize),(&[0xf0,0x66,0x0f,0xc1,0x33][..],2),(&[0xf0,0x0f,0xc1,0x33][..],4),(&[0xf0,0x48,0x0f,0xc1,0x33][..],8)] {
            if !x64 && width==8 {continue;}
            for fail in [false,true] {
                let mut image=win32_image(x64);
                let page=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,8192,0x3000,4]);
                let old=image.thread.context.reg(X86Reg::Rsp)-0x100;
                let pc=image.image_base+0x1000;
                assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[pc,4096,0x40,old]),1);
                let address=page+4096-1;
                assert!(image.memory.write_virt(address,&[0xff;8]));
                if fail {assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[page+4096,4096,2,old]),1);}
                assert!(image.memory.write_virt(pc,code));
                image.thread.context.rip=pc;
                image.thread.context.set_reg(X86Reg::Rbx,address);
                let source=if width==1 {X86Reg::Rax} else {X86Reg::Rsi};
                image.thread.context.set_reg(source,1);
                image.thread.context.rflags=0x202;
                let before=image.thread.context;
                let result=image.run(1,&mut BasicServices);
                let mut bytes=[0;8];assert_eq!(image.memory.read_virt(address,&mut bytes),8);
                if fail && width>1 {
                    assert_eq!(result,ImageRunResult::Fault(StopReason::DataFault{pc}));
                    assert_eq!(bytes,[0xff;8]);
                    assert_eq!(image.thread.context.regs,before.regs);
                    assert_eq!(image.thread.context.rflags,before.rflags);
                } else {
                    assert_eq!(result,ImageRunResult::Yielded);
                    assert_eq!(&bytes[..width],vec![0;width]);
                    assert_eq!(&bytes[width..],vec![255;8-width]);
                    assert_eq!(image.thread.context.reg(source),u64::MAX>>((8-width)*8));
                    assert_eq!(image.thread.context.rflags&0x8c5,0x45);
                }
            }
        }
        for code in [&[0xf0,0x0f,0xc1,0xc0][..],&[0xf0,0x0f,0xba,0x23,1][..],&[0xf0,0x0f,0xc1,0x33][..]] {
            // Register LOCK is invalid; generic memory has no atomic contract.
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(if x64 {DecodeMode::X64} else {DecodeMode::X86});
            guest.context.set_reg(X86Reg::Rbx,0x800);
            assert_eq!(guest.run(&mut memory,1).retired,0);
            assert_eq!(memory.writes,0);
        }
    }
}

#[test]
fn locked_logic_updates_the_whole_operand_or_preserves_memory_and_flags_on_fault() {
    let forms: &[(&[u8], usize, u64, u64, u64, u64, bool)] = &[
        (&[0xf0, 0x08, 0x23], 1, 0, 0x8000, 0, 0x80, false),
        (&[0xf0, 0x66, 0x81, 0x0b, 0x43, 0x80], 2, 0, 0, 0, 0x8043, false),
        (&[0xf0, 0x09, 0x43, 0x14], 4, 0x14, 0x8000_0000, 0, 0x8000_0000, false),
        (&[0xf0, 0x44, 0x09, 0x7b, 0x14], 4, 0x14, 0x8000_0000, 0, 0x8000_0000, true),
        (&[0xf0, 0x48, 0x83, 0x0b, 0x80], 8, 0, 0, 0, 0xffff_ffff_ffff_ff80, true),
        (&[0xf0, 0x80, 0x0b, 0x00], 1, 0, 0, 0, 0, false),
        (&[0xf0, 0x20, 0x23], 1, 0, 0x8000, 0xff, 0x80, false),
        (&[0xf0, 0x66, 0x21, 0x03], 2, 0, 0xf0f0, 0x1234, 0x1030, false),
        (&[0xf0, 0x81, 0x63, 0x14, 0xbf, 0xfe, 0xff, 0xff], 4, 0x14, 0, 0xffff_ffff, 0xffff_febf, false),
        (&[0xf0, 0x48, 0x21, 0x03], 8, 0, 0x7000_0000_0000_0001, u64::MAX, 0x7000_0000_0000_0001, true),
        (&[0xf0, 0x44, 0x30, 0x3b], 1, 0, 0x80, 0x81, 1, true),
        (&[0xf0, 0x48, 0x81, 0x33, 0, 0, 0, 0x80], 8, 0, 0, u64::MAX, 0x7fff_ffff, true),
    ];
    for x64 in [false, true] {
        for &(code, width, displacement, source, initial, expected, needs_x64) in forms {
            if needs_x64 && !x64 { continue; }
            for read_only in [false, true] {
                let mut image = win32_image(x64);
                let pages = win32_value(&mut image, "kernel32.dll", "VirtualAlloc", &[0, 8192, 0x3000, 4]);
                let pc = image.image_base + 0x1000;
                let old_protection = image.thread.context.reg(X86Reg::Rsp) - 0x100;
                assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[pc, 4096, 0x40, old_protection]), 1);
                let address = pages + 4096 - u64::from(width > 1);
                assert!(image.memory.write_virt(address, &initial.to_le_bytes()));
                if read_only {
                    assert_eq!(win32_value(&mut image, "kernel32.dll", "VirtualProtect", &[pages + 4096, 4096, 2, old_protection]), 1);
                }
                assert!(image.memory.write_virt(pc, code));
                image.thread.context.rip = pc;
                image.thread.context.set_reg(X86Reg::Rbx, address - displacement);
                image.thread.context.set_reg(X86Reg::Rax, source);
                image.thread.context.set_reg(X86Reg::R15, source);
                image.thread.context.rflags = 0x0ad7;
                let before = image.thread.context;
                let result = image.run(1, &mut BasicServices);
                let mut bytes = [0; 8];
                assert_eq!(image.memory.read_virt(address, &mut bytes), bytes.len());
                assert_eq!(image.thread.context.regs, before.regs);
                if read_only {
                    assert_eq!(result, ImageRunResult::Fault(StopReason::DataFault { pc }));
                    assert_eq!(image.thread.context.rflags, before.rflags);
                    assert_eq!(image.thread.context.rip, pc);
                    assert_eq!(u64::from_le_bytes(bytes), initial);
                } else {
                    assert_eq!(result, ImageRunResult::Yielded);
                    assert_eq!(u64::from_le_bytes(bytes), expected);
                    let sign = ((expected >> (width * 8 - 1)) & 1) << 7;
                    let parity = u64::from((expected as u8).count_ones() % 2 == 0) << 2;
                    let zero = u64::from(expected == 0) << 6;
                    assert_eq!(image.thread.context.rflags & 0x8c5, sign | parity | zero);
                }
            }
        }
    }
    for code in [[0xf0, 0x09, 0xc3], [0xf0, 0x09, 0x03], [0xf0, 0x21, 0xc3], [0xf0, 0x22, 0x03], [0xf0, 0x31, 0x03]] {
        let mut memory = XchgMemory::new(&code);
        let mut guest = xchg_thread(DecodeMode::X64);
        guest.context.set_reg(X86Reg::Rbx, 0x800);
        assert_eq!(guest.run(&mut memory, 1).retired, 0);
        assert_eq!(memory.writes, 0);
    }
}

#[test]
fn fnclex_clears_x87_exception_state_without_changing_integer_flags() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        let mut memory=XchgMemory::new(&[0xdb,0xe2]);let mut guest=xchg_thread(mode);
        guest.context.rflags=0xed7;
        guest.context.x87_status=0xffff;
        let before=guest.context.regs;
        assert_eq!(guest.run(&mut memory,1).retired,1);
        assert_eq!(guest.context.rflags,0xed7);
        assert_eq!(guest.context.x87_status,0x7f00);
        assert_eq!(guest.context.regs,before);
    }
}

#[test]
fn sbb_firefox_borrow_and_signed_overflow_are_correct_for_both_abis() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for width in [1usize,2,4,8] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            let mask=u64::MAX>>((8-width)*8);
            let sign=1u64<<(width*8-1);
            for (opcode,modrm,immediate) in [(0x1bu8,0xc1u8,false),(0x19,0x0b,false),(0x1b,0x03,false),(0x83,0xd8,true)] {
                for a in [0,1,sign-1,sign,mask] {
                    for b in [0,1,sign-1,sign,mask] {
                        if immediate && b!=mask {continue;}
                        for borrow in [0u64,1] {
                            let mut code=Vec::new();
                            if width==2 {code.push(0x66);} else if width==8 {code.push(0x48);}
                            code.extend_from_slice(&[if width==1 {if immediate {0x80} else {opcode-1}} else {opcode},modrm]);
                            if immediate {code.push(0xff);}
                            let mut memory=XchgMemory::new(&code);
                            memory.bytes[0x800..0x808].copy_from_slice(&(if opcode==0x19 {a} else {b}).to_le_bytes());
                            let mut guest=xchg_thread(mode);
                            guest.context.set_reg(X86Reg::Rbx,0x800);
                            guest.context.set_reg(X86Reg::Rax,a);
                            guest.context.set_reg(X86Reg::Rcx,b);
                            guest.context.rflags=0x602|borrow;
                            assert_eq!(guest.run(&mut memory,1).retired,1,"mode={mode:?} width={width} opcode={opcode:x}");
                            let result=a.wrapping_sub(b).wrapping_sub(borrow)&mask;
                            let actual=if opcode==0x19 {u64::from_le_bytes(memory.bytes[0x800..0x808].try_into().unwrap())&mask} else {guest.context.reg(X86Reg::Rax)&mask};
                            assert_eq!(actual,result);
                            let signed=|v:u64| if v&sign!=0 {v as i128-(mask as i128+1)} else {v as i128};
                            let wide=signed(a)-signed(b)-borrow as i128;
                            let flags=guest.context.rflags;
                            assert_eq!(flags&1,u64::from((a as u128)<b as u128+borrow as u128));
                            assert_eq!((flags>>11)&1,u64::from(wide < -(sign as i128)||wide>sign as i128-1));
                            assert_eq!((flags>>4)&1,u64::from((a&15)<(b&15)+borrow));
                            assert_eq!((flags>>6)&1,u64::from(result==0));
                            assert_eq!((flags>>7)&1,u64::from(result&sign!=0));
                            assert_eq!((flags>>2)&1,u64::from((result as u8).count_ones()%2==0));
                            assert_eq!(flags&0x600,0x600);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn cmov_all_conditions_widths_and_false_memory_faults() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for width in [2usize,4,8] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for cc in 0u8..16 {
                for bits in 0u64..32 {
                    let cf=bits&1!=0;let pf=bits&2!=0;let zf=bits&4!=0;let sf=bits&8!=0;let of=bits&16!=0;
                    let flags=0x602|u64::from(cf)|(u64::from(pf)<<2)|(u64::from(zf)<<6)|(u64::from(sf)<<7)|(u64::from(of)<<11);
                    let take=[of,!of,cf,!cf,zf,!zf,cf||zf,!cf&&!zf,sf,!sf,pf,!pf,sf!=of,sf==of,zf||sf!=of,!zf&&sf==of][cc as usize];
                    for mem in [false,true] {
                        let mut code=Vec::new();if width==2 {code.push(0x66);} else if width==8 {code.push(0x48);}
                        code.extend_from_slice(&[0x0f,0x40+cc,if mem {0x03} else {0xc1}]);
                        let mut memory=XchgMemory::new(&code);
                        let source=0x1234567887654321u64;let old=if mode==DecodeMode::X86 {0xeeff0011u64} else {0xaabbccddeeff0011u64};
                        memory.bytes[0x800..0x808].copy_from_slice(&source.to_le_bytes());memory.writable=false;
                        let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rax,old);guest.context.set_reg(X86Reg::Rcx,source);guest.context.set_reg(X86Reg::Rbx,0x800);guest.context.rflags=flags;
                        assert_eq!(guest.run(&mut memory,1).retired,1,"mode={mode:?} width={width} cc={cc}");
                        let value=if take {source} else {old};
                        assert_eq!(guest.context.reg(X86Reg::Rax),match width {2=>(old&!0xffff)|(value&0xffff),4=>value as u32 as u64,_=>value});
                        assert_eq!(guest.context.rflags,flags);assert_eq!(memory.writes,0);
                        if mem {
                            guest.context.rip=0x100;memory.readable=false;let before=guest.context;
                            assert_eq!(guest.run(&mut memory,1).retired,0);
                            assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn cpuid_exposes_implemented_sse2_without_forwarding_host_features() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (leaf,expected) in [(0u32,[1,u32::from_le_bytes(*b"NT61"),u32::from_le_bytes(*b"able"),u32::from_le_bytes(*b"Port")]),(1,[0x600,1<<16,0,(1<<15)|(1<<24)|(1<<25)|(1<<26)]),(7,[0,0,0,0]),(0x80000000,[0x80000001,0,0,0]),(0x80000001,[0,0,0,1<<20]),(0xffffffff,[0,0,0,0])] {
            let mut memory=XchgMemory::new(&[0x0f,0xa2]);let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rax,leaf as u64);guest.context.set_reg(X86Reg::Rcx,0xffffffff);guest.context.set_reg(X86Reg::Rbx,u64::MAX);guest.context.set_reg(X86Reg::Rdx,u64::MAX);guest.context.rflags=0xed7;
            assert_eq!(guest.run(&mut memory,1).retired,1);
            for (reg,value) in [X86Reg::Rax,X86Reg::Rbx,X86Reg::Rcx,X86Reg::Rdx].into_iter().zip(expected) {assert_eq!(guest.context.reg(reg),value as u64);}
            assert_eq!(guest.context.rflags,0xed7);assert_eq!(memory.writes,0);
        }
    }
    for code in [&[0xf0,0x0f,0xa2][..],&[0xf2,0x0f,0xa2][..],&[0xf3,0x0f,0xa2][..]] {
        let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(DecodeMode::X64);
        assert_eq!(guest.run(&mut memory,1).retired,0);
    }
}

#[test]
fn repeat_prefixed_near_ret_uses_real_guest_stack_in_both_abis() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for prefix in [0xf2u8,0xf3] {
            let mut memory=XchgMemory::new(&[prefix,0xc3]);
            memory.bytes[0x1800..0x1808].copy_from_slice(&0x12345678u64.to_le_bytes());
            let mut guest=xchg_thread(mode);guest.context.rflags=0xed7;
            assert_eq!(guest.run(&mut memory,1).retired,1);
            assert_eq!(guest.context.rip,0x12345678);assert_eq!(guest.context.reg(X86Reg::Rsp),if mode==DecodeMode::X86 {0x1804} else {0x1808});assert_eq!(guest.context.rflags,0xed7);
            memory.readable=false;guest.context.rip=0x100;let before=guest.context;
            assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rip,before.rip);
        }
    }
}

#[test]
fn movsxd_sign_extends_dword_and_preserves_flags_with_checked_memory() {
    for width in [2usize,4,8] {
        for mem in [false,true] {
            for value in [0u64,0x7fffffff,0x80000000,0xffffffff,0x8000] {
                let mut code=Vec::new();if width==2 {code.push(0x66);} else if width==8 {code.push(0x48);}
                code.extend_from_slice(&[0x63,if mem {0x03} else {0xc1}]);
                let mut memory=XchgMemory::new(&code);memory.bytes[0x800..0x808].copy_from_slice(&value.to_le_bytes());
                let mut guest=xchg_thread(DecodeMode::X64);guest.context.set_reg(X86Reg::Rax,0xabcdabcdabcdabcd);guest.context.set_reg(X86Reg::Rcx,value);guest.context.set_reg(X86Reg::Rbx,0x800);guest.context.rflags=0xed7;
                assert_eq!(guest.run(&mut memory,1).retired,1);
                assert_eq!(guest.context.reg(X86Reg::Rax),match width {8=>value as u32 as i32 as i64 as u64,4=>value as u32 as u64,_=>0xabcdabcdabcd0000|(value&0xffff)});
                assert_eq!(guest.context.rflags,0xed7);assert_eq!(memory.writes,0);
                if mem {memory.readable=false;guest.context.rip=0x100;let before=guest.context;assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);}
            }
        }
    }
    let mut memory=XchgMemory::new(&[0x63,0xc1]);let mut guest=xchg_thread(DecodeMode::X86);
    assert_eq!(guest.run(&mut memory,1).retired,0,"ARPL must not be decoded as MOVSXD");
}

#[test]
fn bnd_prefixed_control_transfers_ignore_mpx_when_not_advertised() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for code in [&[0xf2,0x75,0x05][..],&[0xf2,0xe9,5,0,0,0][..],&[0xf2,0x0f,0x85,5,0,0,0][..]] {
            for zf in [false,true] {
                let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);guest.context.rflags=0x202|if zf {0x40} else {0};let flags=guest.context.rflags;
                assert_eq!(guest.run(&mut memory,1).retired,1);
                let taken=code[1]==0xe9||!zf;
                assert_eq!(guest.context.rip,0x100+code.len() as u64+if taken {5} else {0});assert_eq!(guest.context.rflags,flags);
            }
        }
        for code in [&[0xf2,0x83,0xc0,1][..],&[0xf2,0xff,0xc0][..],&[0xf2,0xff,0xf0][..]] {
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);
            assert_eq!(guest.run(&mut memory,1).retired,0,"REPNE arithmetic/stack operations remain unsupported");
        }
    }
}

#[test]
fn multibyte_nop_consumes_address_bytes_without_reading_memory_or_changing_state() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for code in [&[0x66,0x66,0x0f,0x1f,0x84,0,0,0,0,0][..],&[0x0f,0x1f,0xc0][..],&[0x0f,0x1f,0x43,0x7f][..]] {
            let mut memory=XchgMemory::new(code);memory.readable=false;memory.writable=false;
            let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rax,u64::MAX);guest.context.set_reg(X86Reg::Rbx,u64::MAX);guest.context.rflags=0xed7;let before=guest.context;
            assert_eq!(guest.run(&mut memory,1).retired,1);assert_eq!(guest.context.rip,0x100+code.len() as u64);
            assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);assert_eq!(memory.writes,0);
        }
        for code in [&[0xf0,0x0f,0x1f,0][..],&[0x0f,0x1f,0xc8][..]] {
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);assert_eq!(guest.run(&mut memory,1).retired,0);
        }
    }
}

#[test]
fn sse_movd_movq_and_unpack_low_bytes_preserve_flags_and_clear_upper_bits() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (code,width) in [(&[0x66,0x0f,0x6e,0xc1][..],4usize),(&[0x66,0x49,0x0f,0x6e,0xc1][..],8)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);
            let value=0x1122334488776655u64;guest.context.set_reg(if width==8 {X86Reg::R9} else {X86Reg::Rcx},value);guest.context.xmm[0]=[0xff;16];guest.context.rflags=0xed7;
            assert_eq!(guest.run(&mut memory,1).retired,1);assert_eq!(&guest.context.xmm[0][..width],&value.to_le_bytes()[..width]);assert_eq!(&guest.context.xmm[0][width..],vec![0;16-width]);assert_eq!(guest.context.rflags,0xed7);
        }
        for mem in [false,true] {
            let mut memory=XchgMemory::new(&[0x66,0x0f,0x60,if mem {0x03} else {0xc1}]);
            let left=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];let right=[16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31];
            memory.bytes[0x800..0x808].copy_from_slice(&right[..8]);
            let mut guest=xchg_thread(mode);guest.context.xmm[0]=left;guest.context.xmm[1]=right;guest.context.set_reg(X86Reg::Rbx,0x800);guest.context.rflags=0xed7;
            assert_eq!(guest.run(&mut memory,1).retired,1);assert_eq!(guest.context.xmm[0],[0,16,1,17,2,18,3,19,4,20,5,21,6,22,7,23]);assert_eq!(guest.context.xmm[1],right);assert_eq!(guest.context.rflags,0xed7);assert_eq!(memory.writes,0);
            if mem {memory.readable=false;guest.context.rip=0x100;let before=guest.context;assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.xmm,before.xmm);}
        }
        let mut memory=XchgMemory::new(&[0x66,0x0f,0x6e,0x03]);let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rbx,0x800);memory.readable=false;guest.context.xmm[0]=[0xa5;16];
        assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.xmm[0],[0xa5;16]);
    }
}

#[test]
fn locked_cmpxchg_uses_owned_image_atomic_contract_and_faults_leave_state_unchanged() {
    for x64 in [false,true] {
        for width in [1usize,2,4,8] {
            if !x64 && width==8 {continue;}
            for equal in [false,true] {
                for fail in [false,true] {
                    let mut image=win32_image(x64);
                    let page=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,8192,0x3000,4]);let old=image.thread.context.reg(X86Reg::Rsp)-0x100;let pc=image.image_base+0x1000;
                    assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[pc,4096,0x40,old]),1);
                    let address=page+4095;let value=0x7766554433221100u64;assert!(image.memory.write_virt(address,&value.to_le_bytes()));
                    if fail {assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[page,8192,2,old]),1);}
                    let mut code=vec![0xf0];if width==2 {code.push(0x66);} else if width==8 {code.push(0x48);}code.extend_from_slice(&[0x0f,if width==1 {0xb0} else {0xb1},0x0b]);assert!(image.memory.write_virt(pc,&code));
                    image.thread.context.rip=pc;image.thread.context.set_reg(X86Reg::Rbx,address);let mask=u64::MAX>>((8-width)*8);let accumulator=if equal {value} else {value^1};image.thread.context.set_reg(X86Reg::Rax,accumulator);image.thread.context.set_reg(X86Reg::Rcx,0xaabbccdd12345678);image.thread.context.rflags=0x602;let before=image.thread.context;
                    let result=image.run(1,&mut BasicServices);let mut bytes=[0;8];assert_eq!(image.memory.read_virt(address,&mut bytes),8);
                    if fail {assert_eq!(result,ImageRunResult::Fault(StopReason::DataFault{pc}));assert_eq!(bytes,value.to_le_bytes());assert_eq!(image.thread.context.regs,before.regs);assert_eq!(image.thread.context.rflags,before.rflags);}
                    else {assert_eq!(result,ImageRunResult::Yielded);let expected=if equal {0xaabbccdd12345678u64} else {value};assert_eq!(&bytes[..width],&expected.to_le_bytes()[..width]);assert_eq!(&bytes[width..],&value.to_le_bytes()[width..]);assert_eq!(image.thread.context.rflags&0x40,if equal {0x40} else {0});assert_eq!(image.thread.context.reg(X86Reg::Rax)&mask,value&mask);}
                }
            }
        }
    }
    let mut memory=XchgMemory::new(&[0xf0,0x0f,0xb1,0x0b]);let mut guest=xchg_thread(DecodeMode::X86);guest.context.set_reg(X86Reg::Rbx,0x800);assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(memory.writes,0);
}

#[test]
fn accumulator_sign_extension_98_preserves_flags_and_register_width() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (code,width,source_width) in [(&[0x66,0x98][..],2,1),(&[0x98][..],4,2),(&[0x48,0x98][..],8,4)] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for input in [0,0x7f,0x80,0x7fff,0x8000,0x7fff_ffff,0x8000_0000,0xffff_ffff] {
                let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);
                guest.context.set_reg(X86Reg::Rax,0x1234567800000000|input);guest.context.rflags=0x8d7;
                let before=guest.context.reg(X86Reg::Rax);
                assert_eq!(guest.run(&mut memory,1).retired,1,"{mode:?} {code:x?}");
                let signed=match source_width {1=>input as i8 as i64,2=>input as i16 as i64,_=>input as i32 as i64} as u64;
                let expected=match width {2=>(before&!0xffff)|(signed&0xffff),4=>signed as u32 as u64,_=>signed};
                assert_eq!(guest.context.reg(X86Reg::Rax),expected);assert_eq!(guest.context.rflags,0x8d7);
            }
        }
    }
}

#[test]
fn accumulator_pair_sign_extension_99_preserves_flags_and_width() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, width) in [(&[0x66, 0x99][..], 2), (&[0x99][..], 4), (&[0x48, 0x99][..], 8)] {
            if mode == DecodeMode::X86 && width == 8 {
                continue;
            }
            let sign = 1u64 << (width * 8 - 1);
            let old_high = if mode == DecodeMode::X86 { 0xabcd_4321 } else { 0x1234_5678_abcd_4321 };
            for (accumulator, negative) in [(sign - 1, false), (sign, true)] {
                let mut memory = XchgMemory::new(code);
                let mut guest = xchg_thread(mode);
                guest.context.set_reg(X86Reg::Rax, accumulator);
                guest.context.set_reg(X86Reg::Rdx, old_high);
                guest.context.rflags = 0x8d7;
                assert_eq!(guest.run(&mut memory, 1).retired, 1, "{mode:?} {code:x?}");
                let expected = match (width, negative) {
                    (2, false) => old_high & !0xffff,
                    (2, true) => old_high | 0xffff,
                    (4, true) => u32::MAX as u64,
                    (8, true) => u64::MAX,
                    _ => 0,
                };
                assert_eq!(guest.context.reg(X86Reg::Rdx), expected);
                assert_eq!(guest.context.reg(X86Reg::Rax), accumulator);
                assert_eq!(guest.context.rflags, 0x8d7);
            }
        }
    }
}

#[test]
fn push_pop_flags_obey_user_mode_masks_widths_and_fault_atomicity() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for word in [false,true] {
            let width=if word {2} else if mode==DecodeMode::X64 {8} else {4};
            let mut code=if word {vec![0x66,0x9c,0x66,0x9d]} else {vec![0x9c,0x9d]};
            let mut memory=XchgMemory::new(&code);let mut guest=xchg_thread(mode);
            guest.context.rflags=0x243fd7;let initial=guest.context.rflags;
            assert_eq!(guest.run(&mut memory,1).retired,1);
            assert_eq!(guest.context.reg(X86Reg::Rsp),0x1800-width);
            let mut bytes=[0;8];bytes[..width as usize].copy_from_slice(&memory.bytes[(0x1800-width) as usize..0x1800]);
            assert_eq!(u64::from_le_bytes(bytes),(initial&!0x30000)&if word {0xffff} else {u64::MAX});
            memory.bytes[(0x1800-width) as usize..0x1800].fill(0xff);
            assert_eq!(guest.run(&mut memory,1).retired,1);
            let mask=if word {0x4dd5} else {0x244dd5};
            assert_eq!(guest.context.rflags,((initial&!mask)|mask)&!0x10000|2);
            assert_eq!(guest.context.reg(X86Reg::Rsp),0x1800);
            code=if word {vec![0x66,0x9d]} else {vec![0x9d]};
            let mut memory=XchgMemory::new(&code);memory.readable=false;
            let mut guest=xchg_thread(mode);let before=guest.context;
            assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);assert_eq!(guest.context.rip,before.rip);
            let mut memory=XchgMemory::new(&[0x9c]);memory.writable=false;
            let mut guest=xchg_thread(mode);let before=guest.context;
            assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);assert_eq!(guest.context.rip,before.rip);
        }
    }
}

#[test]
fn lock_add_sub_immediate_retire_with_alu_flags_and_checked_owned_memory() {
    for x64 in [false,true] {
        for width in [1usize,2,4,8] {
            if !x64 && width==8 {continue;}
            for sub in [false,true] {
                for fault in [false,true] {
                    let mut image=win32_image(x64);
                    let page=win32_value(&mut image,"kernel32.dll","VirtualAlloc",&[0,8192,0x3000,4]);
                    let old=image.thread.context.reg(X86Reg::Rsp)-0x100;let pc=image.image_base+0x1000;
                    assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[pc,4096,0x40,old]),1);
                    let address=page+4095;assert!(image.memory.write_virt(address,&[0;8]));
                    if fault {assert_eq!(win32_value(&mut image,"kernel32.dll","VirtualProtect",&[page+4096,4096,2,old]),1);}
                    let mut code=vec![0xf0];if width==2 {code.push(0x66);}if width==8 {code.push(0x48);}
                    code.extend_from_slice(&[if width==1 {0x80} else {0x83},if sub {0x2b} else {3},0xff]);
                    assert!(image.memory.write_virt(pc,&code));image.thread.context.rip=pc;
                    image.thread.context.set_reg(X86Reg::Rbx,address);image.thread.context.rflags=0x202;
                    let result=image.run(1,&mut BasicServices);let mut bytes=[0;8];assert_eq!(image.memory.read_virt(address,&mut bytes),8);
                    if fault && width>1 {
                        assert_eq!(result,ImageRunResult::Fault(StopReason::DataFault{pc}));assert_eq!(bytes,[0;8]);assert_eq!(image.thread.context.rflags,0x202);
                    } else {
                        assert_eq!(result,ImageRunResult::Yielded);assert_eq!(&bytes[..width],if sub {let mut b=vec![0;width];b[0]=1;b} else {vec![255;width]});
                        assert_eq!(image.thread.context.rflags&0x801,if sub {1} else {0});
                    }
                }
            }
        }
    }
    for code in [&[0xf0,0x83,0xc0,1][..],&[0xf0,0x83,0x3b,1][..],&[0xf0,0x83,3,1][..]] {
        let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(DecodeMode::X86);guest.context.set_reg(X86Reg::Rbx,0x800);
        assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(memory.writes,0);
    }
}

#[test]
fn moffs_accumulator_moves_obey_address_width_segment_and_faults() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for width in [1usize,2,4,8] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for store in [false,true] {
                for narrow in [false,true] {
                    if mode==DecodeMode::X86 && narrow {continue;}
                    let mut code=vec![0x64];if narrow {code.push(0x67);}if width==2 {code.push(0x66);}if width==8 {code.push(0x48);}
                    code.push(if store {if width==1 {0xa2}else{0xa3}}else{if width==1 {0xa0}else{0xa1}});
                    code.extend_from_slice(&0x700u64.to_le_bytes()[..if mode==DecodeMode::X86||narrow {4}else{8}]);
                    let mut memory=XchgMemory::new(&code);memory.bytes[0x800..0x808].copy_from_slice(&0x8877665544332211u64.to_le_bytes());
                    let mut guest=xchg_thread(mode);guest.context.fs_base=0x100;guest.context.rflags=0x8d7;
                    guest.context.set_reg(X86Reg::Rax,0xaabbccdddeadbeef);let before=guest.context.reg(X86Reg::Rax);
                    assert_eq!(guest.run(&mut memory,1).retired,1);
                    if store {assert_eq!(&memory.bytes[0x800..0x800+width],&before.to_le_bytes()[..width]);assert_eq!(guest.context.reg(X86Reg::Rax),before);}
                    else {let mask=u64::MAX>>((8-width)*8);assert_eq!(guest.context.reg(X86Reg::Rax),if width<4 {(before&!mask)|(0x8877665544332211&mask)}else{0x8877665544332211&mask});}
                    assert_eq!(guest.context.rflags,0x8d7);
                    let mut memory=XchgMemory::new(&code);memory.writable=false;memory.readable=false;
                    let mut guest=xchg_thread(mode);guest.context.fs_base=0x100;let before=guest.context;
                    assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);assert_eq!(guest.context.rip,before.rip);
                }
            }
        }
    }
}

#[test]
fn moffs_retains_full_64_bit_offsets_in_ir() {
    let address=0x123456789abcdef0u64;
    for op in [0xa0,0xa1,0xa2,0xa3] {
        let mut code=vec![op];code.extend_from_slice(&address.to_le_bytes());
        let mut ir=[IrInst::empty();1];assert_eq!(decode_block(&code,0x100,&mut ir),1);
        assert_eq!(ir[0].op,IROp::AccumulatorMemory{address,store:op&2!=0});assert_eq!(ir[0].guest_len,9);
    }
}

#[test]
fn byte_alu_high_registers_preserve_other_bits_and_support_checked_memory() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for code in [&[0x32,0xff][..],&[0x30,0xe0][..],&[0x32,0xc4][..],&[0x18,0xe0][..],&[0x84,0xe0][..],&[0x38,0xe0][..]] {
            let mut memory=XchgMemory::new(code);let mut guest=xchg_thread(mode);
            let expected=|value:u64|if mode==DecodeMode::X86 {value as u32 as u64}else{value};
            guest.context.set_reg(X86Reg::Rax,0x123456781234ab56);guest.context.set_reg(X86Reg::Rbx,0x123456781234ab56);guest.context.rflags=0x203;
            assert_eq!(guest.run(&mut memory,1).retired,1);
            if code==[0x32,0xff] {assert_eq!(guest.context.reg(X86Reg::Rbx),expected(0x1234567812340056));assert_eq!(guest.context.rflags&0x8c1,0x40);}
            else if code[0]==0x18 {assert_eq!(guest.context.reg(X86Reg::Rax),expected(0x123456781234abaa));assert_ne!(guest.context.rflags&1,0);}
            else if code[0]!=0x84 && code[0]!=0x38 {assert_eq!(guest.context.reg(X86Reg::Rax),expected(0x123456781234abfd));}
        }
        for code in [&[0x30,0x23][..],&[0x32,0x23][..]] {
            let mut memory=XchgMemory::new(code);memory.bytes[0x800]=0x55;let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx,0x800);guest.context.set_reg(X86Reg::Rax,0xab00);
            assert_eq!(guest.run(&mut memory,1).retired,1);
            if code[0]==0x30 {assert_eq!(memory.bytes[0x800],0xfe);assert_eq!(guest.context.reg(X86Reg::Rax),0xab00);}
            else {assert_eq!(guest.context.reg(X86Reg::Rax),0xfe00);assert_eq!(memory.bytes[0x800],0x55);}
            let mut memory=XchgMemory::new(code);memory.readable=false;memory.writable=false;
            let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rbx,0x800);let before=guest.context;
            assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);
        }
    }
}

#[test]
fn packed_byte_equality_and_movemask_use_all_lanes_and_preserve_flags() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for memory_operand in [false,true] {
            let code=[0x66,0x0f,0x74,if memory_operand {0x03}else{0xc1},0x66,0x0f,0xd7,0xc0];
            let mut memory=XchgMemory::new(&code);let mut guest=xchg_thread(mode);
            guest.context.set_reg(X86Reg::Rbx,0x800);guest.context.rflags=0x8d7;
            let left=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15];let right=[0,2,2,4,4,6,6,8,8,10,10,12,12,14,14,15];
            guest.context.xmm[0]=left;guest.context.xmm[1]=right;memory.bytes[0x800..0x810].copy_from_slice(&right);
            assert_eq!(guest.run(&mut memory,2).retired,2);
            assert_eq!(guest.context.reg(X86Reg::Rax),0xd555);assert_eq!(guest.context.rflags,0x8d7);
            for lane in 0..16 {assert_eq!(guest.context.xmm[0][lane],if left[lane]==right[lane] {255}else{0});}
        }
        let mut memory=XchgMemory::new(&[0x66,0x0f,0x74,0x03]);memory.readable=false;
        let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rbx,0x800);let before=guest.context;
        assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.xmm,before.xmm);assert_eq!(guest.context.rflags,before.rflags);
    }
}

#[test]
fn double_shifts_cover_widths_counts_source_alias_and_memory_faults() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for width in [2u8,4,8] {
            if mode==DecodeMode::X86 && width==8 {continue;}
            for right in [false,true] {
                for use_cl in [false,true] {
                    for count in [0u8,1,4,15,16,31,32,63,64,255] {
                        let effective=count&if width==8 {63}else{31};
                        if effective>width*8 {continue;}
                        let mut code=vec![];if width==2 {code.push(0x66);}if width==8 {code.push(0x48);}
                        code.extend_from_slice(&[0x0f,if right {if use_cl {0xad}else{0xac}}else{if use_cl {0xa5}else{0xa4}},0xd0]);
                        if !use_cl {code.push(count);}
                        let mut memory=XchgMemory::new(&code);let mut guest=xchg_thread(mode);
                        let a=0x8123456789abcdef;let b=0xfedcba9876543210;guest.context.set_reg(X86Reg::Rax,a);guest.context.set_reg(X86Reg::Rdx,b);guest.context.set_reg(X86Reg::Rcx,count as u64);guest.context.rflags=0x8d7;
                        let before=guest.context;assert_eq!(guest.run(&mut memory,1).retired,1);
                        let mask=u64::MAX>>((8-width)*8);let expected=if effective==0 {a&mask}else if right {((((b&mask)as u128)<<(width*8)|(a&mask)as u128)>>effective)as u64&mask}else{((((a&mask)as u128)<<(width*8)|(b&mask)as u128)<<effective>>(width*8))as u64&mask};
                        assert_eq!(guest.context.reg(X86Reg::Rax),if width==2 {let value=(a&!0xffff)|expected;if mode==DecodeMode::X86 {value as u32 as u64}else{value}}else{expected});
                        if effective==0 {assert_eq!(guest.context.rflags,before.rflags);}
                        else {assert_eq!(guest.context.rflags&1,if right {(a>>(effective-1))&1}else{(a>>(width*8-effective))&1});assert_eq!(guest.context.rflags&0x40,if expected==0 {0x40}else{0});}
                    }
                }
            }
        }
        let mut memory=XchgMemory::new(&[0x0f,0xa4,0x03,4]);memory.writable=false;
        let mut guest=xchg_thread(mode);guest.context.set_reg(X86Reg::Rbx,0x800);let before=guest.context;
        assert_eq!(guest.run(&mut memory,1).retired,0);assert_eq!(guest.context.regs,before.regs);assert_eq!(guest.context.rflags,before.rflags);
    }
}
