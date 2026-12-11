use arch::common::btl::{abi::GuestAbi, nt61::*, pe::*, runtime::*};

struct Memory { bytes:Vec<u8>, executable:bool }
impl Memory { fn new(code:&[u8])->Self {let mut bytes=vec![0;0x2000];bytes[0x100..0x100+code.len()].copy_from_slice(code);Self{bytes,executable:true}} }
impl GuestMemory for Memory {
 fn read_virt(&mut self,va:u64,b:&mut[u8])->usize {let Some(r)=usize::try_from(va).ok().and_then(|s|s.checked_add(b.len()).and_then(|e|self.bytes.get(s..e))) else{return 0};b.copy_from_slice(r);b.len()}
 fn write_virt(&mut self,va:u64,b:&[u8])->bool {let Some(r)=usize::try_from(va).ok().and_then(|s|s.checked_add(b.len()).and_then(|e|self.bytes.get_mut(s..e))) else{return false};r.copy_from_slice(b);true}
 fn probe_write(&mut self,va:u64,len:usize)->bool {usize::try_from(va).ok().and_then(|s|s.checked_add(len)).is_some_and(|e|e<=self.bytes.len())}
 fn fetch_virt(&mut self,va:u64,b:&mut[u8])->usize {if !self.executable{return 0} self.read_virt(va,b)}
}
fn thread(mode:DecodeMode)->GuestThread {GuestThread::new(mode,0x100,0x1800)}

#[test]
fn original_i386_notepad_compares_window_placement_with_repe_cmpsd() {
    let mut memory = Memory::new(&[0xf3, 0xa7]);
    assert!(memory.write_virt(0x800, &[1, 0, 0, 0, 2, 0, 0, 0]));
    assert!(memory.write_virt(0x900, &[1, 0, 0, 0, 3, 0, 0, 0]));
    let mut guest = thread(DecodeMode::X86);
    guest.context.set_reg(X86Reg::Rsi, 0x800);
    guest.context.set_reg(X86Reg::Rdi, 0x900);
    guest.context.set_reg(X86Reg::Rcx, 3);

    assert_eq!(guest.run(&mut memory, 1).reason, StopReason::QuantumExpired);
    assert_eq!(guest.context.rip, 0x100);
    assert_eq!(guest.context.rflags & 0x8d5, 0x44);
    assert_eq!(guest.run(&mut memory, 1).reason, StopReason::QuantumExpired);
    assert_eq!(guest.context.rip, 0x102);
    assert_eq!(guest.context.reg(X86Reg::Rsi), 0x808);
    assert_eq!(guest.context.reg(X86Reg::Rdi), 0x908);
    assert_eq!(guest.context.reg(X86Reg::Rcx), 1);
    assert_eq!(guest.context.rflags & 0x8d5, 0x95);
}

#[test]
fn cmps_supports_reverse_repne_segment_overrides_and_address_sizes() {
    for (mode, code, upper, preserved, width) in [
        (DecodeMode::X86, &[0x67, 0x64, 0xf2, 0x66, 0xa7][..], 0xbeef0000, 0xbeef0000, 2u64),
        (DecodeMode::X64, &[0x67, 0x65, 0xf2, 0x48, 0xa7][..], 0xface00000000, 0, 8),
    ] {
        let mut memory = Memory::new(code);
        assert!(memory.write_virt(0x800, &7u64.to_le_bytes()[..width as usize]));
        assert!(memory.write_virt(0x900, &7u64.to_le_bytes()[..width as usize]));
        assert!(memory.write_virt(0x800 + width, &9u64.to_le_bytes()[..width as usize]));
        assert!(memory.write_virt(0x900 + width, &8u64.to_le_bytes()[..width as usize]));
        let mut guest = thread(mode);
        guest.context.fs_base = if mode == DecodeMode::X86 { 0x600 } else { 0x3000 };
        guest.context.gs_base = if mode == DecodeMode::X64 { 0x600 } else { 0x3000 };
        guest.context.rflags = 0x442;
        guest.context.set_reg(X86Reg::Rsi, upper | (0x200 + width));
        guest.context.set_reg(X86Reg::Rdi, upper | (0x900 + width));
        guest.context.set_reg(X86Reg::Rcx, upper | 3);
        assert_eq!(guest.run(&mut memory, 2).retired, 2);
        assert_eq!(guest.context.rip, 0x100 + code.len() as u64);
        assert_eq!(guest.context.reg(X86Reg::Rsi), preserved | (0x200 - width));
        assert_eq!(guest.context.reg(X86Reg::Rdi), preserved | (0x900 - width));
        assert_eq!(guest.context.reg(X86Reg::Rcx), preserved | 1);
        assert_eq!(guest.context.rflags, 0x446);
    }
}

#[test]
fn cmpsb_does_not_access_memory_with_zero_repeat_count_and_updates_indexes_without_rep() {
    let mut memory = Memory::new(&[0xf3, 0xa6, 0xa6]);
    let mut guest = thread(DecodeMode::X64);
    guest.context.rflags = 0x813;
    guest.context.set_reg(X86Reg::Rsi, 0x8800);
    guest.context.set_reg(X86Reg::Rdi, 0x9900);
    assert_eq!(guest.run(&mut memory, 1).retired, 1);
    assert_eq!(guest.context.rflags, 0x813);
    assert_eq!(guest.context.reg(X86Reg::Rsi), 0x8800);
    assert_eq!(guest.context.reg(X86Reg::Rdi), 0x9900);
    assert_eq!(guest.context.rip, 0x102);

    assert!(memory.write_virt(0x800, &[0x80]));
    assert!(memory.write_virt(0x900, &[1]));
    guest.context.set_reg(X86Reg::Rsi, 0x800);
    guest.context.set_reg(X86Reg::Rdi, 0x900);
    assert_eq!(guest.run(&mut memory, 1).retired, 1);
    assert_eq!(guest.context.rflags, 0x812);
    assert_eq!(guest.context.reg(X86Reg::Rsi), 0x801);
    assert_eq!(guest.context.reg(X86Reg::Rdi), 0x901);
    assert_eq!(guest.context.reg(X86Reg::Rcx), 0);
    assert_eq!(guest.context.rip, 0x103);
}

#[test]
fn repeated_comparisons_restore_entry_flags_on_either_read_fault_after_rescheduling() {
    for (opcode, source, target) in [(0xa7, 0x1ffc, 0x900), (0xa7, 0x800, 0x1ffc), (0xaf, 0x800, 0x1ffc)] {
        let mut memory = Memory::new(&[0xf3, opcode]);
        let mut guest = thread(DecodeMode::X86);
        guest.context.rflags = 0x813;
        guest.context.set_reg(X86Reg::Rsi, source);
        guest.context.set_reg(X86Reg::Rdi, target);
        guest.context.set_reg(X86Reg::Rcx, 2);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.rflags, 0x46);
        let result = guest.run(&mut memory, 2);
        assert_eq!(result.reason, StopReason::DataFault { pc: 0x100 });
        assert_eq!(result.retired, 0);
        assert_eq!(guest.context.rflags, 0x813);
        assert_eq!(guest.context.reg(X86Reg::Rsi), source + if opcode == 0xa7 { 4 } else { 0 });
        assert_eq!(guest.context.reg(X86Reg::Rdi), target + 4);
        assert_eq!(guest.context.reg(X86Reg::Rcx), 1);
        assert_eq!(guest.context.rip, 0x100);

        memory.bytes.resize(0x2004, 0);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.rflags, 0x46);
        assert_eq!(guest.context.reg(X86Reg::Rcx), 0);
        assert_eq!(guest.context.rip, 0x102);
    }
}

#[test]
fn firefox_direction_flag_drives_reverse_string_scan_in_both_modes() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        let mut memory = Memory::new(&[0xfd, 0xf2, 0xae, 0xfc]);
        assert!(memory.write_virt(0x800, &[0x12, 0x2f, 0x34, 0x56]));
        let mut guest = thread(mode);
        guest.context.rflags = 0x8d7;
        guest.context.set_reg(X86Reg::Rax, 0x2f);
        guest.context.set_reg(X86Reg::Rdi, 0x803);
        guest.context.set_reg(X86Reg::Rcx, 4);
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.rflags, 0xcd7);
        assert_eq!(guest.run(&mut memory, 3).retired, 3);
        assert_eq!(guest.context.reg(X86Reg::Rdi), 0x800);
        assert_eq!(guest.context.reg(X86Reg::Rcx), 1);
        assert_eq!(guest.context.rflags & 0x440, 0x440);
        let flags = guest.context.rflags;
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.rflags, flags & !0x400);
    }
}

#[test]
fn firefox_rep_bit_scans_follow_the_advertised_legacy_cpu() {
 for (mode,code,dst,src,width,reverse) in [
  (DecodeMode::X64,vec![0xf3,0x45,0x0f,0xbc,0xc0],X86Reg::R8,X86Reg::R8,4,false),
  (DecodeMode::X86,vec![0xf3,0x0f,0xbc,0xfe],X86Reg::Rdi,X86Reg::Rsi,4,false),
  (DecodeMode::X64,vec![0x66,0x0f,0xbc,0xc3],X86Reg::Rax,X86Reg::Rbx,2,false),
  (DecodeMode::X64,vec![0xf3,0x48,0x0f,0xbd,0xc3],X86Reg::Rax,X86Reg::Rbx,8,true),
  (DecodeMode::X86,vec![0x0f,0xbd,0xc3],X86Reg::Rax,X86Reg::Rbx,4,true),
 ] {
  for source in [0,1,0x8000,0x80000001,1u64<<63] {
   let mut m=Memory::new(&code);let mut t=thread(mode);
   t.context.set_reg(dst,0xfeedfaceabcd1234);t.context.set_reg(src,source);
   let old=t.context.reg(dst);t.context.rflags=0x8d7;
   let masked=source & if width==8{u64::MAX}else{(1u64<<(width*8))-1};
   assert_eq!(t.run(&mut m,1).retired,1,"{code:x?}");
   assert_eq!(t.context.rflags&0x40,if masked==0{0x40}else{0});
   assert_eq!(t.context.rflags&!0x40,0x8d7&!0x40);
   if masked!=0 {
    let bit=if reverse{63-masked.leading_zeros()}else{masked.trailing_zeros()} as u64;
    assert_eq!(t.context.reg(dst),if width==2{(old&!0xffff)|bit}else{bit});
   }
  }
 }
}

#[test]
fn bit_scan_memory_widths_and_fault_rollback() {
 for (code,width,expected) in [
  (vec![0x66,0x0f,0xbc,0x43,0x08],2,12),
  (vec![0xf3,0x0f,0xbd,0x43,0x08],4,31),
  (vec![0x48,0x0f,0xbc,0x43,0x08],8,12),
 ] {
  let mut m=Memory::new(&code);let mut t=thread(DecodeMode::X64);
  t.context.set_reg(X86Reg::Rbx,0x800);
  assert!(m.write_virt(0x808,&0x8000000080001000u64.to_le_bytes()));
  assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rax),expected);
  t.context.rip=0x100;t.context.set_reg(X86Reg::Rbx,0x2000-width+1-8);
  let before=t.context;
  assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});
  assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.rip,before.rip);
 }
 for code in [vec![0xf0,0x0f,0xbc,0xc3],vec![0xf2,0x0f,0xbc,0xc3]] {
  let mut m=Memory::new(&code);let mut t=thread(DecodeMode::X64);
  assert_eq!(t.run(&mut m,1).retired,0);
 }
}

#[test]
fn firefox_bit_complement_samples_original_index_and_sets_carry() {
 for (mode,code,dst,index,width) in [
  (DecodeMode::X64,vec![0x44,0x0f,0xbb,0xc2],X86Reg::Rdx,X86Reg::R8,4),
  (DecodeMode::X86,vec![0x0f,0xbb,0xfa],X86Reg::Rdx,X86Reg::Rdi,4),
  (DecodeMode::X64,vec![0x66,0x0f,0xbb,0xd2],X86Reg::Rdx,X86Reg::Rdx,2),
  (DecodeMode::X64,vec![0x48,0x0f,0xbb,0xca],X86Reg::Rdx,X86Reg::Rcx,8),
 ] {
  let mut m=Memory::new(&code);let mut t=thread(mode);
  t.context.set_reg(dst,0xfeedface80000021);t.context.set_reg(index,33);let old=t.context.reg(dst);
  let bit=1u64<<(t.context.reg(index)%(width*8));t.context.rflags=0x8d6;
  assert_eq!(t.run(&mut m,1).retired,1);
  let result=old^bit;assert_eq!(t.context.reg(dst),if width==4{result&0xffffffff}else{result});
  assert_eq!(t.context.rflags&1,u64::from(old&bit!=0));assert_eq!(t.context.rflags&!1,0x8d6);
 }
}

#[test]
fn bit_complement_memory_signed_index_and_write_fault_are_restartable() {
 // btc dword [rbx],ecx; negative index addresses the preceding element.
 let code=[0x0f,0xbb,0x0b];let mut m=Memory::new(&code);let mut t=thread(DecodeMode::X64);
 t.context.set_reg(X86Reg::Rbx,0x804);t.context.set_reg(X86Reg::Rcx,u32::MAX as u64);
 assert!(m.write_virt(0x800,&0x80000000u32.to_le_bytes()));
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.rflags&1,1);assert_eq!(&m.bytes[0x800..0x804],&[0;4]);
 t.context.rip=0x100;t.context.set_reg(X86Reg::Rbx,0x2000);t.context.set_reg(X86Reg::Rcx,0);let before=t.context;
 assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);
}

#[test]
fn firefox_register_bit_test_reads_original_operand_and_only_updates_carry() {
 for (mode,code,dst,index) in [
  (DecodeMode::X64,vec![0x41,0x0f,0xa3,0xc8],X86Reg::R8,X86Reg::Rcx),
  (DecodeMode::X86,vec![0x0f,0xa3,0xcf],X86Reg::Rdi,X86Reg::Rcx),
 ] {
  for bit in [0,1,31,33,63] {
   let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(dst,0xfeedface80000002);t.context.set_reg(index,bit);let regs=t.context.regs;
   t.context.rflags=0x8d7;assert_eq!(t.run(&mut m,1).retired,1);
   assert_eq!(t.context.regs,regs);assert_eq!(t.context.rflags,0x8d6|((regs[dst as usize]>>(bit%32))&1));
  }
 }
 // BT must not require writable memory or change the selected element.
 let mut m=Memory::new(&[0x0f,0xa3,0x0b]);let mut t=thread(DecodeMode::X64);
 t.context.set_reg(X86Reg::Rbx,0x804);t.context.set_reg(X86Reg::Rcx,u32::MAX as u64);
 m.bytes[0x803]=0x80;let before=m.bytes.clone();assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.rflags&1,1);assert_eq!(m.bytes,before);
}

#[test]
fn firefox_pshufd_selects_each_dword_from_the_original_source() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for immediate in [0,0x44,0x1b,0xe4,0xff] {
   for memory in [false,true] {
    let code=[0x66,0x0f,0x70,if memory{0x03}else{0xc0},immediate];
    let mut m=Memory::new(&code);let mut t=thread(mode);let source:[u8;16]=core::array::from_fn(|i|i as u8);
    t.context.xmm[0]=source;t.context.set_reg(X86Reg::Rbx,0x800);m.write_virt(0x800,&source);t.context.rflags=0x8d7;
    assert_eq!(t.run(&mut m,1).retired,1);
    for lane in 0..4 {let select=((immediate>>(2*lane))&3) as usize;assert_eq!(&t.context.xmm[0][lane*4..lane*4+4],&source[select*4..select*4+4]);}
    assert_eq!(t.context.rflags,0x8d7);
   }
  }
 }
 let mut m=Memory::new(&[0x66,0x44,0x0f,0x70,0x03,0x44]);let mut t=thread(DecodeMode::X64);
 t.context.xmm[8]=[0xa5;16];t.context.set_reg(X86Reg::Rbx,0x1ff1);let before=t.context;
 assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.xmm,before.xmm);assert_eq!(t.context.rflags,before.rflags);
}

#[test]
fn packed_word_shuffles_preserve_the_other_half_of_the_source() {
    let source = [1, 11, 2, 12, 3, 13, 4, 14, 5, 15, 6, 16, 7, 17, 8, 18];
    for (prefix, expected) in [
        (0xf2, [4, 14, 3, 13, 2, 12, 1, 11, 5, 15, 6, 16, 7, 17, 8, 18]),
        (0xf3, [1, 11, 2, 12, 3, 13, 4, 14, 8, 18, 7, 17, 6, 16, 5, 15]),
    ] {
        for (mode, rex, modrm, dst, src) in [
            (DecodeMode::X86, None, 0xc8, 1, 0),
            (DecodeMode::X64, Some(0x45), 0xc0, 8, 8),
            (DecodeMode::X64, Some(0x44), 0x03, 8, 0),
            (DecodeMode::X86, None, 0x03, 0, 1),
        ] {
            let mut code = vec![prefix];
            code.extend(rex);
            code.extend([0x0f, 0x70, modrm, 0x1b]);
            let mut memory = Memory::new(&code);
            let mut guest = thread(mode);
            guest.context.xmm[dst] = [0xa5; 16];
            guest.context.xmm[src] = source;
            guest.context.rflags = 0x8d7;
            guest.context.set_reg(X86Reg::Rbx, 0x800);
            assert!(memory.write_virt(0x800, &source));
            assert_eq!(guest.run(&mut memory, 1).retired, 1, "{code:x?}");
            assert_eq!(guest.context.xmm[dst], expected);
            assert_eq!(guest.context.rflags, 0x8d7);
            if dst != src {
                assert_eq!(guest.context.xmm[src], source);
            }
            if modrm == 0x03 {
                for address in [0x801, 0x2000] {
                    guest.context.rip = 0x100;
                    guest.context.set_reg(X86Reg::Rbx, address);
                    let before = guest.context;
                    assert_eq!(guest.run(&mut memory, 1).reason, StopReason::DataFault { pc: 0x100 });
                    assert_eq!(guest.context.rip, before.rip);
                    assert_eq!(guest.context.xmm, before.xmm);
                    assert_eq!(guest.context.rflags, before.rflags);
                }
            }
        }
    }
}

#[test]
fn packed_byte_shifts_zero_fill_and_saturate_counts() {
    let source: [u8; 16] = core::array::from_fn(|index| index as u8 + 1);
    for (mode, rex, register) in [(DecodeMode::X86, None, 0), (DecodeMode::X64, Some(0x41), 8)] {
        for (modrm, left) in [(0xd8, false), (0xf8, true)] {
            for count in [0u8, 1, 8, 15, 16, 255] {
                let mut code = vec![0x66];
                code.extend(rex);
                code.extend([0x0f, 0x73, modrm, count]);
                let mut memory = Memory::new(&code);
                let mut guest = thread(mode);
                guest.context.xmm[register] = source;
                guest.context.rflags = 0x8d7;
                assert_eq!(guest.run(&mut memory, 1).retired, 1, "{code:x?}");
                let mut expected = [0; 16];
                let count = usize::from(count).min(16);
                if left { expected[count..].copy_from_slice(&source[..16 - count]); }
                else { expected[..16 - count].copy_from_slice(&source[count..]); }
                assert_eq!(guest.context.xmm[register], expected);
                assert_eq!(guest.context.rflags, 0x8d7);
            }
        }
    }
    let mut memory = Memory::new(&[0x66, 0x0f, 0x73, 0x1b, 8]);
    let mut guest = thread(DecodeMode::X64);
    assert_eq!(guest.run(&mut memory, 1).reason, StopReason::IllegalInstruction { pc: 0x100 });
}

#[test]
fn firefox_allocator_packed_integer_comparisons_and_qword_add_wrap_per_lane() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for opcode in [0x75,0x76,0x66,0xfe,0xd4] {
   let mut m=Memory::new(&[0x66,0x0f,opcode,0xc1]);let mut t=thread(mode);
   let left=[0x80000000u32,0x7fffffff,0xffffffff,0xffffffff];let right=[0x80000000u32,0xffffffff,1,0];
   let a:Vec<u8>=left.iter().flat_map(|v|v.to_le_bytes()).collect();let b:Vec<u8>=right.iter().flat_map(|v|v.to_le_bytes()).collect();
   t.context.xmm[0].copy_from_slice(&a);t.context.xmm[1].copy_from_slice(&b);t.context.rflags=0x8d7;
   assert_eq!(t.run(&mut m,1).retired,1);
   if opcode==0xd4 {
    for lane in 0..2 {let start=lane*8;let l=u64::from_le_bytes(a[start..start+8].try_into().unwrap());let r=u64::from_le_bytes(b[start..start+8].try_into().unwrap());assert_eq!(&t.context.xmm[0][start..start+8],&l.wrapping_add(r).to_le_bytes());}
   } else if opcode==0x75 {
    for lane in 0..8 {let start=lane*2;let yes=a[start..start+2]==b[start..start+2];assert_eq!(&t.context.xmm[0][start..start+2],&(if yes{u16::MAX}else{0}).to_le_bytes());}
   } else if opcode==0xfe {
    for lane in 0..4 {assert_eq!(&t.context.xmm[0][lane*4..lane*4+4],&left[lane].wrapping_add(right[lane]).to_le_bytes());}
   } else {
    for lane in 0..4 {let yes=if opcode==0x76{left[lane]==right[lane]}else{(left[lane] as i32)>(right[lane] as i32)};assert_eq!(&t.context.xmm[0][lane*4..lane*4+4],&(if yes{u32::MAX}else{0}).to_le_bytes());}
   }
   assert_eq!(t.context.rflags,0x8d7);assert_eq!(t.context.xmm[1].as_slice(),b.as_slice());
  }
 }
}

#[test]
fn sse3_alternating_add_subtract_does_not_decode_as_sse2_qword_add() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for prefix in [0x66, 0xf2] {
            let mut memory = Memory::new(&[prefix, 0x0f, 0xd0, 0xc1]);
            let mut guest = thread(mode);
            guest.context.xmm[0] = [0xa5; 16];
            guest.context.xmm[1] = [0x19; 16];
            let before = guest.context;

            let result = guest.run(&mut memory, 1);
            assert_eq!(result.retired, 0);
            assert_eq!(result.reason, StopReason::IllegalInstruction { pc: 0x100 });
            assert_eq!(guest.context.rip, before.rip);
            assert_eq!(guest.context.xmm, before.xmm);
        }
    }
}

#[test]
fn firefox_allocator_simd_integer_extraction_zero_extends_and_masks_word_index() {
 for (mode,code,dst,width,offset) in [
  (DecodeMode::X86,vec![0x66,0x0f,0x7e,0xed],X86Reg::Rbp,4,0),
  (DecodeMode::X64,vec![0x66,0x49,0x0f,0x7e,0xe8],X86Reg::R8,8,0),
  (DecodeMode::X64,vec![0x66,0x44,0x0f,0xc5,0xc5,0xfc],X86Reg::R8,2,8),
 ] {
  let mut m=Memory::new(&code);let mut t=thread(mode);let source:[u8;16]=core::array::from_fn(|i|0x80+i as u8);t.context.xmm[5]=source;
  t.context.set_reg(dst,u64::MAX);t.context.rflags=0x8d7;let mut expected=[0;8];expected[..width].copy_from_slice(&source[offset..offset+width]);
  assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(dst),u64::from_le_bytes(expected));assert_eq!(t.context.xmm[5],source);assert_eq!(t.context.rflags,0x8d7);
 }
}

#[test]
fn packed_integer_memory_operands_reject_unaligned_or_inaccessible_reads() {
 for opcode in [0x75,0x76,0x66,0xfe,0xd4] {
  for address in [0x801,0x2000] {
   let mut m=Memory::new(&[0x66,0x0f,opcode,0x03]);let mut t=thread(DecodeMode::X64);
   t.context.set_reg(X86Reg::Rbx,address);t.context.xmm[0]=[0xa5;16];t.context.mxcsr=0x1f80;t.context.rflags=0x8d7;let before=t.context;
   assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.xmm,before.xmm);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.mxcsr,before.mxcsr);
  }
 }
}

#[test]
fn simd_moves_enforce_alignment_only_for_aligned_memory_forms() {
    let variants: &[(&[u8], u8, u8, bool)] = &[
        (&[], 0x28, 0x29, true),
        (&[0x66], 0x28, 0x29, true),
        (&[0x66], 0x6f, 0x7f, true),
        (&[0xf3], 0x6f, 0x7f, false),
        (&[], 0x10, 0x11, false),
        (&[0x66], 0x10, 0x11, false),
    ];
    let payload = [0xab; 16];
    let initial = [0x19; 16];
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for &(prefix, load, store, aligned) in variants {
            for address in [0x800, 0x801] {
                for opcode in [load, store] {
                    let mut code = prefix.to_vec();
                    code.extend([0x0f, opcode, 0x03]);
                    let mut memory = Memory::new(&code);
                    let mut guest = thread(mode);
                    guest.context.set_reg(X86Reg::Rbx, address);
                    guest.context.xmm[0] = initial;
                    assert!(memory.write_virt(address, &payload));

                    let fault = aligned && address % 16 != 0;
                    let result = guest.run(&mut memory, 1);
                    let mut data = [0; 16];
                    assert_eq!(memory.read_virt(address, &mut data), data.len());
                    if fault {
                        assert_eq!(result.reason, StopReason::DataFault { pc: 0x100 });
                        assert_eq!(guest.context.xmm[0], initial);
                        assert_eq!(data, payload);
                    } else {
                        assert_eq!(result.retired, 1);
                        assert_eq!(guest.context.xmm[0], if opcode == load { payload } else { initial });
                        assert_eq!(data, if opcode == store { initial } else { payload });
                    }
                }
            }
        }
    }
}

#[test]
fn sse2_double_to_single_uses_normal_precision_to_detect_tiny_results() {
    let smallest_normal = 0x3810_0000_0000_0000u64;
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for negative in [false, true] {
            let sign64 = u64::from(negative) << 63;
            let sign32 = u32::from(negative) << 31;
            let away_from_zero = if negative { 0x2000 } else { 0x4000 };
            for (delta, rounding, result, flags) in [
                (0x4000_0000, 0, 0x007f_ffff, 0),
                (0x2000_0001, 0, 0x007f_ffff, 0x30),
                (0x2000_0000, 0, 0x0080_0000, 0x30),
                (0x1000_0001, 0, 0x0080_0000, 0x30),
                (0x1000_0000, 0, 0x0080_0000, 0x20),
                (1, 0, 0x0080_0000, 0x20),
                (0x2000_0000, away_from_zero, 0x0080_0000, 0x30),
                (0x1fff_ffff, away_from_zero, 0x0080_0000, 0x20),
                (1, away_from_zero ^ 0x6000, 0x007f_ffff, 0x30),
                (0, 0, 0x0080_0000, 0),
            ] {
                for flush in [false, true] {
                    let control = 0x1f80 | rounding | if flush { 0x8000 } else { 0 };
                    let (result, flags) = if flush && (result < 0x0080_0000 || flags & 16 != 0) {
                        (0, 0x30)
                    } else {
                        (result, flags)
                    };
                    let mut memory = Memory::new(&[0xf2, 0x0f, 0x5a, 0xc1]); // CVTSD2SS xmm0, xmm1
                    let mut guest = thread(mode);
                    guest.context.mxcsr = control;
                    guest.context.xmm[0] = [0xa5; 16];
                    guest.context.xmm[1][..8].copy_from_slice(&((smallest_normal - delta) | sign64).to_le_bytes());

                    assert_eq!(guest.run(&mut memory, 1).retired, 1);
                    let mut expected = [0xa5; 16];
                    expected[..4].copy_from_slice(&(sign32 | result).to_le_bytes());
                    assert_eq!(guest.context.xmm[0], expected, "delta={delta:x}, MXCSR={control:x}");
                    assert_eq!(guest.context.mxcsr, control | flags, "delta={delta:x}, MXCSR={control:x}");
                }
            }
        }
    }
}

#[test]
fn sse2_movdqa_accepts_16_bit_modrm_and_32_bit_eip_relative_addresses() {
    let mut guest = thread(DecodeMode::X86);
    // movdqa xmm0, fs:[bx+si+0x20]; movdqa fs:[di-0x10], xmm0
    let code = [0x67, 0x64, 0x66, 0x0f, 0x6f, 0x40, 0x20,
                0x67, 0x64, 0x66, 0x0f, 0x7f, 0x45, 0xf0];
    let mut memory = Memory::new(&code);
    let payload = core::array::from_fn::<_, 16, _>(|index| 0xef - index as u8);
    guest.context.fs_base = 0x600;
    guest.context.set_reg(X86Reg::Rbx, 0xbeef_fff0);
    guest.context.set_reg(X86Reg::Rsi, 0xface_01f0);
    guest.context.set_reg(X86Reg::Rdi, 0xdead_0310);
    assert!(memory.write_virt(0x800, &payload));
    assert!(memory.write_virt(0x8ff, &[0xa5; 18]));
    assert_eq!(guest.run(&mut memory, 2).retired, 2);
    assert_eq!(guest.context.rip, 0x10e);
    assert_eq!(guest.context.xmm[X86Xmm::Xmm0 as usize], payload);
    assert_eq!(&memory.bytes[0x900..0x910], &payload);
    assert_eq!((memory.bytes[0x8ff], memory.bytes[0x910]), (0xa5, 0xa5));

    // addr32 movdqa xmm0, [eip+0x6f7], where the next EIP is 0x109.
    let mut memory = Memory::new(&[0x67, 0x66, 0x0f, 0x6f, 0x05, 0xf7, 0x06, 0, 0]);
    let mut guest = thread(DecodeMode::X64);
    assert!(memory.write_virt(0x800, &payload));
    assert_eq!(guest.run(&mut memory, 1).retired, 1);
    assert_eq!(guest.context.rip, 0x109);
    assert_eq!(guest.context.xmm[X86Xmm::Xmm0 as usize], payload);
}

#[test]
fn sse2_movnti_and_prefetch_hints_follow_guest_memory_contracts() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for (code, width) in [
            (vec![0x0f, 0xc3, 0x0b], 4usize),
            (vec![0x48, 0x0f, 0xc3, 0x0b], 8usize),
        ] {
            if mode == DecodeMode::X86 && width == 8 {
                continue;
            }
            let mut memory = Memory::new(&code);
            let mut guest = thread(mode);
            guest.context.set_reg(X86Reg::Rbx, 0x800);
            guest.context.set_reg(X86Reg::Rcx, 0x8877665544332211);
            guest.context.rflags = 0x8d7;
            assert_eq!(guest.run(&mut memory, 1).retired, 1, "{code:x?}");
            assert_eq!(&memory.bytes[0x800..0x800 + width], &0x8877665544332211u64.to_le_bytes()[..width]);
            assert_eq!(guest.context.rflags, 0x8d7);
        }

        for group in 0..=3 {
            let mut memory = Memory::new(&[0x0f, 0x18, (group << 3) | 0x03]);
            let mut guest = thread(mode);
            guest.context.set_reg(X86Reg::Rbx, 0x2000);
            assert_eq!(guest.run(&mut memory, 1).retired, 1);
            assert_eq!(guest.context.rip, 0x103);
        }
    }

    for code in [&[0x0f, 0xc3, 0xc1][..], &[0x0f, 0x18, 0x23][..]] {
        let mut memory = Memory::new(code);
        let mut guest = thread(DecodeMode::X64);
        assert_eq!(guest.run(&mut memory, 1).reason, StopReason::IllegalInstruction { pc: 0x100 });
    }
}

#[test]
fn integer_bit_and_simd_stores_preserve_flags_and_registers_on_write_failure() {
 struct ReadOnly(Memory);
 impl GuestMemory for ReadOnly {
  fn read_virt(&mut self,a:u64,b:&mut[u8])->usize{self.0.read_virt(a,b)}
  fn write_virt(&mut self,_:u64,_:&[u8])->bool{false}
  fn fetch_virt(&mut self,a:u64,b:&mut[u8])->usize{self.0.fetch_virt(a,b)}
 }
 for code in [vec![0x0f,0xbb,0x0b],vec![0x66,0x0f,0x7e,0x03],vec![0x66,0x48,0x0f,0x7e,0x03]] {
  let mut m=ReadOnly(Memory::new(&code));let mut t=thread(DecodeMode::X64);t.context.set_reg(X86Reg::Rbx,0x800);t.context.set_reg(X86Reg::Rcx,3);t.context.rflags=0x8d7;t.context.xmm[0]=[0xa5;16];let before=t.context;let bytes=m.0.bytes.clone();
  assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.xmm,before.xmm);assert_eq!(m.0.bytes,bytes);
 }
 // BT on the same read-only memory must succeed.
 let mut m=ReadOnly(Memory::new(&[0x0f,0xa3,0x0b]));let mut t=thread(DecodeMode::X64);t.context.set_reg(X86Reg::Rbx,0x800);assert_eq!(t.run(&mut m,1).retired,1);
}

#[test] fn x64_call_return_preserves_stack_and_resumes(){
 // call +2; jmp -2; mov eax,42; ret
 let mut m=Memory::new(&[0xe8,2,0,0,0,0xeb,0xfe,0xb8,42,0,0,0,0xc3]);let mut t=thread(DecodeMode::X64);
 assert_eq!(t.run(&mut m,3).reason,StopReason::QuantumExpired);
 assert_eq!(t.context.rip,0x105);assert_eq!(t.context.reg(X86Reg::Rsp),0x1800);assert_eq!(t.context.reg(X86Reg::Rax),42);
 assert_eq!(t.run(&mut m,100).retired,100);assert_eq!(t.context.rip,0x105);
}
#[test] fn x86_ret_imm_uses_four_byte_stack(){
 let mut m=Memory::new(&[0x68,0x23,1,0,0,0xc2,8,0]);let mut t=thread(DecodeMode::X86);
 assert_eq!(t.run(&mut m,2).retired,2);assert_eq!(t.context.rip,0x123);assert_eq!(t.context.reg(X86Reg::Rsp),0x1808);
}
#[test] fn partial_writes_and_dword_zero_extension(){
 let mut m=Memory::new(&[0xb0,0x34,0x66,0xb8,0xcd,0xab,0xb8,0x78,0x56,0x34,0x12]);let mut t=thread(DecodeMode::X64);t.context.set_reg(X86Reg::Rax,0xfeedbeef00112200);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0xfeedbeef00112234);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0xfeedbeef0011abcd);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0x12345678);
}
#[test] fn rip_relative_load_consumes_disp32(){
 let mut m=Memory::new(&[0x8b,0x05,2,0,0,0,0x90,0x90,0x78,0x56,0x34,0x12]);let mut t=thread(DecodeMode::X64);
 t.run(&mut m,1);assert_eq!(t.context.rip,0x106);assert_eq!(t.context.reg(X86Reg::Rax),0x12345678);
}
#[test] fn sib_r12_is_index_and_memory_alu_updates_memory(){
 // add [rbx+r12*4+8],eax ; sub [rbx+r12*4+8],1
 let mut m=Memory::new(&[0x42,0x01,0x44,0xa3,8,0x42,0x83,0x6c,0xa3,8,1]);let mut t=thread(DecodeMode::X64);
 t.context.set_reg(X86Reg::Rbx,0x800);t.context.set_reg(X86Reg::R12,2);t.context.set_reg(X86Reg::Rax,8);
 assert!(m.write_virt(0x810,&5u32.to_le_bytes()));assert_eq!(t.run(&mut m,2).retired,2);
 let mut b=[0;4];m.read_virt(0x810,&mut b);assert_eq!(u32::from_le_bytes(b),12);assert_eq!(t.context.reg(X86Reg::Rax),8);
}
#[test] fn self_modification_and_execute_revocation_invalidate_cached_instruction(){
 let mut m=Memory::new(&[0xb8,1,0,0,0]);let mut t=thread(DecodeMode::X64);t.run(&mut m,1);
 m.bytes[0x101]=2;t.context.rip=0x100;t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),2);
 m.executable=false;t.context.rip=0x100;assert_eq!(t.run(&mut m,1).reason,StopReason::InstructionFault{pc:0x100});
}
#[test] fn fault_rolls_back_stack_flags_and_pc(){
 let mut m=Memory::new(&[0x50]);let mut t=thread(DecodeMode::X64);t.context.set_reg(X86Reg::Rsp,0);let before=t.context;
 assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.rip,before.rip);assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);
}
#[test] fn instruction_at_last_executable_byte_does_not_require_fifteen_bytes(){
 let mut m=Memory::new(&[]);m.bytes.resize(0x101,0);m.bytes[0x100]=0x90;let mut t=thread(DecodeMode::X64);assert_eq!(t.run(&mut m,1).retired,1);
}
#[test] fn independently_scheduled_threads_keep_modes_segments_and_registers(){
 let mut m=Memory::new(&[0x64,0x8b,0x00]);m.write_virt(0x500,&11u32.to_le_bytes());m.write_virt(0x600,&22u32.to_le_bytes());
 let mut a=thread(DecodeMode::X86);let mut b=thread(DecodeMode::X64);a.context.fs_base=0x500;b.context.fs_base=0x600;
 a.run(&mut m,1);b.run(&mut m,1);assert_eq!(a.context.reg(X86Reg::Rax),11);assert_eq!(b.context.reg(X86Reg::Rax),22);
}
#[test] fn x64_argument_five_skips_return_address_and_shadow_space(){
 let mut m=Memory::new(&[]);let mut regs=[0u64;16];regs[X86Reg::Rsp as usize]=0x800;
 for (i,r) in [X86Reg::R10,X86Reg::Rdx,X86Reg::R8,X86Reg::R9].iter().enumerate(){regs[*r as usize]=(i+1)as u64}
 m.bytes[0x800..0x828].fill(0xff);for i in 4..11 {m.write_virt(0x828+(i-4)*8,&(i+1).to_le_bytes());}
 assert_eq!(&capture_arguments(GuestAbi::X86_64,&regs,11,&mut m).unwrap()[..11],&[1,2,3,4,5,6,7,8,9,10,11]);
}
#[test] fn x86_all_eleven_arguments_are_u32_and_edx_is_truncated(){
 let mut m=Memory::new(&[]);let mut regs=[0;16];regs[X86Reg::Rdx as usize]=0x1234_0000_0800;
 for i in 0..11 {m.write_virt(0x800+i*4,&(i as u32+1).to_le_bytes());}
 assert_eq!(&capture_arguments(GuestAbi::X86_32,&regs,11,&mut m).unwrap()[..11],&[1,2,3,4,5,6,7,8,9,10,11]);
 regs[X86Reg::Rdx as usize]=0xfffffff0;assert_eq!(capture_arguments(GuestAbi::X86_32,&regs,11,&mut m),Err(STATUS_ACCESS_VIOLATION));
}
#[test] fn guest_service_identity_does_not_alias_native_or_other_guest_table(){
 assert_eq!(resolve(GuestAbi::X86_32,0x172),Some(Service::TerminateProcess));assert_eq!(resolve(GuestAbi::X86_64,0x29),Some(Service::TerminateProcess));
 assert_eq!(resolve(GuestAbi::X86_32,0x29),None);
 assert_eq!(dispatch(GuestAbi::X86_64,0xffff,&[],&mut Memory::new(&[]),&mut BasicServices),ServiceResult::Return(STATUS_INVALID_SYSTEM_SERVICE));
}

fn put16(b:&mut[u8],o:usize,v:u16){b[o..o+2].copy_from_slice(&v.to_le_bytes())}
fn put32(b:&mut[u8],o:usize,v:u32){b[o..o+4].copy_from_slice(&v.to_le_bytes())}
fn put64(b:&mut[u8],o:usize,v:u64){b[o..o+8].copy_from_slice(&v.to_le_bytes())}
fn pe_fixture(x64:bool,code:&[u8])->Vec<u8>{
 let mut b=vec![0;0x400];b[..2].copy_from_slice(b"MZ");put32(&mut b,0x3c,0x80);b[0x80..0x84].copy_from_slice(b"PE\0\0");
 put16(&mut b,0x84,if x64{0x8664}else{0x14c});put16(&mut b,0x86,1);put16(&mut b,0x94,if x64{240}else{224});put16(&mut b,0x96,2);
 let o=0x98;put16(&mut b,o,if x64{0x20b}else{0x10b});put32(&mut b,o+16,0x1000);
 if x64{put64(&mut b,o+24,0x140000000)}else{put32(&mut b,o+28,0x400000)}
 put32(&mut b,o+32,0x1000);put32(&mut b,o+36,0x200);put32(&mut b,o+56,0x2000);put32(&mut b,o+60,0x200);
 put32(&mut b,o+if x64{108}else{92},16);let s=o+if x64{240}else{224};b[s..s+5].copy_from_slice(b".text");
 put32(&mut b,s+8,0x200);put32(&mut b,s+12,0x1000);put32(&mut b,s+16,0x200);put32(&mut b,s+20,0x200);put32(&mut b,s+36,0x60000020);
 b[0x200..0x200+code.len()].copy_from_slice(code);b
}
#[test] fn pe32_and_pe32plus_execute_real_termination_instructions(){
 let x64=[0x49,0xc7,0xc2,0xff,0xff,0xff,0xff,0xba,37,0,0,0,0xb8,0x29,0,0,0,0x0f,0x05];
 // push status; push -1; mov edx,esp; mov eax,NtTerminateProcess; sysenter
 let x86=[0x6a,37,0x6a,0xff,0x89,0xe2,0xb8,0x72,1,0,0,0x0f,0x34];
 for (mode,code) in [(false,x86.as_slice()),(true,x64.as_slice())]{let mut p=GuestImage::load(&pe_fixture(mode,code)).unwrap();assert_eq!(p.run(100,&mut BasicServices),ImageRunResult::Exited(37));}
}
#[test] fn pe_thread_environment_is_nt61_and_stack_is_not_executable(){
 for x64 in [false,true]{
  // mov eax,fs:[eax+30h] / mov rax,gs:[rax+60h]
  let code=if x64{vec![0x65,0x48,0x8b,0x40,0x60]}else{vec![0x64,0x8b,0x40,0x30]};
  let mut p=GuestImage::load(&pe_fixture(x64,&code)).unwrap();assert_eq!(p.run(1,&mut BasicServices),ImageRunResult::Yielded);assert_eq!(p.thread.context.reg(X86Reg::Rax),p.peb);
  let mut v=[0;4];p.memory.read_virt(p.peb+if x64{0x118}else{0xa4},&mut v);assert_eq!(u32::from_le_bytes(v),6);
  let sp=p.thread.context.reg(X86Reg::Rsp);assert!(p.memory.write_virt(sp,&[0x90]));p.thread.context.rip=sp;
  assert_eq!(p.run(1,&mut BasicServices),ImageRunResult::Fault(StopReason::InstructionFault{pc:sp}));
 }
}
#[test] fn malformed_pe_and_unresolved_dependencies_fail_loading(){
 let valid=pe_fixture(false,&[0x90]);for len in 0..valid.len(){let _=GuestImage::load(&valid[..len]);}
 let mut b=valid.clone();put32(&mut b,0x98+96+8,0x1100);assert!(matches!(GuestImage::load(&b),Err(LoadError::ImportsRequired)));
 b=valid.clone();put32(&mut b,0x98+96+9*8,0x1100);assert!(matches!(GuestImage::load(&b),Err(LoadError::InvalidImage)));
 b=valid.clone();put32(&mut b,0x98+16,0);assert!(matches!(GuestImage::load(&b),Err(LoadError::InvalidImage)));
 b=valid;put16(&mut b,0x86,2);let section=0x98+224;let copy=b[section..section+40].to_vec();b[section+40..section+80].copy_from_slice(&copy);
 assert!(matches!(GuestImage::load(&b),Err(LoadError::InvalidImage)));
}

#[derive(Default)] struct HostIo { output:Vec<u8>, opens:usize, reads:usize }
impl arch::common::btl::io::IoHost for HostIo {
 fn open_read(&mut self,path:&str)->Result<(),u32>{assert_eq!(path,"C:\\data.txt");self.opens+=1;Ok(())}
 fn read_at(&mut self,path:&str,offset:u64,len:usize)->Result<Vec<u8>,u32>{assert_eq!(path,"C:\\data.txt");self.reads+=1;let b=b"guest file";let start=(offset as usize).min(b.len());Ok(b[start..(start+len).min(b.len())].to_vec())}
 fn console_write(&mut self,b:&[u8])->Result<(),u32>{self.output.extend_from_slice(b);Ok(())}
}
#[test] fn pe32_and_pe64_write_console_then_exit_without_native_pointers(){
 use arch::common::btl::io::*;
 for x64 in [false,true] {
  let mut code=if x64 {vec![0x41,0xba,0x14,0,0,0,0xb8,5,0,0,0,0x0f,0x05]} else {vec![0xb8,0x8c,1,0,0,0x0f,0x34]};
  let term64=[0x49,0xc7,0xc2,0xff,0xff,0xff,0xff,0xba,37,0,0,0,0xb8,0x29,0,0,0,0x0f,0x05];
  let term32=[0x6a,37,0x6a,0xff,0x89,0xe2,0xb8,0x72,1,0,0,0x0f,0x34];
  code.extend_from_slice(if x64{&term64}else{&term32});
  let mut p=GuestImage::load(&pe_fixture(x64,&code)).unwrap();
  let sp=p.thread.context.reg(X86Reg::Rsp)-0x100; p.thread.context.set_reg(X86Reg::Rsp,sp);
  let buffer=sp+0x90;let ios=sp+0xc0;assert!(p.memory.write_virt(buffer,b"translated\r\n"));
  let args=[STD_OUTPUT,0,0,0,ios,buffer,12,0,0];let width=if x64{8}else{4};
  if x64 {for i in 4..9{assert!(p.memory.write_virt(sp+0x28+(i-4)as u64*8,&args[i].to_le_bytes()));}}
  else{p.thread.context.set_reg(X86Reg::Rdx,sp+0x20);for(i,v)in args.iter().enumerate(){assert!(p.memory.write_virt(sp+0x20+i as u64*4,&v.to_le_bytes()[..4]));}}
  let mut services=IoServices::new(HostIo::default());
  assert_eq!(p.run(200,&mut services),ImageRunResult::Exited(37));
  assert_eq!(services.host.output,b"translated\r\n");
  let mut result=[0xa5;24];assert_eq!(p.memory.read_virt(ios,&mut result),24);
  assert_eq!(&result[..4],&[0;4]);assert_eq!(result[width],12);assert_eq!(&result[width*2..],&[0;24][width*2..]);
  assert_eq!(p.run(200,&mut services),ImageRunResult::Exited(37));assert_eq!(services.host.output.len(),12);
 }
}
#[test] fn guest_file_structures_handles_and_io_status_use_guest_width(){
 use arch::common::btl::io::*;
 for x64 in [false,true]{
  let abi=if x64{GuestAbi::X86_64}else{GuestAbi::X86_32};let width=if x64{8}else{4};
  let mut p=GuestImage::load(&pe_fixture(x64,&[0x90])).unwrap();let b=p.thread.context.reg(X86Reg::Rsp)-0x400;
  let oa=b;let us=b+0x40;let name=b+0x80;let handle=b+0x100;let ios=b+0x110;let buffer=b+0x140;
  let path="\\??\\C:\\data.txt";let utf16:Vec<u8>=path.encode_utf16().flat_map(u16::to_le_bytes).collect();
  let mut attrs=[0;48];put32(&mut attrs,0,if x64{48}else{24});
  if x64{put64(&mut attrs,16,us)}else{put32(&mut attrs,8,us as u32)}
  assert!(p.memory.write_virt(oa,&attrs[..if x64{48}else{24}]));
  let mut unicode=[0;16];put16(&mut unicode,0,utf16.len()as u16);put16(&mut unicode,2,utf16.len()as u16);
  if x64{put64(&mut unicode,8,name)}else{put32(&mut unicode,4,name as u32)}
  assert!(p.memory.write_virt(us,&unicode[..if x64{16}else{8}]));assert!(p.memory.write_virt(name,&utf16));
  assert!(p.memory.write_virt(ios,&[0xa5;24]));
  let mut io=IoServices::new(HostIo::default());let mut args=[handle,0x80100000,oa,ios,0,0,7,1,0x20,0,0];
  args[0]=p.image_base; // RX output: fail before host open
  assert_eq!(io.call(abi,Service::CreateFile,&args,&mut p.memory),ServiceResult::Return(STATUS_ACCESS_VIOLATION));assert_eq!(io.host.opens,0);
  args[0]=handle;
  assert_eq!(io.call(abi,Service::CreateFile,&args,&mut p.memory),ServiceResult::Return(0));
  let mut raw=[0;8];p.memory.read_virt(handle,&mut raw[..width]);let h=u64::from_le_bytes(raw);assert!(h>=0x100);
  let read=[h,0,0,0,ios,buffer,5,0,0];
  assert_eq!(io.call(abi,Service::ReadFile,&read,&mut p.memory),ServiceResult::Return(0));
  let mut text=[0;5];p.memory.read_virt(buffer,&mut text);assert_eq!(&text,b"guest");
  let mut info=[0;24];p.memory.read_virt(ios,&mut info);assert_eq!(info[width],5);assert_eq!(&info[width*2..],&[0xa5;24][width*2..]);
  assert_eq!(io.call(abi,Service::ReadFile,&read,&mut p.memory),ServiceResult::Return(0));p.memory.read_virt(buffer,&mut text);assert_eq!(&text,b" file");
  assert_eq!(io.call(abi,Service::ReadFile,&read,&mut p.memory),ServiceResult::Return(0xc0000011));
  assert_eq!(io.call(abi,Service::Close,&[h],&mut p.memory),ServiceResult::Return(0));
  assert_eq!(io.call(abi,Service::ReadFile,&read,&mut p.memory),ServiceResult::Return(0xc0000008));
 }
}
#[test] fn guest_parameters_are_utf16_nt61_layout_with_standard_handles(){
 for x64 in [false,true]{
  let mut p=GuestImage::load(&pe_fixture(x64,&[0x90])).unwrap();
  p.set_process_parameters("C:\\test.exe","\"C:\\test.exe\" 中文","C:\\Users\\Administrator").unwrap();
  let width=if x64{8}else{4};let mut raw=[0;8];p.memory.read_virt(p.peb+if x64{0x20}else{0x10},&mut raw[..width]);let params=u64::from_le_bytes(raw);assert_ne!(params,0);
  raw=[0;8];p.memory.read_virt(params+if x64{0x28}else{0x1c},&mut raw[..width]);assert_eq!(u64::from_le_bytes(raw),0x14);
  let mut us=[0;16];p.memory.read_virt(params+if x64{0x70}else{0x40},&mut us[..width*2]);let len=u16::from_le_bytes(us[..2].try_into().unwrap())as usize;
  raw=[0;8];raw[..width].copy_from_slice(&us[width..width*2]);let va=u64::from_le_bytes(raw);let mut text=vec![0;len];p.memory.read_virt(va,&mut text);
  let utf16:Vec<u16>=text.chunks_exact(2).map(|b|u16::from_le_bytes([b[0],b[1]])).collect();assert_eq!(String::from_utf16(&utf16).unwrap(),"\"C:\\test.exe\" 中文");
 }
}
#[test] fn legacy_bridges_cannot_drop_exit_or_alias_a_native_service(){
 let mut m=Memory::new(&[]);let mut regs=[0;17];regs[X86Reg::R10 as usize]=u64::MAX;regs[X86Reg::Rdx as usize]=37;
 assert_eq!(legacy_status(GuestAbi::X86_64,0x29,&regs,&mut m),STATUS_NOT_IMPLEMENTED);
 assert_eq!(legacy_status(GuestAbi::X86_64,0x3f3,&regs,&mut m),STATUS_INVALID_SYSTEM_SERVICE);
}

#[test] fn service_handlers_reject_truncated_arguments_without_panicking(){
 use arch::common::btl::io::*;
 let mut m=Memory::new(&[]);let mut io=IoServices::new(HostIo::default());
 for service in [Service::TerminateProcess,Service::TerminateThread,Service::CreateFile,Service::ReadFile,Service::WriteFile,Service::Close]{
  for len in 0..service.argument_count(){
   assert_eq!(io.call(GuestAbi::X86_32,service,&vec![0;len],&mut m),ServiceResult::Return(0xc000000d));
   assert_eq!(BasicServices.call(GuestAbi::X86_64,service,&vec![0;len],&mut m),ServiceResult::Return(0xc000000d));
  }
 }
 assert_eq!(io.call(GuestAbi::Arm32,Service::YieldExecution,&[],&mut m),ServiceResult::Return(STATUS_INVALID_SYSTEM_SERVICE));
}
#[test] fn win64_initial_stack_matches_function_entry_alignment(){
 let p=GuestImage::load(&pe_fixture(true,&[0x90])).unwrap();
 assert_eq!(p.thread.context.reg(X86Reg::Rsp)%16,8);
}

#[test] fn wow64_file_view_has_component_boundaries_exceptions_and_thread_local_disable(){
 use arch::common::btl::io::*;
 for (input,expected) in [
  ("C:\\Windows\\System32\\ntdll.dll","C:\\Windows\\SysWOW64\\ntdll.dll"),
  ("C:/Windows/System32/ntdll.dll","C:\\Windows\\SysWOW64\\ntdll.dll"),
  ("C:\\Windows\\System32\\..\\System32\\ntdll.dll","C:\\Windows\\SysWOW64\\ntdll.dll"),
  ("C:\\Windows\\System32x\\x.dll","C:\\Windows\\System32x\\x.dll"),
  ("C:\\Windows\\Sysnative\\ntdll.dll","C:\\Windows\\System32\\ntdll.dll"),
  ("C:\\Windows\\regedit.exe","C:\\Windows\\SysWOW64\\regedit.exe"),
  ("C:\\Windows\\System32\\DriverStore\\x","C:\\Windows\\System32\\DriverStore\\x"),
  ("C:\\Windows\\System32\\drivers\\etc\\hosts","C:\\Windows\\System32\\drivers\\etc\\hosts"),
  ("C:\\Windows\\System32\\drivers\\etc2\\x","C:\\Windows\\SysWOW64\\drivers\\etc2\\x"),
  ("D:\\Windows\\System32\\x","D:\\Windows\\System32\\x"),
 ] { assert_eq!(guest_file_path(GuestAbi::X86_32,input,true).unwrap(),expected); }
 let p="C:\\Windows\\System32\\ntdll.dll";
 assert_eq!(guest_file_path(GuestAbi::X86_64,p,true).unwrap(),p);
 assert_eq!(guest_file_path(GuestAbi::X86_32,p,false).unwrap(),p);
 assert!(guest_file_path(GuestAbi::X86_32,"C:\\..\\x",true).is_err());
 let mut a=IoServices::new(HostIo::default());let mut b=IoServices::new(HostIo::default());
 assert!(a.set_fs_redirection(false));assert!(!a.set_fs_redirection(true));assert!(b.set_fs_redirection(true));
}

#[test] fn x86_pushad_popad_round_trip_and_x64_rejects() {
 let mut m=Memory::new(&[0x60,0x61]);let mut t=thread(DecodeMode::X86);
 for (i,r) in X86Reg::GPRS[..8].iter().enumerate(){if *r!=X86Reg::Rsp{t.context.set_reg(*r,0xabc00000+i as u64)}}
 let before=t.context.regs;
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rsp),0x17e0);
 assert_eq!(u32::from_le_bytes(m.bytes[0x17ec..0x17f0].try_into().unwrap()),0x1800);
 t.context.set_reg(X86Reg::Rax,0);t.context.set_reg(X86Reg::Rdi,0);
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.regs,before);
 let mut t=thread(DecodeMode::X64);assert_eq!(t.run(&mut m,1).reason,StopReason::IllegalInstruction{pc:0x100});
}
#[test] fn x86_upx_adc_inc_dec_and_shift_flags_are_architectural() {
 // adc eax,eax; inc ecx; dec edx; shl eax,1; sar eax,1
 let mut m=Memory::new(&[0x11,0xc0,0x41,0x4a,0xd1,0xe0,0xd1,0xf8]);let mut t=thread(DecodeMode::X86);
 t.context.set_reg(X86Reg::Rax,0x7fffffff);t.context.set_reg(X86Reg::Rcx,u32::MAX as u64);t.context.set_reg(X86Reg::Rdx,0);t.context.rflags=3;
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0xffffffff);assert_eq!(t.context.rflags&(1<<11),1<<11);assert_eq!(t.context.rflags&1,0);
 t.context.rflags|=1;t.run(&mut m,2);assert_eq!(t.context.reg(X86Reg::Rcx),0);assert_eq!(t.context.reg(X86Reg::Rdx),u32::MAX as u64);assert_eq!(t.context.rflags&1,1);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0xfffffffe);assert_eq!(t.context.rflags&1,1);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0xffffffff);assert_eq!(t.context.rflags&1,0);assert_eq!(t.context.rflags&(1<<11),0);
}
#[test] fn x86_upx_rotate_and_high_byte_exchange_preserve_upper_bytes() {
 let mut m=Memory::new(&[0x66,0xc1,0xe8,8,0xc1,0xc0,16,0x86,0xc4]);let mut t=thread(DecodeMode::X86);t.context.set_reg(X86Reg::Rax,0x1234abcd);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0x123400ab);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0x00ab1234);
 let f=t.context.rflags;t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0x00ab3412);assert_eq!(t.context.rflags,f);
}
#[test] fn x86_shift_zero_count_preserves_flags_and_full_rotate_updates_carry() {
 let mut m=Memory::new(&[0xc1,0xe0,32,0x66,0xc1,0xc0,16]);let mut t=thread(DecodeMode::X86);t.context.set_reg(X86Reg::Rax,0x1234abcc);t.context.rflags=0x8d7;
 t.run(&mut m,1);assert_eq!(t.context.rflags,0x8d7);
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0x1234abcc);assert_eq!(t.context.rflags,0x8d6);
}
#[test] fn x86_repnz_scas_is_resumable_and_stops_at_match() {
 let mut m=Memory::new(&[0xf2,0xae]);m.bytes[0x800..0x804].copy_from_slice(b"abc\0");let mut t=thread(DecodeMode::X86);t.context.set_reg(X86Reg::Rdi,0x800);t.context.set_reg(X86Reg::Rcx,16);
 assert_eq!(t.run(&mut m,2).retired,2);assert_eq!(t.context.rip,0x100);assert_eq!(t.context.reg(X86Reg::Rdi),0x802);assert_eq!(t.context.reg(X86Reg::Rcx),14);
 assert_eq!(t.run(&mut m,2).retired,2);assert_eq!(t.context.rip,0x102);assert_eq!(t.context.reg(X86Reg::Rdi),0x804);assert_eq!(t.context.reg(X86Reg::Rcx),12);assert_ne!(t.context.rflags&0x40,0);
}
#[test] fn x86_loop_does_not_change_arithmetic_flags() {
 let mut m=Memory::new(&[0xe2,0xfe]);let mut t=thread(DecodeMode::X86);t.context.set_reg(X86Reg::Rcx,2);t.context.rflags=0x8d7;
 t.run(&mut m,1);assert_eq!(t.context.rip,0x100);assert_eq!(t.context.reg(X86Reg::Rcx),1);assert_eq!(t.context.rflags,0x8d7);
 t.run(&mut m,1);assert_eq!(t.context.rip,0x102);assert_eq!(t.context.reg(X86Reg::Rcx),0);assert_eq!(t.context.rflags,0x8d7);
}
#[test] fn x86_pusha_popa_word_size_uses_original_sp_and_preserves_register_high_halves() {
 let mut m=Memory::new(&[0x66,0x60,0x66,0x61]);let mut t=thread(DecodeMode::X86);t.context.set_reg(X86Reg::Rax,0x1234abcd);t.context.rflags=0x8d7;
 t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rsp),0x17f0);assert_eq!(u16::from_le_bytes(m.bytes[0x17f6..0x17f8].try_into().unwrap()),0x1800);
 t.context.set_reg(X86Reg::Rax,0xdead0000);t.run(&mut m,1);assert_eq!(t.context.reg(X86Reg::Rax),0xdeadabcd);assert_eq!(t.context.reg(X86Reg::Rsp),0x1800);assert_eq!(t.context.rflags,0x8d7);
}
#[test] fn x86_popad_fault_preserves_all_registers_and_fault_pc() {
 let mut m=Memory::new(&[0x61]);let mut t=thread(DecodeMode::X86);t.context.set_reg(X86Reg::Rsp,0x1ff0);t.context.set_reg(X86Reg::Rdi,0x1234);let before=t.context;
 assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rip,before.rip);
}

#[test] fn leave_restores_frame_and_return_address_in_both_modes() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  let width=if mode==DecodeMode::X86{4}else{8};
  let mut m=Memory::new(&[0xc9,0xc3]);let mut t=thread(mode);
  let saved=if width==4{0xabcdef01u64}else{0x12345678abcdef01};
  m.write_virt(0x1400,&saved.to_le_bytes()[..width]);
  m.write_virt(0x1400+width as u64,&0x800u64.to_le_bytes()[..width]);
  t.context.set_reg(X86Reg::Rbp,0x1400);t.context.set_reg(X86Reg::Rsp,u64::MAX);t.context.rflags=0x8d7;
  assert_eq!(t.run(&mut m,1).retired,1);
  assert_eq!(t.context.reg(X86Reg::Rbp),saved);assert_eq!(t.context.reg(X86Reg::Rsp),0x1400+width as u64);assert_eq!(t.context.rip,0x101);assert_eq!(t.context.rflags,0x8d7);
  assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.rip,0x800);assert_eq!(t.context.reg(X86Reg::Rsp),0x1400+2*width as u64);
 }
}

#[test] fn leave_word_operand_preserves_upper_frame_pointer_and_uses_full_stack_address() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for code in [&[0x66,0xc9][..],&[0x67,0x66,0xc9][..]] {
   let mut m=Memory::new(code);m.bytes.resize(0x12000,0);let mut t=thread(mode);
   m.write_virt(0x11800,&0xabcd_u16.to_le_bytes());m.write_virt(0x1800,&0xdeed_u16.to_le_bytes());
   t.context.set_reg(X86Reg::Rbp,0x11800);t.context.rflags=0x8d7;
   assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rsp),0x11802);assert_eq!(t.context.reg(X86Reg::Rbp),0x1abcd);assert_eq!(t.context.rip,0x100+code.len()as u64);assert_eq!(t.context.rflags,0x8d7);
  }
 }
}

#[test] fn leave_rex_w_overrides_word_prefix_in_long_mode() {
 let mut m=Memory::new(&[0x66,0x48,0xc9]);let mut t=thread(DecodeMode::X64);
 m.write_virt(0x1400,&0x123456789abcdef0u64.to_le_bytes());t.context.set_reg(X86Reg::Rbp,0x1400);
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rbp),0x123456789abcdef0);assert_eq!(t.context.reg(X86Reg::Rsp),0x1408);
}

#[test] fn leave_invalid_frame_rolls_back_all_registers_flags_and_pc() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for code in [&[0xc9][..],&[0x66,0xc9][..],&[0x67,0xc9][..]] {
   for frame in [0x1fff,0x100001800,0x0000800000000000,u64::MAX] {
    // The >4GiB and noncanonical cases apply only to long mode.
    if mode==DecodeMode::X86 && frame>u32::MAX as u64 {continue}
    let mut m=Memory::new(code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbp,frame);t.context.rflags=0x8d7;let before=t.context;let bytes=m.bytes.clone();
    let result=t.run(&mut m,1);assert_eq!(result.reason,StopReason::DataFault{pc:0x100});assert_eq!(result.retired,0);assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.rip,before.rip);assert_eq!(m.bytes,bytes);
   }
  }
 }
}

#[test] fn unary_not_register_widths_and_high_bytes_preserve_flags() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for (code,width) in [(&[0xf6,0xd1][..],1),(&[0x66,0xf7,0xd1][..],2),(&[0xf7,0xd1][..],4)] {
   let mut m=Memory::new(code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rcx,0x123456781234ab00);let before=t.context.reg(X86Reg::Rcx);t.context.rflags=0x8d7;
   assert_eq!(t.run(&mut m,1).retired,1);let mask=(1u64<<(width*8))-1;
   let expected=if width<4{(before&!mask)|(!before&mask)}else{!before&mask};
   assert_eq!(t.context.reg(X86Reg::Rcx),expected);assert_eq!(t.context.rflags,0x8d7);
  }
  let mut m=Memory::new(&[0xf6,0xd4]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rax,0x1234ab56);t.context.rflags=0x8d7;
  assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rax),0x12345456);assert_eq!(t.context.rflags,0x8d7);
 }
 let mut m=Memory::new(&[0x48,0xf7,0xd1,0x40,0xf6,0xd4]);let mut t=thread(DecodeMode::X64);t.context.set_reg(X86Reg::Rcx,0x123456781234ab00);t.context.rflags=0x8d7;
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rcx),!0x123456781234ab00);
 let sp=t.context.reg(X86Reg::Rsp);assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rsp),(sp&!255)|(!sp&255));assert_eq!(t.context.rflags,0x8d7);
}

#[test] fn unary_not_neg_memory_widths_and_negation_flags() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for (code,width) in [(&[0xf6,0x13][..],1),(&[0x66,0xf7,0x13][..],2),(&[0xf7,0x13][..],4),(&[0x48,0xf7,0x13][..],8)] {
   if mode==DecodeMode::X86 && width==8{continue}
   let mut m=Memory::new(code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);m.bytes[0x800..0x810].fill(0xa5);t.context.rflags=0x8d7;
   assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&m.bytes[0x800..0x800+width],vec![0x5a;width]);assert_eq!(&m.bytes[0x800+width..0x810],vec![0xa5;16-width]);assert_eq!(t.context.rflags,0x8d7);
  }
  for (value,expected,flags) in [(0u32,0u32,0x44u64),(1,0xffffffff,0x95),(0x80000000,0x80000000,0x885)] {
   let mut m=Memory::new(&[0xf7,0xd8]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rax,value as u64);t.context.rflags=2;
   assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rax),expected as u64);assert_eq!(t.context.rflags&0x8d5,flags);
  }
  let mut m=Memory::new(&[0xf6,0x1b]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);m.bytes[0x800]=0x80;
  assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(m.bytes[0x800],0x80);assert_ne!(t.context.rflags&0x801,0);
 }
}

#[test] fn unary_not_neg_memory_faults_preserve_state_and_fail_closed_on_other_groups() {
 struct ReadOnly(Memory);
 impl GuestMemory for ReadOnly {
  fn read_virt(&mut self,va:u64,b:&mut[u8])->usize{self.0.read_virt(va,b)}
  fn write_virt(&mut self,_:u64,_:&[u8])->bool{false}
  fn fetch_virt(&mut self,va:u64,b:&mut[u8])->usize{self.0.fetch_virt(va,b)}
 }
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for code in [&[0xf7,0x13][..],&[0xf7,0x1b][..]] {
   for address in [0x800,0x1fff] {
    let mut m=ReadOnly(Memory::new(code));let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,address);t.context.rflags=0x8d7;let before=t.context;let bytes=m.0.bytes.clone();
    assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.rip,before.rip);assert_eq!(m.0.bytes,bytes);
   }
  }
  let mut m=Memory::new(&[0xf7,0xc9]);let mut t=thread(mode);assert_eq!(t.run(&mut m,1).reason,StopReason::IllegalInstruction{pc:0x100});
 }
}

#[test] fn push_ff_group_register_and_memory_use_stack_operand_width() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for word in [false,true] {
   let sw=if word{2}else if mode==DecodeMode::X86{4}else{8};
   for register in [false,true] {
    let mut code=if word{vec![0x66]}else{vec![]};code.extend_from_slice(if register{&[0xff,0xf0]}else{&[0xff,0x30]});
    let mut m=Memory::new(&code);let mut t=thread(mode);let value=0x12345678abcdef01u64;
    m.write_virt(0x800,&value.to_le_bytes());t.context.set_reg(X86Reg::Rax,if register{value}else{0x800});t.context.rflags=0x8d7;
    assert_eq!(t.run(&mut m,1).retired,1);let sp=0x1800-sw;assert_eq!(t.context.reg(X86Reg::Rsp),sp as u64);
    let expected=if register{t.context.reg(X86Reg::Rax)}else{value};assert_eq!(&m.bytes[sp..0x1800],&expected.to_le_bytes()[..sw]);assert_eq!(t.context.rflags,0x8d7);
   }
  }
 }
}

#[test] fn push_ff_group_samples_stack_register_and_address_before_updating_sp() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  let sw=if mode==DecodeMode::X86{4}else{8};
  for (code,expected) in [(&[0xff,0xf4][..],0x1800u64),(&[0xff,0x34,0x24][..],0x1234abcdefu64)] {
   let mut m=Memory::new(code);let mut t=thread(mode);m.write_virt(0x1800,&expected.to_le_bytes());
   assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rsp),(0x1800-sw)as u64);assert_eq!(&m.bytes[0x1800-sw..0x1800],&expected.to_le_bytes()[..sw]);
  }
 }
}

#[test] fn push_ff_group_uses_fs_gs_and_rip_relative_sources() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for (segment,base) in [(0x64,0x800),(0x65,0x900)] {
   let code=if mode==DecodeMode::X86{vec![segment,0xff,0x35,0,0,0,0]}else{vec![segment,0xff,0x34,0x25,0,0,0,0]};
   let mut m=Memory::new(&code);let mut t=thread(mode);t.context.fs_base=0x800;t.context.gs_base=0x900;let sw=if mode==DecodeMode::X86{4}else{8};let value=0x12345678abcdef01u64;
   m.write_virt(base,&value.to_le_bytes());assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&m.bytes[0x1800-sw..0x1800],&value.to_le_bytes()[..sw]);
  }
 }
 let mut m=Memory::new(&[0xff,0x35,2,0,0,0,0x90,0x90]);let mut t=thread(DecodeMode::X64);m.write_virt(0x108,&0x123456789abcdef0u64.to_le_bytes());
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&m.bytes[0x17f8..0x1800],&0x123456789abcdef0u64.to_le_bytes());
}

#[test] fn push_ff_group_faults_preserve_sp_registers_flags_and_memory() {
 struct BlockWrites(Memory);
 impl GuestMemory for BlockWrites {
  fn read_virt(&mut self,va:u64,b:&mut[u8])->usize{self.0.read_virt(va,b)}
  fn write_virt(&mut self,_:u64,_:&[u8])->bool{false}
  fn fetch_virt(&mut self,va:u64,b:&mut[u8])->usize{self.0.fetch_virt(va,b)}
 }
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for word in [false,true] {
   let mut code=if word{vec![0x66]}else{vec![]};code.extend_from_slice(&[0xff,0x30]);
   for source in [0x800,0x1fff] {
    let mut m=BlockWrites(Memory::new(&code));let mut t=thread(mode);t.context.set_reg(X86Reg::Rax,source);t.context.rflags=0x8d7;let before=t.context;let bytes=m.0.bytes.clone();
    assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rip,before.rip);assert_eq!(t.context.rflags,before.rflags);assert_eq!(m.0.bytes,bytes);
   }
   let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rax,0x800);t.context.set_reg(X86Reg::Rsp,0);let before=t.context;let bytes=m.bytes.clone();
   assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(m.bytes,bytes);
  }
 }
}

#[test]
fn signed_divide_handles_negative_operands_and_precise_faults() {
    for (mode, code, bits) in [
        (DecodeMode::X86, &[0xf6, 0xfc][..], 8u32),
        (DecodeMode::X86, &[0x66, 0xf7, 0xf9][..], 16),
        (DecodeMode::X86, &[0xf7, 0xf9][..], 32),
        (DecodeMode::X64, &[0xf7, 0xf9][..], 32),
        (DecodeMode::X64, &[0x48, 0xf7, 0xf9][..], 64),
    ] {
        let mask = u64::MAX >> (64 - bits);
        let mut memory = Memory::new(code);
        let mut guest = thread(mode);
        guest.context.set_reg(X86Reg::Rax, if bits == 8 { 0xfff5 } else { (-11i64) as u64 });
        guest.context.set_reg(X86Reg::Rdx, u64::MAX);
        guest.context.set_reg(X86Reg::Rcx, 3);
        assert_eq!(guest.run(&mut memory, 1).retired, 1, "{mode:?} {bits}");
        let low = guest.context.reg(X86Reg::Rax);
        let high = if bits == 8 { low >> 8 } else { guest.context.reg(X86Reg::Rdx) };
        let (quotient, remainder) = if bits == 8 { (11, 0) } else { (-3i64, -2) };
        assert_eq!(low & mask, quotient as u64 & mask);
        assert_eq!(high & mask, remainder as u64 & mask);

        if bits == 8 { continue; }
        for (hi, divisor) in [(0, 0), (1 << (bits - 1), u64::MAX)] {
            let mut guest = thread(mode);
            guest.context.set_reg(X86Reg::Rax, 0);
            guest.context.set_reg(X86Reg::Rdx, hi);
            guest.context.set_reg(X86Reg::Rcx, divisor);
            let before = guest.context;
            let result = guest.run(&mut memory, 1);
            assert_eq!(result.reason, StopReason::DivideError { pc: 0x100 });
            assert_eq!(result.retired, 0);
            assert_eq!(guest.context.regs, before.regs);
            assert_eq!(guest.context.rflags, before.rflags);
            assert_eq!(guest.context.rip, before.rip);
        }
    }
}

#[test]
fn full_multiply_writes_both_halves_and_only_changes_carry_overflow_flags() {
 for mode in [DecodeMode::X86, DecodeMode::X64] {
  for width in [1u8,2,4,8] {
   if mode == DecodeMode::X86 && width == 8 {continue}
   for signed in [false,true] {
    let mut code=match width {2=>vec![0x66],8=>vec![0x48],_=>vec![]};
    code.extend_from_slice(&[if width==1{0xf6}else{0xf7},if signed{0xe9}else{0xe1}]);
    let bits=width*8;let mask=if width==8{u64::MAX}else{(1u64<<bits)-1};
    for (left,right) in [(0,0),(2,3),(mask,2),(1u64<<(bits-1),mask),(mask,mask)] {
     let mut m=Memory::new(&code);let mut t=thread(mode);
     t.context.set_reg(X86Reg::Rax,(0xaabbccddeeff0000&!mask)|left);t.context.set_reg(X86Reg::Rdx,0x1122334455667788);t.context.set_reg(X86Reg::Rcx,right);t.context.rflags=0x8d7;
     let before=t.context;
     let sign=|v:u64|((v as i128)<<(128-bits as u32))>>(128-bits as u32);
     let product=if signed{(sign(left)*sign(right))as u128}else{(left as u128)*(right as u128)};
     let low=product as u64&mask;let high=(product>>bits)as u64&mask;
     let overflow=if signed{sign(low)!=(product as i128)}else{high!=0};
     assert_eq!(t.run(&mut m,1).retired,1,"{mode:?} {width} {signed}");
     if width==1 {
      assert_eq!(t.context.reg(X86Reg::Rax),before.reg(X86Reg::Rax)&!0xffff|low|(high<<8));assert_eq!(t.context.reg(X86Reg::Rdx),before.reg(X86Reg::Rdx));
     } else {
      let upper=if width==2{!0xffff}else{0};
      assert_eq!(t.context.reg(X86Reg::Rax),before.reg(X86Reg::Rax)&upper|low);
      assert_eq!(t.context.reg(X86Reg::Rdx),before.reg(X86Reg::Rdx)&upper|high);
     }
     assert_eq!(t.context.rflags&!0x801,before.rflags&!0x801);assert_eq!(t.context.rflags&0x801,if overflow{0x801}else{0});
    }
   }
  }
 }
}

#[test]
fn full_multiply_handles_ah_rex_byte_and_memory_faults_before_writes() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  let mut m=Memory::new(&[0xf6,0xe4]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rax,0xaabb0607);
  assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rax),0xaabb002a);
  for address in [0x800,0x1fff] {
   let mut m=Memory::new(&[0xf7,0x23]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rax,7);t.context.set_reg(X86Reg::Rbx,address);t.context.rflags=0x8d7;
   m.write_virt(0x800,&6u32.to_le_bytes());let before=t.context;
   let result=t.run(&mut m,1);
   if address==0x800{assert_eq!(result.retired,1);assert_eq!(t.context.reg(X86Reg::Rax),42);}
   else{assert_eq!(result.reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.rip,before.rip);}
  }
 }
 let mut m=Memory::new(&[0x40,0xf6,0xe4]);let mut t=thread(DecodeMode::X64);t.context.set_reg(X86Reg::Rax,7);t.context.set_reg(X86Reg::Rsp,6);
 assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rax),42);
}

#[test]
fn x87_control_word_round_trips_reserved_bits_and_wait_preserves_integer_state() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  // FNSTCW [ebx/rbx]; FLDCW [esi/rsi]; WAIT; FNSTCW [ebx/rbx]
  for (input,expected) in [(0u16,0x40u16),(0xffff,0x1f7f),(0x37f,0x37f),(0x1234,0x1274)] {
   let mut m=Memory::new(&[0xd9,0x3b,0xd9,0x2e,0x9b,0xd9,0x3b]);let mut t=thread(mode);
   t.context.set_reg(X86Reg::Rbx,0x800);t.context.set_reg(X86Reg::Rsi,0x900);t.context.rflags=0x8d7;
   m.write_virt(0x900,&input.to_le_bytes());m.bytes[0x800..0x810].fill(0xa5);let before=t.context;
   assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&m.bytes[0x800..0x804],&[0x7f,3,0xa5,0xa5]);
   assert_eq!(t.run(&mut m,3).retired,3);assert_eq!(&m.bytes[0x800..0x804],&[expected as u8,(expected>>8)as u8,0xa5,0xa5]);
   assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.x87_status,0);
  }
 }
}

#[test]
fn x87_control_faults_preserve_state_and_wait_detects_unmasked_exceptions() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for code in [&[0xd9,0x2b][..],&[0xd9,0x3b][..]] {
   let mut m=Memory::new(code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x1fff);t.context.rflags=0x8d7;let before=t.context;let bytes=m.bytes.clone();
   assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(format!("{:?}",t.context),format!("{before:?}"));assert_eq!(m.bytes,bytes);
  }
  let mut m=Memory::new(&[0xd9,0x2b,0x9b,0xd9,0x3b]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);m.write_virt(0x800,&0u16.to_le_bytes());
  assert_eq!(t.run(&mut m,1).retired,1);t.context.x87_status=1;let before=t.context;
  let result=t.run(&mut m,1);assert_eq!(format!("{:?}",result.reason),"FloatingPointError { pc: 258, exceptions: 1 }");assert_eq!(result.retired,0);assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
  // FNSTCW is explicitly nonwaiting, even with a pending exception.
  t.context.rip=0x103;assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&m.bytes[0x800..0x802],&[0x40,0]);
 }
}

#[test]
fn unpack_low_dwords_interleaves_original_lanes_in_both_guest_modes() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for register in [false,true] {
   let mut m=Memory::new(if register{&[0x66,0x0f,0x62,0xc1]}else{&[0x66,0x0f,0x62,0x03]});let mut t=thread(mode);
   t.context.xmm[0]=core::array::from_fn(|n|n as u8);t.context.xmm[1]=core::array::from_fn(|n|0xf0+n as u8);t.context.rflags=0x8d7;
   t.context.set_reg(X86Reg::Rbx,0x800);m.write_virt(0x800,&t.context.xmm[1]);let before=t.context;
   assert_eq!(t.run(&mut m,1).retired,1);
   assert_eq!(t.context.xmm[0],[0,1,2,3,0xf0,0xf1,0xf2,0xf3,4,5,6,7,0xf4,0xf5,0xf6,0xf7]);assert_eq!(t.context.xmm[1],before.xmm[1]);assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);
  }
  let mut m=Memory::new(&[0x66,0x0f,0x62,0x03]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x1ffc);t.context.xmm[0].fill(0xa5);let before=t.context;
  assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
 }
}

#[test]
fn adc_register_destination_includes_carry_and_handles_memory_faults() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  for width in [2u8,4,8] {
   if mode==DecodeMode::X86&&width==8{continue}
   let bits=width*8;let mask=if width==8{u64::MAX}else{(1u64<<bits)-1};let sign=1u64<<(bits-1);
   for register in [true,false] {
    let mut code=match width{2=>vec![0x66],8=>vec![0x48],_=>vec![]};code.extend_from_slice(&[0x13,if register{0xc9}else{0x0b}]);
    for value in [0,1,15,sign-1,sign,mask] {
     for carry in [0u64,1] {
      let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rcx,value);t.context.set_reg(X86Reg::Rbx,0x800);m.write_virt(0x800,&value.to_le_bytes());t.context.rflags=0xa02|carry;
      let wide=value as u128*2+carry as u128;let result=wide as u64&mask;let signed=if value&sign!=0{value as i128-(1i128<<bits)}else{value as i128};let sum=signed*2+carry as i128;
      let flags=2|0x200|if wide>mask as u128{1}else{0}|if (result as u8).count_ones()%2==0{4}else{0}|if (value^value^result)&16!=0{16}else{0}|if result==0{64}else{0}|if result&sign!=0{128}else{0}|if sum< -(1i128<<(bits-1))||sum>=(1i128<<(bits-1)){0x800}else{0};
      assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rcx),result);assert_eq!(t.context.rflags,flags);
     }
    }
   }
  }
  let mut m=Memory::new(&[0x13,0x0b]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x1fff);let before=t.context;
  assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
 }
}

#[test]
fn legacy_unpack_dword_memory_requires_sixteen_byte_alignment() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  let mut m=Memory::new(&[0x66,0x0f,0x62,0x03]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x804);t.context.xmm[0].fill(0xa5);let before=t.context;
  assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
 }
}

#[test]
fn fldcw_checks_old_unmasked_exceptions_before_reading_new_control() {
 for mode in [DecodeMode::X86,DecodeMode::X64] {
  // Load a control word unmasking invalid-operation, then try loading a new one.
  let mut m=Memory::new(&[0xd9,0x2b,0xd9,0x2b]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);m.write_virt(0x800,&0x037eu16.to_le_bytes());
  assert_eq!(t.run(&mut m,1).retired,1);t.context.x87_status=1;t.context.set_reg(X86Reg::Rbx,0x1fff);let before=t.context;
  assert_eq!(t.run(&mut m,1).reason,StopReason::FloatingPointError{pc:0x102,exceptions:1});assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
 }
}

#[test]
fn byte_moves_preserve_other_register_bits_and_flags_in_both_modes() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for field in 4u8..8 {
            let reg=X86Reg::from_modrm(field-4,false);
            let mut mem=Memory::new(&[0xb0+field,0xa7,0x88,0xe0 | (field<<3),0x8a,0xe0 | field]);
            let mut t=thread(mode);
            t.context.set_reg(reg,0x12345678);
            t.context.rflags=0xad7;
            assert_eq!(t.run(&mut mem,1).reason,StopReason::QuantumExpired);
            assert_eq!(t.context.reg(reg),0x1234a778);
            assert_eq!(t.context.rflags,0xad7);
        }
        // mov ah,[esi]; mov [edi],ah; mov ch,ah; mov dh,imm8 via C6 /0
        let mut mem=Memory::new(&[0x8a,0x26,0x88,0x27,0x88,0xe5,0xc6,0xc6,0x91]);
        mem.bytes[0x800]=0xe7;
        let mut t=thread(mode);t.context.set_reg(X86Reg::Rsi,0x800);t.context.set_reg(X86Reg::Rdi,0x900);
        t.context.set_reg(X86Reg::Rax,0x12345678);t.context.set_reg(X86Reg::Rcx,0x11223344);t.context.set_reg(X86Reg::Rdx,0x55667788);
        t.context.rflags=0xad7;
        assert_eq!(t.run(&mut mem,4).reason,StopReason::QuantumExpired);
        assert_eq!(t.context.reg(X86Reg::Rax),0x1234e778);assert_eq!(mem.bytes[0x900],0xe7);
        assert_eq!(t.context.reg(X86Reg::Rcx),0x1122e744);assert_eq!(t.context.reg(X86Reg::Rdx),0x55669188);
        assert_eq!(t.context.rflags,0xad7);
    }
    // Any REX prefix selects SPL/BPL/SIL/DIL instead of AH/CH/DH/BH.
    let mut mem=Memory::new(&[0x40,0xb7,0x41,0x41,0xb7,0x52]);let mut t=thread(DecodeMode::X64);
    t.context.set_reg(X86Reg::Rdi,0x123400);t.context.set_reg(X86Reg::R15,0x567800);
    assert_eq!(t.run(&mut mem,2).reason,StopReason::QuantumExpired);
    assert_eq!(t.context.reg(X86Reg::Rdi),0x123441);assert_eq!(t.context.reg(X86Reg::R15),0x567852);
}

#[test]
fn high_byte_move_memory_fault_preserves_registers_flags_and_pc() {
    for code in [&[0x8a,0x26][..],&[0x88,0x27][..]] {
        for mode in [DecodeMode::X86,DecodeMode::X64] {
            let mut mem=Memory::new(code);let mut t=thread(mode);
            t.context.set_reg(X86Reg::Rsi,0xdead0000);t.context.set_reg(X86Reg::Rdi,0xdead0000);t.context.set_reg(X86Reg::Rax,0x12345678);
            t.context.rflags=0xad7;
            let before=t.context.regs;
            assert_eq!(t.run(&mut mem,1).reason,StopReason::DataFault{pc:0x100});
            assert_eq!(t.context.regs,before);assert_eq!(t.context.rflags,0xad7);assert_eq!(t.context.rip,0x100);
        }
    }
}

#[test]
fn firefox_subpd_startup_subtracts_both_double_lanes_in_both_modes() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        let mut m = Memory::new(&[0x66, 0x0f, 0x5c, 0xc1]);
        let mut t = thread(mode);
        t.context.xmm[0][..8].copy_from_slice(&5.25f64.to_bits().to_le_bytes());
        t.context.xmm[0][8..].copy_from_slice(&(-2.0f64).to_bits().to_le_bytes());
        t.context.xmm[1][..8].copy_from_slice(&1.5f64.to_bits().to_le_bytes());
        t.context.xmm[1][8..].copy_from_slice(&3.0f64.to_bits().to_le_bytes());
        assert_eq!(t.run(&mut m, 1).retired, 1);
        assert_eq!(&t.context.xmm[0][..8], &3.75f64.to_bits().to_le_bytes());
        assert_eq!(&t.context.xmm[0][8..], &(-5.0f64).to_bits().to_le_bytes());
    }
}

#[test]
fn sse2_fxsave_fxrstor_round_trip_and_reject_reserved_mxcsr_bits() {
    use arch::common::btl::exec::Extended;

    for (mode, save, restore, xmm_count, pointer) in [
        (DecodeMode::X86, &[0x0f, 0xae, 0x03][..], &[0x0f, 0xae, 0x0b][..], 8, 0x1234),
        (DecodeMode::X64, &[0x48, 0x0f, 0xae, 0x03][..], &[0x48, 0x0f, 0xae, 0x0b][..], 16, 0x1234567887654321),
    ] {
        let mut code = save.to_vec();
        code.extend_from_slice(restore);
        code.extend_from_slice(&[0x0f, 0xae, 0x13]); // ldmxcsr [ebx/rbx]
        let mut memory = Memory::new(&code);
        let mut guest = thread(mode);
        let address = 0x800;
        guest.context.set_reg(X86Reg::Rbx, address);
        guest.context.mxcsr = 0xdfc0;
        guest.context.x87_status = 3 << 11;
        guest.context.x87_empty = 0xf7;
        guest.context.x87_instruction_pointer = pointer;
        guest.context.x87_registers[3] = Extended { significand: 1 << 63, sign_exponent: 0x3fff };
        for (index, register) in guest.context.xmm.iter_mut().take(xmm_count).enumerate() {
            *register = [index as u8 + 1; 16];
        }
        let saved = guest.context;

        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(&memory.bytes[0x818..0x81c], &saved.mxcsr.to_le_bytes());
        assert_eq!(&memory.bytes[0x81c..0x820], &0xffffu32.to_le_bytes());
        assert_eq!(memory.bytes[0x804], 1 << 3);
        assert_eq!(&memory.bytes[0x820..0x828], &(1u64 << 63).to_le_bytes());
        assert!(memory.write_virt(address + 28, &[0; 4]));

        guest.context.mxcsr = 0x1f80;
        guest.context.x87_status = 0;
        guest.context.x87_empty = 0xff;
        guest.context.x87_instruction_pointer = 0;
        guest.context.x87_registers = [Extended::ZERO; 8];
        guest.context.xmm = [[0xa5; 16]; 32];
        assert_eq!(guest.run(&mut memory, 1).retired, 1);
        assert_eq!(guest.context.mxcsr, saved.mxcsr);
        assert_eq!(guest.context.x87_status, saved.x87_status);
        assert_eq!(guest.context.x87_empty, saved.x87_empty);
        assert_eq!(guest.context.x87_instruction_pointer, pointer);
        assert_eq!(guest.context.x87_registers, saved.x87_registers);
        assert_eq!(guest.context.xmm[..xmm_count], saved.xmm[..xmm_count]);
        assert!(guest.context.xmm[xmm_count..].iter().all(|register| *register == [0xa5; 16]));

        let restore_pc = 0x100 + save.len() as u64;
        assert!(memory.write_virt(address, &[0; 24]));
        assert!(memory.write_virt(address + 24, &0x1_0000u32.to_le_bytes()));
        assert!(memory.write_virt(address + 28, &u32::MAX.to_le_bytes()));
        let before_fault = guest.context;
        for (pc, operand) in [
            (restore_pc, address),
            (restore_pc, address + 1),
            (restore_pc, 0x1ff0),
            (restore_pc + restore.len() as u64, address + 24),
        ] {
            guest.context.rip = pc;
            guest.context.set_reg(X86Reg::Rbx, operand);
            assert_eq!(guest.run(&mut memory, 1).reason, StopReason::DataFault { pc });
            assert_eq!(guest.context.rip, pc);
            assert_eq!(guest.context.rflags, before_fault.rflags);
            assert_eq!(guest.context.mxcsr, before_fault.mxcsr);
            assert_eq!(guest.context.xmm, before_fault.xmm);
            assert_eq!(guest.context.x87_status, before_fault.x87_status);
            assert_eq!(guest.context.x87_control, before_fault.x87_control);
            assert_eq!(guest.context.x87_empty, before_fault.x87_empty);
            assert_eq!(guest.context.x87_instruction_pointer, before_fault.x87_instruction_pointer);
            assert_eq!(guest.context.x87_registers, before_fault.x87_registers);
        }
    }
}

#[test]
fn sse_mxcsr_rounding_scalar_lanes_and_unmasked_exception_are_thread_local() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        // ldmxcsr [ebx/rbx]; addsd xmm0,xmm1; stmxcsr [ebx/rbx]
        let mut m = Memory::new(&[0x0f,0xae,0x13,0xf2,0x0f,0x58,0xc1,0x0f,0xae,0x1b]);
        let mut t = thread(mode); t.context.set_reg(X86Reg::Rbx,0x800);
        m.write_virt(0x800,&0x5f80u32.to_le_bytes()); // round up
        t.context.xmm[0][..8].copy_from_slice(&1.0f64.to_bits().to_le_bytes());
        t.context.xmm[0][8..].fill(0xa5);
        t.context.xmm[1][..8].copy_from_slice(&0x3ca0000000000000u64.to_le_bytes());
        let flags=t.context.rflags;
        assert_eq!(t.run(&mut m,3).retired,3);
        assert_eq!(&t.context.xmm[0][..8],&0x3ff0000000000001u64.to_le_bytes());
        assert_eq!(&t.context.xmm[0][8..],&[0xa5;8]);
        assert_eq!(t.context.mxcsr,0x5fa0);assert_eq!(t.context.rflags,flags);
        assert_eq!(&m.bytes[0x800..0x804],&0x5fa0u32.to_le_bytes());

        let mut m=Memory::new(&[0x66,0x0f,0x5c,0xc1]);let mut t=thread(mode);
        t.context.mxcsr=0x1f00; // invalid unmasked
        t.context.xmm[0][..8].copy_from_slice(&f64::INFINITY.to_bits().to_le_bytes());
        t.context.xmm[1][..8].copy_from_slice(&f64::INFINITY.to_bits().to_le_bytes());
        let before=t.context;
        assert_eq!(t.run(&mut m,1).reason,StopReason::FloatingPointError{pc:0x100,exceptions:1});
        assert_eq!(t.context.rip,0x100);assert_eq!(t.context.xmm,before.xmm);
        assert_eq!(t.context.mxcsr,0x1f01);assert_eq!(t.context.regs,before.regs);

        let mut m=Memory::new(&[0x66,0x0f,0x5c,0x03]);let mut t=thread(mode);
        t.context.set_reg(X86Reg::Rbx,0x801);let before=t.context;
        assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});
        assert_eq!(t.context.mxcsr,before.mxcsr);assert_eq!(t.context.xmm,before.xmm);
    }
}

#[test]
fn firefox_unpckhpd_reads_old_source_before_writing_destination() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        let mut m=Memory::new(&[0x66,0x0f,0x15,0xc1]);let mut t=thread(mode);
        t.context.xmm[0]=[1;16];t.context.xmm[0][8..].fill(2);
        t.context.xmm[1]=[3;16];t.context.xmm[1][8..].fill(4);
        assert_eq!(t.run(&mut m,1).retired,1);
        assert_eq!(&t.context.xmm[0][..8],&[2;8]);assert_eq!(&t.context.xmm[0][8..],&[4;8]);
    }
}

#[test]
fn firefox_divsd_divides_lower_double_and_preserves_upper_lane() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        let mut m=Memory::new(&[0xf2,0x0f,0x5e,0xc1]);let mut t=thread(mode);
        t.context.xmm[0][..8].copy_from_slice(&9.0f64.to_bits().to_le_bytes());
        t.context.xmm[0][8..].fill(0x5a);
        t.context.xmm[1][..8].copy_from_slice(&2.0f64.to_bits().to_le_bytes());
        assert_eq!(t.run(&mut m,1).retired,1);
        assert_eq!(&t.context.xmm[0][..8],&4.5f64.to_bits().to_le_bytes());
        assert_eq!(&t.context.xmm[0][8..],&[0x5a;8]);
    }
}

#[test]
fn firefox_ucomisd_sets_comparison_flags_and_clears_integer_overflow_flags() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (left,right,expected) in [(1.0f64,2.0f64,1),(2.0,1.0,0),(1.0,1.0,0x40),(f64::NAN,1.0,0x45)] {
            let mut m=Memory::new(&[0x66,0x0f,0x2e,0xc1]);let mut t=thread(mode);
            t.context.xmm[0][..8].copy_from_slice(&left.to_bits().to_le_bytes());
            t.context.xmm[1][..8].copy_from_slice(&right.to_bits().to_le_bytes());
            t.context.rflags=0x8d7;
            assert_eq!(t.run(&mut m,1).retired,1);
            assert_eq!(t.context.rflags&0x8d5,expected);
        }
    }
}

#[test]
fn firefox_unpcklps_interleaves_lower_dwords_before_double_subtraction() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        let mut m=Memory::new(&[0x0f,0x14,0xc1]);let mut t=thread(mode);
        t.context.xmm[0]=[1;16];t.context.xmm[0][4..8].fill(2);
        t.context.xmm[1]=[3;16];t.context.xmm[1][4..8].fill(4);
        assert_eq!(t.run(&mut m,1).retired,1);
        assert_eq!(t.context.xmm[0],[1,1,1,1,3,3,3,3,2,2,2,2,4,4,4,4]);
    }
}

#[test]
fn firefox_mulsd_multiplies_lower_double_without_changing_upper_lane() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        let mut m=Memory::new(&[0xf2,0x0f,0x59,0xc1]);let mut t=thread(mode);
        t.context.xmm[0][..8].copy_from_slice(&1.5f64.to_bits().to_le_bytes());
        t.context.xmm[0][8..].fill(0x42);
        t.context.xmm[1][..8].copy_from_slice(&3.0f64.to_bits().to_le_bytes());
        assert_eq!(t.run(&mut m,1).retired,1);
        assert_eq!(&t.context.xmm[0][..8],&4.5f64.to_bits().to_le_bytes());assert_eq!(&t.context.xmm[0][8..],&[0x42;8]);
    }
}

#[test]
fn sse_unmasked_divide_and_signaling_nan_preserve_destinations_and_publish_status() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for (code,control,left,right,exception) in [
            (&[0xf2,0x0f,0x5e,0xc1][..],0x1d80,1.0f64.to_bits(),0,4),
            (&[0x66,0x0f,0x2e,0xc1][..],0x1f00,0x7ff0000000000001,1.0f64.to_bits(),1),
        ] {
            let mut m=Memory::new(code);let mut t=thread(mode);t.context.mxcsr=control;
            t.context.xmm[0][..8].copy_from_slice(&left.to_le_bytes());
            t.context.xmm[1][..8].copy_from_slice(&right.to_le_bytes());
            let before=t.context;
            assert_eq!(t.run(&mut m,1).reason,StopReason::FloatingPointError{pc:0x100,exceptions:exception});
            assert_eq!(t.context.mxcsr,control|exception as u32);
            assert_eq!(t.context.rflags,before.rflags);assert_eq!(t.context.xmm,before.xmm);assert_eq!(t.context.rip,0x100);
        }
        let mut m=Memory::new(&[0x0f,0xae,0x13]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);
        m.write_virt(0x800,&0x10000u32.to_le_bytes());let before=t.context;
        assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});
        assert_eq!(t.context.mxcsr,before.mxcsr);assert_eq!(t.context.rip,0x100);
    }
}

#[test]
fn firefox_movlpd_stores_only_low_qword_in_both_modes_and_faults_transactionally() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        // Actual installer opcode: movlpd [ebp-0x1040],xmm0.
        let mut m=Memory::new(&[0x66,0x0f,0x13,0x85,0xc0,0xef,0xff,0xff]);let mut t=thread(mode);
        t.context.set_reg(X86Reg::Rbp,0x1840);t.context.xmm[0]=[0x42;16];m.bytes[0x800..0x810].fill(0xa5);
        let before=t.context;
        assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&m.bytes[0x800..0x808],&[0x42;8]);assert_eq!(&m.bytes[0x808..0x810],&[0xa5;8]);
        assert_eq!(t.context.xmm,before.xmm);assert_eq!(t.context.rflags,before.rflags);
        let mut m=Memory::new(&[0x66,0x0f,0x13,0x03]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x1ffc);let before=t.context;
        assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});assert_eq!(t.context.xmm,before.xmm);assert_eq!(t.context.rip,0x100);
        assert_eq!(&m.bytes[0x1ffc..],&[0;4]);
        let mut m=Memory::new(&[0x66,0x0f,0x13,0xc0]);let mut t=thread(mode);
        assert_eq!(t.run(&mut m,1).reason,StopReason::IllegalInstruction{pc:0x100});
    }
}

#[test]
fn firefox_cvttsd2si_truncates_to_register_width_and_reports_exceptions() {
    for (mode,code,bits) in [(DecodeMode::X86,&[0xf2,0x0f,0x2c,0xc1][..],32),(DecodeMode::X64,&[0xf2,0x48,0x0f,0x2c,0xc1][..],64)] {
        for (value,expected) in [(5.75f64,5u64),(-5.75,if bits==64{(-5i64)as u64}else{(-5i32)as u32 as u64}),(f64::INFINITY,1u64<<(bits-1))] {
            let mut m=Memory::new(code);let mut t=thread(mode);t.context.xmm[1][..8].copy_from_slice(&value.to_bits().to_le_bytes());
            t.context.set_reg(X86Reg::Rax,u64::MAX);let flags=t.context.rflags;
            assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.reg(X86Reg::Rax),expected);assert_eq!(t.context.rflags,flags);
            assert_eq!(t.context.mxcsr&0x3f,if value.is_infinite(){1}else{32});
        }
    }
}

#[test]
fn firefox_x87_double_to_integer_sequence_uses_thread_stack_and_restores_control() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        // mozglue's actual FLD/FNSTCW/FLDCW/FISTP/FLDCW sequence.
        let code=[0xdd,0x44,0x24,0x08,0xd9,0x7c,0x24,0x04,
            0xd9,0x6c,0x24,0x06,0xdf,0x7c,0x24,0x08,0xd9,0x6c,0x24,0x04];
        for (value,expected) in [(5.75f64,5i64),(-5.75,-5),(0.0,0),(2147483648.0,2147483648),(-9223372036854775808.0,i64::MIN)] {
            let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rsp,0x800);
            m.write_virt(0x808,&value.to_bits().to_le_bytes());m.write_virt(0x806,&0x0f7fu16.to_le_bytes());
            let before=t.context;
            assert_eq!(t.run(&mut m,5).retired,5,"value={value}");
            assert_eq!(i64::from_le_bytes(m.bytes[0x808..0x810].try_into().unwrap()),expected);
            assert_eq!(&m.bytes[0x804..0x806],&[0x7f,3]);assert_eq!(t.context.x87_control,0x37f);
            assert_eq!(t.context.x87_status&0x3800,0);assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);
        }
    }
}

#[test]
fn firefox_cvtsi2sd_converts_signed_register_or_memory_and_preserves_upper_lane() {
    for (mode,wide) in [(DecodeMode::X86,false),(DecodeMode::X64,false),(DecodeMode::X64,true)] {
        for memory in [false,true] {
            let mut code=vec![0xf2];if wide {code.push(0x48);}code.extend_from_slice(&[0x0f,0x2a,if memory{0x03}else{0xc1}]);
            let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rcx,(-1234567i64)as u64);t.context.set_reg(X86Reg::Rbx,0x800);
            m.write_virt(0x800,&(-1234567i64).to_le_bytes());t.context.xmm[0].fill(0xa5);let before=t.context;
            assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(&t.context.xmm[0][..8],&(-1234567f64).to_bits().to_le_bytes());
            assert_eq!(&t.context.xmm[0][8..],&[0xa5;8]);assert_eq!(t.context.regs,before.regs);assert_eq!(t.context.rflags,before.rflags);
        }
    }
}

#[test]
fn x87_stack_faults_and_inaccessible_operands_preserve_restartable_state() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        for code in [&[0xdd,0x03][..],&[0xdf,0x3b][..]] {
            let mut m=Memory::new(code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x1ffc);
            let before=t.context;let bytes=m.bytes.clone();
            assert_eq!(t.run(&mut m,1).reason,StopReason::DataFault{pc:0x100});
            assert_eq!(format!("{:?}",t.context),format!("{before:?}"));assert_eq!(m.bytes,bytes);
        }
        // Empty FISTP writes integer indefinite with masked invalid/stack fault.
        let mut m=Memory::new(&[0xdf,0x3b]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);
        assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(u64::from_le_bytes(m.bytes[0x800..0x808].try_into().unwrap()),1u64<<63);
        assert_eq!(t.context.x87_status,0x841);assert_eq!(t.context.x87_empty,0xff);
        // Nine pushes overflow the eight-entry physical stack; no host FP state.
        let mut m=Memory::new(&[0xdd,0x03].repeat(9));let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);
        m.write_virt(0x800,&1f64.to_bits().to_le_bytes());assert_eq!(t.run(&mut m,9).retired,9);
        assert_eq!(t.context.x87_empty,0);assert_eq!(t.context.x87_status,0x3a41);
        assert_eq!(t.context.x87_registers[7].sign_exponent,0xffff);
        // Unmasked invalid is deferred: FLD retires, WAIT delivers and cannot
        // discard the pending status or change the stack.
        let mut m=Memory::new(&[0xdd,0x03,0x9b]);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbx,0x800);
        t.context.x87_control&=!1;m.write_virt(0x800,&0x7ff0_0000_0000_0001u64.to_le_bytes());
        assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(t.context.x87_empty,0xff);let before=t.context;
        assert_eq!(format!("{:?}",t.run(&mut m,1).reason),"FloatingPointError { pc: 258, exceptions: 1 }");
        assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
    }
}

#[test]
fn firefox_installer_adc_memory_destination_keeps_carry_and_faults_atomically() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        // Actual installer instruction: ADC [EBP-0x101c],EBX.
        let code=[0x11,0x9d,0xe4,0xef,0xff,0xff];
        for carry in [0,1] {
            let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbp,0x181c);t.context.set_reg(X86Reg::Rbx,0);
            t.context.rflags=0x202|carry;m.write_virt(0x800,&u32::MAX.to_le_bytes());
            assert_eq!(t.run(&mut m,1).retired,1);assert_eq!(u32::from_le_bytes(m.bytes[0x800..0x804].try_into().unwrap()),u32::MAX.wrapping_add(carry as u32));
            assert_eq!(t.context.rflags&1,carry);assert_eq!(t.context.rflags&0x40,if carry==1{0x40}else{0});
        }
        let mut image=GuestImage::load(&pe_fixture(mode==DecodeMode::X64,&[0x11,0x03])).unwrap();
        let address=image.thread.context.rip;image.thread.context.set_reg(X86Reg::Rbx,address);image.thread.context.rflags=0x8d7;
        let before=image.thread.context;let mut bytes=[0;4];image.memory.read_virt(address,&mut bytes);
        assert_eq!(image.run(1,&mut BasicServices),ImageRunResult::Fault(StopReason::DataFault{pc:address}));
        assert_eq!(format!("{:?}",image.thread.context),format!("{before:?}"));let mut after=[0;4];image.memory.read_virt(address,&mut after);assert_eq!(bytes,after);
    }
}

#[test]
fn firefox_installer_adc_memory_immediate_preserves_carry_and_fault_state() {
    let instruction = [0x83, 0x57, 0x14, 0x00];
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for carry in [0, 1] {
            let mut memory = Memory::new(&instruction);
            let mut guest = thread(mode);
            guest.context.set_reg(X86Reg::Rdi, 0x800);
            guest.context.rflags = 0x202 | carry;
            assert!(memory.write_virt(0x814, &u32::MAX.to_le_bytes()));
            assert_eq!(guest.run(&mut memory, 1).reason, StopReason::QuantumExpired);
            let expected = u32::MAX.wrapping_add(carry as u32);
            assert_eq!(&memory.bytes[0x814..0x818], &expected.to_le_bytes());
            assert_eq!(guest.context.rflags & 0x41, if carry == 1 { 0x41 } else { 0 });
        }

        let mut image = GuestImage::load(&pe_fixture(mode == DecodeMode::X64, &instruction)).unwrap();
        let address = image.thread.context.rip;
        image.thread.context.set_reg(X86Reg::Rdi, address - 0x14);
        image.thread.context.rflags = 0x8d7;
        let before = image.thread.context;
        assert_eq!(image.run(1, &mut BasicServices), ImageRunResult::Fault(StopReason::DataFault { pc: address }));
        assert_eq!(format!("{:?}", image.thread.context), format!("{before:?}"));
        let mut after = [0; 4];
        assert_eq!(image.memory.read_virt(address, &mut after), 4);
        assert_eq!(after, instruction);
    }
}

#[test]
fn firefox_fild_fstp_rounds_integer_to_double_with_x87_control_and_pops() {
    for mode in [DecodeMode::X86,DecodeMode::X64] {
        let code=[0xdf,0x6d,0x08,0xdd,0x5c,0x24,0x08];
        for (value,expected,precision) in [(0i64,0f64,false),(-1234567,-1234567.,false),(i64::MAX,9223372036854775808.,true),(i64::MIN,-9223372036854775808.,false)] {
            let mut m=Memory::new(&code);let mut t=thread(mode);t.context.set_reg(X86Reg::Rbp,0x800);t.context.set_reg(X86Reg::Rsp,0x900);m.write_virt(0x808,&value.to_le_bytes());
            assert_eq!(t.run(&mut m,2).retired,2);assert_eq!(&m.bytes[0x908..0x910],&expected.to_bits().to_le_bytes());
            assert_eq!(t.context.x87_status&0x3f,if precision{32}else{0});assert_eq!(t.context.x87_status&0x3800,0);assert_eq!(t.context.x87_empty,0xff);
        }
    }
}

#[test]
fn firefox_add_ch_immediate_retires_preserving_cl_and_upper_bits() {
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        // Exact failing Firefox instruction; MOVZX ECX,CH follows later.
        let mut m = Memory::new(&[0x80, 0xc5, 0x20]);
        let mut t = thread(mode);
        t.context.set_reg(X86Reg::Rcx, 0x12345a67);
        t.context.rflags = 0x202;
        assert_eq!(t.run(&mut m, 1).reason, StopReason::QuantumExpired);
        assert_eq!(t.context.reg(X86Reg::Rcx), 0x12347a67);
        assert_eq!(t.context.rflags & 0x8d5, 0);
    }
}

#[cfg(not(lifecycle_only))]
#[test]
fn byte_alu_immediate_matches_cpu_model_for_all_groups_and_rex_registers() {
    for line in include_str!("BYTE_ALU_FIXTURE_PATH").lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<_> = line.split_whitespace().collect();
        let mode = if f[0] == "x86" { DecodeMode::X86 } else { DecodeMode::X64 };
        let rex = f[1] == "1";
        let field = f[2].parse::<u8>().unwrap();
        let operation = f[3].parse::<u8>().unwrap();
        let left = f[4].parse::<u64>().unwrap();
        let immediate = f[5].parse::<u8>().unwrap();
        let carry = f[6].parse::<u64>().unwrap();
        let expected = u64::from_str_radix(f[7],16).unwrap();
        let flags = u64::from_str_radix(f[8],16).unwrap();
        let mask = u64::from_str_radix(f[9],16).unwrap();
        let high = !rex && field >= 4;
        let register = X86Reg::from_modrm(if high { field - 4 } else { field }, false);
        let shift = if high { 8 } else { 0 };
        let initial = if mode == DecodeMode::X64 { 0x123456789abcdef0u64 } else { 0x9abcdef0 };
        let mut code = if rex { vec![0x40] } else { Vec::new() };
        code.extend_from_slice(&[0x80,0xc0+(operation<<3)+field,immediate]);
        let mut m = Memory::new(&code);
        let mut t = thread(mode);
        t.context.set_reg(register,(initial & !(255 << shift)) | (left << shift));
        t.context.rflags = 0x202 + carry;
        let before = t.context.regs;
        assert_eq!(t.run(&mut m,1).reason,StopReason::QuantumExpired,"{line}");
        assert_eq!(t.context.reg(register),expected,"{line}");
        assert_eq!(t.context.rflags & mask,flags,"{line}");
        for reg in [X86Reg::Rax,X86Reg::Rcx,X86Reg::Rdx,X86Reg::Rbx,X86Reg::Rsp,X86Reg::Rbp,X86Reg::Rsi,X86Reg::Rdi] {
            if reg != register { assert_eq!(t.context.reg(reg),before[reg as usize],"{line}"); }
        }
    }
}

#[test]
fn byte_alu_immediate_memory_faults_are_restartable_and_cmp_is_read_only() {
    struct ReadOnly(Memory);
    impl GuestMemory for ReadOnly {
        fn read_virt(&mut self, a:u64, b:&mut[u8])->usize { self.0.read_virt(a,b) }
        fn fetch_virt(&mut self, a:u64, b:&mut[u8])->usize { self.0.fetch_virt(a,b) }
        fn write_virt(&mut self, _:u64, _:&[u8])->bool { false }
    }
    for mode in [DecodeMode::X86, DecodeMode::X64] {
        for group in 0..8 {
            for address in [0x800, 0x1fff, 0x2000] {
                let mut m = ReadOnly(Memory::new(&[0x80, (group << 3) | 3, 0xff]));
                let mut t = thread(mode);
                t.context.set_reg(X86Reg::Rbx,address);
                t.context.rflags = 0x8d7;
                let before = t.context;
                let bytes = m.0.bytes.clone();
                let result = t.run(&mut m,1);
                if group == 7 && address < 0x2000 {
                    assert_eq!(result.retired,1);
                } else {
                    assert_eq!(result.reason,StopReason::DataFault{pc:0x100});
                    assert_eq!(format!("{:?}",t.context),format!("{before:?}"));
                }
                assert_eq!(m.0.bytes,bytes);
            }
        }
    }
}

#[test]
fn byte_alu_immediate_rex_b_and_segment_addressing_use_the_correct_operand() {
    // REX.B selects r12b, never AH; REX.R is ignored by the opcode group.
    for rex in [0x41,0x45,0x49,0x4d] {
        let mut m = Memory::new(&[rex,0x80,0xc4,0xff]);
        let mut t = thread(DecodeMode::X64);
        t.context.set_reg(X86Reg::R12,0x123456789abcde02);
        t.context.set_reg(X86Reg::Rax,0xa5a5);
        assert_eq!(t.run(&mut m,1).retired,1);
        assert_eq!(t.context.reg(X86Reg::R12),0x123456789abcde01);
        assert_eq!(t.context.reg(X86Reg::Rax),0xa5a5);
    }
    for (mode,segment) in [(DecodeMode::X86,0x64),(DecodeMode::X64,0x65)] {
        let mut m = Memory::new(&[segment,0x80,0x03,1]);
        let mut t = thread(mode);
        t.context.set_reg(X86Reg::Rbx,0x20);
        t.context.fs_base=0x800;
        t.context.gs_base=0x800;
        m.bytes[0x820]=0xff;
        assert_eq!(t.run(&mut m,1).retired,1);
        assert_eq!(m.bytes[0x820],0);
        assert_eq!(t.context.rflags & 1,1);
        assert_eq!(m.bytes[0x20],0);
    }
}
