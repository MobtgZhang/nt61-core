use nt61_arch::mips64el::boot::{elf::Kernel, memory_map, pe, FIRMWARE_RAM_ALIAS, KSEG0, PAGE};

const BASE: u64 = 0x0200_0000;
const FIRST_HEADER: usize = 64;
const SECOND_HEADER: usize = FIRST_HEADER + 56;
const TEXT: usize = 0x1000;

fn elf() -> Vec<u8> {
    let mut file = vec![0u8; TEXT + 4];
    file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    file[16..18].copy_from_slice(&2u16.to_le_bytes());
    file[18..20].copy_from_slice(&8u16.to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    write_u64(&mut file, 24, KSEG0 + BASE);
    write_u64(&mut file, 32, FIRST_HEADER as u64);
    file[52..58].copy_from_slice(&[64, 0, 56, 0, 2, 0]);
    segment(&mut file, FIRST_HEADER, BASE, 5, 4);
    segment(&mut file, SECOND_HEADER, BASE + PAGE, 6, 0);
    file[TEXT..].copy_from_slice(&0x03e0_0008u32.to_le_bytes());
    file
}

fn segment(file: &mut [u8], header: usize, physical: u64, flags: u32, file_size: u64) {
    file[header..header + 4].copy_from_slice(&1u32.to_le_bytes());
    file[header + 4..header + 8].copy_from_slice(&flags.to_le_bytes());
    write_u64(file, header + 8, TEXT as u64);
    write_u64(file, header + 16, KSEG0 + physical);
    write_u64(file, header + 24, physical);
    write_u64(file, header + 32, file_size);
    write_u64(file, header + 40, PAGE);
    write_u64(file, header + 48, PAGE);
}

fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn loads_text_and_zero_fill_segment() {
    let file = elf();
    let kernel = Kernel::parse(&file).unwrap();
    assert_eq!(kernel.entry, KSEG0 + BASE);
    assert_eq!(kernel.physical_base, BASE);
    assert_eq!(kernel.page_count, 2);
    let segments: Vec<_> = kernel.segments().collect();
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].contents, &file[TEXT..]);
    assert!(segments[1].contents.is_empty());
    assert_eq!(segments[1].memory_size, PAGE);
}

#[test]
fn rejects_overlap_and_truncated_text() {
    let mut file = elf();
    assert!(Kernel::parse(&file[..TEXT + 3]).is_none());
    segment(&mut file, SECOND_HEADER, BASE, 6, 0);
    assert!(Kernel::parse(&file).is_none());
}

#[test]
fn rejects_entry_outside_executable_file_data() {
    let mut file = elf();
    write_u64(&mut file, 24, KSEG0 + BASE + 4);
    assert!(Kernel::parse(&file).is_none());
    write_u64(&mut file, 24, KSEG0 + BASE + PAGE);
    assert!(Kernel::parse(&file).is_none());
}

const PE: usize = 0x80;
const COFF: usize = PE + 4;
const OPTIONAL: usize = COFF + 20;
const SECTIONS: usize = OPTIONAL + 240;

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn native_pe(dll: bool) -> Vec<u8> {
    let page = PAGE as u32;
    let mut file = vec![0; if dll { 3 * TEXT } else { 2 * TEXT }];
    file[..2].copy_from_slice(b"MZ");
    write_u32(&mut file, 0x3c, PE as u32);
    file[PE..COFF].copy_from_slice(b"PE\0\0");
    write_u16(&mut file, COFF, 0x0166);
    write_u16(&mut file, COFF + 2, 2);
    write_u16(&mut file, COFF + 16, (SECTIONS - OPTIONAL) as u16);
    write_u16(&mut file, COFF + 18, if dll { 0x2003 } else { 3 });
    write_u16(&mut file, OPTIONAL, 0x20b);
    write_u32(&mut file, OPTIONAL + 16, page);
    write_u64(&mut file, OPTIONAL + 24, KSEG0 + BASE);
    write_u32(&mut file, OPTIONAL + 32, page);
    write_u32(&mut file, OPTIONAL + 36, page);
    write_u32(&mut file, OPTIONAL + 56, 3 * page);
    write_u32(&mut file, OPTIONAL + 60, page);
    write_u16(&mut file, OPTIONAL + 68, 1);
    write_u32(&mut file, OPTIONAL + 108, 16);
    write_u32(&mut file, SECTIONS + 8, page);
    write_u32(&mut file, SECTIONS + 12, page);
    write_u32(&mut file, SECTIONS + 16, page);
    write_u32(&mut file, SECTIONS + 20, page);
    write_u32(&mut file, SECTIONS + 36, 0x2000_0000);
    write_u32(&mut file, SECTIONS + 40 + 8, page);
    write_u32(&mut file, SECTIONS + 40 + 12, 2 * page);
    if dll {
        write_u32(&mut file, OPTIONAL + 112, 2 * page);
        write_u32(&mut file, OPTIONAL + 116, 40);
        write_u32(&mut file, SECTIONS + 40 + 16, page);
        write_u32(&mut file, SECTIONS + 40 + 20, 2 * page);
        write_u32(&mut file, SECTIONS + 40 + 36, 0x4000_0000);
    }
    write_u32(&mut file, TEXT, 0x03e0_0008);
    file
}

#[test]
fn native_pe_loads_text_and_zero_fill_and_distinguishes_dlls() {
    for dll in [false, true] {
        let file = native_pe(dll);
        let image = pe::Kernel::parse_kind(&file, dll).unwrap();
        assert_eq!(image.physical_base, BASE);
        assert_eq!(image.entry, KSEG0 + BASE + PAGE);
        assert_eq!(image.page_count, 3);
        assert!(pe::Kernel::parse_kind(&file, !dll).is_none());
        let sections: Vec<_> = image.sections().collect();
        assert_eq!(sections[0].contents, &file[TEXT..2 * TEXT]);
        assert!(sections[0].executable);
        assert_eq!(sections[1].contents, &file[2 * TEXT..]);
        assert!(!sections[1].executable);
    }
}

#[test]
fn native_hal_rejects_unmapped_exports_imports_and_foreign_code() {
    for (offset, value) in [
        (OPTIONAL + 112, PAGE as u32),
        (OPTIONAL + 116, PAGE as u32 + 1),
        (OPTIONAL + 120, 2 * PAGE as u32),
    ] {
        let mut file = native_pe(true);
        write_u32(&mut file, offset, value);
        assert!(pe::Kernel::parse_kind(&file, true).is_none());
    }
    let mut file = native_pe(true);
    write_u16(&mut file, COFF, 0x8664);
    assert!(pe::Kernel::parse_kind(&file, true).is_none());
}

#[test]
fn native_pe_rejects_wrong_machine_and_truncated_raw_section() {
    let mut file = native_pe(false);
    assert!(pe::Kernel::parse(&file[..file.len() - 1]).is_none());
    write_u16(&mut file, COFF, 0x8664);
    assert!(pe::Kernel::parse(&file).is_none());
}

#[test]
fn native_pe_rejects_section_overlap_bad_entry_and_imports() {
    let page = PAGE as u32;
    for (offset, value) in [
        (SECTIONS + 40 + 12, page),
        (SECTIONS + 40 + 12, 3 * page),
        (OPTIONAL + 16, 2 * page),
        (OPTIONAL + 16, page + 2),
        (OPTIONAL + 120, page),
    ] {
        let mut file = native_pe(false);
        write_u32(&mut file, offset, value);
        assert!(pe::Kernel::parse(&file).is_none(), "field at {offset:#x}");
    }
}

#[test]
fn compacts_firmware_memory_map_to_nt_layout() {
    const STRIDE: usize = 48;
    let mut map = [0u8; STRIDE * 3];
    for (index, address) in [
        FIRMWARE_RAM_ALIAS + BASE,
        0x1fe0_0000,
        FIRMWARE_RAM_ALIAS + 0x8000_0000,
    ]
    .into_iter()
    .enumerate()
    {
        let offset = index * STRIDE;
        map[offset..offset + 4].copy_from_slice(&(7u32 + index as u32).to_le_bytes());
        write_u64(&mut map, offset + 8, address);
        write_u64(&mut map, offset + 24, 2);
    }
    assert_eq!(
        unsafe { memory_map::compact(map.as_mut_ptr(), map.len(), STRIDE, 1) },
        Some(3)
    );
    let ranges = map.as_ptr().cast::<memory_map::MemoryRange>();
    for (index, base_address) in [BASE, 0x1fe0_0000, 0x8000_0000].into_iter().enumerate() {
        let range = unsafe { ranges.add(index).read_unaligned() };
        assert_eq!(range.base_address, base_address);
        assert_eq!(range.length, 2 * PAGE);
        assert_eq!(range.memory_type, 7 + index as u32);
    }
}

#[test]
fn rejects_old_or_malformed_memory_map() {
    let mut map = [0u8; 48];
    write_u64(&mut map, 8, FIRMWARE_RAM_ALIAS + BASE);
    write_u64(&mut map, 24, u64::MAX);
    for (size, stride, version) in [(48, 48, 2), (48, 39, 1), (47, 48, 1), (48, 48, 1)] {
        assert_eq!(
            unsafe { memory_map::compact(map.as_mut_ptr(), size, stride, version) },
            None
        );
    }
}
