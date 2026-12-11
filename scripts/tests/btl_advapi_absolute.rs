// MakeAbsoluteSD through the production gateway and both guest pointer widths.
fn absolute_fixture(x64: bool) -> (GuestImage, u64, Vec<u8>, Vec<u64>) {
    let mut image = win32_image(x64);
    let sp = image.thread.context.reg(X86Reg::Rsp) - 0x100;
    image.thread.context.set_reg(X86Reg::Rsp, sp);
    let p = sp - 0x1800;
    let mut relative = vec![1, 0x5a, 0x3f, 0xc4];
    for offset in [20u32, 32, 48, 60] {
        relative.extend_from_slice(&offset.to_le_bytes());
    }
    relative.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    relative.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0]);
    // The SACL's unused bytes are part of AclSize and must also be copied.
    relative.extend_from_slice(&[2, 0, 12, 0, 0, 0, 0, 0, 0x55, 0x66, 0x77, 0x88]);
    relative.extend_from_slice(&[2, 0, 8, 0, 0, 0, 0, 0]);
    assert!(image.memory.write_virt(p, &relative));
    let args = vec![
        p,
        p + 0x400,
        p + 0x300,
        p + 0x500,
        p + 0x304,
        p + 0x600,
        p + 0x308,
        p + 0x700,
        p + 0x30c,
        p + 0x800,
        p + 0x310,
    ];
    (image, p, relative, args)
}
fn absolute_read(image: &mut GuestImage, p: u64, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    assert_eq!(image.memory.read_virt(p, &mut b), n);
    b
}
fn absolute_call(image: &mut GuestImage, a: &[u64]) -> u64 {
    win32_value(image, "advapi32.dll", "MakeAbsoluteSD", a)
}
fn absolute_error(image: &mut GuestImage) -> u64 {
    win32_value(image, "kernel32.dll", "GetLastError", &[])
}
fn absolute_sizes(image: &mut GuestImage, a: &[u64], values: [u32; 5]) {
    for (index, value) in values.iter().enumerate() {
        assert!(image
            .memory
            .write_virt(a[2 + index * 2], &value.to_le_bytes()));
    }
}
fn absolute_ptr(image: &mut GuestImage, p: u64, x64: bool) -> u64 {
    let mut b = [0; 8];
    let width = if x64 { 8 } else { 4 };
    assert_eq!(image.memory.read_virt(p, &mut b[..width]), width);
    u64::from_le_bytes(b)
}

#[test]
fn advapi_absolute_sizes_success_capacities_and_relative_roundtrip() {
    for x64 in [false, true] {
        let (mut image, p, relative, a) = absolute_fixture(x64);
        let required = [if x64 { 40 } else { 20 }, 8, 12, 12, 16];
        absolute_sizes(&mut image, &a, [0; 5]);
        assert!(image.memory.write_virt(a[1], &[0x55; 40]));
        assert_eq!(absolute_call(&mut image, &a), 0);
        assert_eq!(absolute_error(&mut image), 122);
        for index in 0..5 {
            assert_eq!(win32_u32(&mut image, a[2 + 2 * index]), required[index]);
        }
        assert_eq!(absolute_read(&mut image, a[1], 40), vec![0x55; 40]);
        absolute_sizes(&mut image, &a, [128; 5]);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
        assert_eq!(absolute_call(&mut image, &a), 1);
        assert_eq!(absolute_error(&mut image), 0x1234);
        for index in 0..5 {
            assert_eq!(win32_u32(&mut image, a[2 + 2 * index]), 128);
        }
        assert_eq!(absolute_read(&mut image, p, relative.len()), relative);
        assert_eq!(
            absolute_read(&mut image, a[1], 4),
            vec![1, 0x5a, 0x3f, 0x44]
        );
        let first = if x64 { 8 } else { 4 };
        let width = if x64 { 8 } else { 4 };
        for (index, output) in [a[7], a[9], a[5], a[3]].iter().enumerate() {
            assert_eq!(
                absolute_ptr(&mut image, a[1] + first + index as u64 * width, x64),
                *output
            );
        }
        assert_eq!(absolute_read(&mut image, a[7], 12), relative[20..32]);
        assert_eq!(absolute_read(&mut image, a[9], 16), relative[32..48]);
        assert_eq!(absolute_read(&mut image, a[5], 12), relative[48..60]);
        assert_eq!(absolute_read(&mut image, a[3], 8), relative[60..68]);
        assert!(image.memory.write_virt(p + 0x320, &256u32.to_le_bytes()));
        assert_eq!(
            win32_value(
                &mut image,
                "advapi32.dll",
                "MakeSelfRelativeSD",
                &[a[1], p + 0xa00, p + 0x320]
            ),
            1
        );
        assert_eq!(win32_u32(&mut image, p + 0x320), relative.len() as u32);
        assert_eq!(
            absolute_read(&mut image, p + 0xa00, relative.len()),
            relative
        );
    }
}

#[test]
fn advapi_absolute_each_short_component_updates_all_sizes_without_output_writes() {
    for x64 in [false, true] {
        let (mut image, _, _, a) = absolute_fixture(x64);
        let required = [if x64 { 40 } else { 20 }, 8, 12, 12, 16];
        for short in 0..5 {
            let mut capacities = [128; 5];
            capacities[short] = required[short] - 1;
            absolute_sizes(&mut image, &a, capacities);
            for index in 0..5 {
                assert!(image.memory.write_virt(a[1 + 2 * index], &[0x55; 128]));
            }
            assert_eq!(absolute_call(&mut image, &a), 0);
            assert_eq!(absolute_error(&mut image), 122);
            for index in 0..5 {
                assert_eq!(win32_u32(&mut image, a[2 + 2 * index]), required[index]);
                assert_eq!(
                    absolute_read(&mut image, a[1 + 2 * index], 128),
                    vec![0x55; 128]
                );
            }
        }
        let mut query = a.clone();
        query[1] = 0;
        absolute_sizes(&mut image, &query, [128; 5]);
        assert_eq!(absolute_call(&mut image, &query), 0);
        assert_eq!(absolute_error(&mut image), 122);
        assert_eq!(win32_u32(&mut image, query[2]), required[0]);
    }
}

#[test]
fn advapi_absolute_absent_and_null_acls_preserve_presence_bits() {
    for x64 in [false, true] {
        for control in [0x8000u16, 0x8004, 0x8014] {
            let (mut image, p, _, mut a) = absolute_fixture(x64);
            let mut empty = vec![0; 20];
            empty[0] = 1;
            empty[2..4].copy_from_slice(&control.to_le_bytes());
            assert!(image.memory.write_virt(p, &empty));
            for index in 1..5 {
                a[1 + 2 * index] = 0;
            }
            absolute_sizes(&mut image, &a, [if x64 { 40 } else { 20 }, 0, 0, 0, 0]);
            assert_eq!(absolute_call(&mut image, &a), 1);
            assert_eq!(
                absolute_read(&mut image, a[1] + 2, 2),
                (control & !0x8000).to_le_bytes()
            );
            let first = if x64 { 8 } else { 4 };
            let width = if x64 { 8 } else { 4 };
            for index in 0..4 {
                assert_eq!(
                    absolute_ptr(&mut image, a[1] + first + index * width, x64),
                    0
                );
            }
        }
    }
}

#[test]
fn advapi_absolute_rejects_bad_format_offsets_and_pointers_transactionally() {
    for x64 in [false, true] {
        let (mut image, p, relative, mut a) = absolute_fixture(x64);
        absolute_sizes(&mut image, &a, [128; 5]);
        assert!(image.memory.write_virt(p + 2, &0x443fu16.to_le_bytes()));
        assert_eq!(absolute_call(&mut image, &a), 0);
        assert_eq!(absolute_error(&mut image), 1361);
        assert!(image.memory.write_virt(p, &relative));
        assert!(image.memory.write_virt(p + 4, &21u32.to_le_bytes()));
        assert_eq!(absolute_call(&mut image, &a), 0);
        assert_eq!(absolute_error(&mut image), 1338);
        assert!(image.memory.write_virt(p, &relative));
        for index in 0..5 {
            assert!(image.memory.write_virt(a[1 + 2 * index], &[0x55; 128]));
        }
        a[9] = 1; // Last component is invalid; earlier outputs must remain intact.
        assert_eq!(absolute_call(&mut image, &a), 0);
        assert_eq!(absolute_error(&mut image), 998);
        for index in 0..4 {
            assert_eq!(
                absolute_read(&mut image, a[1 + 2 * index], 128),
                vec![0x55; 128]
            );
            assert_eq!(win32_u32(&mut image, a[2 + 2 * index]), 128);
        }
        a[9] = p + 0x800;
        absolute_sizes(&mut image, &a, [0; 5]);
        a[10] = 1; // Eleventh argument must be decoded and probed.
        assert_eq!(absolute_call(&mut image, &a), 0);
        assert_eq!(absolute_error(&mut image), 998);
        for index in 0..4 {
            assert_eq!(win32_u32(&mut image, a[2 + 2 * index]), 0);
        }
    }
}
