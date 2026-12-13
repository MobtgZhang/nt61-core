// Shipping gateway tests, using the btl_win32.rs fixture for both guest ABIs.
fn advapi_security_image(x64: bool) -> GuestImage {
    let mut image = win32_image(x64);
    // Eleven-argument SID allocation needs six stack words beyond the usual
    // shadow space; leave room beneath the fixture's initial stack top.
    let sp = image.thread.context.reg(X86Reg::Rsp) - 0x100;
    image.thread.context.set_reg(X86Reg::Rsp, sp);
    image
}
fn advapi_security_ptr(image: &mut GuestImage, p: u64) -> u64 {
    let n = if image.thread.context.mode == DecodeMode::X64 {
        8
    } else {
        4
    };
    let mut b = [0; 8];
    assert_eq!(image.memory.read_virt(p, &mut b[..n]), n);
    u64::from_le_bytes(b)
}
fn advapi_security_call(image: &mut GuestImage, name: &str, a: &[u64]) -> u64 {
    win32_value(image, "advapi32.dll", name, a)
}
fn advapi_security_sid(image: &mut GuestImage, p: u64, sub: &[u32]) {
    let mut b = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, 5];
    for n in sub {
        b.extend_from_slice(&n.to_le_bytes());
    }
    assert!(image.memory.write_virt(p, &b));
}

#[test]
fn advapi_sddl_protected_dacl_retains_masks_and_ace_inheritance() {
    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let input = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let output = input + 512;
        let size = output + 8;
        advapi_security_text(&mut image, input, "D:PAI(A;;FA;;;BA)(A;OIIOCI;GA;;;CO)", true);
        let name = "ConvertStringSecurityDescriptorToSecurityDescriptorW";
        assert_eq!(advapi_security_call(&mut image, name, &[input, 1, output, size]), 1);
        let descriptor = advapi_security_ptr(&mut image, output);
        let mut bytes = [0; 72];
        assert_eq!(win32_u32(&mut image, size), 72);
        assert_eq!(image.memory.read_virt(descriptor, &mut bytes), bytes.len());
        assert_eq!(&bytes[..20], &[1, 0, 4, 0x94, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0]);
        assert_eq!(&bytes[20..28], &[2, 0, 52, 0, 2, 0, 0, 0]);
        assert_eq!(&bytes[28..36], &[0, 0, 24, 0, 0xff, 1, 0x1f, 0]);
        assert_eq!(&bytes[52..60], &[0, 11, 20, 0, 0, 0, 0, 0x10]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "LocalFree", &[descriptor]), 0);

        advapi_security_text(&mut image, input, "D:P(OA;;GA;;;BA)", true);
        assert_eq!(advapi_security_call(&mut image, name, &[input, 1, output, size]), 0);
        assert_eq!(advapi_security_ptr(&mut image, output), descriptor);
        assert_eq!(win32_u32(&mut image, size), 72);
    }
}

#[test]
fn set_entries_in_acl_merges_explicit_permissions_and_preserves_inherited_aces() {
    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let acl = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let sid = acl + 0x80;
        let entries = acl + 0x100;
        let result = acl + 0x200;
        advapi_security_sid(&mut image, sid, &[545]);
        assert_eq!(advapi_security_call(&mut image, "InitializeAcl", &[acl, 0x80, 2]), 1);
        for (flags, mask) in [(0, 1), (0x10, 2)] {
            assert_eq!(advapi_security_call(&mut image, "AddAccessAllowedAceEx", &[acl, 2, flags, mask, sid]), 1);
        }

        let (trustee, stride) = if x64 { (16, 48) } else { (12, 32) };
        for (index, (mode, mask)) in [(1u32, 4u32), (3, 8)].into_iter().enumerate() {
            let entry = entries + (index * stride) as u64;
            assert!(image.memory.write_virt(entry, &mask.to_le_bytes()));
            assert!(image.memory.write_virt(entry + 4, &mode.to_le_bytes()));
            advapi_security_call(&mut image, "BuildTrusteeWithSidW", &[entry + trustee, sid]);
        }
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[123]);
        assert_eq!(advapi_security_call(&mut image, "SetEntriesInAclW", &[2, entries, acl, result]), 0);
        let merged = advapi_security_ptr(&mut image, result);
        let mut bytes = [0; 68];
        assert_eq!(image.memory.read_virt(merged, &mut bytes), bytes.len());
        assert_eq!(&bytes[..8], &[2, 0, 68, 0, 3, 0, 0, 0]);
        let expected = [(1, 0, 8), (0, 0, 5), (0, 0x10, 2)];
        for (ace, (kind, flags, mask)) in bytes[8..].chunks_exact(20).zip(expected) {
            assert_eq!(&ace[..8], &[kind, flags, 20, 0, mask, 0, 0, 0]);
            assert_eq!(&ace[8..], &[1, 1, 0, 0, 0, 0, 0, 5, 33, 2, 0, 0]);
        }
        let mut old_header = [0; 8];
        image.memory.read_virt(acl, &mut old_header);
        assert_eq!(old_header, [2, 0, 128, 0, 2, 0, 0, 0]);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "LocalFree", &[merged]), 0);
        assert_eq!(advapi_security_call(&mut image, "SetEntriesInAclW", &[1, entries, 1, result]), 998);
        assert_eq!(advapi_security_ptr(&mut image, result), merged);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 123);
    }
}

#[test]
fn build_trustee_with_sid_preserves_adjacent_bytes_and_padding() {
    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let trustee = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let (width, pointer_offset) = if x64 { (8, 24) } else { (4, 16) };
        let sid: u64 = if x64 { 0x0000_1234_5678_9000 } else { 0x7654_3210 };
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[123]);
        assert!(image.memory.write_virt(trustee - 1, &[0x5a; 34]));
        advapi_security_call(&mut image, "BuildTrusteeWithSidW", &[trustee, sid]);
        let mut expected = [0x5a; 34];
        expected[1..1 + width + 12].fill(0);
        expected[1 + pointer_offset..1 + pointer_offset + width].copy_from_slice(&sid.to_le_bytes()[..width]);
        let mut actual = [0; 34];
        assert_eq!(image.memory.read_virt(trustee - 1, &mut actual), actual.len());
        assert_eq!(actual, expected);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 123);
    }
}

#[test]
fn get_user_name_uses_guest_identity_and_tchar_capacity() {
    struct GuestAccount;
    impl GuestServices for GuestAccount {
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }

        fn effective_account_name(&mut self) -> Result<String, u32> { Ok("Alice".into()) }
    }

    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let count = buffer + 0x100;
        for (name, expected) in [
            ("GetUserNameA", b"Alice\0".as_slice()),
            ("GetUserNameW", b"A\0l\0i\0c\0e\0\0\0".as_slice()),
        ] {
            let mut bytes = vec![0x5a; expected.len() + 1];
            assert!(image.memory.write_virt(buffer, &bytes));
            for (capacity, result) in [(5u32, 0), (6, 1)] {
                win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
                assert!(image.memory.write_virt(count, &capacity.to_le_bytes()));
                assert_eq!(win32_call_with_services(&mut image, "advapi32.dll", name,
                    &[buffer, count], &mut GuestAccount), ImageRunResult::Yielded);
                assert_eq!(image.thread.context.reg(X86Reg::Rax), result);
                let mut written = [0; 4];
                assert_eq!(image.memory.read_virt(count, &mut written), written.len());
                assert_eq!(u32::from_le_bytes(written), 6);
                assert_eq!(image.memory.read_virt(buffer, &mut bytes), bytes.len());
                if result == 0 {
                    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
                    assert!(bytes.iter().all(|&byte| byte == 0x5a));
                } else {
                    assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1234);
                    assert_eq!(&bytes[..expected.len()], expected);
                    assert_eq!(bytes[expected.len()], 0x5a);
                }
            }
        }
    }
}

#[test]
fn check_token_membership_uses_effective_identity_and_rejects_primary_handles() {
    use arch::common::btl::io::{IoHost, IoServices};
    #[derive(Default)]
    struct Identity { lookups: Vec<Vec<u8>> }
    impl IoHost for Identity {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

        fn effective_token_membership(&mut self, sid: &[u8]) -> Result<bool, u32> {
            self.lookups.push(sid.to_vec());
            Ok(sid.ends_with(&544u32.to_le_bytes()))
        }
    }

    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let sid = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let result = sid + 0x100;
        let mut services = IoServices::new(Identity::default());
        let mut check = |image: &mut GuestImage, handle, sid, result| {
            assert_eq!(win32_call_with_services(image, "advapi32.dll", "CheckTokenMembership",
                &[handle, sid, result], &mut services), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let current = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        let handle_out = result + 8;
        assert_eq!(advapi_security_call(&mut image, "OpenProcessToken", &[current, 8, handle_out]), 1);
        let primary = advapi_security_ptr(&mut image, handle_out);

        advapi_security_sid(&mut image, sid, &[32, 544]);
        assert_eq!(check(&mut image, 0, sid, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(check(&mut image, primary, sid, result), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1309);
        assert_eq!(check(&mut image, 1, sid, result), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        assert_eq!(check(&mut image, 0, sid, result), 1);
        assert_eq!(win32_u32(&mut image, result), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
        advapi_security_sid(&mut image, sid, &[32, 545]);
        assert_eq!(check(&mut image, 0, sid, result), 1);
        assert_eq!(win32_u32(&mut image, result), 0);
        assert_eq!(services.host.lookups, [
            vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0],
            vec![1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0],
        ]);
    }
}

#[test]
fn token_user_query_writes_the_launch_identity_with_a_guest_pointer() {
    use arch::common::btl::io::{IoHost, IoServices};
    const SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 233, 3, 0, 0];
    struct Identity;
    impl IoHost for Identity {
        fn open_read(&mut self, _: &str) -> Result<(), u32> { unreachable!() }
        fn read_at(&mut self, _: &str, _: u64, _: usize) -> Result<Vec<u8>, u32> { unreachable!() }
        fn console_write(&mut self, _: &[u8]) -> Result<(), u32> { unreachable!() }

        fn process_token_user(&mut self) -> Result<(Vec<u8>, u32), u32> {
            Ok((SID.to_vec(), 7))
        }
    }

    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let handle = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let length = handle + 8;
        let payload = handle + 0x20;
        let width = if x64 { 8 } else { 4 };
        let header = 2 * width;
        let size = header + SID.len();
        let current = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        assert_eq!(advapi_security_call(&mut image, "OpenProcessToken", &[current, 8, handle]), 1);
        let handle = advapi_security_ptr(&mut image, handle);
        let query = |image: &mut GuestImage, output, capacity| {
            assert_eq!(win32_call_with_services(image, "advapi32.dll", "GetTokenInformation",
                &[handle, 1, output, capacity, length], &mut IoServices::new(Identity)), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };

        assert!(image.memory.write_virt(payload, &[0x5a; 33]));
        assert_eq!(query(&mut image, 0, 0), 0);
        assert_eq!(win32_u32(&mut image, length), size as u32);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
        assert_eq!(query(&mut image, payload, size as u64 - 1), 0);
        assert_eq!(win32_u32(&mut image, payload), 0x5a5a5a5a);
        assert_eq!(query(&mut image, payload, size as u64), 1);
        assert_eq!(advapi_security_ptr(&mut image, payload), payload + header as u64);
        let mut actual = [0; 33];
        assert_eq!(image.memory.read_virt(payload, &mut actual), actual.len());
        assert_eq!(&actual[width..width + 4], &7u32.to_le_bytes());
        assert!(actual[width + 4..header].iter().all(|&byte| byte == 0));
        assert_eq!(&actual[header..size], &SID);
        assert_eq!(actual[size], 0x5a);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
    }
}

#[test]
fn advapi_security_acl_revision_updates_preserve_the_acl() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
        advapi_security_sid(&mut i, p, &[32, 544]);
        let acl = p + 0x100;
        assert_eq!(
            advapi_security_call(&mut i, "InitializeAcl", &[acl, 64, 2]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "AddAccessAllowedAce", &[acl, 2, 0x12345678, p]),
            1
        );
        assert!(i.memory.write_virt(p + 0x200, &4u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, p + 0x200, 3, 1]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            122
        );
        assert_eq!(win32_u32(&mut i, acl) & 0xff, 2);
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, p + 0x200, 4, 2]),
            0
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, p + 0x200, 4, 1]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetAclInformation", &[acl, p + 0x204, 4, 1]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x204), 4);
        assert_eq!(win32_u32(&mut i, acl + 4) & 0xffff, 1);
        assert_eq!(win32_u32(&mut i, acl + 12), 0x12345678);
        assert_eq!(advapi_security_call(&mut i, "IsValidAcl", &[acl]), 1);
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, p + 0x200, 4, 1]),
            1,
            "the original routine permits an unchanged revision"
        );
        assert!(i.memory.write_virt(p + 0x200, &2u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, p + 0x200, 4, 1]),
            0
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(win32_u32(&mut i, acl) & 0xff, 4);
        assert!(i.memory.write_virt(p + 0x200, &5u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, p + 0x200, 4, 1]),
            1,
            "the original setter stores even an invalid new revision"
        );
        assert_eq!(advapi_security_call(&mut i, "IsValidAcl", &[acl]), 0);
        assert_eq!(
            advapi_security_call(&mut i, "InitializeAcl", &[acl, 64, 3]),
            1
        );
        assert_eq!(advapi_security_call(&mut i, "IsValidAcl", &[acl]), 1);
        assert_eq!(
            advapi_security_call(&mut i, "SetAclInformation", &[acl, 0xdead, 4, 1]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            998
        );
    }
}

#[test]
fn advapi_security_well_known_sids_and_domains_use_explicit_sid_data() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x3000;
        // Published NT 6.1 SID constants; each result is compared against an
        // independent binary encoding rather than only an API roundtrip.
        let constants: &[(u64, u8, &[u32])] = &[
            (0, 0, &[0]),
            (1, 1, &[0]),
            (2, 2, &[0]),
            (3, 3, &[0]),
            (6, 3, &[3]),
            (7, 5, &[]),
            (8, 5, &[1]),
            (11, 5, &[4]),
            (12, 5, &[6]),
            (20, 5, &[14]),
            (22, 5, &[18]),
            (23, 5, &[19]),
            (24, 5, &[20]),
            (25, 5, &[32]),
            (26, 5, &[32, 544]),
            (34, 5, &[32, 552]),
            (35, 5, &[32, 554]),
            (37, 5, &[32, 556]),
            (51, 5, &[64, 10]),
            (52, 5, &[64, 21]),
            (53, 5, &[64, 14]),
            (54, 5, &[15]),
            (55, 5, &[1000]),
            (61, 5, &[32, 562]),
            (62, 5, &[32, 568]),
            (63, 5, &[17]),
            (64, 5, &[32, 569]),
            (65, 16, &[0]),
            (66, 16, &[0x1000]),
            (67, 16, &[0x2000]),
            (68, 16, &[0x3000]),
            (69, 16, &[0x4000]),
            (70, 5, &[33]),
            (71, 3, &[4]),
            (74, 5, &[22]),
            (76, 5, &[32, 573]),
            (78, 5, &[32, 574]),
            (79, 16, &[0x2100]),
            (81, 2, &[1]),
            (82, 5, &[65, 1]),
        ];
        for &(kind, authority, sub) in constants {
            assert!(i.memory.write_virt(p + 0x100, &[0x55; 68]));
            assert!(i.memory.write_virt(p + 0x200, &0u32.to_le_bytes()));
            assert_eq!(
                advapi_security_call(&mut i, "CreateWellKnownSid", &[kind, 0, 0, p + 0x200]),
                0
            );
            let size = 8 + 4 * sub.len() as u32;
            assert_eq!(win32_u32(&mut i, p + 0x200), size);
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                122
            );
            assert!(i.memory.write_virt(p + 0x200, &(size - 1).to_le_bytes()));
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "CreateWellKnownSid",
                    &[kind, 0, p + 0x100, p + 0x200]
                ),
                0
            );
            assert_eq!(win32_u32(&mut i, p + 0x100), 0x55555555);
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "CreateWellKnownSid",
                    &[kind, 0, p + 0x100, p + 0x200]
                ),
                1
            );
            let mut expected = vec![1, sub.len() as u8, 0, 0, 0, 0, 0, authority];
            for rid in sub {
                expected.extend_from_slice(&rid.to_le_bytes());
            }
            let mut actual = vec![0; size as usize];
            assert_eq!(i.memory.read_virt(p + 0x100, &mut actual), actual.len());
            assert_eq!(actual, expected, "well-known SID type {kind}");
            assert_eq!(
                advapi_security_call(&mut i, "IsWellKnownSid", &[p + 0x100, kind]),
                1
            );
        }
        advapi_security_sid(&mut i, p, &[21, 123, 456, 789]);
        let domain_rids = [
            (38, 500),
            (39, 501),
            (40, 502),
            (41, 512),
            (49, 520),
            (50, 553),
            (72, 571),
            (73, 572),
            (75, 521),
            (77, 498),
        ];
        for (kind, rid) in domain_rids {
            assert!(i.memory.write_virt(p + 0x200, &68u32.to_le_bytes()));
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "CreateWellKnownSid",
                    &[kind, p, p + 0x100, p + 0x200]
                ),
                1
            );
            advapi_security_sid(&mut i, p + 0x300, &[21, 123, 456, 789, rid]);
            assert_eq!(
                advapi_security_call(&mut i, "EqualSid", &[p + 0x100, p + 0x300]),
                1
            );
            assert_eq!(
                advapi_security_call(&mut i, "IsWellKnownSid", &[p + 0x100, kind]),
                1
            );
        }
        assert_eq!(
            advapi_security_call(&mut i, "CreateWellKnownSid", &[38, 0, p + 0x100, p + 0x200]),
            0
        );
        for kind in [21, 80, 83, u32::MAX as u64] {
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "CreateWellKnownSid",
                    &[kind, 0, p + 0x100, p + 0x200]
                ),
                0
            );
        }
        advapi_security_sid(&mut i, p + 0x300, &[5, 123, 456]);
        assert_eq!(
            advapi_security_call(&mut i, "IsWellKnownSid", &[p + 0x300, 21]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "IsWellKnownSid", &[p + 0x300, 22]),
            0
        );
        advapi_security_sid(&mut i, p + 0x300, &[21, 123, 456, 789, 1001]);
        assert!(i.memory.write_virt(p + 0x200, &0u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetWindowsAccountDomainSid",
                &[p + 0x300, 0, p + 0x200]
            ),
            0
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 24);
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetWindowsAccountDomainSid",
                &[p + 0x300, p + 0x100, p + 0x200]
            ),
            1
        );
        assert_eq!(advapi_security_call(&mut i, "EqualSid", &[p, p + 0x100]), 1);
        assert_eq!(
            advapi_security_call(&mut i, "EqualDomainSid", &[p, p + 0x300, p + 0x200]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 1);
        advapi_security_sid(&mut i, p + 0x300, &[21, 123, 456, 790, 1001]);
        assert_eq!(
            advapi_security_call(&mut i, "EqualDomainSid", &[p, p + 0x300, p + 0x200]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 0);
        advapi_security_sid(&mut i, p + 0x300, &[32, 544]);
        advapi_security_sid(&mut i, p + 0x400, &[32, 545]);
        assert_eq!(
            advapi_security_call(&mut i, "EqualDomainSid", &[p + 0x300, p + 0x400, p + 0x200]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 1);
        advapi_security_sid(&mut i, p + 0x400, &[18]);
        assert_eq!(
            advapi_security_call(&mut i, "EqualDomainSid", &[p, p + 0x400, p + 0x200]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            1258
        );
        assert_eq!(
            win32_u32(&mut i, p + 0x200),
            1,
            "failure must preserve output"
        );
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetWindowsAccountDomainSid",
                &[p + 0x400, p + 0x100, p + 0x200]
            ),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            1257
        );
        assert_eq!(
            advapi_security_call(&mut i, "EqualDomainSid", &[p, p, 0xdead]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            998
        );
        assert_eq!(
            advapi_security_call(&mut i, "EqualDomainSid", &[p, p, 0]),
            0
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(
            advapi_security_call(&mut i, "GetWindowsAccountDomainSid", &[p, p + 0x100, 0]),
            0
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
        assert!(i.memory.write_virt(p + 0x200, &68u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "GetWindowsAccountDomainSid", &[p, 0, p + 0x200]),
            0
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(win32_u32(&mut i, p + 0x200), 24);
        advapi_security_sid(&mut i, p, &[21, 123, 456, 789, 222, 333]);
        assert!(i.memory.write_virt(p + 0x200, &68u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "CreateWellKnownSid", &[38, p, p + 0x100, p + 0x200]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 36);
        advapi_security_sid(&mut i, p + 0x300, &[21, 123, 456, 789, 222, 333, 500]);
        assert_eq!(
            advapi_security_call(&mut i, "EqualSid", &[p + 0x100, p + 0x300]),
            1
        );
        advapi_security_sid(&mut i, p, &[21; 15]);
        assert_eq!(
            advapi_security_call(&mut i, "CreateWellKnownSid", &[38, p, p + 0x100, p + 0x200]),
            0
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(
            advapi_security_call(&mut i, "CreateWellKnownSid", &[22, 0, 0, p + 0x200]),
            0
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
    }
}

#[test]
fn advapi_security_rm_control_returns_status_and_survives_self_relative_conversion() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
        assert_eq!(
            advapi_security_call(&mut i, "InitializeSecurityDescriptor", &[p, 1]),
            1
        );
        assert!(i.memory.write_virt(p + 0x100, &[0xa5, 0x77, 0x66, 0x55]));
        win32_value(&mut i, "kernel32.dll", "SetLastError", &[0x1234]);
        assert_eq!(
            advapi_security_call(&mut i, "GetSecurityDescriptorRMControl", &[p, p + 0x101]),
            13
        );
        assert_eq!(win32_u32(&mut i, p + 0x100), 0x556600a5);
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorRMControl", &[p, p + 0x100]),
            0
        );
        assert_eq!(win32_u32(&mut i, p), 0x4000a501);
        assert_eq!(
            advapi_security_call(&mut i, "GetSecurityDescriptorRMControl", &[p, p + 0x101]),
            0
        );
        assert_eq!(
            win32_u32(&mut i, p + 0x100),
            0x5566a5a5,
            "RMControl is one byte"
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            0x1234
        );
        assert!(i.memory.write_virt(p + 0x200, &20u32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "MakeSelfRelativeSD", &[p, p + 0x300, p + 0x200]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x300), 0xc000a501);
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorRMControl",
                &[p + 0x300, p + 0x101]
            ),
            0
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorRMControl", &[p + 0x300, 0]),
            0
        );
        assert_eq!(win32_u32(&mut i, p + 0x300), 0x80000001);
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorRMControl",
                &[p + 0x300, p + 0x101]
            ),
            13
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetSecurityDescriptorRMControl", &[p, 0xdead]),
            998
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorRMControl", &[p, 0xdead]),
            998
        );
        assert_eq!(
            win32_u32(&mut i, p),
            0x4000a501,
            "bad RM input must preserve descriptor"
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            0x1234
        );
    }
}

#[test]
fn advapi_security_sid_binary_access_copy_and_prefix_are_checked() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
        advapi_security_sid(&mut i, p, &[21, 42, 1001]);
        advapi_security_sid(&mut i, p + 0x100, &[21, 42, 1002]);
        assert_eq!(advapi_security_call(&mut i, "IsValidSid", &[p]), 1);
        assert_eq!(advapi_security_call(&mut i, "GetLengthSid", &[p]), 20);
        assert_eq!(
            advapi_security_call(&mut i, "GetSidLengthRequired", &[15]),
            68
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetSidIdentifierAuthority", &[p]),
            p + 2
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetSidSubAuthorityCount", &[p]),
            p + 1
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetSidSubAuthority", &[p, 2]),
            p + 16
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetSidSubAuthority", &[p, 3]),
            0
        );
        assert_eq!(advapi_security_call(&mut i, "EqualSid", &[p, p + 0x100]), 0);
        assert_eq!(
            advapi_security_call(&mut i, "EqualPrefixSid", &[p, p + 0x100]),
            1
        );
        assert!(i.memory.write_virt(p + 0x200, &[0x55; 24]));
        assert_eq!(
            advapi_security_call(&mut i, "CopySid", &[19, p + 0x200, p]),
            0
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 0x55555555);
        assert_eq!(
            advapi_security_call(&mut i, "CopySid", &[20, p + 0x200, p]),
            1
        );
        assert_eq!(advapi_security_call(&mut i, "EqualSid", &[p, p + 0x200]), 1);
        assert!(i.memory.write_virt(p + 0x300, &[0, 0, 0, 0, 0, 5]));
        assert_eq!(
            advapi_security_call(&mut i, "InitializeSid", &[p + 0x200, p + 0x300, 2]),
            1
        );
        assert_eq!(
            win32_u32(&mut i, p + 0x208),
            21,
            "InitializeSid must preserve subauthorities"
        );
        assert_eq!(advapi_security_call(&mut i, "IsValidSid", &[0xdead]), 0);
        assert!(i.memory.write_virt(p + 1, &[16]));
        assert_eq!(advapi_security_call(&mut i, "IsValidSid", &[p]), 0);
    }
}

#[test]
fn advapi_security_sid_allocations_string_formats_and_ownership() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut i = advapi_security_image(x64);
            let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
            assert!(i.memory.write_virt(p, &[0, 0, 0, 0, 0, 5]));
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "AllocateAndInitializeSid",
                    &[p, 2, 32, 544, 0, 0, 0, 0, 0, 0, p + 0x100]
                ),
                1
            );
            let sid = advapi_security_ptr(&mut i, p + 0x100);
            let to = if wide {
                "ConvertSidToStringSidW"
            } else {
                "ConvertSidToStringSidA"
            };
            let from = if wide {
                "ConvertStringSidToSidW"
            } else {
                "ConvertStringSidToSidA"
            };
            assert_eq!(advapi_security_call(&mut i, to, &[sid, p + 0x108]), 1);
            let text = advapi_security_ptr(&mut i, p + 0x108);
            let expected: Vec<u8> = if wide {
                "S-1-5-32-544\0"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect()
            } else {
                b"S-1-5-32-544\0".to_vec()
            };
            let mut actual = vec![0; expected.len()];
            assert_eq!(i.memory.read_virt(text, &mut actual), actual.len());
            assert_eq!(actual, expected);
            assert_eq!(advapi_security_call(&mut i, from, &[text, p + 0x110]), 1);
            let parsed = advapi_security_ptr(&mut i, p + 0x110);
            assert_eq!(advapi_security_call(&mut i, "EqualSid", &[sid, parsed]), 1);
            assert_eq!(win32_value(&mut i, "kernel32.dll", "LocalFree", &[text]), 0);
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "LocalFree", &[parsed]),
                0
            );
            assert_eq!(advapi_security_call(&mut i, "FreeSid", &[sid]), 0);
            assert_eq!(advapi_security_call(&mut i, "FreeSid", &[sid]), sid);
            assert_eq!(win32_value(&mut i, "kernel32.dll", "GetLastError", &[]), 87);
            assert_eq!(advapi_security_call(&mut i, "IsValidSid", &[sid]), 0);
            let malformed: Vec<u8> = if wide {
                "S-1-281474976710656-1\0"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect()
            } else {
                b"S-1-281474976710656-1\0".to_vec()
            };
            assert!(i.memory.write_virt(p + 0x200, &malformed));
            assert_eq!(
                advapi_security_call(&mut i, from, &[p + 0x200, p + 0x110]),
                0
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                1337
            );
        }
    }
}

#[test]
fn advapi_security_acl_preserves_ace_types_masks_flags_and_order() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x3000;
        let acl = p + 0x100;
        advapi_security_sid(&mut i, p, &[32, 544]);
        assert_eq!(
            advapi_security_call(&mut i, "InitializeAcl", &[acl, 128, 2]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "AddAccessAllowedAceEx", &[acl, 2, 3, 0x12345678, p]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "AddAccessDeniedAce", &[acl, 2, 0x80, p]),
            1
        );
        assert_eq!(
            advapi_security_call(
                &mut i,
                "AddAuditAccessAceEx",
                &[acl, 2, 0x10, 0x100, p, 1, 1]
            ),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetAclInformation", &[acl, p + 0x200, 12, 2]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x200), 3);
        assert_eq!(win32_u32(&mut i, p + 0x204), 80);
        assert_eq!(win32_u32(&mut i, p + 0x208), 48);
        assert_eq!(
            advapi_security_call(&mut i, "GetAce", &[acl, 0, p + 0x210]),
            1
        );
        let ace = advapi_security_ptr(&mut i, p + 0x210);
        assert_eq!(ace, acl + 8);
        assert_eq!(win32_u32(&mut i, ace), 0x00180300);
        assert_eq!(win32_u32(&mut i, ace + 4), 0x12345678);
        assert_eq!(
            advapi_security_call(&mut i, "GetAce", &[acl, 2, p + 0x210]),
            1
        );
        let audit = advapi_security_ptr(&mut i, p + 0x210);
        assert_eq!(win32_u32(&mut i, audit), 0x0018d002);
        assert_eq!(
            advapi_security_call(&mut i, "AddAce", &[acl, 2, 0, audit, 24]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetAce", &[acl, 0, p + 0x210]),
            1
        );
        let first = advapi_security_ptr(&mut i, p + 0x210);
        assert_eq!(win32_u32(&mut i, first), 0x0018d002);
        assert_eq!(advapi_security_call(&mut i, "DeleteAce", &[acl, 0]), 1);
        assert_eq!(advapi_security_call(&mut i, "DeleteAce", &[acl, 99]), 0);
        assert_eq!(advapi_security_call(&mut i, "IsValidAcl", &[acl]), 1);
        assert_eq!(
            advapi_security_call(&mut i, "AddAccessAllowedAceEx", &[acl, 2, 0x80, 1, p]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            1004
        );
        assert_eq!(
            advapi_security_call(&mut i, "InitializeAcl", &[p + 0x300, 8, 2]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "AddAccessAllowedAce", &[p + 0x300, 2, 1, p]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            1344
        );
        assert!(i.memory.write_virt(acl + 10, &0xffffu16.to_le_bytes()));
        assert_eq!(advapi_security_call(&mut i, "IsValidAcl", &[acl]), 0);
    }
}

#[test]
fn advapi_security_descriptor_absolute_and_relative_roundtrip() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x3000;
        let sd = p + 0x100;
        let acl = p + 0x200;
        advapi_security_sid(&mut i, p, &[18]);
        assert_eq!(
            advapi_security_call(&mut i, "InitializeSecurityDescriptor", &[sd, 1]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorOwner", &[sd, p, 1]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorGroup", &[sd, p, 0]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "InitializeAcl", &[acl, 64, 2]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "AddAccessAllowedAce", &[acl, 2, 0x100, p]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorDacl", &[sd, 1, acl, 0]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorSacl", &[sd, 1, 0, 1]),
            1
        );
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorOwner",
                &[sd, p + 0x300, p + 0x310]
            ),
            1
        );
        assert_eq!(advapi_security_ptr(&mut i, p + 0x300), p);
        assert_eq!(win32_u32(&mut i, p + 0x310), 1);
        assert_eq!(
            advapi_security_call(&mut i, "MakeSelfRelativeSD", &[sd, 0, p + 0x320]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            122
        );
        let n = win32_u32(&mut i, p + 0x320);
        assert_eq!(n, 108);
        assert_eq!(
            advapi_security_call(&mut i, "GetSecurityDescriptorLength", &[sd]),
            u64::from(n) + if x64 { 20 } else { 0 }
        );
        assert_eq!(
            advapi_security_call(&mut i, "MakeSelfRelativeSD", &[sd, p + 0x400, p + 0x320]),
            1
        );
        let relative = p + 0x400;
        assert_eq!(win32_u32(&mut i, relative + 4), 20);
        assert_eq!(
            advapi_security_call(&mut i, "IsValidSecurityDescriptor", &[relative]),
            1
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetSecurityDescriptorLength", &[relative]),
            u64::from(n)
        );
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorOwner",
                &[relative, p + 0x300, p + 0x310]
            ),
            1
        );
        assert_eq!(advapi_security_ptr(&mut i, p + 0x300), relative + 20);
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorDacl",
                &[relative, p + 0x300, p + 0x308, p + 0x310]
            ),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x300), 1);
        assert_eq!(advapi_security_ptr(&mut i, p + 0x308), relative + 44);
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorOwner", &[relative, p, 0]),
            0
        );
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorSacl",
                &[relative, p + 0x300, p + 0x308, p + 0x310]
            ),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x300), 1);
        assert_eq!(advapi_security_ptr(&mut i, p + 0x308), 0);
        assert_eq!(win32_u32(&mut i, p + 0x310), 1);
        assert!(i
            .memory
            .write_virt(relative + 4, &0xfffffffcu32.to_le_bytes()));
        assert_eq!(
            advapi_security_call(&mut i, "IsValidSecurityDescriptor", &[relative]),
            0
        );
    }
}

#[test]
fn advapi_security_absent_dacl_control_and_bad_outputs_do_not_grant_access() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
        assert_eq!(
            advapi_security_call(&mut i, "InitializeSecurityDescriptor", &[p, 1]),
            1
        );
        assert!(i.memory.write_virt(p + 0x100, &[0x55; 32]));
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorDacl",
                &[p, p + 0x100, p + 0x108, p + 0x110]
            ),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x100), 0);
        assert_eq!(
            win32_u32(&mut i, p + 0x108),
            0x55555555,
            "absent DACL leaves undefined outputs untouched"
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorControl", &[p, 0x1000, 0x1000]),
            1
        );
        assert_eq!(
            advapi_security_call(
                &mut i,
                "GetSecurityDescriptorControl",
                &[p, p + 0x100, p + 0x108]
            ),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x100) & 0xffff, 0x1000);
        assert_eq!(win32_u32(&mut i, p + 0x108), 1);
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorControl", &[p, 0x8000, 0x8000]),
            0
        );
        assert_eq!(
            advapi_security_call(&mut i, "SetSecurityDescriptorDacl", &[p, 1, 0xdead, 0]),
            0
        );
        assert_eq!(
            advapi_security_call(&mut i, "ConvertStringSidToSidA", &[0xdead, p + 0x100]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            998
        );
        advapi_security_sid(&mut i, p + 0x200, &[18]);
        assert_eq!(
            advapi_security_call(&mut i, "ConvertSidToStringSidA", &[p + 0x200, 0xdead]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            998
        );
        assert_eq!(
            advapi_security_call(&mut i, "InitializeAcl", &[p + 0x300, 128, 4]),
            1
        );
        // A deliberately truncated object ACE contains GUID flags but no SID.
        let malformed = [5, 0, 12, 0, 0, 0, 0, 0, 3, 0, 0, 0];
        assert!(i.memory.write_virt(p + 0x400, &malformed));
        assert_eq!(
            advapi_security_call(
                &mut i,
                "AddAce",
                &[p + 0x300, 4, 0, p + 0x400, malformed.len() as u64]
            ),
            0
        );
        assert_eq!(
            advapi_security_call(&mut i, "GetAclInformation", &[p + 0x300, p + 0x500, 12, 2]),
            1
        );
        assert_eq!(win32_u32(&mut i, p + 0x500), 0);
    }
}

#[test]
fn advapi_security_fixed_sid_alias_and_large_authority_roundtrip() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
        assert!(i.memory.write_virt(p, b"BA\0"));
        assert_eq!(
            advapi_security_call(&mut i, "ConvertStringSidToSidA", &[p, p + 0x100]),
            1
        );
        let sid = advapi_security_ptr(&mut i, p + 0x100);
        advapi_security_sid(&mut i, p + 0x200, &[32, 544]);
        assert_eq!(
            advapi_security_call(&mut i, "EqualSid", &[sid, p + 0x200]),
            1
        );
        assert_eq!(win32_value(&mut i, "kernel32.dll", "LocalFree", &[sid]), 0);
        assert!(i.memory.write_virt(p, b"S-1-0x010203040506-4294967295\0"));
        assert_eq!(
            advapi_security_call(&mut i, "ConvertStringSidToSidA", &[p, p + 0x100]),
            1
        );
        let sid = advapi_security_ptr(&mut i, p + 0x100);
        assert_eq!(
            advapi_security_call(&mut i, "ConvertSidToStringSidA", &[sid, p + 0x108]),
            1
        );
        let text = advapi_security_ptr(&mut i, p + 0x108);
        let mut b = [0; 30];
        assert_eq!(i.memory.read_virt(text, &mut b), b.len());
        assert_eq!(&b, b"S-1-0x010203040506-4294967295\0");
        assert_eq!(win32_value(&mut i, "kernel32.dll", "LocalFree", &[sid]), 0);
        assert_eq!(win32_value(&mut i, "kernel32.dll", "LocalFree", &[text]), 0);
    }
}

#[test]
fn advapi_security_access_masks_follow_the_original_dword_operations() {
    for x64 in [false, true] {
        let mut i = advapi_security_image(x64);
        let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
        let mapping: Vec<u8> = [0x11u32, 0x22, 0x44, 0x88]
            .iter()
            .flat_map(|n| n.to_le_bytes())
            .collect();
        assert!(i.memory.write_virt(p + 0x100, &mapping));
        win32_value(&mut i, "kernel32.dll", "SetLastError", &[0x1234]);
        for (input, expected) in [
            (0x8000_0100u32, 0x111u32),
            (0x4000_0100, 0x122),
            (0x2000_0100, 0x144),
            (0x1000_0100, 0x188),
            (0xf000_0100, 0x1ff),
            (0x0100_0000, 0x0100_0000),
        ] {
            assert!(i.memory.write_virt(p, &input.to_le_bytes()));
            assert!(i.memory.write_virt(p + 4, &[0x5a; 4]));
            assert_eq!(
                advapi_security_call(&mut i, "MapGenericMask", &[p, p + 0x100]),
                0
            );
            assert_eq!(win32_u32(&mut i, p), expected);
            assert_eq!(win32_u32(&mut i, p + 4), 0x5a5a5a5a);
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                0x1234
            );
        }
        // The shipped ntdll re-reads each result: READ can introduce WRITE,
        // which introduces EXECUTE and ALL, before generic bits are stripped.
        let cascade: Vec<u8> = [0x4000_0001u32, 0x2000_0002, 0x1000_0004, 0x8000_0008]
            .iter()
            .flat_map(|n| n.to_le_bytes())
            .collect();
        assert!(i.memory.write_virt(p + 0x100, &cascade));
        assert!(i.memory.write_virt(p, &0x8000_0000u32.to_le_bytes()));
        advapi_security_call(&mut i, "MapGenericMask", &[p, p + 0x100]);
        assert_eq!(win32_u32(&mut i, p), 15);
        for (granted, desired, all, any) in [
            (0u64, 0u64, 1, 0),
            (0, 1, 0, 0),
            (0x35, 0x15, 1, 1),
            (0x35, 0x14, 1, 1),
            (0x35, 0x12, 0, 1),
            (0x35, 0x8, 0, 0),
        ] {
            let high = if x64 { 0xaabb_ccdd_0000_0000 } else { 0 };
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "AreAllAccessesGranted",
                    &[granted | high, desired | high]
                ),
                all
            );
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    "AreAnyAccessesGranted",
                    &[granted | high, desired | high]
                ),
                any
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                0x1234
            );
        }
        assert_eq!(
            advapi_security_call(&mut i, "MapGenericMask", &[p, 0xdead]),
            0
        );
        assert_eq!(
            win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
            998
        );
        assert_eq!(win32_u32(&mut i, p), 15);
    }
}

fn advapi_security_text(image: &mut GuestImage, p: u64, value: &str, wide: bool) -> Vec<u8> {
    let bytes: Vec<u8> = if wide {
        value
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(|c| c.to_le_bytes())
            .collect()
    } else {
        value.bytes().chain(core::iter::once(0)).collect()
    };
    assert!(image.memory.write_virt(p, &bytes));
    bytes
}

#[test]
fn advapi_security_privileges_have_windows7_luids_and_tchar_sizes() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut i = advapi_security_image(x64);
            let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
            let value_api = if wide {
                "LookupPrivilegeValueW"
            } else {
                "LookupPrivilegeValueA"
            };
            let name_api = if wide {
                "LookupPrivilegeNameW"
            } else {
                "LookupPrivilegeNameA"
            };
            for (luid, name) in [
                (2u64, "SeCreateTokenPrivilege"),
                (20, "SeDebugPrivilege"),
                (32, "SeRelabelPrivilege"),
                (33, "SeIncreaseWorkingSetPrivilege"),
                (34, "SeTimeZonePrivilege"),
                (35, "SeCreateSymbolicLinkPrivilege"),
            ] {
                let expected = advapi_security_text(&mut i, p, name, wide);
                advapi_security_text(&mut i, p, &name.to_ascii_lowercase(), wide);
                assert!(i.memory.write_virt(p + 0x100, &[0x5a; 12]));
                win32_value(&mut i, "kernel32.dll", "SetLastError", &[0x1234]);
                assert_eq!(
                    advapi_security_call(&mut i, value_api, &[0, p, p + 0x100]),
                    1
                );
                assert_eq!(win32_u32(&mut i, p + 0x100), luid as u32);
                assert_eq!(win32_u32(&mut i, p + 0x104), 0);
                assert_eq!(win32_u32(&mut i, p + 0x108), 0x5a5a5a5a);
                assert_eq!(
                    win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                    0x1234
                );
                assert!(i.memory.write_virt(p + 0x200, &0u32.to_le_bytes()));
                assert_eq!(
                    advapi_security_call(&mut i, name_api, &[0, p + 0x100, 0, p + 0x200]),
                    0
                );
                assert_eq!(win32_u32(&mut i, p + 0x200), name.len() as u32 + 1);
                assert_eq!(
                    win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                    122
                );
                assert!(i
                    .memory
                    .write_virt(p + 0x200, &(name.len() as u32).to_le_bytes()));
                assert!(i.memory.write_virt(p + 0x300, &[0x5a; 128]));
                assert_eq!(
                    advapi_security_call(&mut i, name_api, &[0, p + 0x100, p + 0x300, p + 0x200]),
                    0
                );
                assert_eq!(win32_u32(&mut i, p + 0x300), 0x5a5a5a5a);
                assert_eq!(win32_u32(&mut i, p + 0x200), name.len() as u32 + 1);
                win32_value(&mut i, "kernel32.dll", "SetLastError", &[0x1234]);
                assert_eq!(
                    advapi_security_call(&mut i, name_api, &[0, p + 0x100, p + 0x300, p + 0x200]),
                    1
                );
                assert_eq!(win32_u32(&mut i, p + 0x200), name.len() as u32);
                let mut actual = vec![0; expected.len() + 4];
                assert_eq!(i.memory.read_virt(p + 0x300, &mut actual), actual.len());
                assert_eq!(&actual[..expected.len()], &expected);
                assert_eq!(&actual[expected.len()..], &[0x5a; 4]);
                assert_eq!(
                    win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                    0x1234
                );
            }
        }
    }
}

#[test]
fn advapi_security_privilege_failures_preserve_outputs_and_reject_remote_lookup() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut i = advapi_security_image(x64);
            let p = i.thread.context.reg(X86Reg::Rsp) - 0x2000;
            let value_api = if wide {
                "LookupPrivilegeValueW"
            } else {
                "LookupPrivilegeValueA"
            };
            let name_api = if wide {
                "LookupPrivilegeNameW"
            } else {
                "LookupPrivilegeNameA"
            };
            advapi_security_text(&mut i, p, "SeDebugPrivilege", wide);
            for alias in ["", ".", "\\\\."] {
                advapi_security_text(&mut i, p + 0x100, alias, wide);
                assert_eq!(
                    advapi_security_call(&mut i, value_api, &[p + 0x100, p, p + 0x200]),
                    1
                );
                assert!(i.memory.write_virt(p + 0x300, &64u32.to_le_bytes()));
                assert_eq!(
                    advapi_security_call(
                        &mut i,
                        name_api,
                        &[p + 0x100, p + 0x200, p + 0x400, p + 0x300]
                    ),
                    1
                );
            }
            for unknown in [
                "",
                "SeDefinitelyMissingPrivilege",
                "SeDelegateSessionUserImpersonatePrivilege",
            ] {
                advapi_security_text(&mut i, p, unknown, wide);
                assert!(i.memory.write_virt(p + 0x200, &[0x5a; 8]));
                assert_eq!(
                    advapi_security_call(&mut i, value_api, &[0, p, p + 0x200]),
                    0
                );
                assert_eq!(
                    win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                    1313
                );
                assert_eq!(win32_u32(&mut i, p + 0x200), 0x5a5a5a5a);
            }
            assert_eq!(
                advapi_security_call(&mut i, value_api, &[0, 0, p + 0x200]),
                0
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                1313
            );
            for luid in [0u64, 1, 36, 0x1_0000_0014, u64::MAX] {
                assert!(i.memory.write_virt(p + 0x200, &luid.to_le_bytes()));
                assert!(i.memory.write_virt(p + 0x300, &64u32.to_le_bytes()));
                assert!(i.memory.write_virt(p + 0x400, &[0x5a; 128]));
                assert_eq!(
                    advapi_security_call(&mut i, name_api, &[0, p + 0x200, p + 0x400, p + 0x300]),
                    0
                );
                assert_eq!(
                    win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                    1313
                );
                assert_eq!(win32_u32(&mut i, p + 0x300), 64);
                assert_eq!(win32_u32(&mut i, p + 0x400), 0x5a5a5a5a);
            }
            advapi_security_text(&mut i, p, "SeDebugPrivilege", wide);
            advapi_security_text(&mut i, p + 0x100, "b0gu5.Nam3", wide);
            assert!(i.memory.write_virt(p + 0x200, &20u64.to_le_bytes()));
            assert_eq!(
                advapi_security_call(&mut i, value_api, &[p + 0x100, p, p + 0x200]),
                0
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                1722
            );
            assert_eq!(win32_u32(&mut i, p + 0x200), 20);
            assert_eq!(
                advapi_security_call(
                    &mut i,
                    name_api,
                    &[p + 0x100, p + 0x200, p + 0x400, p + 0x300]
                ),
                0
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                1722
            );
            assert_eq!(win32_u32(&mut i, p + 0x300), 64);
            assert_eq!(advapi_security_call(&mut i, value_api, &[0, p, 0xdead]), 0);
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                998
            );
            assert_eq!(
                advapi_security_call(&mut i, name_api, &[0, 0xdead, p + 0x400, p + 0x300]),
                0
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                998
            );
            assert_eq!(
                advapi_security_call(&mut i, name_api, &[0, p + 0x200, p + 0x400, 0xdead]),
                0
            );
            assert_eq!(
                win32_value(&mut i, "kernel32.dll", "GetLastError", &[]),
                998
            );
        }
    }
}

#[test]
fn generic_session_credential_round_trip_through_advapi() {
    use arch::common::btl::nt61::{CredentialRequest, SessionCredential};

    #[derive(Default)]
    struct Session(Vec<SessionCredential>);
    impl GuestServices for Session {
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }

        fn session_credential(
            &mut self,
            request: CredentialRequest<'_>,
        ) -> Result<Option<SessionCredential>, u32> {
            match request {
                CredentialRequest::Write(credential) => {
                    self.0.push(credential);
                    Ok(None)
                }
                CredentialRequest::Read(target) => {
                    let credential = self.0.iter().find(|entry| entry.target == target)
                        .ok_or(1168u32)?;
                    Ok(Some(credential.clone()))
                }
                CredentialRequest::Delete(target) => {
                    let index = self.0.iter().position(|entry| entry.target == target)
                        .ok_or(1168u32)?;
                    self.0.remove(index);
                    Ok(None)
                }
            }
        }

        fn enumerate_session_credentials(
            &mut self,
            prefix: &[u16],
        ) -> Result<Vec<SessionCredential>, u32> {
            Ok(self.0.iter().filter(|entry| entry.target.starts_with(prefix)).cloned().collect())
        }
    }

    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let header = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let target_ansi = header + 0x100;
        let target_wide = header + 0x200;
        let blob = header + 0x300;
        let output = header + 0x400;
        let filter = header + 0x500;
        let count = header + 0x600;
        let (width, size, blob_size, blob_pointer, persist) = if x64 {
            (8, 80, 32, 40, 48)
        } else {
            (4, 52, 24, 28, 32)
        };
        let mut input = vec![0u8; size];
        input[4..8].copy_from_slice(&1u32.to_le_bytes());
        input[8..8 + width].copy_from_slice(&target_ansi.to_le_bytes()[..width]);
        input[blob_size..blob_size + 4].copy_from_slice(&3u32.to_le_bytes());
        input[blob_pointer..blob_pointer + width].copy_from_slice(&blob.to_le_bytes()[..width]);
        input[persist..persist + 4].copy_from_slice(&1u32.to_le_bytes());
        assert!(image.memory.write_virt(header, &input));
        assert!(image.memory.write_virt(target_ansi, b"T\xe9st\0"));
        let wide: Vec<u8> = "Tést\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(target_wide, &wide));
        assert!(image.memory.write_virt(blob, &[0, 42, 0xff]));

        let mut services = Session::default();
        let mut call = |image: &mut GuestImage, name, arguments: &[u64]| {
            assert_eq!(win32_call_with_services(image, "advapi32.dll", name, arguments, &mut services),
                ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };

        assert_eq!(call(&mut image, "CredWriteA", &[header, 0]), 1);
        assert_eq!(call(&mut image, "CredReadW", &[target_wide, 1, 0, 0]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(call(&mut image, "CredReadW", &[target_wide, 1, 0, output]), 1);
        let credential = advapi_security_ptr(&mut image, output);
        let published_target = advapi_security_ptr(&mut image, credential + 8);
        let published_blob = advapi_security_ptr(&mut image, credential + blob_pointer as u64);
        assert_eq!(win32_u32(&mut image, credential + blob_size as u64), 3);
        let mut read_target = vec![0; wide.len()];
        let mut read_blob = [0; 3];
        assert_eq!(image.memory.read_virt(published_target, &mut read_target), wide.len());
        assert_eq!(read_target, wide);
        assert_eq!(image.memory.read_virt(published_blob, &mut read_blob), 3);
        assert_eq!(read_blob, [0, 42, 0xff]);

        call(&mut image, "CredFree", &[credential]);
        assert_eq!(image.memory.read_virt(published_blob, &mut read_blob), 0);

        assert!(image.memory.write_virt(target_ansi, b"Other\0"));
        assert_eq!(call(&mut image, "CredWriteA", &[header, 0]), 1);
        assert_eq!(call(&mut image, "CredEnumerateA", &[0, 0, count, output]), 1);
        assert_eq!(win32_u32(&mut image, count), 2);
        let array = advapi_security_ptr(&mut image, output);
        let first = advapi_security_ptr(&mut image, array);
        let second = advapi_security_ptr(&mut image, array + width as u64);
        assert_eq!(first % width as u64, 0);
        assert_eq!(second % width as u64, 0);
        for (record, expected) in [(first, &b"T\xe9st\0"[..]), (second, &b"Other\0"[..])] {
            let name = advapi_security_ptr(&mut image, record + 8);
            let mut bytes = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(name, &mut bytes), expected.len());
            assert_eq!(bytes, expected);
        }
        call(&mut image, "CredFree", &[array]);
        assert_eq!(image.memory.read_virt(second, &mut read_blob), 0);

        let prefix: Vec<u8> = "Té*\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(image.memory.write_virt(filter, &prefix));
        assert_eq!(call(&mut image, "CredEnumerateW", &[filter, 0, count, output]), 1);
        assert_eq!(win32_u32(&mut image, count), 1);
        let array = advapi_security_ptr(&mut image, output);
        let record = advapi_security_ptr(&mut image, array);
        let name = advapi_security_ptr(&mut image, record + 8);
        assert_eq!(image.memory.read_virt(name, &mut read_target), wide.len());
        assert_eq!(read_target, wide);
        call(&mut image, "CredFree", &[array]);
        assert_eq!(call(&mut image, "CredEnumerateW", &[target_wide, 0, count, output]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(call(&mut image, "CredEnumerateA", &[0, 0, count, count]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);

        assert!(image.memory.write_virt(target_ansi, b"T\xe9st\0"));
        assert_eq!(call(&mut image, "CredDeleteA", &[target_ansi, 1, 0]), 1);
        assert_eq!(call(&mut image, "CredReadA", &[target_ansi, 1, 0, output]), 0);
        assert_eq!(advapi_security_ptr(&mut image, output), array);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1168);
        assert_eq!(call(&mut image, "CredEnumerateW", &[filter, 0, count, output]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1168);
        assert_eq!(win32_u32(&mut image, count), 1);
        assert_eq!(advapi_security_ptr(&mut image, output), array);
    }
}

#[test]
fn duplicate_token_requires_access_and_returns_an_impersonation_token() {
    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let primary_out = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let duplicate_out = primary_out + 8;
        let return_length = duplicate_out + 8;
        let query_out = return_length + 8;
        let current = if x64 { u64::MAX } else { u64::from(u32::MAX) };
        assert_eq!(advapi_security_call(&mut image, "OpenProcessToken", &[current, 8, primary_out]), 1);
        let query_only = advapi_security_ptr(&mut image, primary_out);
        assert!(image.memory.write_virt(duplicate_out, &[0x5a; 8]));
        assert_eq!(advapi_security_call(&mut image, "DuplicateToken", &[query_only, 2, duplicate_out]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 5);
        assert_eq!(win32_u32(&mut image, duplicate_out), 0x5a5a5a5a);
        assert_eq!(advapi_security_call(&mut image, "OpenProcessToken", &[current, 0x2a, primary_out]), 1);
        let primary = advapi_security_ptr(&mut image, primary_out);
        assert_eq!(advapi_security_call(&mut image, "DuplicateToken", &[primary, 4, duplicate_out]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 87);
        assert_eq!(advapi_security_call(&mut image, "DuplicateToken", &[primary, 2, duplicate_out]), 1);
        let duplicate = advapi_security_ptr(&mut image, duplicate_out);
        assert_ne!(primary, duplicate);
        for class in [8, 9] {
            assert_eq!(advapi_security_call(&mut image, "GetTokenInformation",
                &[duplicate, class, query_out, 4, return_length]), 1);
            assert_eq!(win32_u32(&mut image, query_out), 2);
        }
        assert_eq!(advapi_security_call(&mut image, "AdjustTokenPrivileges", &[primary, 1, 0, 0, 0, 0]), 1);
        for (handle, attributes) in [(primary, 1), (duplicate, 3)] {
            assert_eq!(advapi_security_call(&mut image, "GetTokenInformation",
                &[handle, 3, query_out, 16, return_length]), 1);
            assert_eq!(win32_u32(&mut image, query_out + 12), attributes);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "CloseHandle", &[duplicate]), 1);
        assert_eq!(advapi_security_call(&mut image, "GetTokenInformation", &[duplicate, 8, query_out, 4, return_length]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 6);
    }
}

#[test]
fn local_logon_token_has_its_own_identity_and_lifetime() {
    use arch::common::btl::nt61::{LogonIdentity, LogonToken};
    use std::sync::{Arc, Weak};

    const SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 42, 0, 0, 0];
    struct Account;
    impl LogonIdentity for Account {
        fn token_user(&self) -> Result<(Vec<u8>, u32), u32> { Ok((SID.to_vec(), 0)) }
        fn enabled_sid(&self, sid: &[u8]) -> bool { sid == SID }
    }

    #[derive(Default)]
    struct LocalAccounts {
        identity: Option<Weak<Account>>,
        requests: usize,
    }
    impl GuestServices for LocalAccounts {
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }

        fn logon_local_user(&mut self, name: &str, password: &[u8]) -> Result<LogonToken, u32> {
            self.requests += 1;
            if name != "LocalUser" || password != "Tést🧪".as_bytes() {
                return Err(1326);
            }
            let identity = Arc::new(Account);
            self.identity = Some(Arc::downgrade(&identity));
            Ok(identity)
        }
    }

    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let user = base;
        let domain = base + 0x80;
        let password = base + 0x100;
        let primary_out = base + 0x200;
        let duplicate_out = primary_out + 8;
        let returned = duplicate_out + 8;
        let query = returned + 8;
        let mut accounts = LocalAccounts::default();
        let call = |image: &mut GuestImage, services: &mut LocalAccounts, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "advapi32.dll", name, args, services),
                ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let write_wide = |image: &mut GuestImage, at, value: &str| {
            let bytes: Vec<_> = value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(at, &bytes));
        };
        write_wide(&mut image, user, "LocalUser");
        write_wide(&mut image, domain, ".");
        write_wide(&mut image, password, "wrong");
        assert!(image.memory.write_virt(primary_out, &[0xa5; 8]));
        let args = [user, domain, password, 2, 0, primary_out];
        assert_eq!(call(&mut image, &mut accounts, "LogonUserW", &args), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1326);
        assert_eq!(win32_u32(&mut image, primary_out), 0xa5a5a5a5);
        write_wide(&mut image, password, "Tést🧪");
        let invalid_output = [user, domain, password, 2, 0, 0xdead];
        assert_eq!(call(&mut image, &mut accounts, "LogonUserW", &invalid_output), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(accounts.requests, 1);
        assert_eq!(call(&mut image, &mut accounts, "LogonUserW", &args), 1);
        let primary = advapi_security_ptr(&mut image, primary_out);
        assert_eq!(call(&mut image, &mut accounts, "DuplicateToken", &[primary, 2, duplicate_out]), 1);
        let duplicate = advapi_security_ptr(&mut image, duplicate_out);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "CloseHandle", &[primary]), 1);
        assert!(accounts.identity.as_ref().unwrap().upgrade().is_some());

        assert_eq!(call(&mut image, &mut accounts, "GetTokenInformation", &[duplicate, 1, query, 32, returned]), 1);
        let inline_sid = advapi_security_ptr(&mut image, query);
        let mut bytes = [0; SID.len()];
        assert_eq!(image.memory.read_virt(inline_sid, &mut bytes), bytes.len());
        assert_eq!(bytes, SID);
        let pointer_bytes = if x64 { 8 } else { 4 };
        let owner_size = (pointer_bytes + SID.len()) as u64;
        assert_eq!(call(&mut image, &mut accounts, "GetTokenInformation", &[duplicate, 4, 0, 0, returned]), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
        assert_eq!(u64::from(win32_u32(&mut image, returned)), owner_size);
        assert_eq!(call(&mut image, &mut accounts, "GetTokenInformation",
            &[duplicate, 4, query, owner_size, returned]), 1);
        let owner_sid = advapi_security_ptr(&mut image, query);
        assert_eq!(owner_sid, query + pointer_bytes as u64);
        assert_eq!(image.memory.read_virt(owner_sid, &mut bytes), bytes.len());
        assert_eq!(bytes, SID);
        assert_eq!(call(&mut image, &mut accounts, "CheckTokenMembership", &[duplicate, owner_sid, returned]), 1);
        assert_eq!(win32_u32(&mut image, returned), 1);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "CloseHandle", &[duplicate]), 1);
        assert!(accounts.identity.as_ref().unwrap().upgrade().is_none());
    }
}

#[test]
fn lookup_account_name_negotiates_sid_bytes_and_domain_characters_in_both_abis() {
    use arch::common::btl::nt61::AccountSid;

    const SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    struct LocalAccounts;
    impl GuestServices for LocalAccounts {
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }

        fn lookup_account_name(&mut self, system: &str, name: &str) -> Result<AccountSid, u32> {
            assert_eq!(system, "");
            match name {
                "LocalUser" => Ok(AccountSid { bytes: SID.to_vec(), domain: "NT61", use_type: 1 }),
                "Everyone" => Ok(AccountSid { bytes: SID.to_vec(), domain: "", use_type: 5 }),
                _ => Err(1332),
            }
        }
    }

    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let sid_length = base + 0x40;
        let domain_length = sid_length + 4;
        let use_type = domain_length + 4;
        let sid = base + 0x80;
        let domain = base + 0xc0;
        let call = |image: &mut GuestImage, sid, domain| {
            let args = [0, base, sid, sid_length, domain, domain_length, use_type];
            assert_eq!(win32_call_with_services(image, "advapi32.dll", "LookupAccountNameW",
                &args, &mut LocalAccounts), ImageRunResult::Yielded);
            image.thread.context.reg(X86Reg::Rax)
        };
        let write_name = |image: &mut GuestImage, name: &str| {
            let bytes: Vec<_> = name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(base, &bytes));
        };
        write_name(&mut image, "LocalUser");
        assert!(image.memory.write_virt(sid_length, &[0; 8]));
        assert!(image.memory.write_virt(use_type, &[0xa5; 4]));
        assert_eq!(call(&mut image, 0, 0), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 122);
        assert_eq!(win32_u32(&mut image, sid_length), 12);
        assert_eq!(win32_u32(&mut image, domain_length), 5);
        assert_eq!(win32_u32(&mut image, use_type), 0xa5a5a5a5);

        assert!(image.memory.write_virt(sid, &[0xa5; SID.len()]));
        assert_eq!(call(&mut image, sid, 0xdead), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 998);
        assert_eq!(win32_u32(&mut image, sid), 0xa5a5a5a5);
        assert_eq!(call(&mut image, sid, domain), 1);
        let mut bytes = [0; SID.len()];
        assert_eq!(image.memory.read_virt(sid, &mut bytes), bytes.len());
        assert_eq!(bytes, SID);
        assert_eq!(win32_u32(&mut image, domain), u32::from_le_bytes([b'N', 0, b'T', 0]));
        assert_eq!(win32_u32(&mut image, domain_length), 4);
        assert_eq!(win32_u32(&mut image, use_type), 1);

        write_name(&mut image, "Everyone");
        assert_eq!(call(&mut image, sid, domain), 1);
        assert_eq!(win32_u32(&mut image, domain) & 0xffff, 0);
        assert_eq!(win32_u32(&mut image, domain_length), 0);
        assert_eq!(win32_u32(&mut image, use_type), 5);

        write_name(&mut image, "unknown");
        assert_eq!(call(&mut image, sid, domain), 0);
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 1332);
        assert_eq!(win32_u32(&mut image, use_type), 5);
    }
}

#[test]
fn lsa_ntstatus_to_win_error_maps_account_status_without_changing_last_error() {
    for x64 in [false, true] {
        let mut image = advapi_security_image(x64);
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x4242]);
        for (status, error) in [
            (0, 0), (0x106, 1300), (0xc000_0022, 5), (0xc000_0064, 1317),
            (0xc000_006d, 1326), (0xc000_0073, 1332), (0xc000_0224, 1907),
            (0xc000_0234, 1909), (0xd000_0022, 5), (0xc007_052e, 1326),
            (0xe123_4567, 0xe123_4567), (0xc123_4567, 317),
        ] {
            let status = if x64 { status | 0xdead_beef_0000_0000 } else { status };
            assert_eq!(advapi_security_call(&mut image, "LsaNtStatusToWinError", &[status]), error);
            assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x4242);
        }
    }
}
