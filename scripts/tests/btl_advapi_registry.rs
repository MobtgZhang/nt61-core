// Uses the production Win32 gateway helpers from btl_win32.rs. All fixtures
// execute a real x86 int 2e or x64 syscall, rather than calling registry internals.
fn registry_image(x64: bool) -> GuestImage {
    let mut image = win32_image(x64);
    // RegQueryInfoKey has twelve arguments: reserve x64 shadow space and
    // stack arguments beneath the fixture's initial top before gateway entry.
    let sp = image.thread.context.reg(X86Reg::Rsp) - 0x100;
    image.thread.context.set_reg(X86Reg::Rsp, sp);
    image
}
fn registry_text(image: &mut GuestImage, p: u64, s: &str, wide: bool) {
    let b: Vec<u8> = if wide {
        s.encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        s.bytes().chain(core::iter::once(0)).collect()
    };
    assert!(image.memory.write_virt(p, &b));
}
fn registry_handle(image: &mut GuestImage, p: u64, x64: bool) -> u64 {
    let mut b = [0; 8];
    let n = if x64 { 8 } else { 4 };
    assert_eq!(image.memory.read_virt(p, &mut b[..n]), n);
    u64::from_le_bytes(b)
}
fn registry_call(image: &mut GuestImage, name: &str, a: &[u64]) -> u64 {
    win32_value(image, "advapi32.dll", name, a)
}

#[test]
fn registry_desktop_delete_removes_branch_and_preserves_siblings() {
    use arch::common::btl::pe::win32::RegistryStore;
    use nt61_abi::session_bridge::{REGISTRY_CREATE_KEY, REGISTRY_DELETE_KEY};
    let mut store = RegistryStore::new();
    for sid in [b"first".as_slice(), b"second".as_slice()] {
        store.desktop_access(sid, false, |state| {
            state.desktop_edit(1, "", REGISTRY_CREATE_KEY, "Parent", &[])?;
            state.desktop_edit(1, "Parent", REGISTRY_CREATE_KEY, "Selected", &[])?;
            state.desktop_edit(1, r"Parent\Selected", REGISTRY_CREATE_KEY, "Child", &[])?;
            state.desktop_edit(1, "Parent", REGISTRY_CREATE_KEY, "Sibling", &[])
        }).unwrap();
    }
    store.desktop_access(b"first", false, |state| {
        assert_eq!(state.desktop_edit(1, "Parent", REGISTRY_DELETE_KEY, "", &[]), Err(87));
        assert_eq!(state.desktop_edit(2, "", REGISTRY_DELETE_KEY, "Software", &[]), Err(5));
        state.desktop_edit(1, "Parent", REGISTRY_DELETE_KEY, "Selected", &[])?;
        assert!(state.desktop_key(1, r"Parent\Selected").is_err());
        assert!(state.desktop_key(1, r"Parent\Selected\Child").is_err());
        assert!(state.desktop_key(1, r"Parent\Sibling").is_ok());
        Ok::<_, u32>(())
    }).unwrap();
    store.desktop_access(b"second", false, |state| {
        assert!(state.desktop_key(1, r"Parent\Selected\Child").is_ok());
        Ok(())
    }).unwrap();
}

fn registry_create(
    image: &mut GuestImage,
    root: u64,
    sub: u64,
    out: u64,
    mask: u64,
    wide: bool,
) -> u64 {
    assert_eq!(
        registry_call(
            image,
            if wide {
                "RegCreateKeyExW"
            } else {
                "RegCreateKeyExA"
            },
            &[root, sub, 0, 0, 0, mask, 0, out, out + 8]
        ),
        0
    );
    let x64 = image.thread.context.mode == DecodeMode::X64;
    registry_handle(image, out, x64)
}

#[test]
fn registry_transacted_create_rejects_invalid_handles_without_writes() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
        let root = 0x8000_0001;
        let output = p + 0x100;
        let disposition = output + 8;
        win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1248]);

        for (create, open, wide) in [
            ("RegCreateKeyTransactedA", "RegOpenKeyExA", false),
            ("RegCreateKeyTransactedW", "RegOpenKeyExW", true),
        ] {
            registry_text(&mut image, p, "Software\\UncommittedFixture", wide);
            assert!(image.memory.write_virt(output, &[0x5a; 12]));
            assert_eq!(
                registry_call(&mut image, create, &[root, p, 0, 0, 0, 0xf003f, 0,
                    output, disposition, 0x1234, 0]),
                6700
            );
            assert_eq!(registry_call(&mut image, open, &[root, p, 0, 1, output]), 2);
            let mut bytes = [0; 12];
            assert_eq!(image.memory.read_virt(output, &mut bytes), bytes.len());
            assert_eq!(bytes, [0x5a; 12]);
        }
        assert_eq!(win32_value(&mut image, "kernel32.dll", "GetLastError", &[]), 0x1248);
    }
}

#[test]
fn registry_program_files_directory_follows_the_selected_view() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
        registry_text(&mut image, p, "Software\\Microsoft\\Windows\\CurrentVersion", true);
        registry_text(&mut image, p + 0x100, "ProgramFilesDir", true);
        for (view_flag, native) in [(0, x64), (0x100, true), (0x200, false)] {
            assert_eq!(
                registry_call(&mut image, "RegOpenKeyExW", &[0x80000002, p, 0, 1 | view_flag, p + 0x300]),
                0
            );
            let handle = registry_handle(&mut image, p + 0x300, x64);
            let expected = if native { "C:\\Program Files" } else { "C:\\Program Files (x86)" };
            let expected: Vec<u8> = expected.encode_utf16().chain(core::iter::once(0)).flat_map(u16::to_le_bytes).collect();
            assert!(image.memory.write_virt(p + 0x310, &128u32.to_le_bytes()));
            assert_eq!(registry_call(&mut image, "RegQueryValueExW", &[handle, p + 0x100, 0, p + 0x308, p + 0x400, p + 0x310]), 0);
            assert_eq!(win32_u32(&mut image, p + 0x308), 1);
            assert_eq!(win32_u32(&mut image, p + 0x310) as usize, expected.len());
            let mut returned = vec![0; expected.len()];
            assert_eq!(image.memory.read_virt(p + 0x400, &mut returned), expected.len());
            assert_eq!(returned, expected);
            assert_eq!(registry_call(&mut image, "RegCloseKey", &[handle]), 0);
        }
    }
}

#[test]
fn mounted_registry_imports_the_full_fonts_key() {
    use arch::common::btl::pe::win32::RegistryStore;

    let mut store = RegistryStore::new();
    let path = r"Microsoft\Windows NT\CurrentVersion\Fonts";
    let values = (0..1091).map(|index| (format!("Font {index}"), 1, vec![0, 0]));
    store.import_software_key(path, "", values).unwrap();
    let mut output = Vec::new();
    store
        .desktop_access(b"alice", false, |state| {
            state.desktop_snapshot(2, &format!(r"Software\{path}"), &mut output)
        })
        .unwrap();
    assert_eq!(u32::from_le_bytes(output[4..8].try_into().unwrap()), 1091);
}

#[test]
fn mounted_registry_shares_across_processes_enforces_sid_and_machine_writes() {
    use arch::common::btl::{nt61::RegistryAccess, pe::win32::RegistryStore};

    struct MountedRegistry {
        tree: RegistryStore,
        sid: &'static [u8],
        admin: bool,
    }
    impl GuestServices for MountedRegistry {
        fn registry_access(&mut self, access: &mut RegistryAccess<'_>) -> Result<(), u32> {
            access(&mut self.tree, self.sid, self.admin);
            Ok(())
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }
    fn reg(image: &mut GuestImage, host: &mut MountedRegistry, name: &str, args: &[u64]) -> u64 {
        assert_eq!(
            win32_call_with_services(image, "advapi32.dll", name, args, host),
            ImageRunResult::Yielded,
            "{name}"
        );
        image.thread.context.reg(X86Reg::Rax)
    }

    const HKCU: u64 = 0x8000_0001;
    const HKLM: u64 = 0x8000_0002;
    const SID_A: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    const SID_B: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 22, 0, 0, 0];
    let mut host = MountedRegistry { tree: RegistryStore::new(), sid: SID_A, admin: true };
    for (root, flag) in [(HKLM, 0x100), (HKCU, 0)] {
        let mut writer = registry_image(false);
        let p = writer.thread.context.reg(X86Reg::Rsp) - 0x1800;
        registry_text(&mut writer, p, "Software\\SharedFixture", true);
        assert_eq!(reg(&mut writer, &mut host, "RegCreateKeyExW", &[root, p, 0, 0, 0, flag | 3, 0, p + 256, 0]), 0);
        let writer_handle = registry_handle(&mut writer, p + 256, false);
        assert!(writer.memory.write_virt(p + 260, &73u32.to_le_bytes()));
        assert_eq!(reg(&mut writer, &mut host, "RegSetValueExW", &[writer_handle, 0, 0, 4, p + 260, 4]), 0);
        drop(writer);

        let mut reader = registry_image(true);
        let p = reader.thread.context.reg(X86Reg::Rsp) - 0x1800;
        registry_text(&mut reader, p, "Software\\SharedFixture", true);
        assert_eq!(reg(&mut reader, &mut host, "RegCloseKey", &[writer_handle]), 6);
        host.admin = false;
        assert_eq!(reg(&mut reader, &mut host, "RegOpenKeyExW", &[root, p, 0, 1, p + 256]), 0);
        let reader_handle = registry_handle(&mut reader, p + 256, true);
        assert!(reader.memory.write_virt(p + 272, &4u32.to_le_bytes()));
        assert_eq!(reg(&mut reader, &mut host, "RegQueryValueExW", &[reader_handle, 0, 0, 0, p + 276, p + 272]), 0);
        assert_eq!(win32_u32(&mut reader, p + 276), 73);
        if root == HKLM {
            assert_eq!(reg(&mut reader, &mut host, "RegOpenKeyExW", &[root, p, 0, 0x201, p + 256]), 2);
            assert_eq!(reg(&mut reader, &mut host, "RegOpenKeyExW", &[root, p, 0, 2, p + 256]), 5);
            assert_eq!(reg(&mut reader, &mut host, "RegDeleteKeyW", &[root, p]), 5);
        } else {
            host.sid = SID_B;
            assert_eq!(reg(&mut reader, &mut host, "RegOpenKeyExW", &[root, p, 0, 1, p + 256]), 2);
            assert_eq!(reg(&mut reader, &mut host, "RegQueryValueExW", &[reader_handle, 0, 0, 0, p + 276, p + 272]), 6);
            host.sid = SID_A;
            assert_eq!(reg(&mut reader, &mut host, "RegDeleteKeyW", &[root, p]), 0);
            assert_eq!(reg(&mut reader, &mut host, "RegQueryValueExW", &[reader_handle, 0, 0, 0, p + 276, p + 272]), 1018);
        }
    }
}

#[test]
fn registry_gateway_lstatus_data_sizes_default_values_and_aw_conversion() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
            registry_text(&mut image, p, "Software\\RegistryFixture", wide);
            let root = if x64 {
                0xffff_ffff_8000_0001
            } else {
                0x8000_0001
            };
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1248]);
            let h = registry_create(&mut image, root, p, p + 0x300, 0xf003f, wide);
            assert_eq!(win32_u32(&mut image, p + 0x308), 1);
            let set = if wide {
                "RegSetValueExW"
            } else {
                "RegSetValueExA"
            };
            let query = if wide {
                "RegQueryValueExW"
            } else {
                "RegQueryValueExA"
            };
            registry_text(&mut image, p + 0x100, "abc", wide);
            assert_eq!(
                registry_call(
                    &mut image,
                    set,
                    &[h, 0, 0, 1, p + 0x100, if wide { 8 } else { 4 }]
                ),
                0
            );
            assert_eq!(
                registry_call(&mut image, query, &[h, 0, 0, p + 0x320, 0, p + 0x324]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x320), 1);
            assert_eq!(win32_u32(&mut image, p + 0x324), if wide { 8 } else { 4 });
            assert!(image.memory.write_virt(p + 0x324, &1u32.to_le_bytes()));
            assert!(image.memory.write_virt(p + 0x400, &[0x55; 16]));
            assert_eq!(
                registry_call(&mut image, query, &[h, 0, 0, 0, p + 0x400, p + 0x324]),
                234
            );
            let mut unchanged = [0; 16];
            assert_eq!(image.memory.read_virt(p + 0x400, &mut unchanged), 16);
            assert_eq!(unchanged, [0x55; 16]);
            // Query through the opposite character ABI converts the stored strings.
            assert!(image.memory.write_virt(p + 0x324, &16u32.to_le_bytes()));
            let opposite = if wide {
                "RegQueryValueExA"
            } else {
                "RegQueryValueExW"
            };
            assert_eq!(
                registry_call(&mut image, opposite, &[h, 0, 0, 0, p + 0x400, p + 0x324]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x324), if wide { 4 } else { 8 });
            assert_eq!(registry_call(&mut image, query, &[h, 0, 1, 0, 0, 0]), 87);
            assert_eq!(registry_call(&mut image, "RegFlushKey", &[h]), 120);
            assert_eq!(
                win32_value(&mut image, "kernel32.dll", "GetLastError", &[]),
                0x1248,
                "LSTATUS failures preserve LastError"
            );
            assert_eq!(registry_call(&mut image, "RegCloseKey", &[h]), 0);
            assert_eq!(registry_call(&mut image, "RegCloseKey", &[h]), 6);
        }
    }
}
#[test]
fn registry_rights_case_insensitive_names_deletion_and_stale_handles() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
        registry_text(&mut image, p, "Software\\CaseFixture", true);
        let h = registry_create(&mut image, 0x80000001, p, p + 0x300, 0xf003f, true);
        registry_text(&mut image, p, "software\\casefixture", true);
        assert_eq!(
            registry_call(
                &mut image,
                "RegOpenKeyExW",
                &[0x80000001, p, 0, 0x20019, p + 0x310]
            ),
            0
        );
        let ro = registry_handle(&mut image, p + 0x310, x64);
        assert_eq!(
            registry_call(&mut image, "RegSetValueExW", &[ro, 0, 0, 3, 0, 0]),
            5
        );
        assert_eq!(registry_call(&mut image, "RegDeleteValueW", &[ro, 0]), 5);
        assert_eq!(
            registry_call(&mut image, "RegSetValueExW", &[h, 0, 0, 3, 0, 0]),
            0
        );
        assert_eq!(
            registry_call(&mut image, "RegDeleteKeyW", &[0x80000001, p]),
            0
        );
        assert_eq!(
            registry_call(&mut image, "RegQueryValueExW", &[h, 0, 0, 0, 0, p + 0x340]),
            1018
        );
        assert_eq!(
            registry_call(&mut image, "RegSetValueExW", &[ro, 0, 0, 3, 0, 0]),
            1018
        );
        assert_eq!(
            registry_call(&mut image, "RegOpenKeyW", &[0x80000001, p, p + 0x330]),
            2
        );
        let fresh = registry_create(&mut image, 0x80000001, p, p + 0x330, 0xf003f, true);
        assert_ne!(fresh, h);
        assert_eq!(
            registry_call(
                &mut image,
                "RegQueryValueExW",
                &[fresh, 0, 0, 0, 0, p + 0x340]
            ),
            2,
            "recreation cannot resurrect deleted values"
        );
        assert_eq!(registry_call(&mut image, "RegCloseKey", &[h]), 0);
        assert_eq!(registry_call(&mut image, "RegCloseKey", &[ro]), 0);
        assert_eq!(registry_call(&mut image, "RegCloseKey", &[0x12345678]), 6);
    }
}
#[test]
fn registry_open_current_user_returns_a_closable_handle_with_requested_rights() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let output = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
        let current_user = 0x80000001;
        assert_eq!(registry_call(&mut image, "RegSetValueExW", &[current_user, 0, 0, 3, 0, 0]), 0);
        assert_eq!(registry_call(&mut image, "RegOpenCurrentUser", &[0x20019 | 0x200, output]), 0);
        let handle = registry_handle(&mut image, output, x64);
        assert_ne!(handle, current_user);
        assert_eq!(registry_call(&mut image, "RegQueryValueExW", &[handle, 0, 0, 0, 0, output + 8]), 0);
        assert_eq!(registry_call(&mut image, "RegSetValueExW", &[handle, 0, 0, 3, 0, 0]), 5);
        assert_eq!(registry_call(&mut image, "RegOpenCurrentUser", &[0x300, output]), 87);
        assert_eq!(registry_handle(&mut image, output, x64), handle);
        assert_eq!(registry_call(&mut image, "RegCloseKey", &[handle]), 0);
        assert_eq!(registry_call(&mut image, "RegCloseKey", &[handle]), 6);
    }
}

#[test]
fn registry_views_are_handle_bound_hkcu_shared_and_process_private() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
        registry_text(&mut image, p, "Software\\ViewFixture", false);
        let h32 = registry_create(&mut image, 0x80000002, p, p + 0x300, 0xf003f | 0x200, false);
        assert_eq!(
            registry_call(&mut image, "RegSetValueExA", &[h32, 0, 0, 3, 0, 0]),
            0
        );
        assert_eq!(
            registry_call(
                &mut image,
                "RegOpenKeyExA",
                &[0x80000002, p, 0, 0x20019 | 0x100, p + 0x310]
            ),
            2
        );
        let h64 = registry_create(&mut image, 0x80000002, p, p + 0x310, 0xf003f | 0x100, false);
        assert_eq!(
            registry_call(
                &mut image,
                "RegQueryValueExA",
                &[h64, 0, 0, 0, 0, p + 0x340]
            ),
            2
        );
        assert_eq!(
            registry_call(
                &mut image,
                "RegQueryValueExA",
                &[h32, 0, 0, 0, 0, p + 0x340]
            ),
            0
        );
        assert_eq!(
            registry_call(
                &mut image,
                "RegOpenKeyExA",
                &[0x80000002, p, 0, 0x20019 | 0x300, p + 0x320]
            ),
            87
        );
        let user = registry_create(&mut image, 0x80000001, p, p + 0x320, 0xf003f | 0x200, false);
        assert_eq!(
            registry_call(&mut image, "RegSetValueExA", &[user, 0, 0, 3, 0, 0]),
            0
        );
        assert_eq!(
            registry_call(
                &mut image,
                "RegOpenKeyExA",
                &[0x80000001, p, 0, 0x20019 | 0x100, p + 0x330]
            ),
            0
        );
        let user64 = registry_handle(&mut image, p + 0x330, x64);
        assert_eq!(
            registry_call(
                &mut image,
                "RegQueryValueExA",
                &[user64, 0, 0, 0, 0, p + 0x340]
            ),
            0
        );
        let mut other = registry_image(x64);
        let q = other.thread.context.reg(X86Reg::Rsp) - 0x1800;
        registry_text(&mut other, q, "Software\\ViewFixture", false);
        assert_eq!(
            registry_call(
                &mut other,
                "RegOpenKeyExA",
                &[0x80000001, q, 0, 0x20019, q + 0x300]
            ),
            2
        );
        assert_eq!(
            registry_call(
                &mut image,
                "RegOpenKeyExA",
                &[0x1234_0000_8000_0001, p, 0, 0x20019, p + 0x330]
            ),
            if x64 { 6 } else { 0 },
            "x86 ABI truncates arguments before validating pseudo-handles"
        );
    }
}
#[test]
fn registry_view_exceptions_use_sp1_name_comparison() {
    for x64 in [false, true] {
        let mut image = registry_image(x64);
        let buffer = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
        for (path, expected) in [("NetworkCards", 0), ("NetworKCards", 2), ("NetworkCardsExtra", 2)] {
            let path = format!("SoFTware\\Microsoft\\Windows NT\\CurrentVersion\\{path}");
            registry_text(&mut image, buffer, &path, true);
            let key = registry_create(&mut image, 0x80000002, buffer, buffer + 0x300, 0xf003f | 0x200, true);
            assert_eq!(registry_call(&mut image, "RegCloseKey", &[key]), 0);
            assert_eq!(registry_call(&mut image, "RegOpenKeyExW",
                &[0x80000002, buffer, 0, 0x20019 | 0x100, buffer + 0x310]), expected, "{path}");
        }
    }
}

#[test]
fn registry_enum_info_nested_delete_and_no_more_items() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
            registry_text(&mut image, p, "Software\\EnumFixture", wide);
            let h = registry_create(&mut image, 0x80000001, p, p + 0x300, 0xf003f, wide);
            registry_text(&mut image, p + 0x100, "Child", wide);
            let child = registry_create(&mut image, h, p + 0x100, p + 0x310, 0xf003f, wide);
            registry_text(&mut image, p + 0x180, "value", wide);
            let set = if wide {
                "RegSetValueExW"
            } else {
                "RegSetValueExA"
            };
            assert_eq!(
                registry_call(&mut image, set, &[h, p + 0x180, 0, 4, p + 0x300, 4]),
                0
            );
            let info = if wide {
                "RegQueryInfoKeyW"
            } else {
                "RegQueryInfoKeyA"
            };
            assert_eq!(
                registry_call(
                    &mut image,
                    info,
                    &[
                        h,
                        0,
                        0,
                        0,
                        p + 0x340,
                        p + 0x344,
                        0,
                        p + 0x348,
                        p + 0x34c,
                        p + 0x350,
                        0,
                        p + 0x360
                    ]
                ),
                0
            );
            for (o, v) in [(0x340, 1), (0x344, 5), (0x348, 1), (0x34c, 5), (0x350, 4)] {
                assert_eq!(win32_u32(&mut image, p + o), v)
            }
            let ek = if wide {
                "RegEnumKeyExW"
            } else {
                "RegEnumKeyExA"
            };
            assert!(image.memory.write_virt(p + 0x354, &5u32.to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, ek, &[h, 0, p + 0x400, p + 0x354, 0, 0, 0, 0]),
                234
            );
            assert!(image.memory.write_virt(p + 0x354, &6u32.to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, ek, &[h, 0, p + 0x400, p + 0x354, 0, 0, 0, 0]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x354), 5);
            assert_eq!(
                registry_call(&mut image, ek, &[h, 1, p + 0x400, p + 0x354, 0, 0, 0, 0]),
                259
            );
            let ev = if wide {
                "RegEnumValueW"
            } else {
                "RegEnumValueA"
            };
            assert!(image.memory.write_virt(p + 0x354, &16u32.to_le_bytes()));
            assert!(image.memory.write_virt(p + 0x358, &4u32.to_le_bytes()));
            assert_eq!(
                registry_call(
                    &mut image,
                    ev,
                    &[
                        h,
                        0,
                        p + 0x400,
                        p + 0x354,
                        0,
                        p + 0x35c,
                        p + 0x500,
                        p + 0x358
                    ]
                ),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x35c), 4);
            let del = if wide {
                "RegDeleteKeyW"
            } else {
                "RegDeleteKeyA"
            };
            assert_eq!(
                registry_call(&mut image, del, &[0x80000001, p]),
                5,
                "nonrecursive delete refuses children"
            );
            let tree = if wide {
                "RegDeleteTreeW"
            } else {
                "RegDeleteTreeA"
            };
            assert_eq!(registry_call(&mut image, tree, &[h, 0]), 0);
            assert_eq!(
                registry_call(&mut image, ek, &[h, 0, p + 0x400, p + 0x354, 0, 0, 0, 0]),
                259
            );
            assert_eq!(
                registry_call(
                    &mut image,
                    ev,
                    &[child, 0, p + 0x400, p + 0x354, 0, 0, 0, 0]
                ),
                1018
            );
            assert_eq!(registry_call(&mut image, del, &[0x80000001, p]), 0);
        }
    }
}
#[test]
fn registry_get_value_terminates_strings_filters_and_zeroes_on_failure() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
            registry_text(&mut image, p, "Software\\GetFixture", wide);
            let h = registry_create(&mut image, 0x80000001, p, p + 0x300, 0xf003f, wide);
            registry_text(&mut image, p + 0x100, "ab", wide);
            let unit = if wide { 2 } else { 1 };
            let set = if wide {
                "RegSetValueExW"
            } else {
                "RegSetValueExA"
            };
            let get = if wide { "RegGetValueW" } else { "RegGetValueA" };
            assert_eq!(
                registry_call(&mut image, set, &[h, 0, 0, 1, p + 0x100, 2 * unit]),
                0
            );
            assert_eq!(
                registry_call(&mut image, get, &[h, 0, 0, 2, 0, 0, p + 0x340]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x340), 3 * unit as u32);
            assert!(image
                .memory
                .write_virt(p + 0x340, &(2 * unit as u32).to_le_bytes()));
            assert!(image.memory.write_virt(p + 0x400, &[0x55; 16]));
            assert_eq!(
                registry_call(
                    &mut image,
                    get,
                    &[h, 0, 0, 0x2000_0002, 0, p + 0x400, p + 0x340]
                ),
                234
            );
            let mut zero = vec![0x55; 2 * unit as usize];
            assert_eq!(image.memory.read_virt(p + 0x400, &mut zero), zero.len());
            assert!(zero.iter().all(|b| *b == 0));
            assert!(image.memory.write_virt(p + 0x340, &16u32.to_le_bytes()));
            assert_eq!(
                registry_call(
                    &mut image,
                    get,
                    &[h, 0, 0, 2, p + 0x344, p + 0x400, p + 0x340]
                ),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x340), 3 * unit as u32);
            assert_eq!(
                registry_call(&mut image, get, &[h, 0, 0, 0x10, 0, 0, p + 0x340]),
                1630
            );
            assert_eq!(registry_call(&mut image, set, &[h, 0, 0, 7, 0, 0]), 0);
            assert_eq!(
                registry_call(&mut image, get, &[h, 0, 0, 0x20, 0, 0, p + 0x340]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x340), 2 * unit as u32);
            assert_eq!(
                registry_call(&mut image, set, &[h, 0, 0, 3, 0, 1024 * 1024 + 1]),
                87
            );
        }
    }
}

#[test]
fn registry_legacy_defaults_use_nul_strings_byte_counts_and_plain_enum() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x2000;
            registry_text(&mut image, p, "Software\\LegacyFixture", wide);
            registry_text(&mut image, p + 0x100, "legacy-data", wide);
            let set = if wide { "RegSetValueW" } else { "RegSetValueA" };
            let query = if wide {
                "RegQueryValueW"
            } else {
                "RegQueryValueA"
            };
            let enumeration = if wide { "RegEnumKeyW" } else { "RegEnumKeyA" };
            // cbData is ignored, even zero or an intentionally incorrect length.
            assert_eq!(
                registry_call(&mut image, set, &[0x80000001, p, 1, p + 0x100, 0]),
                0
            );
            assert_eq!(
                registry_call(&mut image, query, &[0x80000001, p, 0, p + 0x300]),
                0
            );
            let bytes = if wide { 24 } else { 12 };
            assert_eq!(win32_u32(&mut image, p + 0x300), bytes);
            assert!(image.memory.write_virt(p + 0x300, &1u32.to_le_bytes()));
            assert!(image.memory.write_virt(p + 0x400, &[0x55; 32]));
            assert_eq!(
                registry_call(&mut image, query, &[0x80000001, p, p + 0x400, p + 0x300]),
                234
            );
            let mut unchanged = [0; 32];
            assert_eq!(image.memory.read_virt(p + 0x400, &mut unchanged), 32);
            assert_eq!(unchanged, [0x55; 32]);
            assert_eq!(win32_u32(&mut image, p + 0x300), bytes);
            assert_eq!(
                registry_call(&mut image, query, &[0x80000001, p, p + 0x400, p + 0x300]),
                0
            );
            assert_eq!(
                registry_call(&mut image, set, &[0x80000001, p, 3, p + 0x100, 12]),
                87
            );
            assert_eq!(
                registry_call(&mut image, set, &[0x80000001, p, 1, 0, 12]),
                87
            );
            let h = registry_create(&mut image, 0x80000001, p, p + 0x310, 0xf003f, wide);
            registry_text(&mut image, p + 0x100, "replacement", wide);
            assert_eq!(registry_call(&mut image, set, &[h, 0, 1, p + 0x100, 1]), 0);
            assert!(image.memory.write_virt(p + 0x300, &64u32.to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, query, &[h, 0, p + 0x400, p + 0x300]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x300), bytes);
            registry_text(&mut image, p + 0x180, "Child", wide);
            let child = registry_create(&mut image, h, p + 0x180, p + 0x320, 0xf003f, wide);
            assert_eq!(
                registry_call(&mut image, enumeration, &[h, 0, p + 0x500, 5]),
                234
            );
            assert_eq!(
                registry_call(&mut image, enumeration, &[h, 0, p + 0x500, 6]),
                0
            );
            assert_eq!(
                registry_call(&mut image, enumeration, &[h, 1, p + 0x500, 6]),
                259
            );
            assert_eq!(
                registry_call(&mut image, query, &[child, 0, 0, p + 0x300]),
                0
            );
            assert_eq!(
                win32_u32(&mut image, p + 0x300),
                if wide { 2 } else { 1 },
                "missing legacy default is an empty string"
            );
            let ex = if wide {
                "RegSetValueExW"
            } else {
                "RegSetValueExA"
            };
            assert_eq!(registry_call(&mut image, ex, &[child, 0, 0, 3, 0, 0]), 0);
            assert_eq!(
                registry_call(&mut image, query, &[child, 0, 0, p + 0x300]),
                13,
                "legacy query rejects a non-REG_SZ default"
            );
        }
    }
}

#[test]
fn registry_multiple_values_uses_guest_valent_layout_real_pointers_and_atomic_output() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x3000;
            registry_text(&mut image, p, "Software\\MultipleFixture", wide);
            let h = registry_create(&mut image, 0x80000001, p, p + 0x300, 0xf003f, wide);
            let set = if wide {
                "RegSetValueExW"
            } else {
                "RegSetValueExA"
            };
            let query = if wide {
                "RegQueryMultipleValuesW"
            } else {
                "RegQueryMultipleValuesA"
            };
            registry_text(&mut image, p + 0x100, "named", wide);
            registry_text(&mut image, p + 0x180, "abcd", wide);
            assert_eq!(
                registry_call(&mut image, set, &[h, 0, 0, 3, p + 0x180, 3]),
                0
            );
            assert_eq!(
                registry_call(
                    &mut image,
                    set,
                    &[h, p + 0x100, 0, 1, p + 0x180, if wide { 10 } else { 5 }]
                ),
                0
            );
            let list = p + 0x400;
            let data = p + 0x600;
            let size = p + 0x380;
            let stride = if x64 { 32usize } else { 16usize };
            let width = if x64 { 8usize } else { 4usize };
            let ptr_off = if x64 { 16 } else { 8 };
            let type_off = if x64 { 24 } else { 12 };
            let mut entries = vec![0x55; stride * 2];
            entries[..width].fill(0);
            entries[stride..stride + width].copy_from_slice(&(p + 0x100).to_le_bytes()[..width]);
            assert!(image.memory.write_virt(list, &entries));
            assert!(image.memory.write_virt(size, &0u32.to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, query, &[h, list, 2, 0, size]),
                234
            );
            let total = 3 + if wide { 10 } else { 5 };
            assert_eq!(win32_u32(&mut image, size), total);
            let mut unchanged = vec![0; stride * 2];
            assert_eq!(
                image.memory.read_virt(list, &mut unchanged),
                unchanged.len()
            );
            assert_eq!(
                unchanged, entries,
                "size query does not publish partial VALENT metadata"
            );
            assert!(image.memory.write_virt(data, &[0x66; 32]));
            assert!(image.memory.write_virt(size, &(total - 1).to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, query, &[h, list, 2, data, size]),
                234
            );
            let mut unchanged_data = [0; 32];
            assert_eq!(image.memory.read_virt(data, &mut unchanged_data), 32);
            assert_eq!(unchanged_data, [0x66; 32]);
            assert_eq!(
                registry_call(&mut image, query, &[h, list, 2, data, size]),
                0
            );
            assert_eq!(win32_u32(&mut image, list + width as u64), 3);
            assert_eq!(registry_handle(&mut image, list + ptr_off, x64), data);
            assert_eq!(win32_u32(&mut image, list + type_off), 3);
            assert_eq!(
                win32_u32(&mut image, list + stride as u64 + width as u64),
                if wide { 10 } else { 5 }
            );
            assert_eq!(
                registry_handle(&mut image, list + stride as u64 + ptr_off, x64),
                data + 3
            );
            assert_eq!(win32_u32(&mut image, list + stride as u64 + type_off), 1);
            let mut first = [0; 3];
            assert_eq!(image.memory.read_virt(data, &mut first), 3);
            let expected = if wide {
                [b'a', 0, b'b']
            } else {
                [b'a', b'b', b'c']
            };
            assert_eq!(first, expected);
            // Missing later values leave all earlier entries and data untouched.
            registry_text(&mut image, p + 0x100, "missing", wide);
            assert!(image.memory.write_virt(list, &entries));
            assert!(image.memory.write_virt(data, &[0x66; 32]));
            assert!(image.memory.write_virt(size, &32u32.to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, query, &[h, list, 2, data, size]),
                2
            );
            assert_eq!(win32_u32(&mut image, size), 32);
            assert_eq!(
                image.memory.read_virt(list, &mut unchanged),
                unchanged.len()
            );
            assert_eq!(unchanged, entries);
            assert_eq!(image.memory.read_virt(data, &mut unchanged_data), 32);
            assert_eq!(unchanged_data, [0x66; 32]);
            assert_eq!(
                registry_call(&mut image, query, &[h, list, 0, data, size]),
                87
            );
            assert_eq!(
                registry_call(&mut image, query, &[h, list, 0xffff_ffff, data, size]),
                8
            );
        }
    }
}

#[test]
fn registry_key_value_helpers_validate_before_creation_and_obey_handle_views() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x2400;
            let set = if wide {
                "RegSetKeyValueW"
            } else {
                "RegSetKeyValueA"
            };
            let delete = if wide {
                "RegDeleteKeyValueW"
            } else {
                "RegDeleteKeyValueA"
            };
            let query = if wide {
                "RegQueryValueExW"
            } else {
                "RegQueryValueExA"
            };
            let open = if wide {
                "RegOpenKeyExW"
            } else {
                "RegOpenKeyExA"
            };
            registry_text(&mut image, p, "Software\\KeyValueFixture", wide);
            let h32 = registry_create(&mut image, 0x80000002, p, p + 0x300, 0xf003f | 0x200, wide);
            let h64 = registry_create(&mut image, 0x80000002, p, p + 0x310, 0xf003f | 0x100, wide);
            registry_text(&mut image, p + 0x100, "Child", wide);
            registry_text(&mut image, p + 0x180, "Named", wide);
            registry_text(&mut image, p + 0x200, "Data", wide);
            assert_eq!(
                registry_call(
                    &mut image,
                    set,
                    &[h32, p + 0x100, p + 0x180, 3, 0xdead_0000, 4]
                ),
                998
            );
            assert_eq!(
                registry_call(&mut image, open, &[h32, p + 0x100, 0, 0x20019, p + 0x320]),
                2,
                "bad input must not create a key"
            );
            let cb = if wide { 10 } else { 5 };
            // DWORD scalars ignore the upper register bits in the x64 ABI.
            assert_eq!(
                registry_call(
                    &mut image,
                    set,
                    &[
                        h32,
                        p + 0x100,
                        p + 0x180,
                        0x1234_0000_0001,
                        p + 0x200,
                        0x1234_0000_0000 | cb
                    ]
                ),
                0
            );
            assert_eq!(
                registry_call(&mut image, open, &[h64, p + 0x100, 0, 0x20019, p + 0x320]),
                2
            );
            assert_eq!(
                registry_call(&mut image, open, &[h32, p + 0x100, 0, 0x20019, p + 0x320]),
                0
            );
            let child = registry_handle(&mut image, p + 0x320, x64);
            assert_eq!(
                registry_call(&mut image, query, &[child, p + 0x180, 0, 0, 0, p + 0x340]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x340), cb as u32);
            assert_eq!(
                registry_call(&mut image, set, &[child, 0, 0, 3, 0, 0]),
                5,
                "read-only input handle cannot set values"
            );
            assert_eq!(registry_call(&mut image, delete, &[child, 0, p + 0x180]), 5);
            assert_eq!(
                registry_call(&mut image, delete, &[h32, p + 0x100, p + 0x180]),
                0
            );
            assert_eq!(
                registry_call(&mut image, query, &[child, p + 0x180, 0, 0, 0, p + 0x340]),
                2
            );
            assert_eq!(
                registry_call(&mut image, delete, &[h32, p + 0x100, p + 0x180]),
                2
            );
            assert_eq!(registry_call(&mut image, set, &[h32, 0, 0, 3, 0, 0]), 0);
            assert_eq!(registry_call(&mut image, delete, &[h32, 0, 0]), 0);
            assert_eq!(registry_call(&mut image, delete, &[h32, 0, 0]), 2);
            assert_eq!(
                registry_call(
                    &mut image,
                    set,
                    &[h32, p + 0x100, 0, 1, p + 0x200, 1024 * 1024 + 1]
                ),
                87
            );
        }
    }
}

#[test]
fn registry_copy_tree_merges_values_subkeys_and_views_without_recursive_overlap() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let mut image = registry_image(x64);
            let p = image.thread.context.reg(X86Reg::Rsp) - 0x3000;
            let copy = if wide { "RegCopyTreeW" } else { "RegCopyTreeA" };
            let set = if wide {
                "RegSetKeyValueW"
            } else {
                "RegSetKeyValueA"
            };
            let open = if wide {
                "RegOpenKeyExW"
            } else {
                "RegOpenKeyExA"
            };
            let query = if wide {
                "RegQueryValueExW"
            } else {
                "RegQueryValueExA"
            };
            let source_name = if wide { "Software\\CopyÉtage" } else { "Software\\CopyFixture" };
            let alias_name = if wide { "Software\\copyétage" } else { "Software\\copyfixture" };
            registry_text(&mut image, p, source_name, wide);
            let source =
                registry_create(&mut image, 0x80000002, p, p + 0x300, 0xf003f | 0x200, wide);
            registry_text(&mut image, p, alias_name, wide);
            let destination =
                registry_create(&mut image, 0x80000002, p, p + 0x310, 0xf003f | 0x100, wide);
            registry_text(&mut image, p + 0x100, "Child\\Grandchild", wide);
            registry_text(&mut image, p + 0x180, "Named", wide);
            assert!(image
                .memory
                .write_virt(p + 0x200, &0x12345678u32.to_le_bytes()));
            assert_eq!(
                registry_call(&mut image, set, &[source, 0, 0, 4, p + 0x200, 4]),
                0
            );
            assert_eq!(
                registry_call(
                    &mut image,
                    set,
                    &[source, p + 0x100, p + 0x180, 4, p + 0x200, 4]
                ),
                0
            );
            assert_eq!(
                registry_call(&mut image, set, &[destination, 0, p + 0x180, 3, 0, 0]),
                0
            );
            assert_eq!(
                registry_call(&mut image, copy, &[source, 0, destination]),
                0,
                "copy uses source and destination handle views"
            );
            assert_eq!(
                registry_call(&mut image, query, &[destination, 0, 0, 0, 0, p + 0x340]),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x340), 4);
            assert_eq!(
                registry_call(
                    &mut image,
                    query,
                    &[destination, p + 0x180, 0, 0, 0, p + 0x340]
                ),
                0,
                "merge retains destination-only values"
            );
            assert_eq!(
                registry_call(
                    &mut image,
                    open,
                    &[destination, p + 0x100, 0, 0x20019, p + 0x320]
                ),
                0
            );
            let child = registry_handle(&mut image, p + 0x320, x64);
            assert!(image.memory.write_virt(p + 0x340, &4u32.to_le_bytes()));
            assert_eq!(
                registry_call(
                    &mut image,
                    query,
                    &[child, p + 0x180, 0, 0, p + 0x400, p + 0x340]
                ),
                0
            );
            assert_eq!(win32_u32(&mut image, p + 0x400), 0x12345678);
            assert_eq!(
                registry_call(&mut image, copy, &[source, 0, source]),
                0,
                "exact self-copy is finite and leaves state unchanged"
            );
            assert_eq!(
                registry_call(&mut image, copy, &[destination, 0, child]),
                5,
                "destination requires CREATE_SUB_KEY"
            );
            assert_eq!(
                registry_call(
                    &mut image,
                    open,
                    &[source, p + 0x100, 0, 0xf003f, p + 0x330]
                ),
                0
            );
            let writable_child = registry_handle(&mut image, p + 0x330, x64);
            assert_eq!(
                registry_call(&mut image, copy, &[source, 0, writable_child]),
                87,
                "descendant destination cannot recursively grow its own input"
            );
            registry_text(&mut image, p + 0x500, "Software", wide);
            let software = registry_create(&mut image, 0x80000002, p + 0x500, p + 0x580, 0xf003f | 0x200, wide);
            registry_text(&mut image, p + 0x500, alias_name.rsplit_once('\\').unwrap().1, wide);
            assert_eq!(registry_call(&mut image, copy, &[software, p + 0x500, writable_child]), 87,
                "overlap applies to case-insensitive paths in the same physical view");
            // Read-only source is valid; destination needs CREATE_SUB_KEY rather
            // than the SET_VALUE right needed by RegSetKeyValue.
            assert_eq!(
                registry_call(&mut image, open, &[source, 0, 0, 0x20019, p + 0x350]),
                0
            );
            let ro = registry_handle(&mut image, p + 0x350, x64);
            assert_eq!(
                registry_call(&mut image, open, &[destination, 0, 0, 4, p + 0x360]),
                0
            );
            let create_only = registry_handle(&mut image, p + 0x360, x64);
            assert_eq!(
                registry_call(&mut image, copy, &[ro, p + 0x100, create_only]),
                0
            );
            assert_eq!(
                registry_call(
                    &mut image,
                    query,
                    &[destination, p + 0x180, 0, 0, 0, p + 0x340]
                ),
                0
            );
            assert_eq!(
                win32_u32(&mut image, p + 0x340),
                4,
                "subkey copy merges that key's values into destination root"
            );
            assert_eq!(
                registry_call(&mut image, copy, &[source, 0xdead_0000, destination]),
                998
            );
            assert_eq!(
                registry_call(&mut image, copy, &[create_only, 0, destination]),
                5,
                "source requires KEY_READ"
            );
        }
    }
}

#[test]
fn registry_notify_filters_shared_changes_and_completes_once() {
    use arch::common::btl::{nt61::RegistryAccess, pe::win32::RegistryStore};

    struct Host {
        store: RegistryStore,
        sid: &'static [u8],
        signaled: bool,
    }
    impl GuestServices for Host {
        fn registry_access(&mut self, access: &mut RegistryAccess<'_>) -> Result<(), u32> {
            access(&mut self.store, self.sid, true);
            Ok(())
        }
        fn validate_wait_event(&self, handle: u64) -> Result<(), u32> {
            if handle == 4 { Ok(()) } else { Err(0xc0000008) }
        }
        fn change_event(&mut self, handle: u64, signal: bool) -> Result<(), u32> {
            self.validate_wait_event(handle)?;
            self.signaled = signal;
            Ok(())
        }
        fn call(&mut self, _: GuestAbi, _: Service, _: &[u64], _: &mut dyn GuestMemory) -> ServiceResult {
            unreachable!()
        }
    }

    for x64 in [false, true] {
        let mut host = Host { store: RegistryStore::new(), sid: b"alice", signaled: false };
        let mut reader = registry_image(x64);
        let mut writer = registry_image(!x64);
        let reg = |image: &mut GuestImage, host: &mut Host, name, args: &[u64]| {
            assert_eq!(win32_call_with_services(image, "advapi32.dll", name, args, host),
                ImageRunResult::Yielded, "{name}");
            image.thread.context.reg(X86Reg::Rax)
        };
        let setup = |image: &mut GuestImage, host: &mut Host, subkey, rights| {
            let data = image.thread.context.reg(X86Reg::Rsp) - 0x1800;
            registry_text(image, data, subkey, true);
            assert_eq!(reg(image, host, "RegCreateKeyExW",
                &[0x8000_0001, data, 0, 0, 0, rights, 0, data + 0x100, 0]), 0);
            let handle = registry_handle(image, data + 0x100, image.thread.context.mode == DecodeMode::X64);
            (handle, data + 0x200)
        };
        let (key, _) = setup(&mut reader, &mut host, "Software\\Watched", 0x10);
        let (read_only, _) = setup(&mut reader, &mut host, "Software\\Watched", 1);
        let (child, data) = setup(&mut writer, &mut host, "Software\\Watched\\Child", 2);
        win32_value(&mut reader, "kernel32.dll", "SetLastError", &[0x1248]);
        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[read_only, 1, 4, 4, 1]), 5);
        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[key, 1, 0, 4, 1]), 87);
        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[key, 1, 4, 5, 1]), 6);
        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[key, 1, 4, 4, 1]), 0);

        let poll = |image: &mut GuestImage, host: &mut Host| {
            assert_eq!(win32_call_with_services(image, "kernel32.dll", "GetLastError", &[], host),
                ImageRunResult::Yielded);
            assert_eq!(image.thread.context.reg(X86Reg::Rax), 0x1248);
        };
        setup(&mut writer, &mut host, "Software\\Watched\\Other", 2);
        poll(&mut reader, &mut host);
        assert!(!host.signaled, "name change must not complete a value watch");
        host.sid = b"bob";
        let (other_user, other_data) = setup(&mut writer, &mut host, "Software\\Watched\\Child", 2);
        assert_eq!(reg(&mut writer, &mut host, "RegSetValueExW", &[other_user, 0, 0, 4, other_data, 4]), 0);
        host.sid = b"alice";
        poll(&mut reader, &mut host);
        assert!(!host.signaled, "a different SID's HKCU tree must not signal");

        assert_eq!(reg(&mut writer, &mut host, "RegSetValueExW", &[child, 0, 0, 4, data, 4]), 0);
        poll(&mut reader, &mut host);
        assert!(host.signaled, "a value change under a watched subtree must signal");
        host.signaled = false;
        assert_eq!(reg(&mut writer, &mut host, "RegDeleteValueW", &[child, 0]), 0);
        poll(&mut reader, &mut host);
        assert!(!host.signaled, "the registration must complete only once");

        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[key, 1, 4, 4, 1]), 0);
        assert_eq!(reg(&mut reader, &mut host, "RegCloseKey", &[key]), 0);
        poll(&mut reader, &mut host);
        assert!(host.signaled, "closing the watched key must signal");

        let (sync_key, _) = setup(&mut reader, &mut host, "Software\\Watched", 0x10);
        let event_name = reader.thread.context.reg(X86Reg::Rsp) - 0x1000;
        registry_text(&mut reader, event_name, "registry-watch", true);
        let event = win32_value(&mut reader, "kernel32.dll", "CreateEventW", &[0, 0, 1, event_name]);
        let waiter = win32_value(&mut reader, "kernel32.dll", "OpenEventW", &[0x0010_0000, 0, event_name]);
        assert_ne!(event, 0);
        assert_ne!(waiter, 0);
        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[sync_key, 1, 4, waiter, 1]), 5);
        assert_eq!(reg(&mut reader, &mut host, "RegNotifyChangeKeyValue", &[sync_key, 1, 4, event, 1]), 0);
        let wait = |reader: &mut GuestImage, host: &mut Host| {
            assert_eq!(win32_call_with_services(reader, "kernel32.dll", "WaitForSingleObject",
                &[waiter, 0], host), ImageRunResult::Yielded);
            reader.thread.context.reg(X86Reg::Rax)
        };
        assert_eq!(wait(&mut reader, &mut host), 258);
        assert_eq!(reg(&mut writer, &mut host, "RegSetValueExW", &[child, 0, 0, 4, data, 4]), 0);
        assert_eq!(wait(&mut reader, &mut host), 0);
        assert_eq!(wait(&mut reader, &mut host), 258);
        assert_eq!(win32_call_with_services(&mut reader, "advapi32.dll", "RegNotifyChangeKeyValue",
            &[sync_key, 0, 1, 0, 0], &mut host), ImageRunResult::Yielded);
        assert_eq!(reader.thread_progress().next().unwrap().state, "waiting");
        setup(&mut writer, &mut host, "Software\\Watched\\NewChild", 2);
        assert_eq!(reader.run(4, &mut host), ImageRunResult::Yielded);
        assert_eq!(reader.thread.context.reg(X86Reg::Rax), 0);
        assert_eq!(reader.thread_progress().next().unwrap().state, "runnable");
    }
}
