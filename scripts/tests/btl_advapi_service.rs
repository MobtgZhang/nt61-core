// SCM tests invoke the production gateway, never native host service APIs.
fn scm_text(image: &mut GuestImage, p: u64, text: &str, wide: bool) {
    let data: Vec<u8> = if wide {
        text.encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        let mut d = text.as_bytes().to_vec();
        d.push(0);
        d
    };
    assert!(image.memory.write_virt(p, &data));
}
fn scm_api(image: &mut GuestImage, name: &str, args: &[u64]) -> u64 {
    win32_value(image, "advapi32.dll", name, args)
}
fn scm_error(image: &mut GuestImage) -> u64 {
    win32_value(image, "kernel32.dll", "GetLastError", &[])
}
fn scm_word(image: &mut GuestImage, p: u64, x64: bool) -> u64 {
    let mut b = [0u8; 8];
    let w = if x64 { 8 } else { 4 };
    assert_eq!(image.memory.read_virt(p, &mut b[..w]), w);
    u64::from_le_bytes(b)
}
fn scm_read_text(image: &mut GuestImage, mut p: u64, wide: bool) -> String {
    let mut units = Vec::new();
    loop {
        let mut b = [0u8; 2];
        let w = if wide { 2 } else { 1 };
        assert_eq!(image.memory.read_virt(p, &mut b[..w]), w);
        let v = u16::from_le_bytes(b);
        if v == 0 {
            break;
        }
        units.push(v);
        p += w as u64;
        assert!(units.len() < 500);
    }
    String::from_utf16(&units).unwrap()
}
fn scm_fixture(x64: bool, wide: bool) -> (GuestImage, u64, u64, u64) {
    let mut image = win32_image(x64);
    let sp = image.thread.context.reg(X86Reg::Rsp) - 0x100;
    image.thread.context.set_reg(X86Reg::Rsp, sp);
    let p = sp - 0x1800;
    scm_text(&mut image, p, "SampleSvc", wide);
    scm_text(&mut image, p + 0x100, "Sample Service", wide);
    scm_text(&mut image, p + 0x200, "C:\\sample.exe", wide);
    let manager = scm_api(
        &mut image,
        if wide {
            "OpenSCManagerW"
        } else {
            "OpenSCManagerA"
        },
        &[0, 0, 0xf003f],
    );
    assert_ne!(manager, 0);
    let service = scm_api(
        &mut image,
        if wide {
            "CreateServiceW"
        } else {
            "CreateServiceA"
        },
        &[
            manager,
            p,
            p + 0x100,
            0xf01ff,
            0x10,
            3,
            1,
            p + 0x200,
            0,
            0,
            0,
            0,
            0,
        ],
    );
    assert_ne!(service, 0);
    (image, p, manager, service)
}

#[test]
fn advapi_scm_config_layout_status_and_size_contracts_both_abis() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let (mut image, p, manager, service) = scm_fixture(x64, wide);
            let needed = p + 0x300;
            let output = p + 0x400;
            let name = if wide {
                "QueryServiceConfigW"
            } else {
                "QueryServiceConfigA"
            };
            assert_eq!(scm_api(&mut image, name, &[service, 0, 0, needed]), 0);
            assert_eq!(scm_error(&mut image), 122);
            let size = win32_u32(&mut image, needed) as u64;
            assert!(size > if x64 { 64 } else { 36 });
            assert!(image.memory.write_virt(output, &[0x5a; 512]));
            assert_eq!(
                scm_api(&mut image, name, &[service, output, size - 1, needed]),
                0
            );
            assert_eq!(win32_u32(&mut image, output), 0x5a5a5a5a);
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0x1234]);
            assert_eq!(
                scm_api(&mut image, name, &[service, output, size, needed]),
                1
            );
            assert_eq!(scm_error(&mut image), 0x1234);
            assert_eq!(win32_u32(&mut image, output), 0x10);
            assert_eq!(win32_u32(&mut image, output + 4), 3);
            let ptr = scm_word(&mut image, output + if x64 { 16 } else { 12 }, x64);
            assert!(ptr >= output + if x64 { 64 } else { 36 } && ptr < output + size);
            assert_eq!(scm_read_text(&mut image, ptr, wide), "C:\\sample.exe");
            assert_eq!(
                scm_api(&mut image, "QueryServiceStatus", &[service, output]),
                1
            );
            assert_eq!(win32_u32(&mut image, output + 4), 1);
            assert_eq!(
                scm_api(
                    &mut image,
                    "QueryServiceStatusEx",
                    &[service, 0, output, 35, needed]
                ),
                0
            );
            assert_eq!(scm_error(&mut image), 122);
            assert_eq!(win32_u32(&mut image, needed), 36);
            assert_eq!(
                scm_api(
                    &mut image,
                    "QueryServiceStatusEx",
                    &[service, 0, output, 36, needed]
                ),
                1
            );
            assert_eq!(win32_u32(&mut image, output + 28), 0);
            assert_eq!(
                scm_api(
                    &mut image,
                    if wide {
                        "StartServiceW"
                    } else {
                        "StartServiceA"
                    },
                    &[service, 0, 0]
                ),
                0
            );
            assert_eq!(scm_error(&mut image), 50);
            assert_eq!(
                scm_api(&mut image, "ControlService", &[service, 1, output]),
                0
            );
            assert_eq!(scm_error(&mut image), 1062);
            assert_eq!(scm_api(&mut image, "CloseServiceHandle", &[manager]), 1);
            assert_eq!(
                scm_api(&mut image, "QueryServiceStatus", &[service, output]),
                1
            );
        }
    }
}

#[test]
fn advapi_scm_access_types_missing_services_and_isolation() {
    for x64 in [false, true] {
        let (mut image, p, manager, service) = scm_fixture(x64, true);
        assert_eq!(
            scm_api(&mut image, "QueryServiceStatus", &[manager, p + 0x400]),
            0
        );
        assert_eq!(scm_error(&mut image), 6);
        assert_eq!(scm_api(&mut image, "OpenServiceW", &[service, p, 1]), 0);
        assert_eq!(scm_error(&mut image), 6);
        let query = scm_api(&mut image, "OpenServiceW", &[manager, p, 1]);
        assert_ne!(query, 0);
        assert_eq!(scm_api(&mut image, "DeleteService", &[query]), 0);
        assert_eq!(scm_error(&mut image), 5);
        assert_eq!(
            scm_api(&mut image, "QueryServiceStatus", &[query, p + 0x400]),
            0
        );
        assert_eq!(scm_error(&mut image), 5);
        scm_text(&mut image, p + 0x600, "Spooler", true);
        assert_eq!(
            scm_api(&mut image, "OpenServiceW", &[manager, p + 0x600, 1]),
            0
        );
        assert_eq!(scm_error(&mut image), 1060);
        let connect = scm_api(&mut image, "OpenSCManagerW", &[0, 0, 1]);
        // Object type is checked even if the wrong object lacks requested rights.
        assert_eq!(
            scm_api(&mut image, "QueryServiceStatus", &[connect, p + 0x400]),
            0
        );
        assert_eq!(scm_error(&mut image), 6);
        let no_rights = scm_api(&mut image, "OpenServiceW", &[manager, p, 0]);
        assert_ne!(no_rights, 0);
        assert_eq!(scm_api(&mut image, "OpenServiceW", &[no_rights, p, 1]), 0);
        assert_eq!(scm_error(&mut image), 6);
        assert_eq!(
            scm_api(
                &mut image,
                "CreateServiceW",
                &[
                    connect,
                    p,
                    p + 0x100,
                    1,
                    0x10,
                    3,
                    1,
                    p + 0x200,
                    0,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            0
        );
        assert_eq!(scm_error(&mut image), 5);
        let mut other = win32_image(x64);
        scm_text(&mut other, p, "SampleSvc", true);
        let other_manager = scm_api(&mut other, "OpenSCManagerW", &[0, 0, 1]);
        assert_eq!(
            scm_api(&mut other, "OpenServiceW", &[other_manager, p, 1]),
            0
        );
        assert_eq!(scm_error(&mut other), 1060);
        scm_text(&mut image, p + 0x600, "\\\\remote", true);
        assert_eq!(scm_api(&mut image, "OpenSCManagerW", &[p + 0x600, 0, 1]), 0);
        assert_eq!(scm_error(&mut image), 1722);
        assert_eq!(scm_api(&mut image, "StartServiceCtrlDispatcherW", &[0]), 0);
        assert_eq!(scm_error(&mut image), 1063);
    }
}

#[test]
fn advapi_scm_delete_is_pending_until_all_service_handles_close() {
    for x64 in [false, true] {
        let (mut image, p, manager, service) = scm_fixture(x64, true);
        let second = scm_api(&mut image, "OpenServiceW", &[manager, p, 0xf01ff]);
        assert_ne!(second, 0);
        assert_eq!(scm_api(&mut image, "DeleteService", &[service]), 1);
        assert_eq!(scm_api(&mut image, "OpenServiceW", &[manager, p, 1]), 0);
        assert_eq!(scm_error(&mut image), 1072);
        assert_eq!(scm_api(&mut image, "DeleteService", &[second]), 0);
        assert_eq!(scm_error(&mut image), 1072);
        assert_eq!(
            scm_api(&mut image, "QueryServiceStatus", &[second, p + 0x400]),
            1
        );
        assert_eq!(scm_api(&mut image, "CloseServiceHandle", &[service]), 1);
        assert_eq!(scm_api(&mut image, "OpenServiceW", &[manager, p, 1]), 0);
        assert_eq!(scm_error(&mut image), 1072);
        assert_eq!(scm_api(&mut image, "CloseServiceHandle", &[second]), 1);
        assert_eq!(scm_api(&mut image, "OpenServiceW", &[manager, p, 1]), 0);
        assert_eq!(scm_error(&mut image), 1060);
        let recreated = scm_api(
            &mut image,
            "CreateServiceW",
            &[
                manager,
                p,
                p + 0x100,
                0xf01ff,
                0x10,
                3,
                1,
                p + 0x200,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        assert_ne!(recreated, 0);
        assert_ne!(recreated, service);
        assert_ne!(recreated, second);
        assert_eq!(scm_api(&mut image, "CloseServiceHandle", &[service]), 0);
        assert_eq!(scm_error(&mut image), 6);
    }
}

#[test]
fn advapi_scm_change_is_transactional_and_name_queries_count_characters() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let (mut image, p, manager, service) = scm_fixture(x64, wide);
            let size = p + 0x300;
            let output = p + 0x400;
            let query = if wide {
                "GetServiceDisplayNameW"
            } else {
                "GetServiceDisplayNameA"
            };
            assert!(image.memory.write_virt(size, &0u32.to_le_bytes()));
            assert_eq!(scm_api(&mut image, query, &[manager, p, 0, size]), 0);
            assert_eq!(scm_error(&mut image), 122);
            assert_eq!(win32_u32(&mut image, size), 15);
            // Retry using exactly the count returned by the size query.
            assert_eq!(scm_api(&mut image, query, &[manager, p, output, size]), 1);
            assert_eq!(win32_u32(&mut image, size), 14);
            assert_eq!(scm_read_text(&mut image, output, wide), "Sample Service");
            scm_text(&mut image, p + 0x600, "New name", wide);
            let change = if wide {
                "ChangeServiceConfigW"
            } else {
                "ChangeServiceConfigA"
            };
            assert_eq!(
                scm_api(
                    &mut image,
                    change,
                    &[
                        service,
                        u32::MAX as u64,
                        4,
                        u32::MAX as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        p + 0x600
                    ]
                ),
                1
            );
            assert_eq!(
                scm_api(
                    &mut image,
                    if wide {
                        "StartServiceW"
                    } else {
                        "StartServiceA"
                    },
                    &[service, 0, 0]
                ),
                0
            );
            assert_eq!(scm_error(&mut image), 1058);
            assert_eq!(
                scm_api(
                    &mut image,
                    change,
                    &[
                        service,
                        u32::MAX as u64,
                        10,
                        u32::MAX as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        p + 0x100
                    ]
                ),
                0
            );
            assert_eq!(scm_error(&mut image), 87);
            assert!(image.memory.write_virt(size, &64u32.to_le_bytes()));
            assert_eq!(scm_api(&mut image, query, &[manager, p, output, size]), 1);
            assert_eq!(scm_read_text(&mut image, output, wide), "New name");
            assert!(image.memory.write_virt(size, &64u32.to_le_bytes()));
            assert_eq!(
                scm_api(
                    &mut image,
                    if wide {
                        "GetServiceKeyNameW"
                    } else {
                        "GetServiceKeyNameA"
                    },
                    &[manager, p + 0x600, output, size]
                ),
                1
            );
            assert_eq!(scm_read_text(&mut image, output, wide), "SampleSvc");
        }
    }
}

#[test]
fn advapi_scm_enumeration_has_guest_pointers_resume_and_no_fake_running_services() {
    for x64 in [false, true] {
        for wide in [false, true] {
            for extended in [false, true] {
                let (mut image, p, manager, _) = scm_fixture(x64, wide);
                let needed = p + 0x300;
                let returned = p + 0x304;
                let resume = p + 0x308;
                let output = p + 0x400;
                assert!(image.memory.write_virt(resume, &0u32.to_le_bytes()));
                let api = match (wide, extended) {
                    (true, true) => "EnumServicesStatusExW",
                    (true, false) => "EnumServicesStatusW",
                    (false, true) => "EnumServicesStatusExA",
                    _ => "EnumServicesStatusA",
                };
                let args = if extended {
                    vec![manager, 0, 0x30, 3, 0, 0, needed, returned, resume, 0]
                } else {
                    vec![manager, 0x30, 3, 0, 0, needed, returned, resume]
                };
                assert_eq!(scm_api(&mut image, api, &args), 0);
                assert_eq!(scm_error(&mut image), 234);
                assert_eq!(win32_u32(&mut image, returned), 0);
                let size = win32_u32(&mut image, needed) as u64;
                assert!(size > 36);
                let args = if extended {
                    vec![
                        manager, 0, 0x30, 3, output, size, needed, returned, resume, 0,
                    ]
                } else {
                    vec![manager, 0x30, 3, output, size, needed, returned, resume]
                };
                assert_eq!(scm_api(&mut image, api, &args), 1);
                assert_eq!(win32_u32(&mut image, returned), 1);
                assert_eq!(win32_u32(&mut image, needed), 0);
                assert_eq!(win32_u32(&mut image, resume), 0);
                let pointer = scm_word(&mut image, output, x64);
                assert!(pointer >= output && pointer < output + size);
                assert_eq!(scm_read_text(&mut image, pointer, wide), "SampleSvc");
                let status = output + if x64 { 16 } else { 8 };
                assert_eq!(win32_u32(&mut image, status + 4), 1);
                let args = if extended {
                    vec![
                        manager, 0, 0x30, 1, output, size, needed, returned, resume, 0,
                    ]
                } else {
                    vec![manager, 0x30, 1, output, size, needed, returned, resume]
                };
                assert_eq!(scm_api(&mut image, api, &args), 1);
                assert_eq!(win32_u32(&mut image, returned), 0);
            }
        }
    }
}

#[test]
fn advapi_scm_creation_limits_and_invalid_pointer_are_transactional() {
    for x64 in [false, true] {
        for wide in [false, true] {
            let (mut image, p, manager, _) = scm_fixture(x64, wide);
            let create = if wide {
                "CreateServiceW"
            } else {
                "CreateServiceA"
            };
            let open = if wide { "OpenServiceW" } else { "OpenServiceA" };
            scm_text(&mut image, p + 0x600, &"N".repeat(257), wide);
            scm_text(&mut image, p + 0xa00, &"D".repeat(256), wide);
            let mut args = vec![
                manager,
                p + 0x600,
                p + 0xa00,
                0xf01ff,
                0x10,
                3,
                1,
                p + 0x200,
                0,
                0,
                0,
                0,
                0,
            ];
            assert_eq!(scm_api(&mut image, create, &args), 0);
            assert_eq!(scm_error(&mut image), 123);
            scm_text(&mut image, p + 0x600, &"N".repeat(256), wide);
            scm_text(&mut image, p + 0xa00, &"D".repeat(257), wide);
            assert_eq!(scm_api(&mut image, create, &args), 0);
            assert_eq!(scm_error(&mut image), 87);
            scm_text(&mut image, p + 0xa00, &"D".repeat(256), wide);
            args[12] = 1; // Thirteenth argument must be decoded and probed.
            assert_eq!(scm_api(&mut image, create, &args), 0);
            assert_eq!(scm_error(&mut image), 998);
            assert_eq!(scm_api(&mut image, open, &[manager, p + 0x600, 1]), 0);
            assert_eq!(scm_error(&mut image), 1060);
            args[12] = 0;
            let created = scm_api(&mut image, create, &args);
            assert_ne!(created, 0);
            assert_ne!(scm_api(&mut image, open, &[manager, p + 0x600, 1]), 0);
            // NULL leaves the display name unchanged; an empty string clears it.
            scm_text(&mut image, p + 0xa00, "", wide);
            assert_eq!(
                scm_api(
                    &mut image,
                    if wide {
                        "ChangeServiceConfigW"
                    } else {
                        "ChangeServiceConfigA"
                    },
                    &[
                        created,
                        u32::MAX as u64,
                        u32::MAX as u64,
                        u32::MAX as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        p + 0xa00
                    ]
                ),
                1
            );
            assert!(image.memory.write_virt(p + 0x300, &1u32.to_le_bytes()));
            assert_eq!(
                scm_api(
                    &mut image,
                    if wide {
                        "GetServiceDisplayNameW"
                    } else {
                        "GetServiceDisplayNameA"
                    },
                    &[manager, p + 0x600, p + 0x400, p + 0x300]
                ),
                1
            );
            assert_eq!(win32_u32(&mut image, p + 0x300), 0);
            assert_eq!(scm_read_text(&mut image, p + 0x400, wide), "");
        }
    }
}

#[test]
fn advapi_scm_partial_enumeration_and_bad_output_are_transactional() {
    for x64 in [false, true] {
        for wide in [false, true] {
            for extended in [false, true] {
                let (mut image, p, manager, _) = scm_fixture(x64, wide);
                scm_text(&mut image, p + 0x600, "OtherSvc", wide);
                let create = if wide {
                    "CreateServiceW"
                } else {
                    "CreateServiceA"
                };
                assert_ne!(
                    scm_api(
                        &mut image,
                        create,
                        &[
                            manager,
                            p + 0x600,
                            0,
                            0xf01ff,
                            0x10,
                            3,
                            1,
                            p + 0x200,
                            0,
                            0,
                            0,
                            0,
                            0
                        ]
                    ),
                    0
                );
                let header = if x64 {
                    if extended {
                        56
                    } else {
                        48
                    }
                } else if extended {
                    44
                } else {
                    36
                };
                let width = if wide { 2 } else { 1 };
                let first_size = header + ("SampleSvc".len() + "Sample Service".len() + 2) * width;
                let second_size = header + (2 * "OtherSvc".len() + 2) * width;
                let needed = p + 0x300;
                let returned = p + 0x304;
                let resume = p + 0x308;
                let output = p + 0x400;
                let api = match (wide, extended) {
                    (true, true) => "EnumServicesStatusExW",
                    (true, false) => "EnumServicesStatusW",
                    (false, true) => "EnumServicesStatusExA",
                    _ => "EnumServicesStatusA",
                };
                let args = |returned| {
                    if extended {
                        vec![
                            manager,
                            0,
                            0x30,
                            3,
                            output,
                            first_size as u64,
                            needed,
                            returned,
                            resume,
                            0,
                        ]
                    } else {
                        vec![
                            manager,
                            0x30,
                            3,
                            output,
                            first_size as u64,
                            needed,
                            returned,
                            resume,
                        ]
                    }
                };
                assert!(image.memory.write_virt(needed, &0x5555u32.to_le_bytes()));
                assert!(image.memory.write_virt(resume, &0u32.to_le_bytes()));
                assert!(image.memory.write_virt(output, &[0x5a; 256]));
                assert_eq!(scm_api(&mut image, api, &args(1)), 0);
                assert_eq!(scm_error(&mut image), 998);
                assert_eq!(win32_u32(&mut image, needed), 0x5555);
                assert_eq!(win32_u32(&mut image, output), 0x5a5a5a5a);
                assert_eq!(scm_api(&mut image, api, &args(returned)), 0);
                assert_eq!(scm_error(&mut image), 234);
                assert_eq!(win32_u32(&mut image, returned), 1);
                assert_eq!(win32_u32(&mut image, needed), second_size as u32);
                assert_eq!(win32_u32(&mut image, resume), 1);
                let pointer = scm_word(&mut image, output, x64);
                assert_eq!(scm_read_text(&mut image, pointer, wide), "SampleSvc");
                assert_eq!(scm_api(&mut image, api, &args(returned)), 1);
                assert_eq!(win32_u32(&mut image, returned), 1);
                assert_eq!(win32_u32(&mut image, needed), 0);
                assert_eq!(win32_u32(&mut image, resume), 0);
                let pointer = scm_word(&mut image, output, x64);
                assert_eq!(scm_read_text(&mut image, pointer, wide), "OtherSvc");
                if extended {
                    // The tenth parameter is a group string, not an ignored extra argument.
                    let mut invalid_group = args(returned);
                    invalid_group[9] = 1;
                    assert_eq!(scm_api(&mut image, api, &invalid_group), 0);
                    assert_eq!(scm_error(&mut image), 998);
                }
            }
        }
    }
}

#[test]
fn advapi_service_registration_reaches_service_handler_and_never_registry_lstatus() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        for name in [
            "RegisterServiceCtrlHandlerA",
            "RegisterServiceCtrlHandlerW",
            "RegisterServiceCtrlHandlerExA",
            "RegisterServiceCtrlHandlerExW",
        ] {
            win32_value(&mut image, "kernel32.dll", "SetLastError", &[0]);
            let args: &[u64] = if name.contains("Ex") {
                &[0, 0, 0]
            } else {
                &[0, 0]
            };
            assert_eq!(scm_api(&mut image, name, args), 0);
            assert_eq!(scm_error(&mut image), 1063);
        }
    }
}
