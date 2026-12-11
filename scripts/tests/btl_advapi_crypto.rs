// CryptoAPI production gateway tests. Expected digests are independent standard
// vectors; helpers from btl_win32.rs execute the shipping x86 and x64 gateways.
fn adv_crypto_call(image: &mut GuestImage, name: &str, args: &[u64]) -> u64 {
    win32_value(image, "advapi32.dll", name, args)
}
fn adv_crypto_handle(image: &mut GuestImage, pointer: u64, x64: bool) -> u64 {
    let mut bytes = [0; 8];
    let width = if x64 { 8 } else { 4 };
    assert_eq!(image.memory.read_virt(pointer, &mut bytes[..width]), width);
    u64::from_le_bytes(bytes)
}
fn adv_crypto_provider(image: &mut GuestImage, base: u64, x64: bool, kind: u64) -> u64 {
    assert_eq!(
        adv_crypto_call(
            image,
            "CryptAcquireContextW",
            &[base, 0, 0, kind, 0xf0000000]
        ),
        1
    );
    adv_crypto_handle(image, base, x64)
}
fn adv_crypto_hash(
    image: &mut GuestImage,
    base: u64,
    x64: bool,
    provider: u64,
    algorithm: u64,
) -> u64 {
    assert_eq!(
        adv_crypto_call(image, "CryptCreateHash", &[provider, algorithm, 0, 0, base]),
        1
    );
    adv_crypto_handle(image, base, x64)
}
fn adv_crypto_error(image: &mut GuestImage) -> u64 {
    win32_value(image, "kernel32.dll", "GetLastError", &[])
}
fn adv_crypto_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn advapi_crypto_standard_digests_and_incremental_input_across_both_guest_abis() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let provider = adv_crypto_provider(&mut image, base, x64, 24);
        assert!(image.memory.write_virt(base + 0x100, b"abc"));
        for (algorithm, expected) in [
            (0x8003, "900150983cd24fb0d6963f7d28e17f72"),
            (0x8004, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (0x800c, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (0x800d, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
            (0x800e, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        ] {
            let hash = adv_crypto_hash(&mut image, base + 8, x64, provider, algorithm);
            assert_eq!(adv_crypto_call(&mut image, "CryptHashData", &[hash, base + 0x100, 1, 0]), 1);
            assert_eq!(adv_crypto_call(&mut image, "CryptHashData", &[hash, base + 0x101, 2, 0]), 1);
            assert!(image.memory.write_virt(base + 0x20, &0u32.to_le_bytes()));
            assert_eq!(adv_crypto_call(&mut image, "CryptGetHashParam", &[hash, 4, 0, base + 0x20, 0]), 1);
            assert_eq!(win32_u32(&mut image, base + 0x20), 4);
            assert!(image.memory.write_virt(base + 0x20, &64u32.to_le_bytes()));
            assert_eq!(adv_crypto_call(&mut image, "CryptGetHashParam", &[hash, 2, base + 0x200, base + 0x20, 0]), 1);
            let size = win32_u32(&mut image, base + 0x20) as usize;
            let mut actual = vec![0; size];
            assert_eq!(image.memory.read_virt(base + 0x200, &mut actual), size);
            assert_eq!(adv_crypto_hex(&actual), expected);
            assert_eq!(adv_crypto_call(&mut image, "CryptHashData", &[hash, 0, 0, 0]), 0);
            assert_eq!(adv_crypto_error(&mut image), 0x8009000c);
            assert_eq!(adv_crypto_call(&mut image, "CryptDestroyHash", &[hash]), 1);
            assert_eq!(adv_crypto_call(&mut image, "CryptDestroyHash", &[hash]), 0);
            assert_eq!(adv_crypto_error(&mut image), 0x80090002);
        }
        assert_eq!(
            adv_crypto_call(&mut image, "CryptReleaseContext", &[provider, 0]),
            1
        );
    }
}

#[test]
fn advapi_crypto_duplicate_buffer_queries_and_setting_hash_are_transactional() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let provider = adv_crypto_provider(&mut image, base, x64, 24);
        let hash = adv_crypto_hash(&mut image, base + 8, x64, provider, 0x800c);
        assert!(image.memory.write_virt(base + 0x100, b"abc"));
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, base + 0x100, 1, 0]),
            1
        );
        assert_eq!(
            adv_crypto_call(&mut image, "CryptDuplicateHash", &[hash, 0, 0, base + 16]),
            1
        );
        let duplicate = adv_crypto_handle(&mut image, base + 16, x64);
        assert_ne!(duplicate, hash);
        assert!(image.memory.write_virt(base + 0x20, &1u32.to_le_bytes()));
        assert!(image.memory.write_virt(base + 0x200, &[0x55; 64]));
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetHashParam",
                &[hash, 2, base + 0x200, base + 0x20, 0]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 234);
        assert_eq!(win32_u32(&mut image, base + 0x20), 32);
        assert_eq!(win32_u32(&mut image, base + 0x200), 0x55555555);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, base + 0x101, 2, 0]),
            1,
            "short output did not finalize"
        );
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetHashParam",
                &[hash, 2, base + 0x200, base + 0x20, 0]
            ),
            1
        );
        let mut actual = [0; 32];
        assert_eq!(image.memory.read_virt(base + 0x200, &mut actual), 32);
        assert_eq!(
            adv_crypto_hex(&actual),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(image.memory.write_virt(base + 0x300, &[0x36; 32]));
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptSetHashParam",
                &[duplicate, 2, base + 0x300, 0]
            ),
            1
        );
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetHashParam",
                &[duplicate, 2, base + 0x200, base + 0x20, 0]
            ),
            1
        );
        assert_eq!(image.memory.read_virt(base + 0x200, &mut actual), 32);
        assert_eq!(actual, [0x36; 32]);
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptSetHashParam",
                &[duplicate, 2, base + 0x300, 0]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x8009000c);
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptDuplicateHash",
                &[duplicate, 0, 0, base + 24]
            ),
            1
        );
        let finalized_copy = adv_crypto_handle(&mut image, base + 24, x64);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[finalized_copy, 0, 0, 0]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x8009000c);
    }
}

#[test]
fn advapi_crypto_provider_refs_algorithms_typed_handles_and_missing_entropy_fail_closed() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        assert!(image.memory.write_virt(base, &[0x77; 8]));
        assert_eq!(
            adv_crypto_call(&mut image, "CryptAcquireContextW", &[base, 0, 0, 1, 0]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090016);
        assert_eq!(win32_u32(&mut image, base), 0x77777777);
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptAcquireContextA",
                &[base, 0, 0, 999, 0xf0000000]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090014);
        let provider = adv_crypto_provider(&mut image, base, x64, 1);
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptCreateHash",
                &[provider, 0x800c, 0, 0, base + 8]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090008);
        let hash = adv_crypto_hash(&mut image, base + 8, x64, provider, 0x8004);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[provider, 0, 0, 0]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090002);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptReleaseContext", &[hash, 0]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090001);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptContextAddRef", &[provider, 0, 0]),
            1
        );
        assert_eq!(
            adv_crypto_call(&mut image, "CryptReleaseContext", &[provider, 0]),
            1
        );
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, 0, 0, 0]),
            1
        );
        assert!(image.memory.write_virt(base + 0x200, &[0x55; 32]));
        assert_eq!(
            adv_crypto_call(&mut image, "CryptGenRandom", &[provider, 32, base + 0x200]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090020);
        assert_eq!(win32_u32(&mut image, base + 0x200), 0x55555555);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptReleaseContext", &[provider, 0]),
            1
        );
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, 0, 0, 0]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090001);
        assert_eq!(adv_crypto_call(&mut image, "CryptDestroyHash", &[hash]), 1);
        let again = adv_crypto_provider(&mut image, base, x64, 24);
        assert_ne!(again, provider);
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetProvParam",
                &[provider, 4, 0, base + 0x20, 0]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090001);
    }
}

#[test]
fn advapi_crypto_unknown_flags_bad_outputs_and_length_limit_preserve_state() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let provider = adv_crypto_provider(&mut image, base, x64, 24);
        let hash = adv_crypto_hash(&mut image, base + 8, x64, provider, 0x8003);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, 0, 1024 * 1024 + 1, 0]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x8009000e);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, 0, 0, 4]),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090009);
        assert!(image.memory.write_virt(base + 0x20, &64u32.to_le_bytes()));
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetHashParam",
                &[hash, 2, 0xdeadbeef, base + 0x20, 0]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 998);
        assert_eq!(win32_u32(&mut image, base + 0x20), 64);
        assert_eq!(
            adv_crypto_call(&mut image, "CryptHashData", &[hash, 0, 0, 0]),
            1
        );
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetHashParam",
                &[hash, 2, base + 0x200, base + 0x20, 0]
            ),
            1
        );
        let mut actual = [0; 16];
        assert_eq!(image.memory.read_virt(base + 0x200, &mut actual), 16);
        assert_eq!(adv_crypto_hex(&actual), "d41d8cd98f00b204e9800998ecf8427e");
    }
}

#[test]
fn advapi_crypto_multiblock_vectors_remain_correct_across_uneven_updates() {
    // Independent hashlib/OpenSSL vectors for byte values 0 through 128.
    // The input crosses both 64-byte and 128-byte compression block boundaries.
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let provider = adv_crypto_provider(&mut image, base, x64, 24);
        let data: Vec<u8> = (0..129).map(|i| i as u8).collect();
        assert!(image.memory.write_virt(base + 0x100, &data));
        for (algorithm, expected) in [
            (0x8003, "46f986692847558fc38b0cece591c20f"),
            (0x8004, "3352e41cc30b40ae80108970492b21014049e625"),
            (0x800c, "5099c6a56203f9687f7d33f4bfdf576d31dc91f6b695ecea38b2770c87631135"),
            (0x800d, "ef49ae5b9ad51433d00323528d81ea8d2e4d2b507dbd9f1cb84f952b66249a788b1c89fcdb77a0db9f1feb901d47fc73"),
            (0x800e, "1d9da57fbbdab09afb3506ab2d223d06109d65c1c8ad197f50138f714bc4c3f2fe5787922639c680acad1c651f955990425954ce2cba0c5cc83f2667d878eb0f"),
        ] {
            let hash = adv_crypto_hash(&mut image, base + 8, x64, provider, algorithm);
            let mut offset = 0;
            for size in [55, 1, 7, 1, 47, 1, 15, 1, 1] {
                assert_eq!(adv_crypto_call(&mut image, "CryptHashData", &[hash, base + 0x100 + offset, size, 0]), 1);
                offset += size;
            }
            assert_eq!(offset, 129);
            assert!(image.memory.write_virt(base + 0x20, &64u32.to_le_bytes()));
            assert_eq!(adv_crypto_call(&mut image, "CryptGetHashParam", &[hash, 2, base + 0x200, base + 0x20, 0]), 1);
            let mut actual = vec![0; win32_u32(&mut image, base + 0x20) as usize];
            assert_eq!(image.memory.read_virt(base + 0x200, &mut actual), actual.len());
            assert_eq!(adv_crypto_hex(&actual), expected);
            assert_eq!(adv_crypto_call(&mut image, "CryptDestroyHash", &[hash]), 1);
        }
    }
}

#[test]
fn advapi_crypto_provider_parameters_report_only_the_implemented_provider() {
    for x64 in [false, true] {
        let mut image = win32_image(x64);
        let base = image.thread.context.reg(X86Reg::Rsp) - 0x1000;
        let provider = adv_crypto_provider(&mut image, base, x64, 24);
        for (parameter, expected) in [(3, 2u32), (5, 0x100), (16, 24)] {
            assert!(image.memory.write_virt(base + 0x20, &4u32.to_le_bytes()));
            assert_eq!(
                adv_crypto_call(
                    &mut image,
                    "CryptGetProvParam",
                    &[provider, parameter, base + 0x200, base + 0x20, 0]
                ),
                1
            );
            assert_eq!(win32_u32(&mut image, base + 0x20), 4);
            assert_eq!(win32_u32(&mut image, base + 0x200), expected);
        }
        assert!(image.memory.write_virt(base + 0x20, &0u32.to_le_bytes()));
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetProvParam",
                &[provider, 4, 0, base + 0x20, 0]
            ),
            1
        );
        let expected = b"NT61 Software Hash Provider\0";
        assert_eq!(win32_u32(&mut image, base + 0x20), expected.len() as u32);
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptGetProvParam",
                &[provider, 4, base + 0x200, base + 0x20, 0]
            ),
            1
        );
        let mut actual = vec![0; expected.len()];
        assert_eq!(
            image.memory.read_virt(base + 0x200, &mut actual),
            actual.len()
        );
        assert_eq!(actual, expected);
        assert!(image.memory.write_virt(
            base + 0x100,
            b"Microsoft Enhanced RSA and AES Cryptographic Provider\0"
        ));
        assert_eq!(
            adv_crypto_call(
                &mut image,
                "CryptAcquireContextA",
                &[base + 8, 0, base + 0x100, 24, 0xf0000000]
            ),
            0
        );
        assert_eq!(adv_crypto_error(&mut image), 0x80090019);
    }
}
