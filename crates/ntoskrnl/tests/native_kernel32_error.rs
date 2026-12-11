#![allow(dead_code)]

mod types {
    pub type BOOL = i32;
    pub type DWORD = u32;
    pub const TRUE: BOOL = 1;
}

mod ke {
    pub mod sync {
        pub struct Spinlock<T>(std::sync::Mutex<T>);

        impl<T> Spinlock<T> {
            pub const fn new(value: T) -> Self {
                Self(std::sync::Mutex::new(value))
            }

            pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
                self.0.lock().unwrap()
            }
        }
    }
}

mod libs {
    pub mod ntdll {
        pub mod tls {
            pub fn native_last_error() -> Option<u32> {
                None
            }

            pub fn set_native_last_error(_: u32) -> bool {
                false
            }
        }
    }
}

#[path = "../../libs/kernel32/src/kernel32/error.rs"]
mod error;

#[test]
fn system_messages_respect_ansi_bytes_and_utf16_units() {
    use error::{format_message_a, format_message_w, get_last_error, set_last_error};
    use std::ptr;

    const FLAGS: u32 = 0x1200;
    const MESSAGE: &[u8] = b"Incorrect function.\r\n\0";
    const SENTINEL: u8 = 0xa5;
    for (capacity, prefix_len, count, last_error) in [
        (64, MESSAGE.len(), MESSAGE.len() - 1, 1234),
        (MESSAGE.len(), MESSAGE.len(), MESSAGE.len() - 1, 1234),
        (MESSAGE.len() - 1, MESSAGE.len() - 1, 0, 122),
        (1, 1, 0, 122),
        (0, 0, 0, 122),
    ] {
        let mut expected = MESSAGE[..prefix_len].to_vec();
        if let Some(last) = expected.last_mut() {
            *last = 0;
        }
        let mut aligned = [0xa5a5u16; 64];
        let ansi = aligned.as_mut_ptr().cast::<i8>();
        set_last_error(1234);
        let ansi_count =
            unsafe { format_message_a(FLAGS, 0, 1, 0, ansi, capacity as u32, ptr::null()) };
        let bytes = unsafe { std::slice::from_raw_parts(ansi.cast::<u8>(), 128) };
        assert_eq!(&bytes[..prefix_len], expected);
        assert!(bytes[prefix_len..].iter().all(|&byte| byte == SENTINEL));
        assert_eq!(ansi_count, count as u32);
        assert_eq!(get_last_error(), last_error);

        let mut wide = [u16::from(SENTINEL); 65];
        set_last_error(1234);
        let wide_count = unsafe {
            format_message_w(
                FLAGS,
                0,
                1,
                0x0409,
                wide.as_mut_ptr(),
                capacity as u32,
                ptr::null(),
            )
        };
        assert!(wide[..prefix_len]
            .iter()
            .copied()
            .eq(expected.into_iter().map(u16::from)));
        assert!(wide[prefix_len..]
            .iter()
            .all(|&unit| unit == u16::from(SENTINEL)));
        assert_eq!(wide_count, count as u32);
        assert_eq!(get_last_error(), last_error);
    }

    for (flags, id, lang, last_error) in [
        (FLAGS, u32::MAX, 0, 317),
        (FLAGS, 1, 0x0804, 1815),
        (0, 1, 0, 87),
        (FLAGS | 0x0100, 1, 0, 50),
    ] {
        let mut ansi = [SENTINEL as i8; 64];
        let mut wide = [u16::from(SENTINEL); 64];
        set_last_error(1234);
        assert_eq!(
            unsafe { format_message_a(flags, 0, id, lang, ansi.as_mut_ptr(), 64, ptr::null()) },
            0
        );
        assert_eq!(get_last_error(), last_error);
        assert_eq!(ansi, [SENTINEL as i8; 64]);
        set_last_error(1234);
        assert_eq!(
            unsafe { format_message_w(flags, 0, id, lang, wide.as_mut_ptr(), 64, ptr::null()) },
            0
        );
        assert_eq!(get_last_error(), last_error);
        assert_eq!(wide, [u16::from(SENTINEL); 64]);
    }
    assert_eq!(
        unsafe { format_message_w(FLAGS, 0, 1, 0, ptr::null_mut(), 64, ptr::null()) },
        0
    );
    assert_eq!(get_last_error(), 87);

    let mut ansi = [0i8; 32];
    let arguments = [c"name".as_ptr() as usize];
    let template = b"%1: Andr\xe9%n%0ignored\0";
    set_last_error(1234);
    let count = unsafe {
        format_message_a(
            0x2400,
            template.as_ptr() as usize,
            0,
            0,
            ansi.as_mut_ptr(),
            ansi.len() as u32,
            arguments.as_ptr(),
        )
    };
    assert_eq!(count, 13);
    assert!(ansi[..14]
        .iter()
        .map(|&unit| unit as u8)
        .eq(b"name: Andr\xe9\r\n\0".iter().copied()));
    assert_eq!(get_last_error(), 1234);

    let mut wide = [0u16; 32];
    let insert = error::u16_w("😀雪");
    let template = error::u16_w("%1!s! - 记事本");
    let arguments = [insert.as_ptr() as usize];
    let count = unsafe {
        format_message_w(
            0x2400,
            template.as_ptr() as usize,
            0,
            0,
            wide.as_mut_ptr(),
            wide.len() as u32,
            arguments.as_ptr(),
        )
    };
    assert_eq!(count, 9);
    assert_eq!(wide[..10], error::u16_w("😀雪 - 记事本"));
    assert_eq!(get_last_error(), 1234);
}
