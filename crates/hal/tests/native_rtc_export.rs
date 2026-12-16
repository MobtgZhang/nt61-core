//! Host-test the production efiapi wrapper with a deterministic RTC backend.
#![allow(dead_code)]
mod hal {
    pub mod common {
        pub mod pit {
            use std::cell::Cell;

            thread_local! {
                pub static COUNT: Cell<u64> = const { Cell::new(0) };
            }

            pub fn performance_counter() -> u64 {
                COUNT.with(|count| count.replace(count.get().wrapping_add(1)))
            }

            pub fn performance_frequency() -> u64 {
                1_500_000
            }
        }

        pub mod pci {
            pub fn get_bus_data(kind: u32, bus: u32, slot: u32, offset: u32, data: &mut [u8]) -> u32 {
                assert_eq!((kind, bus, slot, offset, data.len()), (4, 13, 99, 7, 3));
                data[..2].copy_from_slice(&[0x52, 0xa3]);
                2
            }

            pub fn set_bus_data(kind: u32, bus: u32, slot: u32, offset: u32, data: &[u8]) -> u32 {
                assert_eq!((kind, bus, slot, offset), (4, 13, 99, 8));
                assert_eq!(data, [0x16, 0x2e, 0x90]);
                3
            }
        }

        pub mod cmos {
            #[derive(Clone, Copy)]
            pub struct TimeFields {
                pub year: u16,
                pub month: u8,
                pub day: u8,
                pub hour: u8,
                pub minute: u8,
                pub second: u8,
                pub weekday: u8,
            }
            impl TimeFields {
                pub fn second(&self) -> u8 {
                    self.second
                }
            }
            pub static CLOCK: std::sync::Mutex<Option<TimeFields>> = std::sync::Mutex::new(None);
            pub fn query_real_time_clock() -> Option<TimeFields> {
                *CLOCK.lock().unwrap()
            }
        }
    }
}
#[path = "../src/hal/native_exports.rs"]
mod api;

#[test]
fn pci_wrappers_preserve_the_efiapi_argument_order_and_transfer_count() {
    let get: unsafe extern "efiapi" fn(u32, u32, u32, *mut u8, u32, u32) -> u32 =
        api::nt61_export_HalGetBusDataByOffset;
    let set: unsafe extern "efiapi" fn(u32, u32, u32, *const u8, u32, u32) -> u32 =
        api::nt61_export_HalSetBusDataByOffset;
    let mut output = [0x42; 4];
    let input = [0x16, 0x2e, 0x90, 0x42];
    unsafe {
        assert_eq!(get(4, 13, 99, output.as_mut_ptr(), 7, 3), 2);
        assert_eq!(output, [0x52, 0xa3, 0x42, 0x42]);
        assert_eq!(set(4, 13, 99, input.as_ptr(), 8, 3), 3);
        assert_eq!(get(4, 13, 99, core::ptr::null_mut(), 7, 3), 0);
        assert_eq!(set(4, 13, 99, core::ptr::null(), 8, 3), 0);
        assert_eq!(get(4, 13, 99, output.as_mut_ptr(), 7, 0), 0);
        assert_eq!(set(4, 13, 99, input.as_ptr(), 8, 0), 0);
    }
}

#[test]
fn counter_returns_frequency_and_stall_rounds_up_across_counter_wrap() {
    use hal::common::pit::COUNT;
    let query: unsafe extern "efiapi" fn(*mut i64) -> i64 =
        api::nt61_export_KeQueryPerformanceCounter;
    let stall: extern "efiapi" fn(u32) = api::nt61_export_KeStallExecutionProcessor;
    let mut frequency = 0;
    assert_eq!(unsafe { query(&mut frequency) }, 0);
    assert_eq!(frequency, 1_500_000);
    assert_eq!(unsafe { query(core::ptr::null_mut()) }, 1);
    stall(0);
    assert_eq!(COUNT.get(), 2);

    COUNT.set(u64::MAX - 1);
    stall(1);
    assert_eq!(COUNT.get(), 1);
}

#[test]
fn time_fields_abi_calendar_weekday_failure_and_x64_half_second_match_reference() {
    use hal::common::cmos::{TimeFields, CLOCK};
    assert_eq!(core::mem::size_of::<api::TimeFields>(), 16);
    assert_eq!(core::mem::offset_of!(api::TimeFields, milliseconds), 12);
    assert_eq!(core::mem::offset_of!(api::TimeFields, weekday), 14);
    let query: unsafe extern "efiapi" fn(*mut api::TimeFields) -> u8 =
        api::nt61_export_HalQueryRealTimeClock;
    let mut output = api::TimeFields {
        year: 123,
        ..Default::default()
    };
    unsafe {
        assert_eq!(query(&mut output), 0);
        assert_eq!(output.year, 123);
        assert_eq!(query(core::ptr::null_mut()), 0);
        *CLOCK.lock().unwrap() = Some(TimeFields {
            year: 2024,
            month: 2,
            day: 29,
            hour: 23,
            minute: 59,
            second: 58,
            weekday: 5,
        });
        assert_eq!(query(&mut output), 1);
        assert_eq!(
            (
                output.year,
                output.month,
                output.day,
                output.hour,
                output.minute,
                output.second,
                output.weekday
            ),
            (2024, 2, 29, 23, 59, 58, 4)
        );
        assert_eq!(
            output.milliseconds,
            if cfg!(target_arch = "x86_64") { 500 } else { 0 }
        );
        let valid = output;
        for (year, month, day, weekday) in [
            (2023, 2, 29, 5),
            (2100, 2, 29, 1),
            (2024, 4, 31, 1),
            (2024, 0, 1, 1),
            (2024, 1, 1, 0),
            (2024, 1, 1, 8),
            (1600, 1, 1, 1),
        ] {
            *CLOCK.lock().unwrap() = Some(TimeFields {
                year,
                month,
                day,
                weekday,
                hour: 0,
                minute: 0,
                second: 0,
            });
            assert_eq!(query(&mut output), 0);
            assert_eq!(output, valid);
        }
        *CLOCK.lock().unwrap() = Some(TimeFields {
            year: 2024,
            month: 3,
            day: 3,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 1,
        });
        assert_eq!(query(&mut output), 1);
        assert_eq!(output.weekday, 0);
    }
}
