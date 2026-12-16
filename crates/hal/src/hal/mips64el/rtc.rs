use crate::arch::mips64el::{paging::io_alias, platform::QEMU_RTC_BASE, QEMU_VIRT_BOOT};
use crate::hal::common::{cmos::TimeFields, rtc};
use core::sync::atomic::{fence, Ordering};

static RTC_LOCK: spin::Mutex<()> = spin::Mutex::new(());

fn transaction<T>(operation: impl FnOnce(usize) -> T) -> Option<T> {
    if !QEMU_VIRT_BOOT.load(Ordering::Acquire) {
        return None;
    }
    let enabled = crate::arch::mips64el::interrupts_enabled();
    crate::arch::disable_interrupts();
    let result = {
        let _guard = RTC_LOCK.lock();
        operation(io_alias(QEMU_RTC_BASE) as usize)
    };
    if enabled {
        crate::arch::enable_interrupts();
    }
    Some(result)
}

pub fn query_real_time_clock() -> Option<TimeFields> {
    transaction(|base| {
        rtc::read_goldfish(|offset| unsafe {
            let value = core::ptr::read_volatile((base + offset) as *const u32);
            fence(Ordering::SeqCst);
            value
        })
    })?
}

pub fn set_real_time_clock(time: &TimeFields) -> bool {
    transaction(|base| {
        rtc::write_goldfish(time, |offset, value| unsafe {
            core::ptr::write_volatile((base + offset) as *mut u32, value);
            fence(Ordering::SeqCst);
        })
    })
    .unwrap_or(false)
}
