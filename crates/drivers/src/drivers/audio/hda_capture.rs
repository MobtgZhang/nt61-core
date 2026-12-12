//! Intel HDA input DMA for the desktop recorder: 48 kHz, stereo PCM16.
use super::{find_route, get, r32, verb, w16, w32, wait, BLOCK, BLOCKS};
use crate::{
    ke::sync::Spinlock,
    mm::pool::{self, PoolType},
};
use alloc::vec::Vec;

const RING_BYTES: usize = BLOCK * BLOCKS;
const FRAME_BYTES: usize = 4;
const BYTES_PER_SECOND: usize = 48_000 * FRAME_BYTES;
const TAG: u32 = 2;
const FORMAT: u16 = 0x11;
const UNSUPPORTED: u32 = 0xC000_00BB;
const IO_ERROR: u32 = 0xC000_0185;

struct Input {
    descriptor: u64,
    bdl: *mut u8,
    buffers: [*mut u8; BLOCKS],
    next: usize,
    last_poll: u64,
    running: bool,
}

// The DMA pages belong to this engine. The lock serializes software access;
// the hardware write position fences reads of completed sample frames.
unsafe impl Send for Input {}
static INPUT: Spinlock<Option<Input>> = Spinlock::new(None);

fn configure_codec(mmio: u64, codec: u8) -> bool {
    let root = get(mmio, codec, 0, 4).unwrap_or(0);
    let start = (root >> 16) as u8;
    for group in start..start.saturating_add(root as u8) {
        if get(mmio, codec, group, 5).unwrap_or(0) & 0xff != 1 {
            continue;
        }
        let nodes = get(mmio, codec, group, 4).unwrap_or(0);
        let first = (nodes >> 16) as u8;
        let last = first.saturating_add(nodes as u8);
        for device_type in [10, 8] {
            for adc in first..last {
                if get(mmio, codec, adc, 9).unwrap_or(u32::MAX) >> 20 & 15 != 1 {
                    continue;
                }
                let mut path = Vec::new();
                let pin_matches = |node| {
                    get(mmio, codec, node, 9).unwrap_or(0) >> 20 & 15 == 4
                        && get(mmio, codec, node, 12).unwrap_or(0) & 0x20 != 0
                        && verb(mmio, codec, node, 0xf1c00).is_some_and(|config| {
                            config >> 30 != 1 && (config >> 20) & 15 == device_type
                        })
                };
                if !find_route(mmio, codec, adc, &mut path, 0, &pin_matches) {
                    continue;
                }
                let Some(&(pin, _)) = path.last() else {
                    continue;
                };
                let _ = verb(mmio, codec, group, 0x70500);
                for (node, index) in path {
                    let _ = verb(mmio, codec, node, 0x70500);
                    let _ = verb(mmio, codec, node, 0x70100 | u32::from(index));
                    let caps = get(mmio, codec, node, 9).unwrap_or(0);
                    if caps & 2 != 0 {
                        let gain = get(mmio, codec, node, 13).unwrap_or(0) & 127;
                        let _ = verb(mmio, codec, node, 0x37000 | (u32::from(index) << 8) | gain);
                    }
                    if caps & 4 != 0 {
                        let gain = get(mmio, codec, node, 18).unwrap_or(0) & 127;
                        let _ = verb(mmio, codec, node, 0x3b000 | gain);
                    }
                }
                let caps = get(mmio, codec, pin, 12).unwrap_or(0);
                let vref = if device_type == 10 && caps & (1 << 12) != 0 {
                    4
                } else {
                    0
                };
                if verb(mmio, codec, pin, 0x70720 | vref).is_some()
                    && verb(mmio, codec, adc, 0x20000 | u32::from(FORMAT)).is_some()
                    && verb(mmio, codec, adc, 0x70600 | (TAG << 4)).is_some()
                {
                    return true;
                }
            }
        }
    }
    false
}

fn allocate_page() -> Option<(*mut u8, u64)> {
    let page = pool::allocate_aligned(PoolType::NonPaged, BLOCK, BLOCK);
    if page.is_null() {
        return None;
    }
    match crate::mm::virt_to_phys(page as u64) {
        Some(physical) => {
            unsafe { core::ptr::write_bytes(page, 0, BLOCK) };
            Some((page, physical))
        }
        None => {
            pool::free_aligned(page);
            None
        }
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        self.stop();
        pool::free_aligned(self.bdl);
        for &buffer in &self.buffers {
            if !buffer.is_null() {
                pool::free_aligned(buffer);
            }
        }
    }
}

impl Input {
    fn new(descriptor: u64) -> Option<Self> {
        let (bdl, physical) = allocate_page()?;
        let mut input = Self {
            descriptor,
            bdl,
            buffers: [core::ptr::null_mut(); BLOCKS],
            next: 0,
            last_poll: 0,
            running: false,
        };
        for (index, slot) in input.buffers.iter_mut().enumerate() {
            let (page, buffer_phys) = allocate_page()?;
            *slot = page;
            unsafe {
                core::ptr::write_volatile(bdl.add(index * 16).cast::<u64>(), buffer_phys);
                core::ptr::write_volatile(bdl.add(index * 16 + 8).cast::<u32>(), BLOCK as u32);
            }
        }
        unsafe {
            w32(descriptor, 0, 1);
            if !wait(|| r32(descriptor, 0) & 1 != 0) {
                return None;
            }
            w32(descriptor, 0, 0);
            if !wait(|| r32(descriptor, 0) & 1 == 0) {
                return None;
            }
            w32(descriptor, 0x18, physical as u32);
            w32(descriptor, 0x1c, (physical >> 32) as u32);
            w32(descriptor, 8, RING_BYTES as u32);
            w16(descriptor, 0xc, (BLOCKS - 1) as u16);
            w16(descriptor, 0x12, FORMAT);
            w32(descriptor, 0, TAG << 20);
        }
        Some(input)
    }

    fn position(&self) -> usize {
        let position = unsafe { r32(self.descriptor, 4) } as usize % RING_BYTES;
        position - position % FRAME_BYTES
    }

    fn stop(&mut self) {
        if self.running {
            unsafe { w32(self.descriptor, 0, TAG << 20) };
            self.running = false;
        }
    }

    fn read(&mut self) -> Result<Vec<u8>, u32> {
        if !self.running {
            return Err(IO_ERROR);
        }
        let now = crate::hal::pit::get_system_time_ms();
        // LPIB is modulo CBL. After one ring period we cannot distinguish a
        // stationary input from a writer that overtook the reader.
        if now.saturating_sub(self.last_poll) >= (RING_BYTES * 1000 / BYTES_PER_SECOND) as u64 {
            self.stop();
            return Err(IO_ERROR);
        }
        self.last_poll = now;
        let end = self.position();
        let available = (end + RING_BYTES - self.next) % RING_BYTES;
        let mut pcm = Vec::with_capacity(available);
        for offset in (0..available).step_by(FRAME_BYTES) {
            let pos = (self.next + offset) % RING_BYTES;
            let ptr = unsafe { self.buffers[pos / BLOCK].add(pos % BLOCK).cast::<u32>() };
            let frame = unsafe { core::ptr::read_volatile(ptr) };
            pcm.extend_from_slice(&frame.to_le_bytes());
        }
        self.next = end;
        Ok(pcm)
    }
}

pub(super) fn init(mmio: u64, codecs: u16) {
    if (0..15).any(|codec| codecs & (1 << codec) != 0 && configure_codec(mmio, codec)) {
        if let Some(input) = Input::new(mmio + 0x80) {
            *INPUT.lock() = Some(input);
            crate::hal::serial::write_string_always("[AUDIO] HDA PCM input ready\r\n");
        }
    }
}

pub fn start() -> Result<(), u32> {
    let mut state = INPUT.lock();
    let input = state.as_mut().ok_or(UNSUPPORTED)?;
    if input.running {
        return Err(IO_ERROR);
    }
    input.next = input.position();
    input.last_poll = crate::hal::pit::get_system_time_ms();
    unsafe { w32(input.descriptor, 0, TAG << 20 | 2) };
    input.running = true;
    Ok(())
}

pub fn read() -> Result<Vec<u8>, u32> {
    INPUT.lock().as_mut().ok_or(UNSUPPORTED)?.read()
}

pub fn stop() {
    if let Some(input) = INPUT.lock().as_mut() {
        input.stop();
    }
}
