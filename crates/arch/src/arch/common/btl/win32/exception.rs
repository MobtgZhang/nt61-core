//! Software exception dispatch in the isolated PE runtime.
use super::{word, DecodeMode, GuestImage, GuestMemory, Outcome, StopReason};
use crate::arch::common::btl::{
    exec::{fxrstor_image, fxsave_image, GuestState},
    ir::X86Reg,
};
use alloc::vec::Vec;

const RETURN_GATE: u64 = super::super::tls::RETURN_GATE;
const CONTINUE_EXECUTION: u32 = u32::MAX;
const CONTINUE_SEARCH: u32 = 0;
const MAX_PARAMETERS: usize = 15;
const MAX_HANDLERS: usize = 1024;
const MAX_NESTING: usize = 64;

#[derive(Default)]
pub(super) struct Handlers {
    next: u32,
    callbacks: Vec<(u32, u64)>,
}

impl Handlers {
    pub(super) fn is_empty(&self) -> bool {
        self.callbacks.is_empty()
    }

    pub(super) fn add(&mut self, first: bool, procedure: u64) -> Result<u64, u32> {
        if procedure == 0 {
            return Err(87);
        }
        if self.callbacks.len() == MAX_HANDLERS {
            return Err(8);
        }
        let handle = self.next.checked_add(1).ok_or(8u32)?;
        self.callbacks.try_reserve(1).map_err(|_| 8u32)?;
        self.next = handle;
        let index = if first { 0 } else { self.callbacks.len() };
        self.callbacks.insert(index, (handle, procedure));
        Ok(u64::from(handle))
    }

    pub(super) fn remove(&mut self, handle: u64) -> u64 {
        let Some(index) = self
            .callbacks
            .iter()
            .position(|&entry| u64::from(entry.0) == handle)
        else {
            return 0;
        };
        self.callbacks.remove(index);
        1
    }
}

pub(super) struct Frame {
    saved: GuestState,
    handlers: alloc::vec::IntoIter<u32>,
    flags: u32,
    fallback: StopReason,
    pointers: u64,
    context: u64,
    return_sp: u64,
}

const X86_REGISTERS: [X86Reg; 8] = [
    X86Reg::Rdi,
    X86Reg::Rsi,
    X86Reg::Rbx,
    X86Reg::Rdx,
    X86Reg::Rcx,
    X86Reg::Rax,
    X86Reg::Rbp,
    X86Reg::Rsp,
];
const X86_OFFSETS: [usize; 8] = [0x9c, 0xa0, 0xa4, 0xa8, 0xac, 0xb0, 0xb4, 0xc4];

struct Layout {
    x86: bool,
    width: usize,
    context_size: usize,
    flags_offset: usize,
    pc_offset: usize,
    context_flags: u32,
    fp_offset: usize,
}

impl Layout {
    fn new(mode: DecodeMode) -> Self {
        if mode == DecodeMode::X86 {
            Self {
                x86: true,
                width: 4,
                context_size: 0x2cc,
                flags_offset: 0xc0,
                pc_offset: 0xb8,
                context_flags: 0x10027,
                fp_offset: 0xcc,
            }
        } else {
            Self {
                x86: false,
                width: 8,
                context_size: 0x4d0,
                flags_offset: 0x44,
                pc_offset: 0xf8,
                context_flags: 0x10000f,
                fp_offset: 0x100,
            }
        }
    }

    fn save(&self, saved: &GuestState, buffer: &mut [u8]) {
        if self.x86 {
            put(buffer, 0, u64::from(self.context_flags), 4);
            for (offset, value) in [
                (0x8c, 0x2b),
                (0x90, 0x53),
                (0x94, 0x2b),
                (0x98, 0x2b),
                (0xbc, 0x23),
                (0xc8, 0x2b),
            ] {
                put(buffer, offset, value, 4);
            }
            for (reg, offset) in X86_REGISTERS.into_iter().zip(X86_OFFSETS) {
                put(buffer, offset, saved.reg(reg), 4);
            }
        } else {
            put(buffer, 0x30, u64::from(self.context_flags), 4);
            put(buffer, 0x34, u64::from(saved.mxcsr), 4);
            for (index, value) in [0x33, 0x2b, 0x2b, 0x53, 0x2b, 0x2b].into_iter().enumerate() {
                put(buffer, 0x38 + index * 2, value, 2);
            }
            for (index, value) in saved.regs.iter().enumerate() {
                put(buffer, 0x78 + index * 8, *value, 8);
            }
        }
        put(buffer, self.flags_offset, saved.rflags, 4);
        put(buffer, self.pc_offset, saved.rip, self.width);
        buffer[self.fp_offset..self.fp_offset + 0x1a0]
            .copy_from_slice(&fxsave_image(saved, !self.x86));
    }

    fn restore(&self, saved: &mut GuestState, buffer: &[u8]) {
        let flags = get(buffer, if self.x86 { 0 } else { 0x30 }, 4) as u32;
        if self.x86 {
            if flags & 2 != 0 {
                for (reg, offset) in X86_REGISTERS.into_iter().zip(X86_OFFSETS).take(6) {
                    saved.set_reg(reg, get(buffer, offset, 4));
                }
            }
            if flags & 1 != 0 {
                saved.set_reg(X86Reg::Rbp, get(buffer, 0xb4, 4));
                saved.set_reg(X86Reg::Rsp, get(buffer, 0xc4, 4));
            }
        } else {
            if flags & 2 != 0 {
                for (index, value) in saved.regs.iter_mut().enumerate() {
                    if index != X86Reg::Rsp as usize {
                        *value = get(buffer, 0x78 + index * 8, 8);
                    }
                }
            }
            if flags & 1 != 0 {
                saved.set_reg(X86Reg::Rsp, get(buffer, 0x98, 8));
            }
        }
        if flags & 1 != 0 {
            saved.set_reg(X86Reg::Rip, get(buffer, self.pc_offset, self.width));
            const USER_FLAGS: u64 = 0x0025_0dd5;
            saved.rflags =
                (saved.rflags & !USER_FLAGS) | (get(buffer, self.flags_offset, 4) & USER_FLAGS);
        }
        if flags & if self.x86 { 0x20 } else { 8 } != 0 {
            let mut fp = [0; 0x1a0];
            fp.copy_from_slice(&buffer[self.fp_offset..self.fp_offset + 0x1a0]);
            let mxcsr = if self.x86 {
                get(&fp, 24, 4)
            } else {
                get(buffer, 0x34, 4)
            };
            put(&mut fp, 24, mxcsr & 0xffff, 4);
            fxrstor_image(saved, &fp, !self.x86);
        }
    }
}

fn put(buffer: &mut [u8], offset: usize, value: u64, width: usize) {
    buffer[offset..offset + width].copy_from_slice(&value.to_le_bytes()[..width]);
}

fn get(buffer: &[u8], offset: usize, width: usize) -> u64 {
    let mut value = [0; 8];
    value[..width].copy_from_slice(&buffer[offset..offset + width]);
    u64::from_le_bytes(value)
}

pub(super) fn raise(image: &mut GuestImage, args: &[u64], id: u32) -> Result<Outcome, StopReason> {
    let saved = image.thread.context;
    let fault = StopReason::DataFault { pc: saved.rip };
    let fallback = StopReason::UnsupportedApi { id };
    let callbacks = &image.win32.vectored_handlers.callbacks;
    let frames = &mut image.win32.local.exceptions;
    if frames.len() == MAX_NESTING {
        return Err(fallback);
    }
    frames.try_reserve(1).map_err(|_| fault)?;
    let mut handlers = Vec::new();
    handlers
        .try_reserve_exact(callbacks.len())
        .map_err(|_| fault)?;
    handlers.extend(callbacks.iter().map(|entry| entry.0));
    let layout = Layout::new(saved.mode);
    let layout_width = layout.width;
    let address = saved.reg(X86Reg::Rsp);
    let context = address
        .checked_sub(layout.context_size as u64)
        .ok_or(fault)?
        & !15;
    let mut buffer = [0; 0x4d0];
    layout.save(&saved, &mut buffer);
    let flags = args[1] as u32 & 1;
    let count = if args[3] == 0 {
        0
    } else {
        (args[2] as u32 as usize).min(MAX_PARAMETERS)
    };
    let mut record = [0; 0x98];
    put(&mut record, 0, u64::from(args[0] as u32 & !(1 << 28)), 4);
    put(&mut record, 4, u64::from(flags), 4);
    put(&mut record, 8 + layout_width, saved.rip, layout_width);
    put(&mut record, 8 + 2 * layout_width, count as u64, 4);
    let parameters = 8 + 3 * layout_width;
    for index in 0..count {
        let source = args[3]
            .checked_add((index * layout_width) as u64)
            .ok_or(fault)?;
        let value = word(&mut image.memory, source, layout_width).map_err(|_| fault)?;
        put(
            &mut record,
            parameters + index * layout_width,
            value,
            layout_width,
        );
    }
    let record = &record[..parameters + MAX_PARAMETERS * layout_width];
    let record_address = context.checked_sub(record.len() as u64).ok_or(fault)?;
    let pointers = (record_address
        .checked_sub(2 * layout_width as u64)
        .ok_or(fault)?)
        & !15;
    let mut pair = [0; 16];
    put(&mut pair, 0, record_address, layout_width);
    put(&mut pair, layout_width, context, layout_width);
    if !image
        .memory
        .write_virt(context, &buffer[..layout.context_size])
        || !image.memory.write_virt(record_address, record)
        || !image.memory.write_virt(pointers, &pair[..2 * layout_width])
    {
        return Err(fault);
    }
    let mut frame = Frame {
        saved,
        handlers: handlers.into_iter(),
        flags,
        fallback,
        pointers,
        context,
        return_sp: 0,
    };
    enter(image, &mut frame)?;
    image.win32.local.exceptions.push(frame);
    Ok(Outcome::Continue)
}

fn enter(image: &mut GuestImage, frame: &mut Frame) -> Result<(), StopReason> {
    let Some(procedure) = frame.handlers.find_map(|handle| {
        image
            .win32
            .vectored_handlers
            .callbacks
            .iter()
            .find_map(|&(id, entry)| (handle == id).then_some(entry))
    }) else {
        return Err(frame.fallback);
    };
    let x86 = frame.saved.mode == DecodeMode::X86;
    let mut call = [0; 40];
    let length = if x86 { 8 } else { 40 };
    let sp = frame
        .pointers
        .checked_sub(length as u64)
        .ok_or(StopReason::DataFault {
            pc: frame.saved.rip,
        })?;
    put(&mut call, 0, RETURN_GATE, if x86 { 4 } else { 8 });
    if x86 {
        put(&mut call, 4, frame.pointers, 4);
    }
    if !image.memory.write_virt(sp, &call[..length]) {
        return Err(StopReason::DataFault {
            pc: frame.saved.rip,
        });
    }
    frame.return_sp = sp + 8;
    image.thread.context = frame.saved;
    image.thread.context.set_reg(X86Reg::Rip, procedure);
    image.thread.context.set_reg(X86Reg::Rsp, sp);
    if !x86 {
        image.thread.context.set_reg(X86Reg::Rcx, frame.pointers);
    }
    Ok(())
}

pub(in super::super) fn complete(
    image: &mut GuestImage,
    reason: StopReason,
) -> Result<bool, StopReason> {
    let frames = &mut image.win32.local.exceptions;
    if reason != (StopReason::InstructionFault { pc: RETURN_GATE })
        || !frames
            .last()
            .is_some_and(|frame| frame.return_sp == image.thread.context.reg(X86Reg::Rsp))
    {
        return Ok(false);
    }
    let mut frame = frames.pop().unwrap();
    match image.thread.context.reg(X86Reg::Rax) as u32 {
        CONTINUE_SEARCH => {
            enter(image, &mut frame)?;
            image.win32.local.exceptions.push(frame);
        }
        CONTINUE_EXECUTION if frame.flags == 0 => {
            let layout = Layout::new(frame.saved.mode);
            let mut context = [0; 0x4d0];
            let context = &mut context[..layout.context_size];
            if image.memory.read_virt(frame.context, context) != context.len() {
                return Err(StopReason::DataFault {
                    pc: frame.saved.rip,
                });
            }
            layout.restore(&mut frame.saved, context);
            image.thread.context = frame.saved;
        }
        _ => return Err(frame.fallback),
    }
    Ok(true)
}
