use arch::common::btl::{
    ir::{DecodeMode, X86Reg},
    memory::GuestMemory,
    runtime::{jit::{Entry, Executable, Jit, Publisher}, GuestThread, StopReason},
};
use core::ffi::{c_int, c_void};

unsafe extern "C" {
    fn mmap(address: *mut c_void, length: usize, protection: c_int, flags: c_int,
        fd: c_int, offset: isize) -> *mut c_void;
    fn mprotect(address: *mut c_void, length: usize, protection: c_int) -> c_int;
    fn munmap(address: *mut c_void, length: usize) -> c_int;
    fn __clear_cache(start: *mut u8, end: *mut u8);
}

struct Mapping { address: *mut u8, length: usize }

impl Drop for Mapping {
    fn drop(&mut self) { unsafe { munmap(self.address.cast(), self.length); } }
}

unsafe impl Executable for Mapping {
    fn entry(&self) -> Entry { unsafe { core::mem::transmute(self.address) } }
}

struct LinuxPublisher;

unsafe impl Publisher for LinuxPublisher {
    fn publish(&mut self, code: &[u8]) -> Option<Box<dyn Executable>> {
        const READ: c_int = 1;
        const WRITE: c_int = 2;
        const EXECUTE: c_int = 4;
        #[cfg(target_arch = "mips64")]
        const PRIVATE_ANONYMOUS: c_int = 0x802;
        #[cfg(not(target_arch = "mips64"))]
        const PRIVATE_ANONYMOUS: c_int = 0x22;
        let length = code.len();
        unsafe {
            let address = mmap(core::ptr::null_mut(), length, READ | WRITE, PRIVATE_ANONYMOUS, -1, 0).cast::<u8>();
            if address as usize == usize::MAX { return None; }
            let page = Mapping { address, length };
            core::ptr::copy_nonoverlapping(code.as_ptr(), address, length);
            __clear_cache(address, address.add(length));
            if mprotect(address.cast(), length, READ | EXECUTE) != 0 { return None; }
            Some(Box::new(page))
        }
    }
}

struct RejectPublisher;

unsafe impl Publisher for RejectPublisher {
    fn publish(&mut self, _: &[u8]) -> Option<Box<dyn Executable>> {
        None
    }
}

struct CodeMemory<'a>(&'a [u8]);

impl GuestMemory for CodeMemory<'_> {
    fn read_virt(&mut self, address: u64, output: &mut [u8]) -> usize {
        let Ok(start) = usize::try_from(address) else { return 0; };
        let Some(end) = start.checked_add(output.len()) else { return 0; };
        let Some(source) = self.0.get(start..end) else { return 0; };
        output.copy_from_slice(source);
        output.len()
    }
    fn write_virt(&mut self, _: u64, _: &[u8]) -> bool { false }
    fn fetch_virt(&mut self, address: u64, output: &mut [u8]) -> usize {
        self.read_virt(address, output)
    }
}

fn compare(mode: DecodeMode, program: &[u8], native: u64) -> u64 {
    let mut reference = GuestThread::new(mode, 0, 48);
    let mut translated = GuestThread::new(mode, 0, 48);
    for (index, register) in reference.context.regs.iter_mut().enumerate() {
        *register = 0xfedc_ba98_8070_6000 | index as u64;
    }
    reference.context.rflags = 0x8d7;
    translated.context = reference.context;
    let mut publisher = LinuxPublisher;
    let mut jit = Jit::new(&mut publisher);
    let mut rejected = translated.context;
    let mut fallback = GuestThread::new(mode, 0, 48);
    let mut reject_publisher = RejectPublisher;
    let mut reject_jit = Jit::new(&mut reject_publisher);
    for _ in 0..2 {
        reference.context.rip = 0;
        translated.context.rip = 0;
        rejected.rip = 0;
        fallback.context = rejected;
        for step in 0..100 {
            let pc = reference.context.rip;
            let expected = reference.run(&mut CodeMemory(program), 1);
            let actual = translated.run_with_jit(&mut CodeMemory(program), 1, &mut jit);
            let interpreted = fallback.run_with_jit(&mut CodeMemory(program), 1, &mut reject_jit);
            assert_eq!(actual, expected, "step {step}, pc {pc:#x}");
            assert_eq!(interpreted, expected, "fallback step {step}, pc {pc:#x}");
            for context in [&translated.context, &fallback.context] {
                assert_eq!(context.regs, reference.context.regs, "step {step}, pc {pc:#x}");
                assert_eq!(context.rflags, reference.context.rflags, "step {step}, pc {pc:#x}");
                assert_eq!(context.rip, reference.context.rip, "step {step}, pc {pc:#x}");
            }
            if actual.reason == (StopReason::SystemCall { number: 0x1122_3344 }) {
                break;
            }
            assert_eq!(actual.reason, StopReason::QuantumExpired);
            assert!(step < 99, "program did not reach syscall");
        }
        rejected = fallback.context;
    }
    assert_eq!(jit.retired(), native * 2);
    assert_eq!(reject_jit.retired(), 0);
    jit.retired()
}

fn main() {
    let x64 = compare(DecodeMode::X64, &[
        0x49, 0xbf, 1, 2, 3, 4, 5, 6, 7, 8,
        0x4d, 0x89, 0xf8, 0x45, 0x89, 0xc7,
        0x45, 0x89, 0xc0, 0x66, 0x41, 0xb8, 0x5a, 0xa5,
        0x66, 0x45, 0x89, 0xc7, 0x66, 0x45, 0x89, 0xff,
        0x49, 0xf7, 0xd7, 0x66, 0x41, 0xf7, 0xd7, 0x41, 0xf7, 0xd0,
        0x40, 0xf6, 0xd7, 0xf6, 0xdc,
        0xb4, 0xa7, 0x41, 0xb0, 0x19, 0x88, 0xe0, 0x88, 0xc7, 0x44, 0x88, 0xc7,
        0x4d, 0x01, 0xc7, 0x49, 0x83, 0xef, 0xff, 0x45, 0x21, 0xf8,
        0x66, 0x41, 0x83, 0xcf, 0x4b, 0x4d, 0x31, 0xf8, 0x4d, 0x85, 0xf8, 0x49, 0x83, 0xff, 0x00,
        0x80, 0xc4, 0x7f, 0x00, 0xe4, 0x44, 0x28, 0xc7,
        0x80, 0xfc, 0x80, 0x84, 0xfc, 0x80, 0xd0, 0x00,
        0xb8, 0x44, 0x33, 0x22, 0x11, 0x0f, 0x05,
    ], 29);
    let x86 = compare(DecodeMode::X86, &[
        0x89, 0xfe, 0x89, 0xc9, 0xbd, 0xef, 0xbe, 0xad, 0xde,
        0x66, 0x89, 0xf5, 0x66, 0xbe, 0x43, 0x21,
        0xf6, 0xd5, 0xf6, 0xd1, 0x66, 0xf7, 0xd5, 0xf7, 0xd6,
        0xb5, 0x6d, 0xb2, 0xbe, 0x88, 0xe9, 0x88, 0xd5, 0x88, 0xeb,
        0x29, 0xf5, 0x66, 0x83, 0xc6, 0xfe, 0x31, 0xed, 0x83, 0xce, 0x12,
        0x21, 0xee, 0x85, 0xee, 0x39, 0xee,
        0x80, 0xed, 0x7f, 0x08, 0xe9, 0x20, 0xc5, 0x30, 0xe5,
        0x84, 0xe9, 0x38, 0xcd, 0x18, 0xcd,
        0xb8, 0x44, 0x33, 0x22, 0x11, 0xcd, 0x2e,
    ], 28);

    let mut code = [0xb8, 7, 0, 0, 0];
    let mut thread = GuestThread::new(DecodeMode::X64, 0, 0);
    let mut publisher = LinuxPublisher;
    let mut jit = Jit::new(&mut publisher);
    assert_eq!(thread.run_with_jit(&mut CodeMemory(&code), 0, &mut jit).retired, 0);
    assert_eq!(thread.run_with_jit(&mut CodeMemory(&code), 1, &mut jit).reason, StopReason::QuantumExpired);
    assert_eq!(thread.context.reg(X86Reg::Rax), 7);
    code[1] = 9;
    thread.context.rip = 0;
    assert_eq!(thread.run_with_jit(&mut CodeMemory(&code), 1, &mut jit).reason, StopReason::QuantumExpired);
    assert_eq!(thread.context.reg(X86Reg::Rax), 9);
    thread.context.rip = 5;
    assert_eq!(thread.run_with_jit(&mut CodeMemory(&code), 1, &mut jit).reason, StopReason::InstructionFault { pc: 5 });
    assert_eq!(jit.retired(), 2);
    println!("{} x64={x64} x86={x86} modified={} native instructions", std::env::consts::ARCH, jit.retired());
}
