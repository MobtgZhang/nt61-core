use core::arch::global_asm;

global_asm!(
    ".text",
    ".set push",
    ".set noreorder",
    ".globl nt61_mips64el_swap_context",
    ".type nt61_mips64el_swap_context, @function",
    "nt61_mips64el_swap_context:",
    "daddiu $29, $29, -96",
    "sd $16, 0($29)",
    "sd $17, 8($29)",
    "sd $18, 16($29)",
    "sd $19, 24($29)",
    "sd $20, 32($29)",
    "sd $21, 40($29)",
    "sd $22, 48($29)",
    "sd $23, 56($29)",
    "sd $28, 64($29)",
    "sd $30, 72($29)",
    "sd $31, 80($29)",
    "sd $29, 0($4)",
    "move $29, $5",
    "ld $16, 0($29)",
    "ld $17, 8($29)",
    "ld $18, 16($29)",
    "ld $19, 24($29)",
    "ld $20, 32($29)",
    "ld $21, 40($29)",
    "ld $22, 48($29)",
    "ld $23, 56($29)",
    "ld $28, 64($29)",
    "ld $30, 72($29)",
    "ld $31, 80($29)",
    "jr $31",
    "daddiu $29, $29, 96",
    ".size nt61_mips64el_swap_context, .-nt61_mips64el_swap_context",
    ".type nt61_mips64el_thread_start, @function",
    "nt61_mips64el_thread_start:",
    "move $25, $16",
    "jalr $25",
    "move $4, $17",
    "break",
    ".size nt61_mips64el_thread_start, .-nt61_mips64el_thread_start",
    ".set pop",
);

extern "C" {
    pub fn nt61_mips64el_swap_context(out_sp: *mut u64, new_sp: u64);
    fn nt61_mips64el_thread_start() -> !;
}

pub unsafe fn seed_thread_stack(stack_top: u64, entry: u64, argument: u64) -> u64 {
    let saved_sp = (stack_top & !15) - 96;
    let frame = saved_sp as *mut u64;
    frame.write_bytes(0, 12);
    frame.write(entry);
    frame.add(1).write(argument);
    frame
        .add(10)
        .write(nt61_mips64el_thread_start as *const () as u64);
    saved_sp
}
