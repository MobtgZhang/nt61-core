OUTPUT_FORMAT("elf64-tradlittlemips")
ENTRY(kernel_entry)

PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

KSEG0 = 0xffffffff80000000;
HAL_PHYSICAL_BASE = 0x02000000;
HAL_PHYSICAL_LIMIT = 0x03000000;
KERNEL_PHYSICAL_BASE = 0x04000000;
NT61_PHYSICAL_BASE = DEFINED(NT61_LINK_HAL) ? HAL_PHYSICAL_BASE : KERNEL_PHYSICAL_BASE;
SECTIONS {
    . = KSEG0 + NT61_PHYSICAL_BASE;
    .mips_vectors : AT(ADDR(.mips_vectors) - KSEG0) { KEEP(*(.mips_vectors)) } :code
    .text : AT(ADDR(.text) - KSEG0) { *(.text .text.*) } :code
    .rodata : AT(ADDR(.rodata) - KSEG0) { *(.rodata .rodata.* .srodata .srodata.*) } :code
    . = ALIGN(0x1000);
    .data : AT(ADDR(.data) - KSEG0) { *(.data .data.* .sdata .sdata.* .got .got.*) } :data
    .bss (NOLOAD) : AT(ADDR(.bss) - KSEG0) { *(.bss .bss.* .sbss .sbss.* COMMON) } :data
    ASSERT(!DEFINED(NT61_LINK_HAL) || ALIGN(0x1000) <= KSEG0 + HAL_PHYSICAL_LIMIT - 0x1000,
           "MIPS64EL HAL exceeds its low-RAM slot including PE exports")
    /DISCARD/ : { *(.MIPS.abiflags .MIPS.options .pdr .eh_frame* .reginfo) }
}
