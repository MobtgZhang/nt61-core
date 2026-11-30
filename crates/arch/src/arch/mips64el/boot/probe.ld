OUTPUT_FORMAT("elf64-tradlittlemips")
ENTRY(probe_entry)

PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0xffffffff82000000;
    .text : AT(0x02000000) { *(.text .text.*) } :code
    .rodata : AT(ADDR(.rodata) - 0xffffffff80000000) { *(.rodata .rodata.*) } :code
    . = ALIGN(0x1000);
    .data : AT(ADDR(.data) - 0xffffffff80000000) { *(.data .data.* .sdata .sdata.* .got) } :data
    .bss (NOLOAD) : AT(ADDR(.bss) - 0xffffffff80000000) { *(.bss .bss.* .sbss .sbss.* COMMON) } :data
    /DISCARD/ : { *(.MIPS.abiflags .MIPS.options .pdr .eh_frame* .reginfo) }
}
