OUTPUT_FORMAT("elf64-tradlittlemips")
ENTRY(kernel_entry)

PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = 0x20001000;
    .text : { *(.text .text.*) } :code
    .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } :code
    . = ALIGN(0x1000);
    .data : { *(.data .data.* .sdata .sdata.* .got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.* COMMON) } :data
    /DISCARD/ : { *(.MIPS.abiflags .MIPS.options .pdr .eh_frame* .reginfo) }
}
