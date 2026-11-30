ENTRY(DriverEntry)

PHDRS {
    code PT_LOAD FLAGS(5);
    constants PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
}

SECTIONS {
    . = NT61_DRIVER_BASE + 0x1000;
    .text : { *(.text .text.*) } :code
    . = ALIGN(0x1000);
    .rodata : { KEEP(*(.nt61_driver_abi)) *(.rodata .rodata.* .srodata .srodata.*) } :constants
    . = ALIGN(0x1000);
    .data : { *(.data .data.* .sdata .sdata.* .got .got.*) } :data
    .bss (NOLOAD) : { *(.bss .bss.* .sbss .sbss.* COMMON) } :data
    /DISCARD/ : { *(.eh_frame* .MIPS.abiflags .MIPS.options .pdr .reginfo) }
}
