OUTPUT_FORMAT("elf64-tradlittlemips")
ENTRY(efi_main)
EXTERN(efi_start)

SECTIONS {
    . = 0x1000;
    .payload : {
        KEEP(*(.text.efi_start))
        *(.text .text.*)
        *(.rodata .rodata.*)
        *(.data .data.* .sdata .sdata.*)
    }
    .got ALIGN(16) : {
        __got_start = .;
        _gp = . + 0x7ff0;
        *(.got .got.*)
        __got_end = .;
    }
    .bss (NOLOAD) : {
        *(.bss .bss.* .sbss .sbss.* COMMON)
    }
    /DISCARD/ : { *(.MIPS.abiflags .MIPS.options .pdr .eh_frame* .reginfo) }
}

ASSERT(efi_start == 0x1000, "unexpected EFI trampoline RVA")
