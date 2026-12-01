.intel_syntax noprefix
.section .text.start,"ax"
.global _start
_start:
    and rsp, -16
    call fixture_main
.text
.global ntcall
ntcall:
    sub rsp, 136
    mov rax, rdi
    mov r11, rsi
    mov r10, [r11]
    mov rdx, [r11+8]
    mov r8, [r11+16]
    mov r9, [r11+24]
    .irp offset, 32,40,48,56,64,72,80,88,96,104,112
    mov rcx, [r11+\offset]
    mov [rsp+\offset+8], rcx
    .endr
    syscall
    add rsp, 136
    ret
.section .note.GNU-stack,"",@progbits

.section .rodata
.balign 16
.global code_probe, code_probe_end, code_replacement
code_probe:
    mov eax, 37
    ret
code_probe_end:
code_replacement:
    mov eax, 73
    ret
