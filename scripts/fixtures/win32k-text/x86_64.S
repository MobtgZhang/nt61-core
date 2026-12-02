/* Selected native USER text assertions from a real Ring-3 caller. */
.intel_syntax noprefix
.text
.global _start
_start:
    sub rsp, 0x78
    mov r12, rsp
    mov rbx, 0x123456789abcdef0
    lea rsi, [rip + started]
    call print
    lea rax, [rip + class_text]
    mov [rip + class_name + 8], rax
    lea rax, [rip + title_text]
    mov [rip + title_name + 8], rax
    lea rax, [rip + replacement_text]
    mov [rip + replacement_name + 8], rax

    mov r13d, 1
    xor r10d, r10d
    lea rdx, [rip + class_name]
    xor r8d, r8d
    lea r9, [rip + title_name]
    mov qword ptr [rsp + 0x20], 0
    mov qword ptr [rsp + 0x28], 10
    mov qword ptr [rsp + 0x30], 10
    mov qword ptr [rsp + 0x38], 100
    mov qword ptr [rsp + 0x40], 100
    mov qword ptr [rsp + 0x48], 0
    mov qword ptr [rsp + 0x50], 0
    mov qword ptr [rsp + 0x58], 0
    mov qword ptr [rsp + 0x60], 0
    mov qword ptr [rsp + 0x68], 0
    mov qword ptr [rsp + 0x70], 0
    mov eax, 0x1076                  /* fifteen native arguments */
    call ntcall
    test rax, rax
    jz fail
    mov [rip + window], rax
    mov r10, rax
    lea rdx, [rip + output]
    mov r8d, 601
    mov eax, 0x1063
    call ntcall
    cmp eax, 600
    jne fail
    cmp word ptr [rip + output], 65
    jne fail
    cmp word ptr [rip + output + 1198], 65
    jne fail
    cmp word ptr [rip + output + 1200], 0
    jne fail
    cmp word ptr [rip + output + 1202], 0xcccc
    jne fail
    lea rsi, [rip + create_pass]
    call print

    mov r13d, 2
    mov r10, [rip + window]
    lea rdx, [rip + replacement_name]
    mov eax, 0x107f
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + window]
    lea rdx, [rip + output]
    mov r8d, 4
    mov eax, 0x1063
    call ntcall
    cmp eax, 3
    jne fail
    cmp dword ptr [rip + output], 0x00420042
    jne fail
    cmp dword ptr [rip + output + 4], 0x00000042
    jne fail
    cmp word ptr [rip + output + 8], 65
    jne fail
    mov r10, [rip + window]
    lea rdx, [rip + output]
    mov r8d, 601
    mov eax, 0x1063
    call ntcall
    cmp eax, 600
    jne fail
    cmp word ptr [rip + output + 1198], 66
    jne fail
    cmp word ptr [rip + output + 1200], 0
    jne fail
    lea rsi, [rip + replace_pass]
    call print

    mov r13d, 3
    mov r10, [rip + window]
    xor edx, edx                    /* NULL clears the title */
    mov eax, 0x107f
    call ntcall
    cmp eax, 1
    jne fail
    mov r10, [rip + window]
    lea rdx, [rip + output]
    mov r8d, 1
    mov eax, 0x1063
    call ntcall
    test eax, eax
    jne fail
    cmp word ptr [rip + output], 0
    jne fail
    mov r10, [rip + window]
    mov eax, 0x109d
    call ntcall
    cmp eax, 1
    jne fail
    lea rsi, [rip + clear_pass]
    call print
    lea rsi, [rip + passed]
    call print
park:
    pause
    jmp park

/* CALL simulates the return address of a real ntdll syscall thunk. */
ntcall:
    syscall
    lea rcx, [rsp + 8]
    cmp rcx, r12
    jne fail
    mov rcx, 0x123456789abcdef0
    cmp rbx, rcx
    jne fail
    ret

print:
    movzx r10d, byte ptr [rsi]
    test r10b, r10b
    jz printed
    mov eax, 0x202
    syscall
    inc rsi
    jmp print
printed:
    ret
fail:
    mov [rip + error_status], eax
    mov edi, [rip + error_status]
    call hex
    mov edi, r13d
    call hex
    lea rsi, [rip + failed]
    call print
    jmp park
hex:
    mov r14d, 8
hex_digit:
    rol edi, 4
    mov r10d, edi
    and r10d, 15
    add r10d, 48
    cmp r10d, 57
    jbe hex_print
    add r10d, 39
hex_print:
    mov eax, 0x202
    syscall
    dec r14d
    jnz hex_digit
    mov r10d, 10
    mov eax, 0x202
    syscall
    ret
.section .data
.balign 8
error_status: .quad 0
window: .quad 0
class_name:
    .long 8, 8
    .quad 0
class_text: .short 84, 101, 120, 116
title_name:
    .long 1200, 1200
    .quad 0
replacement_name:
    .long 1200, 1200
    .quad 0
title_text: .fill 600, 2, 65
replacement_text: .fill 600, 2, 66
output: .fill 604, 2, 0xcccc
started: .asciz "[WIN32K-TEXT] started\r\n"
create_pass: .asciz "[WIN32K-TEXT] long create passed\r\n"
replace_pass: .asciz "[WIN32K-TEXT] replace truncate passed\r\n"
clear_pass: .asciz "[WIN32K-TEXT] clear destroy passed\r\n"
passed: .asciz "[WIN32K-TEXT] PASS\r\n"
failed: .asciz "[WIN32K-TEXT] FAIL\r\n"
