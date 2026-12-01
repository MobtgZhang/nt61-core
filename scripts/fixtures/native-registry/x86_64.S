/* Native registry calls from Ring 3. Test data is separate from executable code. */
.intel_syntax noprefix
.text
.global _start
_start:
    sub rsp, 0x78
    mov r12, rsp
    mov rbx, 0x123456789abcdef0
    lea rsi, [rip + started]
    call print
    lea rax, [rip + key_text]
    mov [rip + key_name + 8], rax
    lea rax, [rip + key_name]
    mov [rip + attributes + 16], rax
    lea rax, [rip + value_text]
    mov [rip + value_name + 8], rax
    lea rax, [rip + renamed_text]
    mov [rip + renamed_name + 8], rax

    mov r13d, 1
    lea r10, [rip + key_handle]
    mov edx, 0x1000f
    lea r8, [rip + attributes]
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 0
    mov qword ptr [rsp + 0x28], 0
    lea rax, [rip + disposition]
    mov [rsp + 0x30], rax
    mov eax, 0x1a                    /* NtCreateKey */
    call ntcall
    test eax, eax
    jne fail
    cmp qword ptr [rip + key_handle], 0
    je fail
    cmp dword ptr [rip + disposition], 1
    jne fail
    lea rsi, [rip + create_pass]
    call print

    mov r13d, 2
    mov r10, [rip + key_handle]
    lea rdx, [rip + value_name]
    xor r8d, r8d
    mov r9d, 0xdeadbeef              /* An opaque type tag, outside REG_* */
    lea rax, [rip + value_bytes]
    mov [rsp + 0x20], rax
    mov qword ptr [rsp + 0x28], 5
    mov eax, 0x5d                    /* NtSetValueKey */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + key_handle]
    lea rdx, [rip + value_name]
    mov r8d, 4                       /* PartialInformationAlign64 */
    lea r9, [rip + value_output]
    mov qword ptr [rsp + 0x20], 7
    lea rax, [rip + required]
    mov [rsp + 0x28], rax
    mov eax, 0x14
    call ntcall
    cmp eax, 0xc0000023              /* fixed header does not fit */
    jne fail
    cmp dword ptr [rip + required], 13
    jne fail
    cmp dword ptr [rip + value_output], 0xcccccccc
    jne fail
    mov r10, [rip + key_handle]
    lea rdx, [rip + value_name]
    mov r8d, 4
    lea r9, [rip + value_output]
    mov qword ptr [rsp + 0x20], 13
    lea rax, [rip + required]
    mov [rsp + 0x28], rax
    mov eax, 0x14
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + value_output], 0xdeadbeef
    jne fail
    cmp dword ptr [rip + value_output + 4], 5
    jne fail
    cmp dword ptr [rip + value_output + 8], 0x04030201
    jne fail
    cmp byte ptr [rip + value_output + 12], 5
    jne fail
    cmp byte ptr [rip + value_output + 13], 0xcc
    jne fail
    lea rsi, [rip + value_pass]
    call print

    mov r13d, 3
    mov r10, [rip + key_handle]
    lea rdx, [rip + renamed_name]
    mov eax, 0x13b                   /* NtRenameKey */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + key_handle]
    xor edx, edx                    /* KeyWriteTimeInformation */
    lea r8, [rip + write_time]
    mov r9d, 8
    mov eax, 0x15c
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + key_handle]
    xor edx, edx                    /* KeyBasicInformation */
    lea r8, [rip + key_output]
    mov r9d, 128
    lea rax, [rip + required]
    mov [rsp + 0x20], rax
    mov eax, 0x13
    call ntcall
    test eax, eax
    jne fail
    mov rax, [rip + write_time]
    cmp [rip + key_output], rax
    jne fail
    cmp dword ptr [rip + key_output + 12], renamed_end - renamed_text
    jne fail
    cmp word ptr [rip + key_output + 16], 82
    jne fail
    lea rsi, [rip + rename_pass]
    call print

    mov r13d, 4
    lea r10, [rip + alias_handle]
    mov edx, 1
    lea r8, [rip + attributes]        /* old name must disappear */
    mov eax, 0xf
    call ntcall
    cmp eax, 0xc0000034
    jne fail
    lea rax, [rip + renamed_name]
    mov [rip + attributes + 16], rax
    lea r10, [rip + alias_handle]
    mov edx, 1
    lea r8, [rip + attributes]
    mov eax, 0xf
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + alias_handle]
    lea rdx, [rip + key_name]
    mov eax, 0x13b                   /* read-only handle cannot rename */
    call ntcall
    cmp eax, 0xc0000022
    jne fail
    mov r10, [rip + alias_handle]
    mov eax, 0xb3                    /* or delete */
    call ntcall
    cmp eax, 0xc0000022
    jne fail
    mov r10, [rip + key_handle]
    mov eax, 0xb3
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + access_pass]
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
key_handle: .quad 0
alias_handle: .quad 0
write_time: .quad -123456789
attributes:
    .long 48, 0
    .quad 0, 0
    .long 0, 0
    .quad 0, 0
key_name:
    .short key_end - key_text, key_end - key_text
    .long 0
    .quad 0
renamed_name:
    .short renamed_end - renamed_text, renamed_end - renamed_text
    .long 0
    .quad 0
value_name:
    .short value_end - value_text, value_end - value_text
    .long 0
    .quad 0
key_text: .short 82, 105, 110, 103, 51, 82, 101, 103, 105, 115, 116, 114, 121
key_end:
renamed_text: .short 82, 101, 110, 97, 109, 101, 100, 82, 101, 103, 105, 115, 116, 114, 121
renamed_end:
value_text: .short 86, 97, 108, 117, 101
value_end:
value_bytes: .byte 1, 2, 3, 4, 5
.balign 4
required: .long 0
disposition: .long 0
value_output: .fill 16, 1, 0xcc
key_output: .fill 128, 1, 0xcc
started: .asciz "[NATIVE-REGISTRY] started\r\n"
create_pass: .asciz "[NATIVE-REGISTRY] create passed\r\n"
value_pass: .asciz "[NATIVE-REGISTRY] value layout passed\r\n"
rename_pass: .asciz "[NATIVE-REGISTRY] rename timestamp passed\r\n"
access_pass: .asciz "[NATIVE-REGISTRY] access deletion passed\r\n"
passed: .asciz "[NATIVE-REGISTRY] PASS\r\n"
failed: .asciz "[NATIVE-REGISTRY] FAIL\r\n"
