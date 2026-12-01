/* Native Ring-3 fixture. All NT service numbers are Windows 7 SP1 x64.
 * Arguments 5+ use the native thunk's RSP+0x28 layout. The private putchar
 * service is used only for evidence; none of the tested waits use BTL. */
.intel_syntax noprefix
.text
.global _start
_start:
    sub rsp, 0x78
    mov r12, rsp
    mov rbx, 0x123456789abcdef0
    lea rsi, [rip + started]
    call print

    mov r13d, 1
    lea r10, [rip + before]
    mov eax, 87                         /* NtQuerySystemTime */
    call ntcall
    test eax, eax
    jne fail
    mov r13d, 2
    xor r10d, r10d
    lea rdx, [rip + interval]
    mov eax, 49                         /* NtDelayExecution: 100 ms */
    call ntcall
    test eax, eax
    jne fail
    mov r13d, 3
    call elapsed
    lea rsi, [rip + delay_pass]
    call print

    /* A user alert coalesces and is distinct from APC delivery. */
    mov r13d, 11
    mov r10, -2                         /* NtCurrentThread */
    mov eax, 106                        /* NtAlertThread */
    call ntcall
    test eax, eax
    jne fail
    mov r10, -2
    mov eax, 106
    call ntcall
    test eax, eax
    jne fail
    mov eax, 382                        /* NtTestAlert */
    call ntcall
    cmp eax, 0x101                      /* STATUS_ALERTED */
    jne fail
    mov eax, 382
    call ntcall
    test eax, eax
    jne fail
    mov r10, -2
    mov eax, 106
    call ntcall
    test eax, eax
    jne fail
    xor r10d, r10d                     /* nonalertable delay preserves alert */
    lea rdx, [rip + zero]
    mov eax, 49
    call ntcall
    test eax, eax
    jne fail
    mov r10d, 1
    lea rdx, [rip + watchdog]
    mov eax, 49
    call ntcall
    cmp eax, 0x101
    jne fail
    lea r10, [rip + event]
    mov edx, 0x1f0003
    xor r8d, r8d
    mov r9d, 1                          /* SynchronizationEvent */
    mov qword ptr [rsp + 0x20], 1       /* InitialState = TRUE: fifth arg */
    mov eax, 69                         /* NtCreateEvent */
    call ntcall
    test eax, eax
    jne fail
    mov r13d, 4
    mov r10, [rip + event]
    xor edx, edx
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    test eax, eax                       /* consume initial state */
    jne fail
    lea r10, [rip + before]
    mov eax, 87
    call ntcall
    mov r10, [rip + event]
    xor edx, edx
    lea r8, [rip + interval]
    mov eax, 1                          /* NtWaitForSingleObject */
    call ntcall
    cmp eax, 0x102                      /* STATUS_TIMEOUT */
    jne fail
    call elapsed
    /* Pending alert interrupts a zero-timeout wait, once. */
    mov r10, -2
    mov eax, 106
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + event]
    mov edx, 1
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    cmp eax, 0x101
    jne fail
    mov eax, 382
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + alert_pass]
    call print
    lea rsi, [rip + event_pass]
    call print

    mov r13d, 7
    mov r10, [rip + event]
    mov edx, 4                          /* ObjectHandleFlagInformation */
    lea r8, [rip + protected_flags]
    mov r9d, 2                          /* two BOOLEANs */
    mov eax, 89                         /* NtSetInformationObject */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + event]
    mov edx, 4
    lea r8, [rip + queried_flags]
    mov r9d, 2
    lea rax, [rip + flags_length]
    mov [rsp + 0x20], rax
    mov eax, 13                         /* NtQueryObject, fifth stack arg */
    call ntcall
    test eax, eax
    jne fail
    cmp word ptr [rip + queried_flags], 0x101
    jne fail
    cmp dword ptr [rip + flags_length], 2
    jne fail
    mov r10, [rip + event]
    mov eax, 12
    call ntcall
    cmp eax, 0xc0000235                 /* STATUS_HANDLE_NOT_CLOSABLE */
    jne fail
    mov r10, [rip + event]              /* failed close leaves handle live */
    xor edx, edx
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    cmp eax, 0x102
    jne fail
    mov r10, [rip + event]
    mov edx, 4
    lea r8, [rip + clear_flags]
    mov r9d, 2
    mov eax, 89
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + flags_pass]
    call print

    mov r13d, 8
    lea rax, [rip + named_text]
    mov [rip + named_string + 8], rax
    lea rax, [rip + named_string]
    mov [rip + named_attributes + 16], rax
    lea r10, [rip + named_event]
    mov edx, 0x1f0003
    lea r8, [rip + named_attributes]
    mov r9d, 1
    mov qword ptr [rsp + 0x20], 1
    mov eax, 69                         /* named NtCreateEvent */
    call ntcall
    test eax, eax
    jne fail
    lea r10, [rip + named_alias]
    mov edx, 0x100000                   /* SYNCHRONIZE only */
    lea r8, [rip + named_attributes]
    mov eax, 61                         /* NtOpenEvent */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + named_alias]
    mov edx, 1                          /* ObjectNameInformation */
    lea r8, [rip + queried_name]
    mov r9d, 80
    lea rax, [rip + name_length]
    mov [rsp + 0x20], rax
    mov eax, 13
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + name_length], 74
    jne fail
    cmp word ptr [rip + queried_name], 56
    jne fail
    cmp word ptr [rip + queried_name + 2], 58
    jne fail
    lea rax, [rip + queried_name + 16]
    cmp [rip + queried_name + 8], rax
    jne fail
    cmp word ptr [rip + queried_name + 16], 92
    jne fail
    cmp word ptr [rip + queried_name + 72], 0
    jne fail
    mov r10, [rip + named_alias]
    xor edx, edx
    mov eax, 11                         /* NtSetEvent: must deny */
    call ntcall
    cmp eax, 0xc0000022
    jne fail
    mov r10, [rip + named_alias]
    xor edx, edx
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + named_event]
    xor edx, edx
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    cmp eax, 0x102
    jne fail
    mov r10, -1                        /* current source process */
    mov rdx, [rip + named_event]
    mov r8, -1                         /* current target process */
    lea r9, [rip + named_duplicate]
    mov qword ptr [rsp + 0x20], 0       /* DesiredAccess, ignored */
    mov qword ptr [rsp + 0x28], 2       /* OBJ_INHERIT */
    mov qword ptr [rsp + 0x30], 3       /* SAME_ACCESS | CLOSE_SOURCE */
    mov eax, 57                         /* NtDuplicateObject: 7 args */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + named_event]
    mov eax, 12
    call ntcall
    cmp eax, 0xc0000008                 /* source was closed */
    jne fail
    mov r10, [rip + named_duplicate]
    xor edx, edx
    mov eax, 11
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + named_alias]
    xor edx, edx
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    test eax, eax                       /* alias sees duplicate's signal */
    jne fail
    mov r10, [rip + named_alias]
    mov eax, 12
    call ntcall
    test eax, eax
    jne fail
    mov r10, -1
    mov rdx, [rip + named_duplicate]
    xor r8d, r8d                       /* no target process: close only */
    xor r9d, r9d                       /* optional output */
    mov qword ptr [rsp + 0x20], 0
    mov qword ptr [rsp + 0x28], 0
    mov qword ptr [rsp + 0x30], 1       /* CLOSE_SOURCE */
    mov eax, 57
    call ntcall
    test eax, eax
    jne fail
    lea r10, [rip + named_alias]
    mov edx, 1
    lea r8, [rip + named_attributes]
    mov eax, 61
    call ntcall
    cmp eax, 0xc0000034                 /* last close removed name */
    jne fail
    lea rsi, [rip + named_pass]
    call print

    mov r13d, 5
    lea r10, [rip + timer]
    mov edx, 0x1f0003
    xor r8d, r8d
    mov r9d, 1                          /* SynchronizationTimer */
    mov eax, 166                        /* NtCreateTimer */
    call ntcall
    test eax, eax
    jne fail
    lea r10, [rip + before]
    mov eax, 87
    call ntcall
    mov r10, [rip + timer]
    lea rdx, [rip + interval]
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp + 0x20], 0       /* ResumeTimer */
    mov qword ptr [rsp + 0x28], 0       /* Period */
    lea rax, [rip + previous]
    mov [rsp + 0x30], rax              /* PreviousState: seventh arg */
    mov eax, 95                         /* NtSetTimer */
    call ntcall
    test eax, eax
    jne fail
    cmp byte ptr [rip + previous], 0
    jne fail
    mov r13d, 6
    mov r10, [rip + timer]
    xor edx, edx
    lea r8, [rip + watchdog]
    mov eax, 1
    call ntcall
    test eax, eax                       /* timer signaled before 2 s */
    jne fail
    call elapsed
    mov r10, [rip + timer]
    xor edx, edx
    lea r8, [rip + zero]
    mov eax, 1
    call ntcall
    cmp eax, 0x102                      /* auto-reset consumed */
    jne fail
    mov r10, [rip + event]
    mov eax, 12                         /* NtClose */
    call ntcall
    test eax, eax
    jne fail
    mov r10, [rip + timer]
    mov eax, 12
    call ntcall
    test eax, eax
    jne fail
    lea rsi, [rip + timer_pass]
    call print

    /* Native atoms share case-insensitive references and expose the counted
     * UTF-16 name through ATOM_BASIC_INFORMATION. */
    mov r13d, 12
    lea r10, [rip + atom_name]
    mov edx, 18
    lea r8, [rip + atom]
    mov eax, 0x44                     /* NtAddAtom */
    call ntcall
    test eax, eax
    jne fail
    cmp word ptr [rip + atom], 0xc000
    jb fail
    lea r10, [rip + atom_lower]
    mov edx, 18
    lea r8, [rip + atom_found]
    mov eax, 0x11                     /* NtFindAtom */
    call ntcall
    test eax, eax
    jne fail
    mov ax, [rip + atom]
    cmp ax, [rip + atom_found]
    jne fail
    movzx r10d, word ptr [rip + atom]
    xor edx, edx
    lea r8, [rip + atom_info]
    mov r9d, 64
    lea rax, [rip + atom_length]
    mov [rsp + 0x20], rax
    mov eax, 0x114                    /* NtQueryInformationAtom */
    call ntcall
    test eax, eax
    jne fail
    cmp word ptr [rip + atom_info], 1
    jne fail
    cmp word ptr [rip + atom_info + 4], 18
    jne fail
    cmp word ptr [rip + atom_info + 6], 82
    jne fail
    cmp dword ptr [rip + atom_length], 26
    jne fail
    lea r10, [rip + atom_lower]
    mov edx, 18
    lea r8, [rip + atom_found]
    mov eax, 0x44
    call ntcall
    test eax, eax
    jne fail
    movzx r10d, word ptr [rip + atom]
    mov eax, 0xaf                     /* NtDeleteAtom */
    call ntcall
    test eax, eax
    jne fail
    movzx r10d, word ptr [rip + atom]
    mov eax, 0xaf
    call ntcall
    test eax, eax
    jne fail
    lea r10, [rip + atom_name]
    mov edx, 18
    lea r8, [rip + atom_found]
    mov eax, 0x11
    call ntcall
    cmp eax, 0xc0000034               /* STATUS_OBJECT_NAME_NOT_FOUND */
    jne fail
    lea rsi, [rip + atom_pass]
    call print

    mov r13d, 13
    lea r10, [rip + luid_first]
    mov eax, 0x6b                     /* NtAllocateLocallyUniqueId */
    call ntcall
    test eax, eax
    jne fail
    lea r10, [rip + luid_second]
    mov eax, 0x6b
    call ntcall
    test eax, eax
    jne fail
    mov rax, [rip + luid_first]
    cmp rax, [rip + luid_second]
    jae fail
    mov r10d, 1
    mov eax, 0x6b
    call ntcall
    cmp eax, 0x80000002               /* STATUS_DATATYPE_MISALIGNMENT */
    jne fail
    lea rsi, [rip + luid_pass]
    call print

    /* New portable services must probe and write caller memory in Ring 3. */
    mov r13d, 14
    xor r10d, r10d
    lea rdx, [rip + locale]
    mov eax, 0x12                    /* NtQueryDefaultLocale */
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + locale], 0
    je fail
    cmp dword ptr [rip + locale_guard], 0xdeadbeef
    jne fail
    lea r10, [rip + language]
    mov eax, 0x41                    /* NtQueryDefaultUILanguage: USHORT output */
    call ntcall
    test eax, eax
    jne fail
    cmp word ptr [rip + language], 0
    je fail
    cmp word ptr [rip + language_guard], 0xbeef
    jne fail
    xor r10d, r10d                   /* ProfileTime */
    lea rdx, [rip + profile_interval]
    mov eax, 0x11d                   /* NtQueryIntervalProfile */
    call ntcall
    test eax, eax
    jne fail
    cmp dword ptr [rip + profile_interval], 0
    je fail
    cmp dword ptr [rip + profile_guard], 0xdeadbeef
    jne fail
    lea rsi, [rip + locale_profile_pass]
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

elapsed:
    lea r10, [rip + after]
    mov eax, 87
    /* called from main: one extra return address, avoid nested ntcall */
    syscall
    test eax, eax
    jne fail
    mov rax, [rip + after]
    sub rax, [rip + before]
    cmp rax, 1000000
    jb fail
    cmp rax, 20000000
    ja fail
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
    lea rsi, [rip + failed]
    call print
    mov edi, [rip + error_status]
    call hex
    mov edi, r13d
    call hex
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
before: .quad 0
after: .quad 0
event: .quad 0
timer: .quad 0
interval: .quad -1000000
watchdog: .quad -20000000
zero: .quad 0
luid_first: .quad 0
luid_second: .quad 0
locale: .long 0
locale_guard: .long 0xdeadbeef
profile_interval: .long 0
profile_guard: .long 0xdeadbeef
language: .short 0
language_guard: .short 0xbeef
atom: .short 0
atom_found: .short 0
atom_name: .short 82, 105, 110, 103, 51, 65, 116, 111, 109
atom_lower: .short 114, 105, 110, 103, 51, 97, 116, 111, 109
.balign 4
atom_info: .zero 64
atom_length: .long 0
previous: .quad -1
protected_flags: .byte 1, 1
clear_flags: .byte 0, 0
queried_flags: .byte 255, 255
flags_length: .long -1
.balign 8
named_event: .quad 0
named_alias: .quad 0
named_duplicate: .quad 0
queried_name: .zero 80
name_length: .long 0
.balign 8
named_attributes:
    .long 48, 0
    .quad 0, 0
    .long 0x80, 0
    .quad 0, 0
named_string:
    .short 56, 56
    .long 0
    .quad 0
named_text: .short 92, 66, 97, 115, 101, 78, 97, 109, 101, 100, 79, 98, 106, 101, 99, 116, 115, 92, 82, 105, 110, 103, 51, 78, 97, 109, 101, 100
named_pass: .asciz "[NATIVE-SYNC] named access duplicate passed\r\n"
alert_pass: .asciz "[NATIVE-SYNC] user alert passed\r\n"
started: .asciz "[NATIVE-SYNC] ring3 started\r\n"
delay_pass: .asciz "[NATIVE-SYNC] delay passed\r\n"
event_pass: .asciz "[NATIVE-SYNC] event timeout passed\r\n"
timer_pass: .asciz "[NATIVE-SYNC] timer passed\r\n"
flags_pass: .asciz "[NATIVE-SYNC] handle flags passed\r\n"
atom_pass: .asciz "[NATIVE-SYNC] atoms passed\r\n"
luid_pass: .asciz "[NATIVE-SYNC] luid passed\r\n"
locale_profile_pass: .asciz "[NATIVE-SYNC] locale profile passed\r\n"
passed: .asciz "[NATIVE-SYNC] PASS\r\n"
failed: .asciz "[NATIVE-SYNC] FAIL\r\n"
