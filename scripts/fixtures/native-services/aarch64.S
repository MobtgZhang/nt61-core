.section .text.start,"ax"
.global _start
_start:
    bl fixture_main
.text
.global ntcall
ntcall:
    mov x16, x0
    mov x15, x1
    sub sp, sp, #80
    ldp x0, x1, [x15]
    ldp x2, x3, [x15, #16]
    ldp x4, x5, [x15, #32]
    ldp x6, x7, [x15, #48]
    .irp offset, 64,72,80,88,96,104,112,120,128
    ldr x9, [x15, #\offset]
    str x9, [sp, #(\offset-64)]
    .endr
    svc #0
    add sp, sp, #80
    ret

/* Keep every SIMD register and x10/x11 live across a real SVC. The kernel
 * can use SIMD internally; that must not replace the interrupted EL0 state. */
.global exception_state_probe
exception_state_probe:
    stp x29, x30, [sp, #-160]!
    mov x29, sp
    stp q8, q9, [sp, #16]
    stp q10, q11, [sp, #48]
    stp q12, q13, [sp, #80]
    stp q14, q15, [sp, #112]
    mrs x9, fpcr
    str x9, [sp, #144]
    mrs x9, fpsr
    str x9, [sp, #152]
    .irp index, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    movi v\index\().16b, #(\index+1)
    .endr
    mov x10, #0x1234
    mov x11, #0x5678
    mov x0, #10
    mov x16, #0x202
    svc #0
    mov x12, #0x1234
    cmp x10, x12
    b.ne 1f
    mov x12, #0x5678
    cmp x11, x12
    b.ne 1f
    .irp index, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    mov x13, #(\index+1)
    orr x13, x13, x13, lsl #8
    orr x13, x13, x13, lsl #16
    orr x13, x13, x13, lsl #32
    umov x12, v\index\().d[0]
    cmp x12, x13
    b.ne 1f
    umov x12, v\index\().d[1]
    cmp x12, x13
    b.ne 1f
    .endr
    mrs x12, fpcr
    ldr x13, [sp, #144]
    cmp x12, x13
    b.ne 1f
    mrs x12, fpsr
    ldr x13, [sp, #152]
    cmp x12, x13
    b.ne 1f
    mov x0, #1
    b 2f
1:
    mov x0, #0
2:
    ldp q8, q9, [sp, #16]
    ldp q10, q11, [sp, #48]
    ldp q12, q13, [sp, #80]
    ldp q14, q15, [sp, #112]
    ldr x9, [sp, #144]
    msr fpcr, x9
    ldr x9, [sp, #152]
    msr fpsr, x9
    ldp x29, x30, [sp], #160
    ret
.section .note.GNU-stack,"",%progbits

.section .rodata
.balign 16
.global code_probe, code_probe_end, code_replacement
code_probe:
    mov w0, #37
    ret
code_probe_end:
code_replacement:
    mov w0, #73
    ret
