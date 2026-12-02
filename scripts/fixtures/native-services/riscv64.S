.section .text.start,"ax"
.global _start
_start:
    andi sp, sp, -16
    call fixture_main
.text
.global ntcall
ntcall:
    mv a7, a0
    mv t0, a1
    addi sp, sp, -80
    ld a0, 0(t0)
    ld a1, 8(t0)
    ld a2, 16(t0)
    ld a3, 24(t0)
    ld a4, 32(t0)
    ld a5, 40(t0)
    ld a6, 48(t0)
    .irp offset, 56,64,72,80,88,96,104,112,120,128
    ld t1, \offset(t0)
    sd t1, (\offset-56)(sp)
    .endr
    ecall
    addi sp, sp, 80
    ret
.global thread_pointer_round_trip
thread_pointer_round_trip:
    bnez tp, 1f
    mv t2, a0
    mv tp, sp
    li a7, 0x340
    ecall
    bne tp, sp, 1f
    mv tp, zero
    xor a0, a0, t2
    seqz a0, a0
    ret
1:
    mv tp, zero
    li a0, 0
    ret
.section .note.GNU-stack,"",@progbits

.section .rodata
.balign 16
.global code_probe, code_probe_end, code_replacement
code_probe:
    .option push
    .option norvc
    li a0, 37
    ret
code_probe_end:
code_replacement:
    li a0, 73
    ret
    .option pop
