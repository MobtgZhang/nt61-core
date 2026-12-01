.section .text.start,"ax"
.global _start
_start:
    bstrins.d $sp, $zero, 3, 0
    bl fixture_main
.text
.global ntcall
ntcall:
    move $a7, $a0
    move $t0, $a1
    addi.d $sp, $sp, -80
    ld.d $a0, $t0, 0
    ld.d $a1, $t0, 8
    ld.d $a2, $t0, 16
    ld.d $a3, $t0, 24
    ld.d $a4, $t0, 32
    ld.d $a5, $t0, 40
    ld.d $a6, $t0, 48
    .irp offset, 56,64,72,80,88,96,104,112,120,128
    ld.d $t1, $t0, \offset
    st.d $t1, $sp, (\offset-56)
    .endr
    syscall 0
    addi.d $sp, $sp, 80
    ret
.section .note.GNU-stack,"",@progbits

.section .rodata
.balign 16
.global code_probe, code_probe_end, code_replacement
code_probe:
    addi.w $a0, $zero, 37
    ret
code_probe_end:
code_replacement:
    addi.w $a0, $zero, 73
    ret
