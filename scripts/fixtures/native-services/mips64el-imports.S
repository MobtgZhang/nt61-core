.set noreorder
.text
.global _start
_start:
    lui $s0, 0x4000
    ori $s0, $s0, 0x2040
    ld $t9, 56($s0)
    jalr $t9
     ori $a0, $zero, 0x1234
    lui $s1, 0xc000
    ori $s1, $s1, 8
    bne $v0, $s1, fail
     nop
    ld $t9, 8($s0)
    jalr $t9
     ori $a0, $zero, 0x1234
    ld $t9, 0($s0)
    jalr $t9
     ori $s1, $zero, 0x1234
    bne $v0, $s1, fail
     nop
    ld $t9, 16($s0)
    jalr $t9
     nop
    sltiu $s1, $v0, 1088
    beqz $s1, fail
     move $s1, $v0
    dli $s2, 0x1234567887654321
    move $a0, $s1
    ld $t9, 40($s0)
    jalr $t9
     move $a1, $s2
    beqz $v0, fail
     nop
    ld $t9, 32($s0)
    jalr $t9
     move $a0, $s1
    bne $v0, $s2, fail
     nop
    ld $t9, 24($s0)
    jalr $t9
     move $a0, $s1
    beqz $v0, fail
     nop
    dla $s0, passed
    b print
     nop
fail:
    dla $s0, failed
print:
    lbu $a0, 0($s0)
    beqz $a0, park
     daddiu $s0, $s0, 1
    ori $v0, $zero, 0x202
    syscall
    b print
     nop
park:
    b park
     nop
passed:
    .asciz "[MIPS64EL-IMPORTS] PASS\r\n"
failed:
    .asciz "[MIPS64EL-IMPORTS] FAIL\r\n"
