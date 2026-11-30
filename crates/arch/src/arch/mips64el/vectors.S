    .section .mips_vectors,"ax",@progbits
    .set push
    .set noreorder
    .set noat
    .option pic0
    .balign 4096
    .globl nt61_mips64el_vectors
nt61_mips64el_vectors:
    b nt61_mips64el_vector_entry
    nop
    .org 0x80
    b nt61_mips64el_vector_entry
    nop
    .org 0x100
    b nt61_mips64el_vector_entry
    nop
    .org 0x180
    b nt61_mips64el_vector_entry
    nop
    .org 0x200
    b nt61_mips64el_vector_entry
    nop

nt61_mips64el_vector_entry:
    move $27, $29
    mfc0 $26, $12
    andi $26, $26, 0x18
    bnez $26, 2f
    nop
    bltz $29, 1f
    nop
    b 4f
    nop
2:
    mfc0 $26, $15, 1
    andi $26, $26, 0x3ff
    dla $29, nt61_mips64el_percpu
3:
    beqz $26, 5f
    daddiu $26, $26, -1
    b 3b
    daddiu $29, $29, {percpu_size}
5:
    ld $29, {kernel_rsp}($29)
    bnez $29, 1f
    nop
4:
    mfc0 $26, $15, 1
    andi $26, $26, 0x3ff
    dsll $26, $26, 16
    dla $29, nt61_mips64el_exception_stack_top
    daddu $29, $29, $26
1:
    daddiu $29, $29, -304
    sd $0, 0($29)
    sd $1, 8($29)
    sd $2, 16($29)
    sd $3, 24($29)
    sd $4, 32($29)
    sd $5, 40($29)
    sd $6, 48($29)
    sd $7, 56($29)
    sd $8, 64($29)
    sd $9, 72($29)
    sd $10, 80($29)
    sd $11, 88($29)
    sd $12, 96($29)
    sd $13, 104($29)
    sd $14, 112($29)
    sd $15, 120($29)
    sd $16, 128($29)
    sd $17, 136($29)
    sd $18, 144($29)
    sd $19, 152($29)
    sd $20, 160($29)
    sd $21, 168($29)
    sd $22, 176($29)
    sd $23, 184($29)
    sd $24, 192($29)
    sd $25, 200($29)
    sd $0, 208($29)
    sd $0, 216($29)
    sd $28, 224($29)
    sd $27, 232($29)
    sd $30, 240($29)
    sd $31, 248($29)
    mfhi $26
    sd $26, 256($29)
    mflo $26
    sd $26, 264($29)
    dmfc0 $26, $14
    sd $26, 272($29)
    mfc0 $26, $12
    sd $26, 280($29)
    daddiu $27, $0, -32
    and $27, $26, $27
    mfc0 $26, $13
    sd $26, 288($29)
    dmfc0 $26, $8
    sd $26, 296($29)
    mtc0 $27, $12
    ehb
    move $4, $29
    dla $25, nt61_mips64el_exception
    jalr $25
    nop
    ld $26, 272($29)
    dmtc0 $26, $14
    ld $26, 280($29)
    mtc0 $26, $12
    ehb
    ld $26, 256($29)
    mthi $26
    ld $26, 264($29)
    mtlo $26
    ld $1, 8($29)
    ld $2, 16($29)
    ld $3, 24($29)
    ld $4, 32($29)
    ld $5, 40($29)
    ld $6, 48($29)
    ld $7, 56($29)
    ld $8, 64($29)
    ld $9, 72($29)
    ld $10, 80($29)
    ld $11, 88($29)
    ld $12, 96($29)
    ld $13, 104($29)
    ld $14, 112($29)
    ld $15, 120($29)
    ld $16, 128($29)
    ld $17, 136($29)
    ld $18, 144($29)
    ld $19, 152($29)
    ld $20, 160($29)
    ld $21, 168($29)
    ld $22, 176($29)
    ld $23, 184($29)
    ld $24, 192($29)
    ld $25, 200($29)
    ld $28, 224($29)
    ld $30, 240($29)
    ld $31, 248($29)
    ld $29, 232($29)
    eret

    .text
    .globl nt61_mips64el_eret
    .type nt61_mips64el_eret, @function
nt61_mips64el_eret:
    dmtc0 $4, $14
    mtc0 $6, $12
    ehb
    move $29, $5
    move $25, $4
    move $2, $0
    move $3, $0
    move $4, $0
    move $5, $0
    move $6, $0
    move $7, $0
    move $8, $0
    move $9, $0
    move $10, $0
    move $11, $0
    move $12, $0
    move $13, $0
    move $14, $0
    move $15, $0
    move $16, $0
    move $17, $0
    move $18, $0
    move $19, $0
    move $20, $0
    move $21, $0
    move $22, $0
    move $23, $0
    move $24, $0
    move $26, $0
    move $27, $0
    move $28, $0
    move $30, $0
    move $31, $0
    move $1, $0
    mthi $0
    mtlo $0
    eret
    .size nt61_mips64el_eret, .-nt61_mips64el_eret

    .section .bss.nt61_mips_trap_stack,"aw",@nobits
    .balign 16
    .space 65536
nt61_mips64el_exception_stack_top:
    .space 196608
    .set pop
