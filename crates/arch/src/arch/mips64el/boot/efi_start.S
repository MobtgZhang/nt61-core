    .section .text.efi_start,"ax",@progbits
    .set push
    .set noreorder
    .globl efi_start
    .type efi_start,@function
efi_start:
    move    $8, $ra
    bal     1f
    nop
1:
    daddiu  $9, $ra, -(0x1000 + 1b - efi_start)
    lwu     $25, 0x40($9)
    lwu     $10, 0x44($9)
    lwu     $11, 0x48($9)
    daddu   $25, $25, $9
    daddu   $10, $10, $9
    beqz    $11, 3f
    nop
2:
    lwu     $12, 0($10)
    daddu   $12, $12, $9
    ld      $13, 0($12)
    daddu   $13, $13, $9
    sd      $13, 0($12)
    daddiu  $11, $11, -1
    bnez    $11, 2b
    daddiu  $10, $10, 4
3:
    jr      $25
    move    $ra, $8
    .size efi_start, . - efi_start
    .set pop
