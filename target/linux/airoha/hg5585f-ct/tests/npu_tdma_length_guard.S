.section .text
.option rvc
.global guard
guard:
    sub a1, a6, a2
    c.addi a1, -2
    bge zero, a1, drop
    auipc a5, 0xba8fe
    lbu a5, -0x391(a5)
    c.andi a5, 4
    .org 0xb0
drop:
    c.nop
