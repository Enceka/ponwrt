.option rvc
.section .producer,"ax"
.global producer
producer:
    sh s1, 4(a5)
    fence rw, w
    sw s3, 0(a5)
    lhu a4, 10(sp)
    c.addi a4, 1
    sh a4, 10(sp)

.section .consumer,"ax"
.global consumer
consumer:
    lw a4, 0(s3)
consumer_loop:
    lhu a5, 14(sp)
    c.slli a5, 3
    c.add a5, a4
    c.lw s0, 0(a5)
    beq s0, s1, consumer_loop
    fence r, rw
    lhu a4, 14(sp)
    lhu s6, 4(a5)
    c.addi a4, 1
    sh a4, 14(sp)
    lhu a4, 14(sp)
    bne s2, a4, consumer_release
    sh zero, 14(sp)
consumer_release:
    fence rw, w
    c.sw s1, 0(a5)
