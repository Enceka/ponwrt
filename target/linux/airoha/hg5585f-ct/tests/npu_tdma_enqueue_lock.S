.option norvc
.text
.global tdma_enqueue_lock
tdma_enqueue_lock:
    li t0, 3000
    bgeu a0, t0, invalid_buffer
    li t0, 2047
    bltu t0, a1, invalid_length
    beqz a1, invalid_length
    addi sp, sp, -32
    sw ra, 28(sp)
    sw a0, 24(sp)
    sw a1, 20(sp)
    sw a2, 16(sp)
    sw a3, 12(sp)
lock_retry:
    lla a0, lock_data
    jal ra, firmware_hw_lock
    bnez a0, lock_retry
    fence iorw, iorw
    lw a0, 24(sp)
    lw a1, 20(sp)
    lw a2, 16(sp)
    lw a3, 12(sp)
    jal ra, firmware_tdma_enqueue
    fence iorw, iorw
    sw a0, 24(sp)
    lla a0, lock_data
    jal ra, firmware_hw_unlock
    lw a0, 24(sp)
    lw ra, 28(sp)
    addi sp, sp, 32
    ret
invalid_buffer:
    li a0, 0
    ret
invalid_length:
    li a0, -1
    ret
.global tdma_doorbell_fence
tdma_doorbell_fence:
    fence iorw, iorw
    lui a4, 0x1fb51
    j firmware_doorbell_return
.balign 4
lock_data:
    .word 10
    .word 0
