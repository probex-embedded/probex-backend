/* Offline reference vectors on QEMU virt. UART and finisher are emulated. */
.option norvc
.section .text
.globl _start
_start:
    li a0,0
    addi a0,a0,-1
    call emit
    li a1,3
    .2byte 0x15fd /* c.addi a1,-1 */
    mv a0,a1
    call emit
    li a0,0x80000001
    li a1,63
    sra a2,a0,a1
    mv a0,a2
    call emit
    li a0,0x80000001
    .2byte 0x817d /* c.srli a0,31 */
    call emit
    li sp,0x100
    .2byte 0x713d /* c.addi16sp sp,-32 */
    mv a0,sp
    call emit
    li a0,-1
    li a1,1
    blt a0,a1,1f
    li a0,0
    j 2f
1:  li a0,1
2:  call emit
    jal s0,3f
    nop
3:  auipc t0,0
    sub a0,t0,s0
    call emit
    .2byte 0x2011 /* c.jal +4 */
    .2byte 0x0001 /* c.nop */
    auipc t0,0
    sub a0,t0,ra
    call emit
    .macro mcase op
    li a0,0x80000000
    li a1,-1
    \op a2,a0,a1
    mv a0,a2
    call emit
    .endm
    mcase mul
    mcase mulh
    mcase mulhsu
    mcase mulhu
    mcase div
    mcase divu
    mcase rem
    mcase remu
    li a0,0x80000000
    li a1,0
    div a2,a0,a1
    mv a0,a2
    call emit
    li a0,0x80000000
    li a1,0
    remu a2,a0,a1
    mv a0,a2
    call emit
    li t0,0x100000
    li t1,0x5555
    sw t1,0(t0)
4:  j 4b

/* a0: unsigned value; destroys t0..t4 and a0, leaves a1/a2 intact. */
emit:
    li t0,0x10000000
    li t1,28
5:  srl t2,a0,t1
    andi t2,t2,15
    li t3,10
    bltu t2,t3,6f
    addi t2,t2,39
6:  addi t2,t2,48
    sb t2,0(t0)
    addi t1,t1,-4
    bgez t1,5b
    li t2,10
    sb t2,0(t0)
    ret
