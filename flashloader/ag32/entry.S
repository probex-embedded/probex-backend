/* SPDX-License-Identifier: BSD-3-Clause */
/* ProbeX AG32 Code Flash entry table. */
    .section .entries,"ax",@progbits
    .option norvc
    .globl entries
entries:
    j stub_init
    j stub_erase
    j stub_program
    j stub_read
    j stub_info
    j stub_deinit
    j stub_crc32
    j code_ping_pong
    ebreak

stub_init:
    li a4, 0
    j code_dispatch
stub_erase:
    li a4, 1
    j code_dispatch
stub_program:
    li a4, 2
    j code_dispatch
stub_read:
    li a4, 3
    j code_dispatch
stub_info:
    li a4, 4
    j code_dispatch
stub_deinit:
    li a4, 5
    j code_dispatch
stub_crc32:
    li a4, 6
    j code_dispatch
