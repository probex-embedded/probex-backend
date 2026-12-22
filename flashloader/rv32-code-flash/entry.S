/* SPDX-License-Identifier: BSD-3-Clause */
/* ProbeX RV32 Code Flash entry table. */
    .section .entries,"ax",@progbits
    .option norvc
    .globl entries
entries:
    j code_init
    j code_erase
    j code_program
    j code_read
    j code_info
    j code_deinit
    ebreak
