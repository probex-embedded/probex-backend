/* SPDX-License-Identifier: BSD-3-Clause */
/* AG32 (AGRV2K / AG32VF303 / AG32VF407) SPI XIP Code Flash loader.
 *
 * Entry table lives in entry.S (completion ebreak at offset 0x1c).
 * Compiled as pure position-independent RV32I (< 1 KiB).
 *
 * Safety invariants:
 * - Sector erase only (4 KiB); MER / EraseChip is intentionally absent.
 * - Rejects read-protected chips (FLASH_OBR.RDPRT == 1).
 * - Hard-caps all flash accesses to [0x80000000, 0x800E7000) to protect
 *   the FPGA bitstream region and enforces the per-device capacity limit.
 */
#include <stdint.h>

enum {
    FLASH_BASE = 0x80000000u,
    FLASH_SAFE_SIZE = 0x000E7000u, /* 924 KiB: protects >= 0x800E7000 FPGA bitstream */
    FLASH_SIZE_303 = 0x00040000u,  /* 256 KiB */

    SYS_BASE = 0x03000000u,
    SYS_CLK_CNTL = 3u,   /* +0x0C */
    SYS_HSI_BOOST = 6u,  /* +0x18 */
    SYS_DBG_CNTL = 7u,   /* +0x1C */
    SYS_DEVICE_ID = 64u, /* +0x100 */
    AG32_DEVICE_ID = 0x40200001u,

    FLASH_REGS = 0x40001000u,
    REG_KEYR = 1u, /* +0x04 */
    REG_SR = 3u,   /* +0x0C */
    REG_CR = 4u,   /* +0x10 */
    REG_AR = 5u,   /* +0x14 */
    REG_OBR = 7u,  /* +0x1C */

    SR_BSY = 1u << 0,
    SR_PGERR = 1u << 2,
    SR_WRPRTERR = 1u << 4,
    SR_EOP = 1u << 5,
    SR_CLEAR = SR_EOP | SR_WRPRTERR | SR_PGERR,
    SR_ERR = SR_WRPRTERR | SR_PGERR,

    CR_PG = 1u << 0,
    CR_SER = 1u << 1,
    CR_STRT = 1u << 6,
    CR_LOCK = 1u << 7,
    CR_FASTPG = 1u << 15,
    CR_ACTIVE = CR_FASTPG | 0x3Fu,

    OBR_RDPRT = 1u << 1,

    PAGE_SIZE = 256u,
    SECTOR_SIZE = 4096u,
    BSY_POLLS = 1u << 22, /* ~4.19M polls, single-instruction lui immediate */

    OK = 0u,
    INVALID = 1u,
    TIMEOUT = 2u,
    PROTECTED = 3u,
    LOCKED = 4u,
    PROGRAM_ERROR = 5u,
    OUT_OF_RANGE = 6u,

    OP_INIT = 0u,
    OP_ERASE = 1u,
    OP_PROGRAM = 2u,
    OP_READ = 3u,
    OP_INFO = 4u,
    OP_DEINIT = 5u,
    OP_CRC32 = 6u,
};

/* Zero when uninitialized; otherwise 0x40000 (303) or 0xE7000 (407). */
static uint32_t flash_size;

static inline void io_fence(void)
{
    __asm__ volatile("fence iorw, iorw" ::: "memory");
}

uint32_t code_dispatch(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t op)
{
    volatile uint32_t *f = (volatile uint32_t *)(uintptr_t)FLASH_REGS;
    uint32_t cap = flash_size;

    if (op == OP_INFO) {
        if (cap == 0u || a0 != FLASH_BASE) {
            return INVALID;
        }
        uint32_t *info = (uint32_t *)(uintptr_t)a1;
        info[0] = cap;
        info[1] = PAGE_SIZE;
        info[2] = SECTOR_SIZE;
        info[3] = SECTOR_SIZE;
        return OK;
    }

    for (uint32_t polls = BSY_POLLS; (f[REG_SR] & SR_BSY) != 0u; ) {
        if (--polls == 0u) {
            return TIMEOUT;
        }
    }

    uint32_t cr_base = f[REG_CR] & ~CR_ACTIVE;

    if (op == OP_DEINIT) {
        if (cap != 0u) {
            f[REG_CR] = cr_base | CR_LOCK;
            io_fence();
            /* Direct fence.i encoding so pure -march=rv32i compiles cleanly. */
            __asm__ volatile(".word 0x0000100f" ::: "memory");
            (void)*(volatile uint32_t *)(uintptr_t)FLASH_BASE;
            flash_size = 0u;
        }
        return OK;
    }

    if (a0 != FLASH_BASE) {
        return INVALID;
    }
    if ((f[REG_OBR] & OBR_RDPRT) != 0u) {
        return PROTECTED;
    }

    if (op == OP_INIT) {
        volatile uint32_t *sys = (volatile uint32_t *)(uintptr_t)SYS_BASE;
        if (a2 != AG32_DEVICE_ID || sys[SYS_DEVICE_ID] != AG32_DEVICE_ID) {
            return INVALID;
        }
        if (a1 != FLASH_SIZE_303 && a1 != FLASH_SAFE_SIZE) {
            return OUT_OF_RANGE;
        }
        /* Halt debug timers and boost HSI when running on HSI. */
        sys[SYS_DBG_CNTL] |= 0xFu;
        if ((sys[SYS_CLK_CNTL] & 0x3u) == 0u) {
            sys[SYS_HSI_BOOST] |= 0xFu;
        }
        f[REG_SR] = SR_CLEAR;
        f[REG_CR] = cr_base;
        if ((cr_base & CR_LOCK) != 0u) {
            f[REG_KEYR] = 0x45670123u;
            f[REG_KEYR] = 0xCDEF89ABu;
        }
        if ((f[REG_CR] & CR_LOCK) != 0u) {
            return LOCKED;
        }
        flash_size = a1;
        return OK;
    }

    /* READ passes (base, dst, offset, len); ERASE/PROGRAM/CRC32 pass (base, offset, ...). */
    uint32_t offset = (op == OP_READ) ? a2 : a1;
    uint32_t length = (op == OP_PROGRAM || op == OP_READ) ? a3 : a2;
    if (cap == 0u || length == 0u) {
        return INVALID;
    }
    /* Hard safety guard: strictly within [0x80000000, 0x800E7000) and device cap. */
    if (cap > FLASH_SAFE_SIZE || offset >= cap || length > cap - offset) {
        return OUT_OF_RANGE;
    }

    uint32_t addr = FLASH_BASE + offset;

    if (op == OP_READ || op == OP_CRC32) {
        const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)addr;
        uint8_t *dst = (uint8_t *)(uintptr_t)a1;
        uint32_t crc = 0xFFFFFFFFu;
        while (length-- != 0u) {
            uint8_t b = *p++;
            if (op == OP_READ) {
                *dst++ = b;
            } else {
                crc ^= (uint32_t)b;
                for (uint32_t bit = 8u; bit != 0u; --bit) {
                    crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
                }
            }
        }
        if (op == OP_CRC32) {
            *(uint32_t *)(uintptr_t)a3 = ~crc;
        }
        return OK;
    }

    /* Write operations: OP_ERASE (1) and OP_PROGRAM (2). */
    if ((cr_base & CR_LOCK) != 0u) {
        return LOCKED;
    }
    f[REG_SR] = SR_CLEAR;
    const uint32_t *src = (const uint32_t *)(uintptr_t)a2;

    if (op == OP_ERASE) {
        if (((offset | length) & (SECTOR_SIZE - 1u)) != 0u) {
            return INVALID;
        }
    } else if (((offset | length | a2) & 3u) != 0u) {
        return INVALID;
    }

    while (length != 0u) {
        uint32_t chunk;
        if (op == OP_ERASE) {
            chunk = SECTOR_SIZE;
            f[REG_AR] = addr;
            f[REG_CR] = cr_base | CR_SER;
            for (uint32_t idle = 64u; idle != 0u; --idle) {
                __asm__ volatile("nop");
            }
            io_fence();
            f[REG_CR] = cr_base | CR_SER | CR_STRT;
        } else {
            uint32_t rem = PAGE_SIZE - (addr & (PAGE_SIZE - 1u));
            chunk = length < rem ? length : rem;
            f[REG_CR] = cr_base | CR_PG | CR_FASTPG;
            io_fence();
            for (uint32_t i = 0u; i < chunk; i += 4u) {
                *(volatile uint32_t *)(uintptr_t)(addr + i) = *src++;
            }
            io_fence();
            f[REG_CR] = cr_base;
        }
        for (uint32_t polls = BSY_POLLS; (f[REG_SR] & SR_BSY) != 0u; ) {
            if (--polls == 0u) {
                f[REG_CR] = cr_base;
                return TIMEOUT;
            }
        }
        f[REG_CR] = cr_base;
        uint32_t err = f[REG_SR] & SR_ERR;
        if (err != 0u) {
            f[REG_SR] = err;
            return (err & SR_WRPRTERR) != 0u ? PROTECTED : PROGRAM_ERROR;
        }
        addr += chunk;
        length -= chunk;
    }
    return OK;
}
