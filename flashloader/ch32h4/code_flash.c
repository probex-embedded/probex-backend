/* SPDX-License-Identifier: BSD-3-Clause */
/* CH32H417 dual-bank internal Code Flash. The entry table is in ../rv32-code-flash/entry.S. */
#include <stdint.h>

enum {
    FLASH_BASE = 0x08000000u,
    FLASH_REGS = 0x40022000u,
    CHIP_ID = 0x1ffff704u,
    ACTLR = 0x00u,
    KEYR = 0x04u,
    STATR = 0x0cu,
    CTLR = 0x10u,
    ADDR = 0x14u,
    MODEKEYR = 0x24u,
    CFGR0 = 0x2cu,

    EHMOD = 1u << 7,
    DBMODE = 1u << 28,

    BSY = 1u << 0,
    WRBSY = 1u << 1,
    WRPRTERR = 1u << 4,
    EOP = 1u << 5,

    PER = 1u << 1,
    STRT = 1u << 6,
    LOCK = 1u << 7,
    FAST_LOCK = 1u << 15,
    FTPG = 1u << 16,
    BER32 = 1u << 18,
    PGSTRT = 1u << 21,
    RSENACT = 1u << 22,
    ACTIVE = FTPG | PGSTRT | STRT | BER32 | 0x37u,

    PAGE_SIZE = 256u,
    DUAL_SECTOR_SIZE = 8192u,
    CH32H417_FAMILY_ID = 0x41700000u,
    CH32H417_FAMILY_MASK = 0xfff00000u,
    CH32H417_CODE_SIZE = 960u * 1024u,

    INVALID = 1u,
    BUSY_TIMEOUT = 2u,
    WRITE_PROTECTED = 3u,
    CONTROLLER_LOCKED = 4u,
};

static uint32_t flash_size;
static uint32_t saved_actlr;
static uint32_t saved_control;
static uint32_t saved_address;
static uint32_t initialized;

static volatile uint32_t *word(uint32_t address)
{
    return (volatile uint32_t *)(uintptr_t)address;
}

static volatile uint32_t *reg(uint32_t offset)
{
    return word(FLASH_REGS + offset);
}

static uint32_t wait(uint32_t bits)
{
    for (uint32_t polls = 0; polls < 4000000u; ++polls) {
        if ((*reg(STATR) & bits) == 0u) {
            return 0u;
        }
    }
    return BUSY_TIMEOUT;
}

static uint32_t clear_operation(void)
{
    uint32_t status = wait(BSY);
    if (status == 0u) {
        uint32_t errors = *reg(STATR) & WRPRTERR;
        *reg(CTLR) = saved_control & ~(LOCK | FAST_LOCK | RSENACT);
        *reg(STATR) = WRPRTERR | EOP;
        if (errors != 0u) {
            return WRITE_PROTECTED;
        }
    }
    return status;
}

static void unlock(uint32_t offset)
{
    *reg(offset) = 0x45670123u;
    *reg(offset) = 0xcdef89abu;
}

static int within_code(uint32_t base, uint32_t offset, uint32_t length)
{
    return initialized != 0u && base == FLASH_BASE && length != 0u &&
           offset < flash_size && length <= flash_size - offset;
}

uint32_t code_init(uint32_t base, uint32_t size, uint32_t chip_id)
{
    uint32_t actual = *word(CHIP_ID);
    if (base != FLASH_BASE ||
        chip_id != CH32H417_FAMILY_ID ||
        (actual & CH32H417_FAMILY_MASK) != chip_id ||
        size != CH32H417_CODE_SIZE ||
        (*reg(CFGR0) & DBMODE) == 0u) {
        return INVALID;
    }
    uint32_t status = wait(BSY);
    if (status != 0u) {
        return status;
    }
    saved_actlr = *reg(ACTLR);
    saved_control = *reg(CTLR);
    if ((saved_control & ACTIVE) != 0u) {
        return INVALID;
    }
    saved_address = *reg(ADDR);
    flash_size = size;
    initialized = 1u;
    return 0u;
}

uint32_t code_info(uint32_t base, uint32_t *info)
{
    if (!within_code(base, 0u, 1u)) {
        return INVALID;
    }
    info[0] = flash_size;
    info[1] = PAGE_SIZE;
    info[2] = DUAL_SECTOR_SIZE;
    info[3] = DUAL_SECTOR_SIZE;
    return 0u;
}

static uint32_t prepare_operation(void)
{
    uint32_t status = wait(BSY);
    if (status != 0u) {
        return status;
    }
    if ((*reg(CTLR) & LOCK) != 0u) {
        unlock(KEYR);
    }
    if ((*reg(CTLR) & FAST_LOCK) != 0u) {
        unlock(MODEKEYR);
    }
    if ((*reg(CTLR) & (LOCK | FAST_LOCK)) != 0u) {
        return CONTROLLER_LOCKED;
    }
    if ((*reg(ACTLR) & EHMOD) != 0u) {
        *reg(ACTLR) &= ~EHMOD;
        *reg(CTLR) |= RSENACT;
    }
    *reg(STATR) = WRPRTERR | EOP;
    return 0u;
}

uint32_t code_erase(uint32_t base, uint32_t offset, uint32_t length)
{
    if (!within_code(base, offset, length) || (offset | length) % DUAL_SECTOR_SIZE != 0u) {
        return INVALID;
    }
    uint32_t status = prepare_operation();
    for (uint32_t end = offset + length; status == 0u && offset < end; offset += DUAL_SECTOR_SIZE) {
        uint32_t control = (saved_control & ~(LOCK | FAST_LOCK | RSENACT)) | PER;
        *reg(CTLR) = control;
        *reg(ADDR) = base + offset;
        *reg(CTLR) = control | STRT;
        status = clear_operation();
    }
    return status;
}

uint32_t code_program(uint32_t base, uint32_t offset, const uint32_t *data, uint32_t length)
{
    if (!within_code(base, offset, length) || (offset | length) % PAGE_SIZE != 0u) {
        return INVALID;
    }
    uint32_t status = prepare_operation();
    for (uint32_t end = offset + length; status == 0u && offset < end; offset += PAGE_SIZE) {
        uint32_t control = (saved_control & ~(LOCK | FAST_LOCK | RSENACT)) | FTPG;
        *reg(CTLR) = control;
        status = wait(BSY | WRBSY);
        if (status != 0u) {
            return status;
        }
        for (uint32_t index = 0u; index < PAGE_SIZE; index += 4u) {
            *word(base + offset + index) = *data++;
            __asm__ volatile("fence" ::: "memory");
            status = wait(WRBSY);
            if (status != 0u) {
                return status;
            }
        }
        *reg(CTLR) = control | PGSTRT;
        status = clear_operation();
    }
    return status;
}

uint32_t code_read(uint32_t base, uint8_t *data, uint32_t offset, uint32_t length)
{
    if (!within_code(base, offset, length)) {
        return INVALID;
    }
    __asm__ volatile("fence" ::: "memory");
    const volatile uint8_t *flash = (const volatile uint8_t *)(uintptr_t)(base + offset);
    while (length-- != 0u) {
        *data++ = *flash++;
    }
    return 0u;
}

uint32_t code_deinit(void)
{
    if (initialized == 0u) {
        return 0u;
    }
    uint32_t status = wait(BSY);
    if (status == 0u) {
        *reg(ADDR) = saved_address;
        *reg(ACTLR) = saved_actlr;
        *reg(CTLR) = saved_control;
        initialized = 0u;
    }
    return status;
}
