/* SPDX-License-Identifier: BSD-3-Clause */
/* CH32X315 and CH32V407 Code Flash. The entry table is in entry.S. */
#include <stdint.h>

enum {
    FLASH_BASE = 0x08000000, FLASH_REGS = 0x40022000, CHIP_ID = 0x1ffff704,
    KEYR = 0x04, STATR = 0x0c, CTLR = 0x10, ADDR = 0x14, MODEKEYR = 0x24,
    BSY = 1u << 0, WRBSY = 1u << 1, WRPRTERR = 1u << 4, EOP = 1u << 5,
    PER = 1u << 1, STRT = 1u << 6, LOCK = 1u << 7, FAST_LOCK = 1u << 15,
    FTPG = 1u << 16, PGSTRT = 1u << 21,
    ACTIVE = FTPG | PGSTRT | STRT | 0x37u | (1u << 17) | (1u << 18),
    PAGE_SIZE = 256, SECTOR_SIZE = 4096,
    INVALID = 1, BUSY_TIMEOUT = 2, WRITE_PROTECTED = 3, CONTROLLER_LOCKED = 4,
};

static uint32_t flash_size;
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
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if ((*reg(STATR) & bits) == 0) {
            return 0;
        }
    }
    return BUSY_TIMEOUT;
}

static uint32_t clear_operation(void)
{
    uint32_t status = wait(BSY | WRBSY);
    if (status == 0) {
        uint32_t errors = *reg(STATR) & WRPRTERR;
        *reg(CTLR) = saved_control & ~(LOCK | FAST_LOCK);
        *reg(STATR) = WRPRTERR | EOP;
        if (errors != 0) {
            return WRITE_PROTECTED;
        }
    }
    return status;
}

static void unlock(uint32_t offset)
{
    *reg(offset) = 0x45670123;
    *reg(offset) = 0xcdef89ab;
}

static int within_code(uint32_t base, uint32_t offset, uint32_t length)
{
    return initialized && base == FLASH_BASE && length != 0 &&
           offset < flash_size && length <= flash_size - offset;
}

uint32_t code_init(uint32_t base, uint32_t size, uint32_t chip_id)
{
    uint32_t actual = *word(CHIP_ID);
#ifdef PROBEX_WCH_PACKAGE_ID
    // Insight supplies the complete ID read from DMI, including the package nibble.
    if (base != FLASH_BASE || actual != chip_id ||
        !((chip_id >> 20 == 0x315 && size == 480u * 1024) ||
          (chip_id >> 20 == 0x467 && size == 480u * 1024))) {
#else
    if (base != FLASH_BASE || (actual & 0xfffffff0u) != chip_id ||
        !((chip_id == 0x31500010 && size == 480u * 1024) ||
          (chip_id == 0x46700010 && size == 512u * 1024))) {
#endif
        return INVALID;
    }
    uint32_t status = wait(BSY | WRBSY);
    if (status != 0) {
        return status;
    }
    saved_control = *reg(CTLR);
    if ((saved_control & ACTIVE) != 0) {
        return INVALID;
    }
    saved_address = *reg(ADDR);
    flash_size = size;
    initialized = 1;
    return 0;
}

uint32_t code_info(uint32_t base, uint32_t *info)
{
    if (!within_code(base, 0, 1)) {
        return INVALID;
    }
#ifdef PROBEX_WCH_PACKAGE_ID
    if ((uintptr_t)info != 0x20001400u) return INVALID;
#endif
    info[0] = flash_size;
    info[1] = PAGE_SIZE;
    info[2] = SECTOR_SIZE;
    info[3] = SECTOR_SIZE;
    return 0;
}

static uint32_t prepare_operation(void)
{
    uint32_t status = wait(BSY | WRBSY);
    if (status != 0) {
        return status;
    }
    if ((*reg(CTLR) & LOCK) != 0) {
        unlock(KEYR);
    }
    if ((*reg(CTLR) & FAST_LOCK) != 0) {
        unlock(MODEKEYR);
    }
    if ((*reg(CTLR) & (LOCK | FAST_LOCK)) != 0) {
        return CONTROLLER_LOCKED;
    }
    *reg(STATR) = WRPRTERR | EOP;
    return 0;
}

uint32_t code_erase(uint32_t base, uint32_t offset, uint32_t length)
{
    if (!within_code(base, offset, length) || (offset | length) % SECTOR_SIZE != 0) {
        return INVALID;
    }
    uint32_t status = prepare_operation();
    for (uint32_t end = offset + length; status == 0 && offset < end; offset += SECTOR_SIZE) {
        uint32_t control = (saved_control & ~(LOCK | FAST_LOCK)) | PER;
        *reg(CTLR) = control;
        *reg(ADDR) = base + offset;
        *reg(CTLR) = control | STRT;
        status = clear_operation();
    }
    return status;
}

uint32_t code_program(uint32_t base, uint32_t offset, const uint32_t *data, uint32_t length)
{
    if (!within_code(base, offset, length) || (offset | length) % PAGE_SIZE != 0) {
        return INVALID;
    }
#ifdef PROBEX_WCH_PACKAGE_ID
    if ((uintptr_t)data != 0x20001400u || length > SECTOR_SIZE) return INVALID;
#endif
    uint32_t status = prepare_operation();
    for (uint32_t end = offset + length; status == 0 && offset < end; offset += PAGE_SIZE) {
        uint32_t control = (saved_control & ~(LOCK | FAST_LOCK)) | FTPG;
        *reg(CTLR) = control;
        for (uint32_t index = 0; index < PAGE_SIZE; index += 4) {
            *word(base + offset + index) = *data++;
            status = wait(WRBSY);
            if (status != 0) {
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
    const volatile uint8_t *flash = (const volatile uint8_t *)(uintptr_t)(base + offset);
    while (length-- != 0) {
        *data++ = *flash++;
    }
    return 0;
}

uint32_t code_deinit(void)
{
    if (!initialized) {
        return 0;
    }
    uint32_t status = wait(BSY | WRBSY);
    if (status == 0) {
        *reg(ADDR) = saved_address;
        *reg(CTLR) = saved_control;
        initialized = 0;
    }
    return status;
}
