/* SPDX-License-Identifier: BSD-3-Clause */
/* GD32VF103 main flash, based on GigaDevice's GD32VF103 User Manual §1.5 and §2. */
#include <stdint.h>

enum {
    FLASH_BASE = 0x08000000, DENSITY = 0x1ffff7e0, PAGE_BYTES = 1024,
    KEY = 0x40022004, STAT = 0x4002200c, CTL = 0x40022010,
    ADDR = 0x40022014, OBSTAT = 0x4002201c, WP = 0x40022020,

    BUSY = 1U << 0, PGERR = 1U << 2, WPERR = 1U << 4, ENDF = 1U << 5,
    PG = 1U << 0, PER = 1U << 1, START = 1U << 6, LK = 1U << 7,
    ACTIVE = PG | PER | (1U << 2) | (1U << 4) | (1U << 5) | START | (1U << 9),
    SECURITY_PROTECTED = 1U << 1,

    INVALID = 1, TIMEOUT = 2, PROTECTED = 3, LOCKED = 4, PROGRAM_ERROR = 5,
};

static uint32_t capacity;
static uint32_t saved_ctl;

#ifdef PROBEX_GD32VF103_FMC_MODEL
uint32_t read_word(uint32_t address);
void write_word(uint32_t address, uint32_t value);
uint8_t read_byte(uint32_t address);
#else
static uint32_t read_word(uint32_t address)
{
    return *(const volatile uint32_t *)(uintptr_t)address;
}

static void write_word(uint32_t address, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)address = value;
}

static uint8_t read_byte(uint32_t address)
{
    return *(const volatile uint8_t *)(uintptr_t)address;
}
#endif

static uint32_t wait_ready(void)
{
    for (uint32_t polls = 0; polls < 4000000; ++polls) {
        if ((read_word(STAT) & BUSY) == 0U) {
            return 0;
        }
    }
    return TIMEOUT;
}

static uint32_t finish_write(void)
{
    uint32_t result = wait_ready();
    if (result != 0U) {
        return result;
    }
    uint32_t flags = read_word(STAT);
    write_word(STAT, flags & (ENDF | WPERR | PGERR));
    if ((flags & WPERR) != 0U) {
        return PROTECTED;
    }
    return (flags & PGERR) != 0U ? PROGRAM_ERROR : 0U;
}

static int contains(uint32_t base, uint32_t offset, uint32_t length)
{
    return base == FLASH_BASE && offset < capacity && length != 0U && length <= capacity - offset;
}

static uint32_t prepare_write(uint32_t offset, uint32_t length)
{
    uint32_t result = wait_ready();
    if (result != 0U) {
        return result;
    }
    // One bit per four 1 KiB pages. A zero disables erase/program for that group.
    uint32_t protection = read_word(WP);
    for (uint32_t i = offset / 4096U; i <= (offset + length - 1U) / 4096U; ++i) {
        if ((protection & (1U << i)) == 0U) {
            return PROTECTED;
        }
    }
    if ((read_word(CTL) & LK) != 0U) {
        write_word(KEY, 0x45670123U);
        write_word(KEY, 0xcdef89abU);
    }
    if ((read_word(CTL) & LK) != 0U) {
        return LOCKED;
    }
    write_word(STAT, ENDF | WPERR | PGERR);
    return 0;
}

uint32_t code_init(uint32_t base, uint32_t size, uint32_t density)
{
    if (base != FLASH_BASE || (density != 0x00200080U && density != 0x00140040U &&
        density != 0x000a0020U && density != 0x00060010U) || size != (density & 0xffffU) * 1024U ||
        read_word(DENSITY) != density) {
        return INVALID;
    }
    uint32_t result = wait_ready();
    if (result != 0U) {
        return result;
    }
    if ((read_word(OBSTAT) & SECURITY_PROTECTED) != 0U) {
        return PROTECTED;
    }
    uint32_t control = read_word(CTL);
    if ((control & ACTIVE) != 0U) {
        return INVALID;
    }
    saved_ctl = control;
    capacity = size;
    return 0;
}

uint32_t code_info(uint32_t base, uint32_t *info)
{
    if (!contains(base, 0, 1)) {
        return INVALID;
    }
    info[0] = capacity;
    info[1] = PAGE_BYTES;
    info[2] = PAGE_BYTES;
    info[3] = PAGE_BYTES;
    return 0;
}

uint32_t code_erase(uint32_t base, uint32_t offset, uint32_t length)
{
    if (!contains(base, offset, length) || (offset | length) % PAGE_BYTES != 0U) {
        return INVALID;
    }
    uint32_t result = prepare_write(offset, length);
    if (result != 0U) {
        return result;
    }
    for (uint32_t end = offset + length; result == 0U && offset < end; offset += PAGE_BYTES) {
        write_word(CTL, PER);
        write_word(ADDR, base + offset);
        write_word(CTL, PER | START);
        result = finish_write();
    }
    if (result != TIMEOUT) {
        write_word(CTL, 0U);
    }
    return result;
}

uint32_t code_program(uint32_t base, uint32_t offset, const uint32_t *data, uint32_t length)
{
    if (!contains(base, offset, length) || (offset | length | (uintptr_t)data) % 4U != 0U) {
        return INVALID;
    }
    uint32_t result = prepare_write(offset, length);
    if (result != 0U) {
        return result;
    }
    write_word(CTL, PG);
    for (uint32_t end = offset + length; result == 0U && offset < end; offset += 4U) {
        uint32_t value = *data++;
        if (value != UINT32_MAX) {
            write_word(base + offset, value);
            result = finish_write();
        }
    }
    if (result != TIMEOUT) {
        write_word(CTL, 0U);
    }
    return result;
}

uint32_t code_read(uint32_t base, uint8_t *data, uint32_t offset, uint32_t length)
{
    if (!contains(base, offset, length)) {
        return INVALID;
    }
    uint32_t result = wait_ready();
    if (result != 0U) {
        return result;
    }
    for (uint32_t end = offset + length; offset < end; ++offset) {
        *data++ = read_byte(base + offset);
    }
    return 0;
}

uint32_t code_deinit(void)
{
    if (capacity == 0U) {
        return 0;
    }
    uint32_t result = wait_ready();
    if (result == 0U) {
        write_word(CTL, saved_ctl);
        capacity = 0;
    }
    return result;
}
