/* SPDX-License-Identifier: BSD-3-Clause */
/* GD32VW55x User Manual Rev. 1.7, sections 1.3, 2.3, 2.4, 3.4 and 13.1.
 * The host backs up SRAM0 and supplies the exact order code's capacity. */
#include <stdint.h>

enum {
    FLASH = 0x08000000U, PAGE = 4096U, WORKSPACE = 0x20001000U,
    KEY = 0x40022004U, STAT = 0x4002200cU, CTL = 0x40022010U, ADDR = 0x40022014U,
    OBSTAT = 0x4002201cU, OBR = 0x40022040U, WRP0 = 0x40022048U, WRP1 = 0x4002204cU,
    OFRG = 0x40022080U, OFVR = 0x40022084U, EFUSE_USERCTL = 0x40022814U,
    BUSY = 1U, WPERR = 1U << 4, ENDF = 1U << 5,
    PG = 1U, PER = 2U, START = 1U << 6, LK = 1U << 7,
    ACTIVE = PG | PER | (1U << 2) | (1U << 3) | START | (1U << 9) | (3U << 14),
    SPC = 1U << 1, WP32K = 1U << 2, AESEN = 1U << 5, NWDG_HW = 1U << 9,
    INVALID = 1, TIMEOUT = 2, PROTECTED = 3, LOCKED = 4, INCOMPLETE = 5, NOT_ERASED = 6,
    WATCHDOG = 7,
};

#define REG(address) (*(volatile uint32_t *)(uintptr_t)(address))

static uint32_t capacity;
static uint32_t saved_ctl;

static uint32_t wait_ready(void)
{
    /* Bounded even if the controller stalls. A page erase typically takes 100 ms. */
    for (uint32_t polls = 0; polls < 40000000U; ++polls) {
        if ((REG(STAT) & BUSY) == 0U)
            return 0;
    }
    return TIMEOUT;
}

static uint32_t finish(void)
{
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
    if (wait_ready())
        return TIMEOUT;
    uint32_t flags = REG(STAT) & (WPERR | ENDF);
    REG(STAT) = flags;
    if (flags & WPERR)
        return PROTECTED;
    return (flags & ENDF) ? 0U : INCOMPLETE;
}

static int contains(uint32_t base, uint32_t offset, uint32_t length)
{
    return base == FLASH && offset < capacity && length && length <= capacity - offset;
}

/* The two option-byte ranges have inclusive endpoints. Start > end disables a range. */
static int overlaps(uint32_t range, uint32_t first, uint32_t last)
{
    uint32_t lo = range & 0x3ffU, hi = (range >> 16) & 0x3ffU;
    return lo <= hi && first <= hi && last >= lo;
}

static uint32_t check_write(uint32_t offset, uint32_t length)
{
    if (wait_ready())
        return TIMEOUT;
    if (REG(CTL) & ACTIVE)
        return INVALID;
    uint32_t first = offset / PAGE, last = (offset + length - 1U) / PAGE;
    uint32_t protection = REG(OBSTAT);
    if ((protection & SPC) || ((protection & WP32K) && first < 8U) ||
        overlaps(REG(WRP0), first, last) || overlaps(REG(WRP1), first, last))
        return PROTECTED;
    return 0;
}

static uint32_t unlock(void)
{
    if (REG(CTL) & LK) {
        REG(KEY) = 0x45670123U;
        REG(KEY) = 0xcdef89abU;
        if (REG(CTL) & LK)
            return LOCKED;
    }
    REG(STAT) = WPERR | ENDF;
    return 0;
}

uint32_t code_init(uint32_t base, uint32_t size)
{
    if (capacity || base != FLASH || (size != 0x200000U && size != 0x400000U))
        return INVALID;
    if (wait_ready())
        return TIMEOUT;
    saved_ctl = REG(CTL);
    if (saved_ctl & ACTIVE)
        return INVALID;
    /* The automatic watchdog can reset the chip during a single page write.
     * Debug hold applies only while the core is halted. */
    if (!(REG(OBR) & NWDG_HW))
        return WATCHDOG;
    /* Read/modify/write requires a plain physical view, including the bytes
     * outside the caller's image in the first and last pages. */
    uint32_t region = REG(OFRG);
    if ((REG(OBSTAT) & SPC) || (REG(EFUSE_USERCTL) & AESEN) ||
        ((REG(OFVR) & 0x1fffU) && (region & 0x1fffU) <= ((region >> 16) & 0x1fffU)))
        return PROTECTED;
    capacity = size;
    return 0;
}

uint32_t code_info(uint32_t base, uint32_t *info)
{
    if (!contains(base, 0, 1) || (uintptr_t)info != WORKSPACE)
        return INVALID;
    info[0] = capacity;
    info[1] = PAGE;
    info[2] = PAGE;
    info[3] = PAGE;
    return 0;
}

uint32_t code_erase(uint32_t base, uint32_t offset, uint32_t length)
{
    if (!contains(base, offset, length) || (offset | length) % PAGE)
        return INVALID;
    uint32_t result = check_write(offset, length);
    if (result)
        return result;
    if (unlock())
        return LOCKED;
    for (uint32_t end = offset + length; offset < end; offset += PAGE) {
        REG(CTL) = PER;
        REG(ADDR) = base + offset;
        REG(CTL) = PER | START;
        result = finish();
        if (result == TIMEOUT)
            return result; /* Deinit will wait again before touching CTL. */
        REG(CTL) = 0;
        if (result)
            break;
    }
    REG(CTL) = saved_ctl;
    return result;
}

uint32_t code_program(uint32_t base, uint32_t offset, const uint32_t *data, uint32_t length)
{
    if (!contains(base, offset, length) || ((offset | length) & 3U) ||
        (uintptr_t)data != WORKSPACE || length > PAGE)
        return INVALID;
    uint32_t result = check_write(offset, length);
    if (result)
        return result;
    /* A word may be programmed only once after erase. Check the whole buffer
     * before the first store and skip blank words to preserve that property. */
    for (uint32_t i = 0; i < length; i += 4U) {
        if (REG(base + offset + i) != UINT32_MAX)
            return NOT_ERASED;
    }
    if (unlock())
        return LOCKED;
    for (uint32_t i = 0; i < length; i += 4U) {
        uint32_t word = data[i / 4U];
        if (word == UINT32_MAX)
            continue;
        REG(CTL) = PG;
        REG(base + offset + i) = word;
        result = finish();
        if (result == TIMEOUT)
            return result;
        REG(CTL) = 0;
        if (result)
            break;
    }
    REG(CTL) = saved_ctl;
    return result;
}

uint32_t code_read(uint32_t base, uint8_t *data, uint32_t offset, uint32_t length)
{
    if (!contains(base, offset, length) || (uintptr_t)data != WORKSPACE || length > PAGE)
        return INVALID;
    if (wait_ready())
        return TIMEOUT;
    for (uint32_t i = 0; i < length; ++i)
        data[i] = *(volatile const uint8_t *)(uintptr_t)(base + offset + i);
    return 0;
}

uint32_t code_deinit(void)
{
    if (capacity) {
        if (wait_ready())
            return TIMEOUT;
        /* Init rejects active commands. Only our unfinished erase or program
         * can leave these bits set. Ack late flags before restoring IRQs. */
        uint32_t control = REG(CTL);
        if (control & (PG | PER))
            REG(STAT) = WPERR | ENDF;
        if (control != saved_ctl)
            REG(CTL) = saved_ctl;
        __asm__ volatile ("fence.i" ::: "memory");
        capacity = 0;
    }
    return 0;
}
