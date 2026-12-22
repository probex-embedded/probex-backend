/* SPDX-License-Identifier: BSD-3-Clause */
/* GD32W51x User Manual Rev. 1.6, sections 2.4, 2.5 and 3.5.6. */
#include <stdint.h>

enum {
    BASE = SECURE_FLASH ? 0x0c000000 : 0x08000000,
    SIZE = 2 * 1024 * 1024, PAGE = 4096, CHUNK = 1024,
    CPUID = 0xe000ed00u,
    FMC_NS = 0x40022000, ALIAS = TRUSTZONE ? 0x10000000 : 0,
    FMC_CONFIG = FMC_NS + ALIAS, EFUSE_CTL = 0x40022814 + ALIAS,
    KEY = SECURE_FLASH ? 0x24 : 0x04,
    STAT = SECURE_FLASH ? 0x2c : 0x0c,
    CTL = SECURE_FLASH ? 0x30 : 0x10,
    ADDR = SECURE_FLASH ? 0x34 : 0x14,
    OBSTAT = 0x1c, NSSTAT = 0x0c, SECSTAT = 0x2c,
    SECM0 = 0x48, SECM1 = 0x54, SECM2 = 0x60, SECM3 = 0x64,
    WRP0 = 0x50, WRP1 = 0x5c, DMP0 = 0x4c, DMP1 = 0x58, DMPCTL = 0x8c,
    OFFSET_VALUE = 0x84, OFFSET_MASK = 0x1fff, AES_ENABLE = 1 << 5,
    FMC_MODE = 1 << 4, TZEN = 1 << 3, WRITE_PROTECTED = 1 << 2, SPC = 3,
    BUSY = 1, END = 1 << 5, ERRORS = (1 << 4) | (1 << 3), FLAGS = END | ERRORS,
    PG = 1, PER = 2, MER = 4, START = 1 << 6, LOCK = 1 << 7,
    ACTIVE = PG | PER | MER | START,
    ACTIVE_NS = ACTIVE | (1 << 9) | (3 << 14),
    INVALID = 1, TIMEOUT = 2, CONTROLLER_ERROR = 3, PROTECTED = 4,
};

static volatile uint32_t *word(uint32_t address)
{
    return (volatile uint32_t *)(uintptr_t)address;
}

static volatile uint32_t *flash_reg(uint32_t offset)
{
    return word((SECURE_FLASH ? FMC_CONFIG : FMC_NS) + offset);
}

static uint32_t config(uint32_t offset)
{
    return *word(FMC_CONFIG + offset);
}

static uint32_t wait_idle(void)
{
    for (uint32_t polls = 0; polls < 16000000; ++polls) {
        if (((config(NSSTAT) | (TRUSTZONE ? config(SECSTAT) : 0)) & BUSY) == 0) {
            return 0;
        }
    }
    return TIMEOUT;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE || ((*word(CPUID) >> 4) & 0xfffu) != 0xd21) {
        return INVALID;
    }
    const uint32_t options = *word(FMC_NS + OBSTAT);
    if ((options & (FMC_MODE | TZEN)) != (FMC_MODE | (TRUSTZONE ? TZEN : 0)) ||
        (options & SPC) != 0 || (*word(EFUSE_CTL) & AES_ENABLE) != 0 ||
        (config(OFFSET_VALUE) & OFFSET_MASK) != 0) {
        return INVALID;
    }
    const uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    if ((config(0x10) & ACTIVE_NS) != 0 || (TRUSTZONE && (config(0x30) & ACTIVE) != 0)) {
        return INVALID;
    }
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_idle();
}

static int legal(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    return offset < SIZE && size != 0 && size <= SIZE - offset;
}

static int overlaps_pages(uint32_t region, uint32_t first, uint32_t last)
{
    const uint32_t lo = region & 0x3ffu;
    const uint32_t hi = (region >> 16) & 0x3ffu;
    return lo <= hi && first <= hi && lo <= last;
}

/* Runs before the host reads partial sectors or starts erasing any sector. */
uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    if (((address | size) & (PAGE - 1)) != 0 || !legal(address, size)) {
        return INVALID;
    }
    const uint32_t first = (address - BASE) / PAGE;
    const uint32_t last = first + size / PAGE - 1;
    if ((*word(FMC_NS + OBSTAT) & WRITE_PROTECTED) != 0 &&
        (overlaps_pages(config(WRP0), first, last) || overlaps_pages(config(WRP1), first, last))) {
        return PROTECTED;
    }
#if TRUSTZONE
    const uint32_t mark0 = config(SECM0), mark1 = config(SECM1);
    const uint32_t mark2 = config(SECM2), mark3 = config(SECM3);
    const uint32_t dmp_ctl = config(DMPCTL), dmp0 = config(DMP0), dmp1 = config(DMP1);
    const uint32_t dmp_enable = 1u << 31;
    if (((dmp_ctl & 1) && (dmp0 & dmp_enable) &&
         overlaps_pages((dmp0 & 0x03ff0000u) | (mark0 & 0x3ffu), first, last)) ||
        ((dmp_ctl & 2) && (dmp1 & dmp_enable) &&
         overlaps_pages((dmp1 & 0x03ff0000u) | (mark1 & 0x3ffu), first, last))) {
        return PROTECTED;
    }
    for (uint32_t page = first; page <= last; ++page) {
        const int secure = overlaps_pages(mark0, page, page) || overlaps_pages(mark1, page, page) ||
                           overlaps_pages(mark2, page, page) || overlaps_pages(mark3, page, page);
        if (secure != SECURE_FLASH) {
            return PROTECTED;
        }
    }
#endif
    return 0;
}

static uint32_t begin(uint32_t *saved)
{
    const uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    *saved = *flash_reg(CTL);
    if (*saved & (SECURE_FLASH ? ACTIVE : ACTIVE_NS)) {
        return INVALID;
    }
    if (*saved & LOCK) {
        *flash_reg(KEY) = 0x45670123u;
        *flash_reg(KEY) = 0xcdef89abu;
        if (*flash_reg(CTL) & LOCK) {
            return CONTROLLER_ERROR;
        }
    }
    *flash_reg(STAT) = FLAGS;
    return 0;
}

static uint32_t operation_result(void)
{
    __asm__ volatile ("dsb" ::: "memory");
    const uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    const uint32_t flags = *flash_reg(STAT);
    *flash_reg(STAT) = FLAGS;
    return (flags & (END | ERRORS)) == END ? 0 : CONTROLLER_ERROR;
}

static uint32_t finish(uint32_t saved, uint32_t status)
{
    if (status != TIMEOUT) {
        *flash_reg(CTL) = saved & ~LOCK;
        *flash_reg(CTL) = saved;
    }
    return status;
}

uint32_t EraseSector(uint32_t address)
{
    if ((address & (PAGE - 1)) != 0 || !legal(address, PAGE)) {
        return INVALID;
    }
    uint32_t saved;
    const uint32_t status = begin(&saved);
    if (status != 0) {
        return status;
    }
    const uint32_t control = (saved & ~LOCK) | PER;
    *flash_reg(CTL) = control;
    *flash_reg(ADDR) = address;
    *flash_reg(CTL) = control | START;
    return finish(saved, operation_result());
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size | (uintptr_t)data) & 3u) != 0 || !legal(address, size) ||
        size > CHUNK - (address & (CHUNK - 1))) {
        return INVALID;
    }
    uint32_t saved;
    uint32_t status = begin(&saved);
    if (status != 0) {
        return status;
    }
    *flash_reg(CTL) = (saved & ~LOCK) | PG;
    for (uint32_t i = 0; status == 0 && i < size; i += 4, ++data) {
        if (*data != UINT32_MAX) {
            *word(address + i) = *data;
            status = operation_result();
        }
    }
    return finish(saved, status);
}

uint32_t Verify(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size | (uintptr_t)data) & 3u) != 0 || !legal(address, size)) {
        return address;
    }
    for (uint32_t i = 0; i < size; i += 4, ++data) {
        if (*word(address + i) != *data) {
            return address + i;
        }
    }
    return address + size;
}

__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page_size, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[2];
} FlashDevice = {
    0x0101, FLASH_NAME, 1, BASE, SIZE, CHUNK, 0, 0xff, 1000, 4000,
    {{PAGE, 0}, {UINT32_MAX, UINT32_MAX}},
};
