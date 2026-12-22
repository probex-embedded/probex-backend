/* SPDX-License-Identifier: BSD-3-Clause */
/* GD32F4xx User Manual Rev. 3.3, sections 1.4 and 2.3–2.4. */
#include <stdint.h>

enum {
    BASE = 0x08000000, CHUNK = 1024, MIB = 1 << 20,
    BANK1 = DBS_MODE == 2 ? MIB / 2 : MIB,
    SIZE = DBS_MODE == 0 ? 3 * MIB : MIB,
    CPUID = 0xe000ed00u, DENSITY = 0x1fff7a20,
    RCU_APB2EN = 0x40023844, SYSCFG_CFG0 = 0x40013800,
    SYSCFGEN = 1 << 14, FMC_SWP = 1 << 8,
    FMC = 0x40023c00, KEY = 4, STAT = 0x0c, CTL = 0x10, OBCTL0 = 0x14,
    LOCK = 1u << 31, START = 1 << 16, BUSY = 1 << 16, DBS = 1 << 30,
    FLAGS = 0x1d3, ERRORS = FLAGS & ~1, SECTOR_MASK = 0x1f << 3,
    PG = 1, SER = 2, MER0 = 4, MER1 = 1 << 15,
    WIDTH_MASK = 3 << 8, WORD_ACCESS = 2 << 8,
    ACTIVE = PG | SER | MER0 | MER1 | START,
    INVALID = 1, TIMEOUT = 2, CONTROLLER_ERROR = 3,
};

static volatile uint32_t *word(uint32_t address)
{
    return (volatile uint32_t *)(uintptr_t)address;
}

static volatile uint32_t *reg(uint32_t offset)
{
    return word(FMC + offset);
}

static uint32_t capacity(void)
{
    if (((*word(CPUID) >> 4) & 0xfffu) != 0xc24) {
        return 0;
    }
    const uint32_t kib = *word(DENSITY) >> 16;
    if (DBS_MODE != 0) {
        return kib == 1024 ? MIB : 0;
    }
    return kib == 512 || kib == 1024 || kib == 2048 || kib == 3072 ? kib << 10 : 0;
}

static uint32_t wait_idle(void)
{
    /* The host bounds wall time for this entry, including the slowest sector erase. */
    for (uint32_t polls = 0; polls < 1000000000; ++polls) {
        if ((*reg(STAT) & BUSY) == 0) {
            return 0;
        }
    }
    return TIMEOUT;
}

static int banks_swapped(void)
{
    volatile uint32_t *clock = word(RCU_APB2EN);
    const uint32_t saved = *clock;
    if ((saved & SYSCFGEN) == 0) {
        *clock = saved | SYSCFGEN;
        (void)*clock;
        __asm__ volatile ("dsb" ::: "memory");
    }
    const int swapped = (*word(SYSCFG_CFG0) & FMC_SWP) != 0;
    if ((saved & SYSCFGEN) == 0) {
        *clock = saved;
    }
    return swapped;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    const uint32_t size = capacity();
    if (address != BASE || size == 0) {
        return INVALID;
    }
    const uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    const uint32_t options = *reg(OBCTL0);
    if (((options >> 8) & 0xffu) != 0xaau || (*reg(CTL) & ACTIVE) != 0 ||
        (DBS_MODE != 0 && ((options & DBS) != 0) != (DBS_MODE == 2)) ||
        (size > BANK1 && banks_swapped())) {
        return INVALID;
    }
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_idle();
}

static uint32_t begin(uint32_t *saved)
{
    const uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    *saved = *reg(CTL);
    if (*saved & ACTIVE) {
        return INVALID;
    }
    if (*saved & LOCK) {
        *reg(KEY) = 0x45670123u;
        *reg(KEY) = 0xcdef89abu;
        if (*reg(CTL) & LOCK) {
            return CONTROLLER_ERROR;
        }
    }
    *reg(STAT) = FLAGS;
    return 0;
}

static uint32_t operation_result(void)
{
    __asm__ volatile ("dsb" ::: "memory");
    const uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    const uint32_t errors = *reg(STAT) & ERRORS;
    *reg(STAT) = FLAGS;
    return errors ? CONTROLLER_ERROR : 0;
}

static uint32_t finish(uint32_t saved, uint32_t status)
{
    if (status != TIMEOUT) {
        *reg(CTL) = saved & ~LOCK;
        *reg(CTL) = saved;
    }
    return status;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t offset = address - BASE;
    const uint32_t total = capacity();
    if (offset >= total) {
        return INVALID;
    }

    /* The selector codes for sectors 24–27 sit between the two regular banks. */
    uint32_t code, width;
    if (offset >= 2 * MIB) {
        width = 256 * 1024;
        code = 12 + (offset - 2 * MIB) / width;
    } else {
        const uint32_t local = offset % BANK1;
        const uint32_t bank_code = offset >= BANK1 ? 16 : 0;
        if (local < 64 * 1024) {
            width = 16 * 1024;
            code = bank_code + local / width;
        } else if (local < 128 * 1024) {
            width = 64 * 1024;
            code = bank_code + 4;
        } else {
            width = 128 * 1024;
            code = bank_code + 4 + local / width;
        }
    }
    if ((offset & (width - 1)) != 0 || width > total - offset) {
        return INVALID;
    }
    uint32_t saved;
    const uint32_t status = begin(&saved);
    if (status != 0) {
        return status;
    }
    const uint32_t control = (saved & ~(LOCK | SECTOR_MASK)) | SER | (code << 3);
    *reg(CTL) = control;
    *reg(CTL) = control | START;
    return finish(saved, operation_result());
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    const uint32_t offset = address - BASE;
    const uint32_t total = capacity();
    if (!data || ((address | size | (uintptr_t)data) & 3u) != 0 ||
        offset >= total || size == 0 || size > total - offset ||
        size > CHUNK - (offset & (CHUNK - 1))) {
        return INVALID;
    }
    uint32_t saved;
    uint32_t status = begin(&saved);
    if (status != 0) {
        return status;
    }
    *reg(CTL) = (saved & ~(LOCK | WIDTH_MASK)) | PG | WORD_ACCESS;
    for (uint32_t i = 0; status == 0 && i < size; i += 4, ++data) {
        if (*data != UINT32_MAX) {
            *word(address + i) = *data;
            status = operation_result();
        }
    }
    return finish(saved, status);
}

__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page_size, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[DBS_MODE == 0 ? 8 : DBS_MODE == 1 ? 4 : 7];
} FlashDevice = {
    0x0101, FLASH_NAME, 1, BASE, SIZE, CHUNK, 0, 0xff, 1000, 16000,
    {
        {16 * 1024, 0}, {64 * 1024, 0x10000}, {128 * 1024, 0x20000},
#if DBS_MODE != 1
        {16 * 1024, BANK1}, {64 * 1024, BANK1 + 0x10000}, {128 * 1024, BANK1 + 0x20000},
#endif
#if DBS_MODE == 0
        {256 * 1024, 2 * MIB},
#endif
        {UINT32_MAX, UINT32_MAX},
    },
};
