/* SPDX-License-Identifier: BSD-3-Clause */
/* Code MRAM sequences follow Renesas FSP r_mram (BSD-3-Clause).
 * Copyright (c) 2020-2026 Renesas Electronics Corporation and/or its affiliates.
 */
#include <stdint.h>

enum {
    BASE = 0x02000000, SIZE = 1024 * 1024, PAGE = 8 * 1024, SECTOR = 32 * 1024, LINE = 32,
    PNR = 0x02c1ec38, MRMS = 0x4013c000,
    MRCPFB = 0x0000, MENTRYR = 0x2084, MRPSC = 0x2800,
    MRCPC0 = 0x3000, MRCPC1 = 0x3004, MRCPS = 0x3010, MRCFLR = 0x3030,
    EXTRA_PE = 0x80, SECURE_PROGRAM_KEY = 0x6800, FLUSH = 0xc301,
    BUSY = 0x80, FULL = 0x40, EMPTY = 0x20, ERROR = 0x03,
    INVALID = 1, TIMEOUT = 2, PROGRAM_ERROR = 3,
};

#define REG8(offset) (*(volatile uint8_t *)(uintptr_t)(MRMS + (offset)))
#define REG16(offset) (*(volatile uint16_t *)(uintptr_t)(MRMS + (offset)))
#define PART(a, b, c, d) ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

static int supported_part(void)
{
    const volatile uint32_t *pnr = (const volatile uint32_t *) PNR;
    if (pnr[0] != PART('R', '7', 'K', 'A') || (pnr[2] & 0xff) != 'F') {
        return 0;
    }
    const uint32_t model = pnr[1];
    return model == PART('8', 'D', '2', 'K') || model == PART('8', 'M', '2', 'J') ||
           model == PART('8', 'P', '1', 'K') || model == PART('8', 'T', '2', 'L');
}

static uint32_t idle(void)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        const uint8_t status = REG8(MRCPS);
        if ((status & (BUSY | FULL | EMPTY)) == EMPTY) {
            return (status & ERROR) ? PROGRAM_ERROR : 0;
        }
    }
    return TIMEOUT;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE || !supported_part() || (REG16(MENTRYR) & EXTRA_PE) ||
        (REG16(MRCPC0) & 1) || (REG16(MRCPC1) & 1)) {
        return INVALID;
    }
    return idle();
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return idle();
}

static uint32_t write_mram(uint32_t address, uint32_t size, const uint8_t *source)
{
    uint32_t result = idle();
    if (result != 0) {
        return result;
    }
    const uint8_t prefetch = REG8(MRCPFB);
    const uint8_t speed = REG8(MRPSC);
    REG8(MRCPFB) = 0;
    (void)REG8(MRCPFB);
    (void)REG8(MRCPFB);
    (void)REG8(MRCPFB);
    REG8(MRPSC) = 1;
    REG16(MRCPC1) = SECURE_PROGRAM_KEY | 1;
    if ((REG16(MRCPC1) & 1) == 0) {
        result = PROGRAM_ERROR;
    }

    while (size != 0 && result == 0) {
        uint32_t count = LINE - (address & (LINE - 1));
        if (count > size) {
            count = size;
        }
        volatile uint8_t *dest = (volatile uint8_t *)(uintptr_t)address;
        for (uint32_t i = 0; i < count; ++i) {
            dest[i] = source ? *source++ : UINT8_MAX;
        }
        __asm__ volatile ("dmb\ndsb\nisb" ::: "memory");
        if (count != LINE || !source) {
            REG16(MRCFLR) = FLUSH;
        }
        result = idle();
        address += count;
        size -= count;
    }

    REG16(MRCPC1) = SECURE_PROGRAM_KEY;
    if (result != TIMEOUT) {
        REG8(MRPSC) = speed;
        (void)REG8(MRPSC);
        REG8(MRCPFB) = prefetch;
        __asm__ volatile ("dsb\nisb" ::: "memory");
    }
    return result;
}

uint32_t EraseSector(uint32_t address)
{
    if (address - BASE >= SIZE || (address & (SECTOR - 1)) != 0) {
        return INVALID;
    }
    return write_mram(address, SECTOR, 0);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint8_t *data)
{
    if (address - BASE >= SIZE || size == 0 || size > PAGE - (address & (PAGE - 1)) || !data) {
        return INVALID;
    }
    return write_mram(address, size, data);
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
    0x0101, "ProbeX Renesas RA8 Code MRAM", 1, BASE, SIZE, PAGE, 0,
    UINT8_MAX, 1000, 2000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
