/* SPDX-License-Identifier: BSD-3-Clause */
/* Main Flash sequences and geometry from the GigaDevice user manuals for
 * GD32F10x, GD32F30x, GD32E10x, GD32F1x0, GD32F3x0, GD32F403, GD32E50x, GD32F20x and GD32F503.
 */
#include <stdint.h>

#define F10_MD 1
#define F10_HD 2
#define F30 3
#define E10 4
#define F1X0 5
#define F3X0 6
#define F403 7
#define E50 8
#define F20 9
#define F503 10

#define HAS_BANK1 (FLASH_HW == F10_HD || FLASH_HW == F30 || FLASH_HW == F403 || FLASH_HW == F20 || FLASH_HW == F503)
#define HAS_BIT_PROGRAM (FLASH_HW == F30 || FLASH_HW == F3X0 || FLASH_HW == F403)
#define HAS_FLASH_CACHE (FLASH_HW == E10 || FLASH_HW == E50)
#define HAS_OPTION_RELOAD (FLASH_HW == F1X0 || FLASH_HW == F3X0)

#if FLASH_HW == F10_MD
#define FLASH_NAME "ProbeX GD32F10x Medium-density Main Flash"
#elif FLASH_HW == F10_HD
#define FLASH_NAME "ProbeX GD32F10x Main Flash"
#elif FLASH_HW == F30
#define FLASH_NAME "ProbeX GD32F30x Main Flash"
#elif FLASH_HW == E10
#define FLASH_NAME "ProbeX GD32E10x Main Flash"
#elif FLASH_HW == F1X0
#define FLASH_NAME "ProbeX GD32F1x0 Main Flash"
#elif FLASH_HW == F3X0
#define FLASH_NAME "ProbeX GD32F3x0 Main Flash"
#elif FLASH_HW == F403
#define FLASH_NAME "ProbeX GD32F403 Main Flash"
#elif FLASH_HW == E50
#define FLASH_NAME "ProbeX GD32E50x Main Flash"
#elif FLASH_HW == F20
#define FLASH_NAME "ProbeX GD32F20x Main Flash"
#elif FLASH_HW == F503
#define FLASH_NAME "ProbeX GD32F503 Main Flash"
#else
#error Unsupported GD32 Flash controller
#endif

enum {
    BASE = 0x08000000, BANK1_OFFSET = 512 * 1024, CHUNK = 1024,
    SIZE = FLASH_HW == F503 ? 1024 * 1024 : HAS_BANK1 ? 3 * 1024 * 1024 : FLASH_HW == E50 ? 512 * 1024 :
           FLASH_HW == F1X0 ? 64 * 1024 : 128 * 1024,
    PAGE0 = FLASH_HW == E50 ? 8192 : HAS_BANK1 ? 2048 : 1024, PAGE1 = 4096,
    DENSITY = 0x1ffff7e0, CPUID = 0xe000ed00u, FMC = 0x40022000,
    WS = 0, KEY = 4, STAT = 12, CTL = 16, ADDR = 20,
    OBSTAT = FLASH_HW == F503 ? 0x40 : 28,
    BANK1_REG_OFFSET = 0x40, WSEN = 0xfc,
    BUSY = 1, FLAGS = HAS_FLASH_CACHE ? 0x3c : 0x34, ERRORS = FLAGS & ~0x20,
    PG = 1, PER = 2, START = 0x40, LOCK = 0x80,
    ACTIVE = 0x77 | (HAS_OPTION_RELOAD ? 0x2000 : 0),
    OPTION_PROTECTION_MASK = HAS_OPTION_RELOAD ? 7 : 3,
    CORE = FLASH_HW == F10_MD || FLASH_HW == F10_HD || FLASH_HW == F1X0 || FLASH_HW == F20 ? 0xc23 :
           (FLASH_HW == E50 || FLASH_HW == F503) ? 0xd21 : 0xc24,
    BPEN = 2, PGW = 0x8000, CACHE_ENABLE = 0x610, CACHE_RESET = 0x1800,
    CACHE_SUSPEND = CACHE_ENABLE | (FLASH_HW == E10 ? PGW : 0),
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
    const uint32_t density = *word(DENSITY);
    const uint32_t flash = density & 0xffffu;
    const uint32_t ram = density >> 16;
    const uint32_t type = (*word(CPUID) >> 4) & 0xfffu;
    if (type != CORE) {
        return 0;
    }
#if FLASH_HW == F10_MD
    const int valid = (flash == 16 && (ram == 4 || ram == 6)) ||
                      (flash == 32 && (ram == 6 || ram == 10)) ||
                      (flash == 64 && (ram == 10 || ram == 20)) ||
                      (flash == 128 && (ram == 16 || ram == 20));
#elif FLASH_HW == F10_HD
    const int valid = ((flash == 64 || flash == 128) && (ram == 64 || ram == 96)) ||
                      (flash == 256 && (ram == 32 || ram == 48 || ram == 96)) ||
                      ((flash == 384 || flash == 512) && (ram == 48 || ram == 64 || ram == 96)) ||
                      ((flash == 768 || flash == 1024 || flash == 2048 || flash == 3072) &&
                       (ram == 80 || ram == 96));
#elif FLASH_HW == F30
    const int valid = (flash == 128 && (ram == 32 || ram == 64)) ||
                      (flash == 256 && (ram == 48 || ram == 96)) ||
                      (flash == 512 && (ram == 64 || ram == 96)) ||
                      ((flash == 1024 || flash == 2048 || flash == 3072) && ram == 96);
#elif FLASH_HW == E10
    const int valid = (flash == 64 && ram == 20) || (flash == 128 && ram == 32);
#elif FLASH_HW == F1X0
    const int valid = (flash == 16 && ram == 4) || (flash == 32 && (ram == 4 || ram == 6)) ||
                      (flash == 64 && ram == 8);
#elif FLASH_HW == F3X0
    const int valid = (flash == 16 && ram == 4) || (flash == 32 && (ram == 4 || ram == 6 || ram == 8)) ||
                      (flash == 64 && (ram == 8 || ram == 16)) || (flash == 128 && ram == 16);
#elif FLASH_HW == F403
    const int valid = (flash == 256 && ram == 48) || (flash == 512 && ram == 96) ||
                      ((flash == 1024 || flash == 2048 || flash == 3072) && ram == 128);
#elif FLASH_HW == F503
    const int valid = ((flash == 256 || flash == 512) && ram == 64) ||
                      (flash == 1024 && ram == 128);
#elif FLASH_HW == F20
    const int valid = ((flash == 256 || flash == 512 || flash == 1024) && ram == 128) ||
                      ((flash == 1024 || flash == 3072) && ram == 256);
#else
    const int valid = (flash == 128 && ram == 80) || (flash == 256 && ram == 96) ||
                      (flash == 512 && (ram == 96 || ram == 128));
#endif
    return valid ? flash * 1024u : 0;
}

static int legal(uint32_t address, uint32_t size, uint32_t total)
{
    const uint32_t offset = address - BASE;
    return offset < total && size != 0 && size <= total - offset;
}

static uint32_t wait_idle(uint32_t bank)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if ((*reg(bank + STAT) & BUSY) == 0) {
            return 0;
        }
    }
    return TIMEOUT;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    const uint32_t size = capacity();
#if FLASH_HW == F503
    // GD32F50x UM 5.4.7: OBERR is in OBCTL1, separate from SPCL/SPCH in OBSTAT.
    if (size == 0 || (*reg(0x1c) & 1u) != 0) {
        return INVALID;
    }
#endif
    if (address != BASE || size == 0 || (*reg(OBSTAT) & OPTION_PROTECTION_MASK) != 0) {
        return INVALID;
    }
    uint32_t status = wait_idle(0);
    if (status == 0 && (*reg(CTL) & ACTIVE) != 0) {
        return INVALID;
    }
    if (status == 0 && HAS_BANK1 && size > BANK1_OFFSET) {
        status = wait_idle(BANK1_REG_OFFSET);
        if (status == 0 && (*reg(BANK1_REG_OFFSET + CTL) & ACTIVE) != 0) {
            return INVALID;
        }
    }
    return status;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    const uint32_t status = wait_idle(0);
    return status == 0 && HAS_BANK1 && capacity() > BANK1_OFFSET ? wait_idle(BANK1_REG_OFFSET) : status;
}

struct Controller {
    uint32_t control;
    uint32_t timing;
};

static uint32_t begin(uint32_t bank, struct Controller *saved)
{
    const uint32_t status = wait_idle(bank);
    if (status != 0) {
        return status;
    }
    saved->control = *reg(bank + CTL);
    if ((saved->control & ACTIVE) != 0) {
        return INVALID;
    }
    if (saved->control & LOCK) {
        *reg(bank + KEY) = 0x45670123u;
        *reg(bank + KEY) = 0xcdef89abu;
        if (*reg(bank + CTL) & LOCK) {
            return CONTROLLER_ERROR;
        }
    }
#if HAS_BIT_PROGRAM
    saved->timing = *reg(WSEN);
    *reg(WSEN) = saved->timing & ~BPEN;
#elif HAS_FLASH_CACHE
    saved->timing = *reg(WS) & ~CACHE_RESET;
    *reg(WS) = saved->timing & ~CACHE_SUSPEND;
    __asm__ volatile ("dsb\nisb" ::: "memory");
#endif
    *reg(bank + STAT) = FLAGS;
    return 0;
}

static uint32_t operation_result(uint32_t bank)
{
    __asm__ volatile ("dsb" ::: "memory");
    const uint32_t status = wait_idle(bank);
    if (status != 0) {
        return status;
    }
    const uint32_t errors = *reg(bank + STAT) & ERRORS;
    *reg(bank + STAT) = FLAGS;
    return errors ? CONTROLLER_ERROR : 0;
}

static uint32_t finish(uint32_t bank, const struct Controller *saved, uint32_t status)
{
    if (status != TIMEOUT) {
        *reg(bank + CTL) = saved->control & ~LOCK;
#if HAS_BIT_PROGRAM
        *reg(WSEN) = saved->timing;
#elif HAS_FLASH_CACHE
        *reg(WS) = (saved->timing & ~CACHE_SUSPEND) | CACHE_RESET;
        *reg(WS) = saved->timing;
        __asm__ volatile ("dsb\nisb" ::: "memory");
#endif
        *reg(bank + CTL) = saved->control;
    }
    return status;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t bank = HAS_BANK1 && address - BASE >= BANK1_OFFSET ? BANK1_REG_OFFSET : 0;
    const uint32_t page = bank ? PAGE1 : PAGE0;
    if ((address & (page - 1)) != 0 || !legal(address, page, capacity())) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t status = begin(bank, &saved);
    if (status != 0) {
        return status;
    }
    const uint32_t control = (saved.control & ~LOCK) | PER;
    *reg(bank + CTL) = control;
    *reg(bank + ADDR) = address;
    *reg(bank + CTL) = control | START;
    status = operation_result(bank);
    return finish(bank, &saved, status);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size | (uintptr_t)data) & 3u) != 0 ||
        size > CHUNK - (address & (CHUNK - 1)) || !legal(address, size, capacity())) {
        return INVALID;
    }
    const uint32_t bank = HAS_BANK1 && address - BASE >= BANK1_OFFSET ? BANK1_REG_OFFSET : 0;
    struct Controller saved;
    uint32_t status = begin(bank, &saved);
    if (status != 0) {
        return status;
    }
    *reg(bank + CTL) = (saved.control & ~LOCK) | PG;
    for (uint32_t offset = 0; status == 0 && offset < size; offset += 4) {
        if (*data != UINT32_MAX) {
            *word(address + offset) = *data;
            status = operation_result(bank);
        }
        ++data;
    }
    return finish(bank, &saved, status);
}

__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page_size, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[HAS_BANK1 ? 3 : 2];
} FlashDevice = {
    0x0101, FLASH_NAME, 1, BASE, SIZE, CHUNK, 0, 0xff, 1000, 2000,
    {
        {PAGE0, 0},
#if HAS_BANK1
        {PAGE1, BANK1_OFFSET},
#endif
        {UINT32_MAX, UINT32_MAX},
    },
};
