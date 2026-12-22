/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdint.h>

#define PROFILE_L43X 0
#define PROFILE_A455_G45X 1
#define PROFILE_G401_G430 2

#if FLASH_PROFILE == PROFILE_L43X
_Static_assert(FLASH_SIZE == 64 * 1024 || FLASH_SIZE == 128 * 1024, "N32L43x density");
#define FLASH_LABEL "ProbeX N32L43x Main Flash"
#elif FLASH_PROFILE == PROFILE_A455_G45X
_Static_assert(FLASH_SIZE == 128 * 1024 || FLASH_SIZE == 256 * 1024 || FLASH_SIZE == 512 * 1024,
               "N32A455/N32G45x density");
#define FLASH_LABEL "ProbeX N32A455/G45x Main Flash"
#elif FLASH_PROFILE == PROFILE_G401_G430
_Static_assert(FLASH_SIZE == 32 * 1024 || FLASH_SIZE == 64 * 1024, "N32G401/N32G430 density");
#define FLASH_LABEL "ProbeX N32G401/G430 Main Flash"
#else
#error Unknown NSING Flash profile
#endif

enum {
    BASE = 0x08000000, SECTOR = 2048, PAGE = 512,
    FMC = 0x40022000, RCC_CTRL = 0x40021000, DBG_ID = 0xe0042000u,
    ACCESS = 0, KEY = 4, STATUS = 0x0c, CONTROL = 0x10, ADDRESS = 0x14, OPTIONS = 0x1c,
    HSI_ENABLE = 1, HSI_READY = 2,
    PREFETCH = 0x10, CACHE_RESET = 0x40, CACHE_ENABLE = 0x80,
    LOW_POWER = FLASH_PROFILE == PROFILE_L43X ? 0xf00 : 0,
    LOCK = 0x80, PROGRAM = 1, ERASE = 2, START = 0x40,
    SKIP_BLANK_CHECK = FLASH_PROFILE == PROFILE_G401_G430 ? 0 : 0x100,
    ACTIVE = 0x277, EOP = 0x20, BUSY = 1,
    ERRORS = FLASH_PROFILE == PROFILE_G401_G430 ? 0x14 : 0x5c,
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

static uint32_t wait_bits(volatile uint32_t *address, uint32_t mask, uint32_t value)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if ((*address & mask) == value) {
            return 0;
        }
    }
    return TIMEOUT;
}

static int supported_target(void)
{
    const uint32_t id = *word(DBG_ID);
    const uint32_t model = ((id >> 4) & 0xff0u) | ((id >> 20) & 0xfu);
#if FLASH_PROFILE == PROFILE_L43X
    const int matches = (model == 0x433 || model == 0x436) && ((id >> 24) & 0xfu) == 2 &&
                        ((id >> 16) & 0xfu) == FLASH_SIZE / 32768u;
#elif FLASH_PROFILE == PROFILE_A455_G45X
    const int matches = (model == 0x451 || model == 0x452 || model == 0x455 || model == 0x457) &&
                        ((id >> 16) & 0xfu) == FLASH_SIZE / 65536u;
#else
    /* These two manuals mark the capacity nibble reserved. Size follows the selected part. */
    const int matches = model == 0x401 || model == 0x430;
#endif
    return matches && (*reg(OPTIONS) & 0x80000003u) == 0 &&
           (!LOW_POWER || (*reg(ACCESS) & LOW_POWER) == 0);
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE || !supported_target() || (*reg(CONTROL) & ACTIVE) != 0) {
        return INVALID;
    }
    return wait_bits(reg(STATUS), BUSY, 0);
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_bits(reg(STATUS), BUSY, 0);
}

struct Controller {
    uint32_t control;
    uint32_t access;
    uint32_t hsi_enabled;
};

static void restore_hsi(const struct Controller *saved)
{
    if (!saved->hsi_enabled) {
        *word(RCC_CTRL) &= ~HSI_ENABLE;
    }
}

static uint32_t begin(struct Controller *saved)
{
    uint32_t result = wait_bits(reg(STATUS), BUSY, 0);
    if (result != 0) {
        return result;
    }
    saved->control = *reg(CONTROL);
    if (!supported_target() || (saved->control & ACTIVE) != 0) {
        return INVALID;
    }
    const uint32_t rcc = *word(RCC_CTRL);
    saved->hsi_enabled = rcc & HSI_ENABLE;
    if (!saved->hsi_enabled) {
        *word(RCC_CTRL) = rcc | HSI_ENABLE;
    }
    result = wait_bits(word(RCC_CTRL), HSI_READY, HSI_READY);
    if (result != 0) {
        restore_hsi(saved);
        return result;
    }
    if (saved->control & LOCK) {
        *reg(KEY) = 0x45670123u;
        *reg(KEY) = 0xcdef89abu;
        if (*reg(CONTROL) & LOCK) {
            restore_hsi(saved);
            return CONTROLLER_ERROR;
        }
    }
    saved->access = *reg(ACCESS) & ~CACHE_RESET;
    *reg(ACCESS) = saved->access & ~(CACHE_ENABLE | PREFETCH);
    *reg(STATUS) = EOP | ERRORS;
    return 0;
}

static uint32_t operation_result(void)
{
    __asm__ volatile ("dsb" ::: "memory");
    uint32_t result = wait_bits(reg(STATUS), BUSY, 0);
    if (result != 0) {
        return result;
    }
    const uint32_t flags = *reg(STATUS) & (EOP | ERRORS);
    *reg(STATUS) = flags;
    return flags == EOP ? 0 : CONTROLLER_ERROR;
}

static uint32_t finish(const struct Controller *saved, uint32_t result)
{
    if (result != TIMEOUT) {
        *reg(CONTROL) = saved->control;
        *reg(ACCESS) = (saved->access & ~(CACHE_ENABLE | PREFETCH)) | CACHE_RESET;
        *reg(ACCESS) = saved->access;
        restore_hsi(saved);
        __asm__ volatile ("dsb\nisb" ::: "memory");
    }
    return result;
}

uint32_t EraseSector(uint32_t address)
{
    if (address - BASE >= FLASH_SIZE || address % SECTOR != 0) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t result = begin(&saved);
    if (result != 0) {
        return result;
    }
    const uint32_t control = (saved.control & ~LOCK) | ERASE;
    *reg(CONTROL) = control;
    *reg(ADDRESS) = address;
    *reg(CONTROL) = control | START;
    return finish(&saved, operation_result());
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (address - BASE >= FLASH_SIZE || size == 0 || size > PAGE - address % PAGE ||
        ((address | size | (uintptr_t)data) & 3u) != 0) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t result = begin(&saved);
    if (result != 0) {
        return result;
    }
    *reg(CONTROL) = (saved.control & ~(LOCK | SKIP_BLANK_CHECK)) | PROGRAM;
    for (uint32_t offset = 0; offset < size && result == 0; offset += 4) {
        if (data[offset / 4] != UINT32_MAX) {
            *word(address + offset) = data[offset / 4];
#if FLASH_PROFILE != PROFILE_L43X
            /* The A455, G45x, G401 and G430 programming sequences require this delay. */
            __asm__ volatile (".rept 5\nnop\n.endr" ::: "memory");
#endif
            result = operation_result();
        }
    }
    return finish(&saved, result);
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
    0x0101, FLASH_LABEL, 1, BASE, FLASH_SIZE, PAGE, 0,
    0xff, 1000, 2000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
