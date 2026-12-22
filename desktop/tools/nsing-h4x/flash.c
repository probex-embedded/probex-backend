/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdint.h>

#if NSING_H49X
_Static_assert(FLASH_SIZE == 512 * 1024 || FLASH_SIZE == 1024 * 1024, "N32H49x density");
#define FLASH_LABEL "ProbeX N32H49x Main Flash"
#else
_Static_assert(FLASH_SIZE == 256 * 1024 || FLASH_SIZE == 512 * 1024, "N32H47x/48x density");
#define FLASH_LABEL "ProbeX N32H47x/48x Main Flash"
#endif

enum {
    BASE = 0x08000000, SECTOR = NSING_H49X ? 16384 : 8192, PAGE = 512,
    FLASH_DENSITY_UNIT = NSING_H49X ? 512 * 1024 : 64 * 1024,
    FMC = 0x40022000, RCC_CTRL = 0x40021000, DBG_ID = 0xe0042000u,
    ACCESS = 0, CONTROL = 4, STATUS = 8, ADDRESS = 12, KEY = 16, OPTIONS = 24, ROW = 0x34,
    HSI_ENABLE = 1 << 2, HSI_READY = 1 << 3,
    CACHE_ENABLE = NSING_H49X ? 0x510 : 0x10,
    CACHE_RESET = NSING_H49X ? 0xa20 : 0x20, PREFETCH_ENABLE = 0x80,
    LOCK = 1, PROGRAM = 2, ERASE_PAGE = 4, START = 0x10,
    ACTIVE = NSING_H49X ? 0x100fe : 0xfe,
    EOP = 1, BUSY = 2, ERRORS = 0x3c, DUAL_BANK = 1 << 18,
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

static int supported_target(uint32_t control)
{
    /* The supported models share the split model field in DBG_ID. */
    const uint32_t id = *word(DBG_ID);
    const uint32_t model = ((id >> 4) & 0xff0u) | ((id >> 20) & 0xfu);
#if NSING_H49X
    const int model_matches = model == 0x492 || model == 0x493 || model == 0x497;
#else
    /* The N32H47x/48x manual also lists 480 and 488 as die identifiers. */
    const int model_matches = model == 0x473 || model == 0x474 || model == 0x475 ||
                              model == 0x480 || model == 0x481 || model == 0x482 ||
                              model == 0x484 || model == 0x487 || model == 0x488;
#endif
    return model_matches && ((id >> 16) & 0xfu) == FLASH_SIZE / FLASH_DENSITY_UNIT &&
           (*reg(OPTIONS) & 0x80000003u) == 0 && (*reg(ROW) & 1u) == 0 &&
           (control & ACTIVE) == 0;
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

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE || !supported_target(*reg(CONTROL))) {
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
    if (!supported_target(saved->control)) {
        return INVALID;
    }
    uint32_t rcc = *word(RCC_CTRL);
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
    *reg(ACCESS) = saved->access & ~(CACHE_ENABLE | PREFETCH_ENABLE);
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
    /* The controller forbids register writes while an operation is busy. */
    if (result != TIMEOUT) {
        *reg(CONTROL) = saved->control;
        *reg(ACCESS) = (saved->access & ~(CACHE_ENABLE | PREFETCH_ENABLE)) | CACHE_RESET;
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
    /* On H49x, one host sector covers one single-bank or two dual-bank pages. */
    const uint32_t stride = (NSING_H49X && (*reg(STATUS) & DUAL_BANK)) ? SECTOR / 2 : SECTOR;
    const uint32_t control = (saved.control & ~LOCK) | ERASE_PAGE;
    *reg(CONTROL) = control;
    for (uint32_t offset = 0; offset < SECTOR && result == 0; offset += stride) {
        *reg(ADDRESS) = address + offset;
        *reg(CONTROL) = control | START;
        result = operation_result();
    }
    return finish(&saved, result);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (address - BASE >= FLASH_SIZE || size == 0 || size > PAGE - address % PAGE ||
        ((address | size) & 7u) != 0 || ((uintptr_t)data & 3u) != 0) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t result = begin(&saved);
    if (result != 0) {
        return result;
    }
    *reg(CONTROL) = (saved.control & ~LOCK) | PROGRAM;
    for (uint32_t offset = 0; offset < size && result == 0; offset += 8) {
        const uint32_t low = data[offset / 4];
        const uint32_t high = data[offset / 4 + 1];
        if ((low & high) != UINT32_MAX) {
            *word(address + offset) = low;
            *word(address + offset + 4) = high;
#if !NSING_H49X
            /* The H47x/48x controller needs nine instruction cycles after the second word. */
            __asm__ volatile (".rept 9\nnop\n.endr" ::: "memory");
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
