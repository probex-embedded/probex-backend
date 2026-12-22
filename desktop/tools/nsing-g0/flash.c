/* SPDX-License-Identifier: BSD-3-Clause */
#include <stdint.h>

#define G05X (MODEL_MIN == 0x052)

enum {
    BASE = 0x08000000, PAGE = 512,
    FMC = 0x40022000, RCC_CTRL = 0x40021000,
    ACCESS = 0, KEY = 4, STATUS = 0x0c, CONTROL = 0x10, ADDRESS = 0x14, OPTIONS = 0x1c,
    LOCK = 0x80, PROGRAM = 1, ERASE = 2, START = 0x40,
    ACTIVE = MODEL_MIN == 0x003 ? 0x377 : 0x277,
    PREFETCH = MODEL_MIN == 0x033 ? 0 : 0x10,
    HSI_ENABLE = MODEL_MIN == 0x003 ? 0 : 1,
    HSI_READY = MODEL_MIN == 0x003 ? 3 : 2,
    EOP = 0x20, BUSY = 1, ERRORS = G05X ? 0x94 : 0x14,
    INVALID = 1, TIMEOUT = 2, CONTROLLER_ERROR = 3, PROTECTED = 4,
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
    if ((control & ACTIVE) || (*reg(OPTIONS) & 0x80000003u)) {
        return 0;
    }
    /* The model is in byte 1 and the high nibble of byte 2.
       The low nibble of byte 2 encodes density when it varies within the series. */
    const uint32_t id = *word(G05X ? 0x1ffff920u :
                             MODEL_MIN == 0x033 ? 0x1ffff510u : 0x1ffff508u);
    const uint32_t model = ((id >> 4) & 0xff0u) | ((id >> 20) & 0xfu);
    if (G05X) {
        return (model == 0x052 || model == 0x056) &&
               ((id >> 24) & 0xfu) == 1 && ((id >> 16) & 0xfu) == FLASH_ID;
    }
    return model >= MODEL_MIN && model <= MODEL_MAX &&
           (MODEL_MIN == 0x033 || ((id >> 16) & 0xfu) == FLASH_ID);
}

#if G05X
/* Each active-low write-protect bit covers eight 512-byte Main Flash pages. */
uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    if (!size || ((offset | size) & (PAGE - 1u)) ||
        offset >= FLASH_SIZE || size > FLASH_SIZE - offset ||
        !supported_target(*reg(CONTROL))) {
        return INVALID;
    }
    const uint32_t first = offset >> 12;
    const uint32_t last = (offset + size - 1u) >> 12;
    const uint32_t mask = (UINT32_MAX << first) & (UINT32_MAX >> (31u - last));
    return (*reg(0x20) & mask) == mask ? 0 : PROTECTED;
}
#endif

static uint32_t wait_idle(void)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if ((*reg(STATUS) & BUSY) == 0) {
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
    return wait_idle();
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_idle();
}

struct Controller {
    uint32_t control;
    uint32_t access;
    uint32_t hsi_enabled;
};

static void restore_hsi(const struct Controller *saved)
{
    if (HSI_ENABLE && !saved->hsi_enabled) {
        *word(RCC_CTRL) &= ~HSI_ENABLE;
    }
}

static uint32_t begin(struct Controller *saved)
{
    uint32_t result = wait_idle();
    if (result != 0) {
        return result;
    }
    saved->control = *reg(CONTROL);
    if (!supported_target(saved->control)) {
        return INVALID;
    }
    if (HSI_ENABLE) {
        const uint32_t rcc = *word(RCC_CTRL);
        saved->hsi_enabled = rcc & HSI_ENABLE;
        if (!saved->hsi_enabled) {
            *word(RCC_CTRL) = rcc | HSI_ENABLE;
        }
    }
    uint32_t polls = 2000000;
    while ((*word(RCC_CTRL) & HSI_READY) == 0) {
        if (--polls == 0) {
            restore_hsi(saved);
            return TIMEOUT;
        }
    }
    if (saved->control & LOCK) {
        *reg(KEY) = 0x45670123u;
        *reg(KEY) = 0xcdef89abu;
        if (*reg(CONTROL) & LOCK) {
            restore_hsi(saved);
            return CONTROLLER_ERROR;
        }
    }
    if (PREFETCH) {
        saved->access = *reg(ACCESS);
        *reg(ACCESS) = saved->access & ~PREFETCH;
    }
    *reg(STATUS) = EOP | ERRORS;
    return 0;
}

static uint32_t operation_result(void)
{
    __asm__ volatile ("dsb" ::: "memory");
    uint32_t result = wait_idle();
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
        if (PREFETCH) {
            *reg(ACCESS) = saved->access;
        }
        restore_hsi(saved);
        __asm__ volatile ("dsb\nisb" ::: "memory");
    }
    return result;
}

uint32_t EraseSector(uint32_t address)
{
#if G05X
    const uint32_t legal = ProbeXCheckRange(address, PAGE);
    if (legal) {
        return legal;
    }
#else
    if (address - BASE >= FLASH_SIZE || address % PAGE != 0) {
        return INVALID;
    }
#endif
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
    const uint32_t width = G05X ? 8 : 4;
#if G05X
    if (address - BASE >= FLASH_SIZE || size == 0 || size > PAGE - address % PAGE ||
        ((address | size) & (width - 1u)) || ((uintptr_t)data & 3u)) {
        return INVALID;
    }
    const uint32_t legal = ProbeXCheckRange(address & ~(PAGE - 1u), PAGE);
    if (legal) {
        return legal;
    }
#else
    if (address - BASE >= FLASH_SIZE || size == 0 || size > PAGE - address % PAGE ||
        ((address | size | (uintptr_t)data) & 3u) != 0) {
        return INVALID;
    }
#endif
    struct Controller saved;
    uint32_t result = begin(&saved);
    if (result != 0) {
        return result;
    }
    *reg(CONTROL) = (saved.control & ~LOCK) | PROGRAM;
    for (uint32_t offset = 0; offset < size && result == 0; offset += width) {
        const uint32_t value = data[offset / 4];
        if (value != UINT32_MAX || (G05X && data[offset / 4 + 1] != UINT32_MAX)) {
            *word(address + offset) = value;
            if (G05X) {
                *word(address + offset + 4) = data[offset / 4 + 1];
            }
            if (MODEL_MIN == 0x033) {
                __asm__ volatile ("nop\nnop\nnop" ::: "memory");
            }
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
    0xff, 1000, 2000, {{PAGE, 0}, {UINT32_MAX, UINT32_MAX}},
};
