/* SPDX-License-Identifier: BSD-3-Clause */
/* N32G41x main Flash, using the controller and DBG_ID layouts in the NSING SDK guide. */
#include <stdint.h>

_Static_assert(FLASH_SIZE == 64 * 1024 || FLASH_SIZE == 128 * 1024, "N32G41x density");

enum {
    BASE = 0x08000000, PAGE = 512, FMC = 0x40022000,
    ACCESS = 0, KEY = 4, STATUS = 0x0c, CONTROL = 0x10, ADDRESS = 0x14, OPTIONS = 0x1c,
    ERRORS = 0x14, CLEAR_FLAGS = 0x34, BUSY = 1,
    PROGRAM = 1, ERASE_PAGE = 2, START = 0x40, LOCK = 0x80, ACTIVE = 0x277,
    PREFETCH_ENABLE = 0x10, CACHE_RESET = 0x40, CACHE_ENABLE = 0x80,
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

static int supported_target(void)
{
    const uint32_t id = *word(0xe0042000u);
    const uint32_t expected_ram = FLASH_SIZE == 64 * 1024 ? 2u : 3u;
    return ((id >> 16) & 0xfu) == FLASH_SIZE / 32768u &&
           (id >> 28) == expected_ram && (*reg(OPTIONS) & 0x80000002u) == 0;
}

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
    if (address != BASE || !supported_target() || (*reg(CONTROL) & ACTIVE) != 0) {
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
    uint32_t address;
};

static uint32_t begin(struct Controller *saved)
{
    uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    saved->control = *reg(CONTROL);
    if (!supported_target() || (saved->control & ACTIVE) != 0) {
        return INVALID;
    }
    saved->access = *reg(ACCESS) & ~CACHE_RESET;
    saved->address = *reg(ADDRESS);
    if ((saved->control & LOCK) != 0) {
        *reg(KEY) = 0x45670123u;
        *reg(KEY) = 0xcdef89abu;
        if ((*reg(CONTROL) & LOCK) != 0) {
            return CONTROLLER_ERROR;
        }
    }
    *reg(ACCESS) = saved->access & ~(CACHE_ENABLE | PREFETCH_ENABLE);
    *reg(STATUS) = CLEAR_FLAGS;
    return 0;
}

static uint32_t operation_result(void)
{
    uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    uint32_t errors = *reg(STATUS) & ERRORS;
    *reg(STATUS) = CLEAR_FLAGS;
    return errors ? CONTROLLER_ERROR : 0;
}

static void finish(const struct Controller *saved)
{
    *reg(CONTROL) = saved->control & ~LOCK;
    *reg(ADDRESS) = saved->address;
    *reg(ACCESS) = (saved->access & ~(CACHE_ENABLE | PREFETCH_ENABLE)) | CACHE_RESET;
    *reg(ACCESS) = saved->access;
    *reg(CONTROL) = saved->control;
    __asm__ volatile ("dsb\nisb" ::: "memory");
}

uint32_t EraseSector(uint32_t address)
{
    if (address < BASE || address - BASE >= FLASH_SIZE || address % PAGE != 0) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t status = begin(&saved);
    if (status != 0) {
        return status;
    }
    uint32_t control = (saved.control & ~LOCK) | ERASE_PAGE;
    *reg(CONTROL) = control;
    *reg(ADDRESS) = address;
    *reg(CONTROL) = control | START;
    status = operation_result();
    if (status != TIMEOUT) {
        finish(&saved);
    }
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (address < BASE || address - BASE >= FLASH_SIZE || size == 0 ||
        size > PAGE - address % PAGE || ((address | size | (uintptr_t)data) & 3u) != 0) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t status = begin(&saved);
    if (status != 0) {
        return status;
    }
    *reg(CONTROL) = (saved.control & ~LOCK) | PROGRAM;
    for (uint32_t offset = 0; offset < size && status == 0; offset += 4) {
        uint32_t value = data[offset / 4];
        if (value != UINT32_MAX) {
            *word(address + offset) = value;
            status = operation_result();
        }
    }
    if (status != TIMEOUT) {
        finish(&saved);
    }
    return status;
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
    0x0101, "ProbeX N32G41x Main Flash", 1, BASE, FLASH_SIZE, PAGE, 0,
    0xff, 1000, 2000, {{PAGE, 0}, {UINT32_MAX, UINT32_MAX}},
};
