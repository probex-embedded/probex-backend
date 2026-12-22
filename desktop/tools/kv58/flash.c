/* SPDX-License-Identifier: BSD-3-Clause */
/* NXP KV5XP144M220RM, Chapters 13 and 34. */
#include <stdint.h>

#define REG8(address) (*(volatile uint8_t *)(uintptr_t)(address))
#define REG16(address) (*(volatile uint16_t *)(uintptr_t)(address))
#define REG32(address) (*(volatile uint32_t *)(uintptr_t)(address))

enum {
    FLASH_BASE = 0x10000000,
    SECTOR_SIZE = 8192,
    PAGE_SIZE = 512,
    FSTAT = 0x40020000,
    FCCOB_COMMAND = 0x40020004,
    FCCOB_WORD0 = 0x40020008,
    FCCOB_WORD1 = 0x4002000c,
    PROGRAM_PHRASE = 0x07,
    ERASE_SECTOR = 0x09,
    COMMAND_COMPLETE = 0x80,
    CLEAR_ERRORS = 0x70,
    COMMAND_ERRORS = 0x71,
    FMC_PFB0CR = 0x4001f004,
    FMC_INVALIDATE = 0x80000,
    WDOG_CTRL = 0x40052000,
    WDOG_REFRESH = 0x4005200c,
    WDOG_ENABLED = 1,
    WDOG_WINDOW = 8,
    SIM_SDID = 0x40048024,
    SIM_FCFG1 = 0x4004804c,
    BAD_ARGUMENT = 0x100,
    WRONG_DEVICE = 0x101,
    WATCHDOG_WINDOW_ACTIVE = 0x102,
    COMMAND_TIMEOUT = 0x103,
};

static void refresh_watchdog(void)
{
    REG16(WDOG_REFRESH) = 0xa602;
    REG16(WDOG_REFRESH) = 0xb480;
}

static uint32_t wait_idle(void)
{
    const uint16_t watchdog = REG16(WDOG_CTRL) & WDOG_ENABLED;
    for (uint32_t attempt = 0; attempt != 4000000; ++attempt) {
        const uint8_t status = REG8(FSTAT);
        if (status & COMMAND_COMPLETE) {
            return status & COMMAND_ERRORS;
        }
        if (watchdog && (attempt & 255u) == 255u) {
            refresh_watchdog();
        }
    }
    return COMMAND_TIMEOUT;
}

static uint32_t launch(uint32_t opcode, uint32_t address, const uint32_t *phrase)
{
    if ((REG8(FSTAT) & COMMAND_COMPLETE) == 0) {
        return COMMAND_TIMEOUT;
    }
    REG8(FSTAT) = CLEAR_ERRORS;
    REG32(FCCOB_COMMAND) = (opcode << 24) | (address - FLASH_BASE);
    if (phrase) {
        REG32(FCCOB_WORD0) = phrase[0];
        REG32(FCCOB_WORD1) = phrase[1];
    }
    if (REG16(WDOG_CTRL) & WDOG_ENABLED) {
        refresh_watchdog();
    }
    REG8(FSTAT) = COMMAND_COMPLETE;
    return wait_idle();
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != FLASH_BASE) {
        return BAD_ARGUMENT;
    }
    const uint32_t flash_config = REG32(SIM_FCFG1);
    if ((REG32(SIM_SDID) & 0xfff00f80) != 0x58600180 ||
        (flash_config & 0x0f000001) != (FLASH_SIZE_CODE << 24)) {
        return WRONG_DEVICE;
    }
    if ((REG16(WDOG_CTRL) & (WDOG_ENABLED | WDOG_WINDOW)) == (WDOG_ENABLED | WDOG_WINDOW)) {
        return WATCHDOG_WINDOW_ACTIVE;
    }
    return (REG8(FSTAT) & COMMAND_COMPLETE) ? 0 : COMMAND_TIMEOUT;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return 0;
}

uint32_t EraseSector(uint32_t address)
{
    if (address < FLASH_BASE || address >= FLASH_BASE + FLASH_SIZE || address % SECTOR_SIZE != 0) {
        return BAD_ARGUMENT;
    }
    const uint32_t status = launch(ERASE_SECTOR, address, 0);
    REG32(FMC_PFB0CR) |= FMC_INVALIDATE;
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (address < FLASH_BASE || address >= FLASH_BASE + FLASH_SIZE || size == 0 ||
        size > FLASH_BASE + FLASH_SIZE - address || size > PAGE_SIZE - address % PAGE_SIZE ||
        ((address | size | (uintptr_t)data) & 7u) != 0) {
        return BAD_ARGUMENT;
    }
    while (size != 0) {
        if (data[0] != UINT32_MAX || data[1] != UINT32_MAX) {
            const uint32_t status = launch(PROGRAM_PHRASE, address, data);
            if (status != 0) {
                REG32(FMC_PFB0CR) |= FMC_INVALIDATE;
                return status;
            }
        }
        size -= 8;
        address += 8;
        data += 2;
    }
    REG32(FMC_PFB0CR) |= FMC_INVALIDATE;
    return 0;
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
    0x0101, "ProbeX KV58 " FLASH_LABEL " Program Flash", 1, FLASH_BASE, FLASH_SIZE, PAGE_SIZE, 0,
    0xff, 1000, 3000, {{SECTOR_SIZE, 0}, {UINT32_MAX, UINT32_MAX}},
};
