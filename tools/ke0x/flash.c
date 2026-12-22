/* SPDX-License-Identifier: BSD-3-Clause */
/* NXP MKE04P24M48SF0RM and MKE06P80M48SF0RM, chapters 16 and 18. */
#include <stdint.h>

#define REG8(address) (*(volatile uint8_t *)(uintptr_t)(address))
#define REG16(address) (*(volatile uint16_t *)(uintptr_t)(address))
#define REG32(address) (*(volatile uint32_t *)(uintptr_t)(address))

enum {
    PAGE_SIZE = 256,
    SECTOR_SIZE = 512,
    FTMRE = 0x40020000,
    FSTAT = FTMRE + 5,
    COMMAND_COMPLETE = 0x80,
    COMMAND_ERRORS = 0x33,
    WDOG = 0x40052000,
    WATCHDOG_ENABLED = 0x80,
    WATCHDOG_WINDOW = 0x80,
    INVALID_ARGUMENT = 0x100,
    INVALID_CLOCK = 0x101,
    WATCHDOG_WINDOW_ACTIVE = 0x102,
    COMMAND_TIMEOUT = 0x103,
    INVALID_CAPACITY = 0x104,
};

static void refresh_watchdog(void)
{
    /* Halfword writes must arrive within 16 bus clocks. */
    REG16(WDOG + 2) = 0x02a6;
    REG16(WDOG + 2) = 0x80b4;
}

static uint32_t wait_for_command(void)
{
    const uint8_t watchdog = REG8(WDOG) & WATCHDOG_ENABLED;
    for (uint32_t attempt = 150000; attempt != 0; --attempt) {
        if (watchdog) {
            refresh_watchdog();
        }
        const uint8_t status = REG8(FSTAT);
        if (status & COMMAND_COMPLETE) {
            return status & COMMAND_ERRORS;
        }
    }
    return COMMAND_TIMEOUT;
}

static void command_word(uint8_t index, uint16_t word)
{
    REG8(FTMRE + 1) = index;
    REG8(FTMRE + 9) = word >> 8;
    REG8(FTMRE + 8) = word;
}

static void begin_command(uint8_t command, uint32_t address)
{
    REG8(FSTAT) = 0x30; /* Clear ACCERR and FPVIOL, without launching a command. */
    command_word(0, ((uint16_t)command << 8) | (address >> 16));
    command_word(1, address);
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != 0 || (REG32(0x40048000) & 0xff0f0000) != PART_ID) {
        return INVALID_ARGUMENT;
    }
    if ((REG8(WDOG) & WATCHDOG_ENABLED) && (REG8(WDOG + 1) & WATCHDOG_WINDOW)) {
        return WATCHDOG_WINDOW_ACTIVE;
    }
    /* The FRDM HPScript selects the 8 MHz crystal directly, with no bus divider. */
    if ((REG8(0x40065000) & 0x95) != 0x95 || (REG8(0x40064004) & 0x1c) != 0x08 ||
        (REG8(0x40064001) & 0xe0) != 0 || (REG32(SIM_CLKDIV) & 0x31000000) != 0 ||
        (REG8(FTMRE + 3) & 0xbf) != 0x87 || (REG8(FSTAT) & COMMAND_COMPLETE) == 0) {
        return INVALID_CLOCK;
    }
    if (REG8(WDOG) & WATCHDOG_ENABLED) {
        refresh_watchdog();
    }
#if FLASH_SIZE == 131072
    /* The 64 KiB and 128 KiB 80-pin KE06 parts share a SIM ID. A read-only
       blank check of the last longword identifies an invalid address before erase. */
    begin_command(0x03, FLASH_SIZE - 4);
    command_word(2, 1);
    REG8(FSTAT) = COMMAND_COMPLETE;
    const uint32_t result = wait_for_command();
    if (result & ~3u) {
        return INVALID_CAPACITY;
    }
#endif
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return 0;
}

uint32_t EraseSector(uint32_t address)
{
    if (address >= FLASH_SIZE || address % SECTOR_SIZE != 0) {
        return INVALID_ARGUMENT;
    }
    begin_command(0x0a, address);
    REG8(FSTAT) = COMMAND_COMPLETE;
    return wait_for_command();
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (address >= FLASH_SIZE || size == 0 || size > PAGE_SIZE || size > FLASH_SIZE - address ||
        ((address | size | (uintptr_t)data) & 3u) != 0 || (address % PAGE_SIZE) + size > PAGE_SIZE) {
        return INVALID_ARGUMENT;
    }
    while (size != 0) {
        const uint32_t words = size >= 8 ? 2 : 1;
        if (data[0] != UINT32_MAX || (words == 2 && data[1] != UINT32_MAX)) {
            begin_command(0x06, address);
            command_word(2, data[0]);
            command_word(3, data[0] >> 16);
            if (words == 2) {
                command_word(4, data[1]);
                command_word(5, data[1] >> 16);
            }
            REG8(FSTAT) = COMMAND_COMPLETE;
            const uint32_t status = wait_for_command();
            if (status != 0) {
                return status;
            }
        }
        address += words * 4;
        size -= words * 4;
        data += words;
    }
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
    0x0101, "ProbeX " BOARD_LABEL " Program Flash", 1, 0, FLASH_SIZE, PAGE_SIZE, 0,
    0xff, 100, 250, {{SECTOR_SIZE, 0}, {UINT32_MAX, UINT32_MAX}},
};
