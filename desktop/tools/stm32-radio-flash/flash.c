/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32WB0/WL3 Main Flash sequences from RM0505, RM0511, RM0529, RM0530 and RM0551. */
#include <stdint.h>

enum {
    BASE = 0x10040000, PAGE = 2048, CHUNK = 1024,
    CHIP_ID = 0x40000004, CPUID = 0xe000ed00u,
    FLASH = 0x40001000, COMMAND = 0, IRQRAW = 0x10, SIZE = 0x14,
    ADDRESS = 0x18, PAGEPROT = 0x34, DATA0 = 0x40,
    DONE = 1, STARTED = 2, ERRORS = 0x0c | EXTRA_ERRORS,
    PROTECTION = 3 << 19,
    ERASE = 0x11, WRITE = 0x33, BURST = 0xcc,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4,
};

#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define F(offset) REG32(FLASH + (offset))

static uint32_t capacity(void)
{
    if (((REG32(CPUID) >> 4) & 0xfffu) != 0xc60 ||
        (REG32(CHIP_ID) & 0x0fffffffu) != DEVICE_ID) {
        return 0;
    }
    const uint32_t size = ((F(SIZE) & SIZE_MASK) + 1u) * 4u;
    if (DEVICE_ID == 0x02027041) {
        return size == 64 * 1024 || size == 128 * 1024 || size == MAX_SIZE ? size : 0;
    }
    return size == MAX_SIZE ? size : 0;
}

static uint32_t write_check(uint32_t address, uint32_t size)
{
    const uint32_t total = capacity();
    const uint32_t offset = address - BASE;
    if (size == 0 || offset >= total || size > total - offset) {
        return INVALID;
    }
    if (F(SIZE) & PROTECTION) {
        return PROTECTED;
    }
    const uint32_t first = offset / PAGE;
    const uint32_t last = (offset + size - 1u) / PAGE;
    for (unsigned i = 0; i < 8; i += 4) {
        uint32_t segments = F(PAGEPROT + i);
        for (unsigned slot = 0; slot < 2; ++slot, segments >>= 16) {
            const uint32_t start = (segments >> 8) & SEG_MASK;
            const uint32_t count = segments & SEG_MASK;
            if (count && last >= start && first < start + count) {
                return PROTECTED;
            }
        }
    }
    return 0;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    return ((address | size) & (PAGE - 1u)) ? INVALID : write_check(address, size);
}

static uint32_t wait_ready(void)
{
    for (uint32_t polls = 0; polls < 3000000; ++polls) {
        if (F(IRQRAW) & DONE) {
            return 0;
        }
    }
    return TIMEOUT;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE || !capacity()) {
        return INVALID;
    }
    return (F(SIZE) & PROTECTION) ? PROTECTED : wait_ready();
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_ready();
}

static uint32_t command_result(uint32_t command)
{
    F(IRQRAW) = DONE | STARTED | ERRORS;
    F(COMMAND) = command;
    for (uint32_t polls = 0; polls < 3000000; ++polls) {
        const uint32_t flags = F(IRQRAW);
        if (flags & ERRORS) {
            return COMMAND_ERROR;
        }
        if (flags & DONE) {
            return 0;
        }
    }
    return TIMEOUT;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t legal = ProbeXCheckRange(address, PAGE);
    if (legal != 0) {
        return legal;
    }
    if (wait_ready() != 0) {
        return TIMEOUT;
    }
    F(ADDRESS) = (address - BASE) >> 2;
    return command_result(ERASE);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size | (uintptr_t)data) & 3u) ||
        size > CHUNK - (address & (CHUNK - 1u))) {
        return INVALID;
    }
    const uint32_t legal = write_check(address, size);
    if (legal != 0) {
        return legal;
    }
    if (wait_ready() != 0) {
        return TIMEOUT;
    }
    uint32_t offset = address - BASE;
    while (size != 0) {
        const unsigned words = (offset & 15u) == 0 && size >= 16 ? 4 : 1;
        uint32_t erased = UINT32_MAX;
        for (unsigned i = 0; i < words; ++i) {
            erased &= data[i];
        }
        if (erased != UINT32_MAX) {
            F(ADDRESS) = offset >> 2;
            for (unsigned i = 0; i < words; ++i) {
                F(DATA0 + 4 * i) = data[i];
            }
            const uint32_t status = command_result(words == 4 ? BURST : WRITE);
            if (status != 0) {
                return status;
            }
        }
        size -= 4 * words;
        offset += 4 * words;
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
    0x0101, FLASH_NAME, 1, BASE, MAX_SIZE, CHUNK, 0, 0xff, 2000, 2000,
    {{PAGE, 0}, {UINT32_MAX, UINT32_MAX}},
};
