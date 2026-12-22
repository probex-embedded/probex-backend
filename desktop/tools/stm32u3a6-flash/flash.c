/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32U396/U3A6 main flash, using RM0487 and ST's 1.5 MiB bank geometry. */
#include <stdint.h>

enum {
    BASE = 0x08000000, SIZE = 1536 * 1024, BANK_SIZE = SIZE / 2,
    SECTOR = 4096, CHUNK = 1024,
    DBG_ID = 0xe0044000u, FLASH_SIZE_KIB = 0x0bfa07a0,
    FLASH = 0x40022000, KEY = 0x08, SR = 0x20, CR = 0x28, OPTR = 0x40,
    WRP1A = 0x58, WRP2A = 0x68,
    PG = 1, PER = 2, PNB = 0xff << 3, BKER = 1 << 11, START = 1 << 16,
    COMMANDS = PG | PER | (1 << 2) | (3 << 14) | START | (1 << 17) | (1 << 27),
    EOP = 1, ERRORS = 0x20fa, FLASH_BUSY = 3 << 16,
    SWAP_BANK = 1 << 20,
    RCC_AHB1ENR2 = 0x40030c94, PWREN = 1 << 2, PWR_VOSR = 0x4003080c,
    RANGE_1 = 1, RANGE_SELECT = 3, VOS_READY_SHIFT = 16,
    ICACHE_CR = 0x40030400, ICACHE_SR = 0x40030404,
    CACHE_ENABLE = 1, CACHE_INVALIDATE = 2, CACHE_BUSY = 1,
    INVALID_TARGET = 1, INVALID_RANGE = 2, PROTECTED = 3, TIMEOUT = 4, FLASH_ERROR = 5,
};

#define LOCK UINT32_C(0x80000000)
#define TZEN UINT32_C(0x80000000)
#define REG32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#define F(offset) REG32(FLASH + (offset))

struct State {
    uint32_t control;
    uint32_t power_clock;
    uint32_t voltage_range;
};

__attribute__((used, section(".probex_static"))) static struct State scratch;

static struct State *state(void)
{
    struct State *pointer;
    __asm__("mov %0, r9" : "=r"(pointer));
    return pointer;
}

static uint32_t wait_bits(uint32_t address, uint32_t mask, uint32_t value)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if ((REG32(address) & mask) == value) {
            return 0;
        }
    }
    return TIMEOUT;
}

static uint32_t set_voltage(uint32_t range)
{
    if ((REG32(PWR_VOSR) & RANGE_SELECT) != range) {
        REG32(PWR_VOSR) = (REG32(PWR_VOSR) & ~RANGE_SELECT) | range;
    }
    const uint32_t ready = range << VOS_READY_SHIFT;
    return wait_bits(PWR_VOSR, ready, ready);
}

static uint32_t restore_power(void)
{
    const uint32_t result = set_voltage(state()->voltage_range);
    REG32(RCC_AHB1ENR2) = (REG32(RCC_AHB1ENR2) & ~PWREN) | state()->power_clock;
    return result;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    if (address != BASE || (REG32(DBG_ID) & 0xfffu) != 0x42du ||
        (*(volatile const uint16_t *)(uintptr_t)FLASH_SIZE_KIB != SIZE / 1024)) {
        return INVALID_TARGET;
    }
    if ((F(OPTR) & (TZEN | 0xffu)) != 0xaau) {
        return PROTECTED;
    }
    if (wait_bits(FLASH + SR, FLASH_BUSY, 0) != 0) {
        return TIMEOUT;
    }
    if (operation == 3) {
        return 0;
    }
    const uint32_t control = F(CR);
    if ((control & COMMANDS) || (operation != 1 && operation != 2)) {
        return FLASH_ERROR;
    }
    state()->control = control;
    state()->power_clock = REG32(RCC_AHB1ENR2) & PWREN;
    REG32(RCC_AHB1ENR2) |= PWREN;
    (void)REG32(RCC_AHB1ENR2);
    state()->voltage_range = REG32(PWR_VOSR) & RANGE_SELECT;
    uint32_t result = set_voltage(RANGE_1);
    if (result == 0 && (control & LOCK)) {
        F(KEY) = 0x45670123;
        F(KEY) = 0xcdef89ab;
        if (F(CR) & LOCK) {
            result = FLASH_ERROR;
        }
    }
    if (result != 0) {
        (void)restore_power();
    }
    return result;
}

uint32_t UnInit(uint32_t operation)
{
    if (operation == 3) {
        return 0;
    }
    if (wait_bits(FLASH + SR, FLASH_BUSY, 0) != 0) {
        return TIMEOUT;
    }
    F(CR) = state()->control;
    uint32_t cache_result = 0;
    if (REG32(ICACHE_CR) & CACHE_ENABLE) {
        cache_result = wait_bits(ICACHE_SR, CACHE_BUSY, 0);
        if (cache_result == 0) {
            REG32(ICACHE_CR) |= CACHE_INVALIDATE;
            __asm__ volatile ("dsb\nisb" ::: "memory");
            cache_result = wait_bits(ICACHE_SR, CACHE_BUSY, 0);
        }
    }
    const uint32_t power_result = restore_power();
    return cache_result ? cache_result : power_result;
}

static uint32_t physical_bank(uint32_t logical_bank)
{
    return logical_bank ^ ((F(OPTR) & SWAP_BANK) != 0);
}

static uint32_t check_range(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    if (!size || offset >= SIZE || size > SIZE - offset) {
        return INVALID_RANGE;
    }
    const uint32_t first = offset / SECTOR;
    const uint32_t last = (offset + size - 1) / SECTOR;
    const uint32_t bank_pages = BANK_SIZE / SECTOR;
    for (uint32_t bank = first / bank_pages; bank <= last / bank_pages; ++bank) {
        const uint32_t reg = physical_bank(bank) == 0 ? WRP1A : WRP2A;
        for (uint32_t area = reg; area <= reg + 4; area += 4) {
            const uint32_t protection = F(area);
            const uint32_t start = protection & 0xffu;
            const uint32_t end = (protection >> 16) & 0xffu;
            if (start <= end && start < bank_pages &&
                last >= bank * bank_pages + start && first <= bank * bank_pages + end) {
                return PROTECTED;
            }
        }
    }
    return 0;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    return ((address | size) & (SECTOR - 1)) ? INVALID_RANGE : check_range(address, size);
}

static uint32_t finish_operation(void)
{
    if (wait_bits(FLASH + SR, FLASH_BUSY, 0) != 0) {
        return TIMEOUT;
    }
    return (F(SR) & ERRORS) ? FLASH_ERROR : 0;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t result = ProbeXCheckRange(address, SECTOR);
    if (result != 0) {
        return result;
    }
    const uint32_t offset = address - BASE;
    /* PNB is relative to the selected bank, whose size is not a power of two. */
    const uint32_t page = (offset % BANK_SIZE) / SECTOR;
    const uint32_t bank = physical_bank(offset / BANK_SIZE);
    const uint32_t control = F(CR) & ~(PNB | BKER);
    F(SR) = EOP | ERRORS;
    F(CR) = control | PER | (page << 3) | (bank ? BKER : 0);
    F(CR) |= START;
    __asm__ volatile ("dsb" ::: "memory");
    const uint32_t status = finish_operation();
    if (status != TIMEOUT) {
        F(CR) = control;
    }
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size) & 7u) || ((uintptr_t)data & 3u) ||
        size > CHUNK - (address & (CHUNK - 1))) {
        return INVALID_RANGE;
    }
    const uint32_t result = check_range(address, size);
    if (result != 0) {
        return result;
    }
    const uint32_t control = F(CR);
    F(SR) = EOP | ERRORS;
    F(CR) = control | PG;
    for (; size != 0; address += 8, data += 2, size -= 8) {
        if ((data[0] & data[1]) == UINT32_MAX) {
            continue;
        }
        REG32(address) = data[0];
        __asm__ volatile ("isb" ::: "memory");
        REG32(address + 4) = data[1];
        __asm__ volatile ("dsb" ::: "memory");
        const uint32_t status = finish_operation();
        if (status != 0) {
            if (status != TIMEOUT) {
                F(CR) = control;
            }
            return status;
        }
    }
    F(CR) = control;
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
    0x0101, "ProbeX STM32U396/U3A6 Main Flash", 1, BASE, SIZE, CHUNK, 0, 0xff, 2000, 2000,
    {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
