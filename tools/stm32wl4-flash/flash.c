/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32WL43 Main Flash controller and geometry from Keil STM32WL4x DFP 1.0.0. */
#include <stdint.h>

enum {
    BASE = 0x08000000, SECTOR = 2048, CHUNK = 1024,
    FLASH = 0x48100000, FLASHSIZE = 0x0bf8d7a0,
    DBGMCU_IDCODE = 0xe0044000u, DBGMCU_PNCR = 0xe00447dcu,
    KEYR = 0x08, SR = 0x20, CR = 0x28, CR2 = 0x38,
    OPTR = 0x40, WRPAR = 0x58, WRPBR = 0x5c,
    EOP = 1u, ERRORS = 0x20fau, FLAGS = ERRORS | EOP,
    BUSY = 1u << 16, WRITE_PENDING = 1u << 17, POWER_DOWN = 1u << 20,
    PG = 1u, PER = 2u, MER = 4u, PNB = 0xffu << 3, BWR = 1u << 14,
    START = 1u << 16, OPT_START = 1u << 17, OPTION_RELOAD = 1u << 27,
    INTERRUPTS = 3u << 24, LOCK = 1u << 31, TZEN = 1u << 31,
    ACTIVE = PG | PER | MER | START | OPT_START | OPTION_RELOAD,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4,
    LAST_PAGE = FLASH_SIZE / SECTOR - 1,
};

#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define F(offset) REG32(FLASH + (offset))

static uint32_t check_device(void)
{
    if ((REG32(DBGMCU_IDCODE) & 0xfffu) != 0x49au ||
        REG32(DBGMCU_PNCR) != 0x3334u ||
        (REG32(FLASHSIZE) & 0xfffu) != FLASH_SIZE / 1024u) {
        return INVALID;
    }
    return (F(OPTR) & (TZEN | 0xffu)) == 0xaau ? 0 : PROTECTED;
}

static uint32_t intersects(uint32_t window, uint32_t first, uint32_t last)
{
    const uint32_t start = window & LAST_PAGE;
    const uint32_t end = (window >> 16) & LAST_PAGE;
    return start <= end && last >= start && first <= end;
}

static uint32_t check_write(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    if (!size || offset >= FLASH_SIZE || size > FLASH_SIZE - offset) {
        return INVALID;
    }
    const uint32_t id = check_device();
    if (id) {
        return id;
    }
    const uint32_t first = offset / SECTOR;
    const uint32_t last = (offset + size - 1u) / SECTOR;
    return intersects(F(WRPAR), first, last) || intersects(F(WRPBR), first, last)
        ? PROTECTED : 0;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    return ((address | size) & (SECTOR - 1u)) ? INVALID : check_write(address, size);
}

static uint32_t wait_idle(void)
{
    for (uint32_t polls = 0; polls < 2000000u; ++polls) {
        if (!(F(SR) & (BUSY | WRITE_PENDING))) {
            return 0;
        }
    }
    return TIMEOUT;
}

static uint32_t check_idle(void)
{
    const uint32_t result = wait_idle();
    if (result) {
        return result;
    }
    return (F(CR) & ACTIVE) || (F(CR2) & 3u) || (F(SR) & POWER_DOWN)
        ? INVALID : 0;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE) {
        return INVALID;
    }
    const uint32_t result = check_device();
    return result ? result : check_idle();
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_idle();
}

static uint32_t begin(uint32_t *control)
{
    const uint32_t result = check_idle();
    if (result) {
        return result;
    }
    *control = F(CR);
    if (*control & LOCK) {
        F(KEYR) = 0x45670123u;
        F(KEYR) = 0xcdef89abu;
        if (F(CR) & LOCK) {
            return COMMAND_ERROR;
        }
    }
    F(SR) = F(SR) & FLAGS;
    return 0;
}

static uint32_t command_result(void)
{
    const uint32_t result = wait_idle();
    if (result) {
        return result;
    }
    return (F(SR) & ERRORS) ? COMMAND_ERROR : 0;
}

static uint32_t finish(uint32_t control, uint32_t result)
{
    if (result != TIMEOUT) {
        F(SR) = F(SR) & FLAGS;
        F(CR) = control;
    }
    return result;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t legal = ProbeXCheckRange(address, SECTOR);
    if (legal) {
        return legal;
    }
    uint32_t control;
    const uint32_t result = begin(&control);
    if (result) {
        return result;
    }
    const uint32_t page = (address - BASE) / SECTOR;
    const uint32_t erase = (control & ~(LOCK | PNB | BWR | INTERRUPTS)) | PER | (page << 3);
    F(CR) = erase;
    F(CR) = erase | START;
    return finish(control, command_result());
}

static uint32_t padded_word(const uint8_t *data, uint32_t size)
{
    uint32_t value = UINT32_MAX;
    for (uint32_t i = 0; i < size; ++i) {
        value ^= (uint32_t)(0xffu ^ data[i]) << (i * 8u);
    }
    return value;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint8_t *data)
{
    if (!data || (address & 7u) || size > CHUNK - (address & (CHUNK - 1u))) {
        return INVALID;
    }
    const uint32_t legal = check_write(address, size);
    if (legal) {
        return legal;
    }
    uint32_t control;
    uint32_t result = begin(&control);
    if (result) {
        return result;
    }
    F(CR) = (control & ~(LOCK | PNB | BWR | INTERRUPTS)) | PG;
    while (size && !result) {
        uint32_t lower, upper;
        const uint32_t length = size < 8u ? size : 8u;
        if (length == 8u) {
            __builtin_memcpy(&lower, data, sizeof(lower));
            __builtin_memcpy(&upper, data + 4, sizeof(upper));
        } else {
            lower = padded_word(data, length < 4u ? length : 4u);
            upper = length > 4u ? padded_word(data + 4, length - 4u) : UINT32_MAX;
        }
        if ((lower & upper) != UINT32_MAX) {
            REG32(address) = lower;
            __asm__ volatile("dmb" ::: "memory");
            REG32(address + 4u) = upper;
            __asm__ volatile("dsb" ::: "memory");
            result = command_result();
        }
        data += length;
        size -= length;
        address += 8u;
    }
    return finish(control, result);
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
    0x0101, FLASH_NAME, 1, BASE, FLASH_SIZE, CHUNK, 0, 0xff, 1000, 1000,
    {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
