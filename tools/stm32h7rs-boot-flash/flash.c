/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32H7R/S user Flash controller from RM0477. */
#include "../cortex-m7-cache.h"

enum {
    BASE = 0x08000000, SIZE = 64 * 1024, SECTOR = 8192, CHUNK = 1024, WORD = 16,
    DBG_ID = 0x5c001000, FLASH = 0x52002000,
    KEYR = 4, CR = 0x10, SR = 0x14, ISR = 0x24, ICR = 0x28,
    OPTCR = 0x104, NVSR = 0x200, WRPSR = 0x218,
    LOCK = 1, PG = 2, SER = 4, BER = 8, FW = 16, START = 32,
    SECTOR_SELECT = 7u << 6, PG_OTP = 1u << 16, CRC_ENABLE = 1u << 17,
    ALL_BANKS = 1u << 24, OPTION_START = 2, OPEN = 0xb4,
    ACTIVE_COMMAND = PG | SER | BER | FW | START | PG_OTP | CRC_ENABLE,
    BUSY = 0x0f, EOP = 1u << 16, WRP_ERROR = 1u << 17,
    ERRORS = 0x072e0000u,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4,
};

#define F(offset) REG32(FLASH + (offset))

static uint32_t check_device(void)
{
    if ((REG32(DBG_ID) & 0xfffu) != 0x485) {
        return INVALID;
    }
    return (F(NVSR) & 0xffu) == OPEN ? 0 : PROTECTED;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    if (!size || ((offset | size) & (SECTOR - 1u)) ||
        offset >= SIZE || size > SIZE - offset) {
        return INVALID;
    }
    const uint32_t device = check_device();
    if (device) {
        return device;
    }
    const uint32_t mask = ((1u << (size / SECTOR)) - 1u) << (offset / SECTOR);
    return (F(WRPSR) & mask) == mask ? 0 : PROTECTED;
}

static uint32_t wait_idle(void)
{
    for (uint32_t polls = 0; polls < 4000000u; ++polls) {
        if (!(F(SR) & BUSY)) {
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
    return ((F(CR) & ACTIVE_COMMAND) || (F(OPTCR) & OPTION_START)) ? INVALID : 0;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE) {
        return INVALID;
    }
    const uint32_t device = check_device();
    return device ? device : check_idle();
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
    F(ICR) = F(ISR) & (EOP | ERRORS);
    return 0;
}

static uint32_t command_result(void)
{
    sync();
    const uint32_t idle = wait_idle();
    if (idle) {
        return idle;
    }
    const uint32_t flags = F(ISR) & (EOP | ERRORS);
    F(ICR) = flags;
    if (flags & WRP_ERROR) {
        return PROTECTED;
    }
    return flags == EOP ? 0 : COMMAND_ERROR;
}

static uint32_t finish(uint32_t control, uint32_t result)
{
    if (result != TIMEOUT || wait_idle() == 0) {
        F(CR) = control & ~LOCK;
        F(CR) = control;
        sync();
        REG32(ICIALLU) = 0;
        sync();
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
    const uint32_t sector = (address - BASE) / SECTOR;
    const uint32_t cache = suspend_dcache();
    const uint32_t erase = (control & ~(LOCK | ALL_BANKS | SECTOR_SELECT)) | SER | (sector << 6);
    F(CR) = erase;
    F(CR) = erase | START;
    const uint32_t status = finish(control, command_result());
    if (cache & DC) {
        REG32(SCB_CCR) = cache;
        sync();
    }
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint16_t *data)
{
    if (!data || ((uintptr_t)data & 1u) || ((address | size) & (WORD - 1u)) ||
        !size || size > CHUNK - (address & (CHUNK - 1u))) {
        return INVALID;
    }
    const uint32_t legal = ProbeXCheckRange(address & ~(SECTOR - 1u), SECTOR);
    if (legal) {
        return legal;
    }
    uint32_t control;
    uint32_t result = begin(&control);
    if (result) {
        return result;
    }
    const uint32_t cache = suspend_dcache();
    F(CR) = (control & ~(LOCK | ALL_BANKS)) | PG;
    sync();
    volatile uint16_t *dst = (volatile uint16_t *)(uintptr_t)address;
    for (uint32_t i = 0; i < size && !result; i += WORD, data += WORD / 2, dst += WORD / 2) {
        uint16_t bits = UINT16_MAX;
        for (unsigned n = 0; n < WORD / 2; ++n) {
            bits &= data[n];
        }
        if (bits != UINT16_MAX) {
            for (unsigned n = 0; n < WORD / 2; ++n) {
                dst[n] = data[n];
            }
            result = command_result();
        }
    }
    result = finish(control, result);
    if (cache & DC) {
        REG32(SCB_CCR) = cache;
        sync();
    }
    return result;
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
    0x0101, "ProbeX STM32H7RS Boot Flash", 1, BASE, SIZE, CHUNK, 0,
    0xff, 2000, 6000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
