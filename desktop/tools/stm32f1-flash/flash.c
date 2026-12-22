/* SPDX-License-Identifier: BSD-3-Clause */
/* Main Flash sequences based on ST PM0063, PM0068 and PM0075. */
#include <stdint.h>

enum {
    BASE = 0x08000000, BANK2_START = BASE + 512 * 1024,
    CHUNK = 256,
    FLASH = 0x40022000, RCC_CR = 0x40021000, F_SIZE = 0x1ffff7e0,
    CPUID = 0xe000ed00u,
    KEYR = 0x04, SR = 0x0c, CR = 0x10, AR = 0x14, OBR = 0x1c, WRPR = 0x20,
    BANK2 = 0x40, BUSY = 1, PGERR = 4, WRPERR = 0x10, EOP = 0x20,
    FLAGS = PGERR | WRPERR | EOP,
    PG = 1, PER = 2, STRT = 0x40, LOCK = 0x80,
    OPERATIONS = 0x77, HSION = 1, HSIRDY = 2,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4,
};

#define REG16(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define F(offset) REG32(FLASH + (offset))

static uint32_t capacity(void)
{
    if (((REG32(CPUID) >> 4) & 0xfffu) != 0xc23) {
        return 0;
    }
    const uint32_t kib = REG16(F_SIZE);
    if (SECOND_BANK) {
        return kib == 768 || kib == 1024 ? kib * 1024u : 0;
    }
    if (kib == 16 || kib == 32 || kib == 64 || kib == 128 ||
        (SECTOR == 2048 && (kib == 256 || kib == 384 || kib == 512))) {
        return kib * 1024u;
    }
    return 0;
}

static uint32_t check_write(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    const uint32_t total = capacity();
    if (size == 0 || offset >= total || size > total - offset) {
        return INVALID;
    }
    if (F(OBR) & 3u) { /* OPTERR, RDPRT */
        return PROTECTED;
    }
    /* Each WRP bit spans 4 KiB. On 2 KiB-page parts bit 31 spans the tail. */
    const uint32_t first = offset >> 12;
    const uint32_t last = (offset + size - 1u) >> 12;
    const uint32_t lower = first < 31 ? first : 31;
    const uint32_t upper = last < 31 ? last : 31;
    const uint32_t mask = (UINT32_MAX << lower) & (UINT32_MAX >> (31u - upper));
    return (F(WRPR) & mask) == mask ? 0 : PROTECTED;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    return ((address | size) & (SECTOR - 1u)) ? INVALID : check_write(address, size);
}

static uint32_t bank_for(uint32_t address)
{
    return SECOND_BANK && address >= BANK2_START ? BANK2 : 0;
}

static uint32_t wait_idle(uint32_t bank)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if (!(F(bank + SR) & BUSY)) {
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
    if (F(OBR) & 3u) {
        return PROTECTED;
    }
    if (wait_idle(0) || (SECOND_BANK && wait_idle(BANK2))) {
        return TIMEOUT;
    }
    return ((F(CR) | (SECOND_BANK ? F(BANK2 + CR) : 0)) & OPERATIONS) ? INVALID : 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_idle(0) || (SECOND_BANK && wait_idle(BANK2)) ? TIMEOUT : 0;
}

struct Controller {
    uint32_t control;
    uint32_t hsi_was_on;
};

static void restore_clock(const struct Controller *saved)
{
    if (!saved->hsi_was_on) {
        REG32(RCC_CR) &= ~HSION;
    }
}

static uint32_t begin(uint32_t bank, struct Controller *saved)
{
    if (wait_idle(bank)) {
        return TIMEOUT;
    }
    saved->control = F(bank + CR);
    if (saved->control & OPERATIONS) {
        return INVALID;
    }
    saved->hsi_was_on = REG32(RCC_CR) & HSION;
    if (!saved->hsi_was_on) {
        REG32(RCC_CR) |= HSION;
    }
    for (uint32_t polls = 0; !(REG32(RCC_CR) & HSIRDY); ++polls) {
        if (polls == 200000) {
            restore_clock(saved);
            return TIMEOUT;
        }
    }
    if (saved->control & LOCK) {
        F(bank + KEYR) = 0x45670123u;
        F(bank + KEYR) = 0xcdef89abu;
        if (F(bank + CR) & LOCK) {
            restore_clock(saved);
            return COMMAND_ERROR;
        }
    }
    F(bank + SR) = FLAGS;
    return 0;
}

static uint32_t command_result(uint32_t bank)
{
    __asm__ volatile ("dsb" ::: "memory");
    if (wait_idle(bank)) {
        return TIMEOUT;
    }
    const uint32_t status = F(bank + SR);
    F(bank + SR) = FLAGS;
    if (status & WRPERR) {
        return PROTECTED;
    }
    return (status & (PGERR | EOP)) == EOP ? 0 : COMMAND_ERROR;
}

static uint32_t finish(uint32_t bank, const struct Controller *saved, uint32_t status)
{
    if (status != TIMEOUT || wait_idle(bank) == 0) {
        F(bank + CR) = saved->control & ~LOCK;
        F(bank + CR) = saved->control;
        restore_clock(saved);
    }
    return status;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t legal = ProbeXCheckRange(address, SECTOR);
    if (legal != 0) {
        return legal;
    }
    const uint32_t bank = bank_for(address);
    struct Controller saved;
    const uint32_t status = begin(bank, &saved);
    if (status != 0) {
        return status;
    }
    const uint32_t erase = (saved.control & ~LOCK) | PER;
    F(bank + CR) = erase;
    F(bank + AR) = address;
    F(bank + CR) = erase | STRT;
    return finish(bank, &saved, command_result(bank));
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint16_t *data)
{
    if (!data || ((address | size | (uintptr_t)data) & 1u) ||
        size > CHUNK - (address & (CHUNK - 1u))) {
        return INVALID;
    }
    const uint32_t legal = check_write(address, size);
    if (legal != 0) {
        return legal;
    }
    const uint32_t bank = bank_for(address);
    struct Controller saved;
    uint32_t status = begin(bank, &saved);
    if (status != 0) {
        return status;
    }
    F(bank + CR) = (saved.control & ~LOCK) | PG;
    for (uint32_t offset = 0; status == 0 && offset < size; offset += 2, ++data) {
        if (*data != UINT16_MAX) {
            REG16(address + offset) = *data;
            status = command_result(bank);
        }
    }
    return finish(bank, &saved, status);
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
    0x0101, FLASH_NAME, 1, BASE, FLASH_SIZE, CHUNK, 0, 0xff, 1000, 2000,
    {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
