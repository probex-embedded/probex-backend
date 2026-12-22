/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32H7 Main Flash command sequences from RM0433, RM0455 and RM0468. */
#include "../cortex-m7-cache.h"

enum {
    AB_FAMILY = DEVICE_ID == 0x480,
    BASE = 0x08000000, BANK2_BASE = 0x08100000, BANK2_REGS = 0x100,
    CHUNK = 1024, SECTOR = AB_FAMILY ? 8192 : 131072, WORD = AB_FAMILY ? 16 : 32,
    CPUID = 0xe000ed00u, DBG_ID = 0x5c001000,
    F_SIZE = AB_FAMILY ? 0x08fff80c : 0x1ff1e880,
    FLASH = 0x52002000, KEYR = 4, CR = 0x0c, SR = 0x10, CCR = 0x14,
    OPTSR_CUR = 0x1c, PRAR_CUR = 0x28, SCAR_CUR = 0x30, WPSN_CUR = 0x38,
    BSY = 1, WBNE = 2, QW = 4, CRC_BUSY = 8,
    EOP = 1 << 16, WRPERR = 1 << 17,
    ERRORS = 0x07ae0000 | (AB_FAMILY ? 0 : (1 << 22)),
    LOCK = 1, PG = 2, SER = 4, BER = 8,
    FW = AB_FAMILY ? 0x10 : 0x40, START = AB_FAMILY ? 0x20 : 0x80,
    SNB_SHIFT = AB_FAMILY ? 6 : 8, SNB_MASK = (AB_FAMILY ? 127 : 7) << SNB_SHIFT,
    PSIZE = AB_FAMILY ? 0 : 0x30,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4,
};

#define REG16(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define F(reg) REG32(FLASH + (reg))

static uint32_t capacity(void)
{
    if (((REG32(CPUID) >> 4) & 0xfffu) != 0xc27 ||
        (REG32(DBG_ID) & 0xfffu) != DEVICE_ID) {
        return 0;
    }
    const uint32_t actual = (uint32_t)REG16(F_SIZE) << 10;
    if (DEVICE_ID == 0x483) {
        return actual == 0x20000 || actual == 0x80000 || actual == 0x100000 ? actual : 0;
    }
    return actual == FLASH_SIZE ? actual : 0;
}

static uint32_t bank_registers(uint32_t address)
{
    /* RM0455 swaps both the Flash windows and the corresponding register blocks. */
    return FLASH_SIZE > 0x100000 && address >= BANK2_BASE ? BANK2_REGS : 0;
}

static uint32_t address_in_bank(uint32_t address, uint32_t bank)
{
    return address - (bank == 0 ? BASE : BANK2_BASE);
}

static int intersects_protected(uint32_t reg, uint32_t start, uint32_t end)
{
    const uint32_t first = (reg & 0xfffu) << 8;
    const uint32_t last = ((reg >> 16) & 0xfffu) << 8;
    return first <= last && first < end && start < last + 256u;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    const uint32_t total = capacity();
    const uint32_t offset = address - BASE;
    if (((address | size) & (SECTOR - 1u)) || size == 0 ||
        offset >= total || size > total - offset) {
        return INVALID;
    }
    if ((F(OPTSR_CUR) & 0xff01u) != 0xaa00u) {
        return PROTECTED;
    }
    for (uint32_t pos = address; pos < address + size; pos += SECTOR) {
        const uint32_t bank = bank_registers(pos);
        const uint32_t start = address_in_bank(pos, bank);
        const uint32_t group = start / (SECTOR * (AB_FAMILY ? 4 : 1));
        if (!(F(bank + WPSN_CUR) & (1u << group)) ||
            intersects_protected(F(bank + PRAR_CUR), start, start + SECTOR) ||
            intersects_protected(F(bank + SCAR_CUR), start, start + SECTOR)) {
            return PROTECTED;
        }
    }
    return 0;
}

static uint32_t wait_ready(uint32_t bank)
{
    for (uint32_t polls = 0; polls < 200000000; ++polls) {
        if ((F(bank + SR) & (BSY | WBNE | QW | CRC_BUSY)) == 0) {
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
    if ((F(OPTSR_CUR) & 0xff01u) != 0xaa00u) {
        return PROTECTED;
    }
    return wait_ready(0) || (FLASH_SIZE > 0x100000 && wait_ready(BANK2_REGS)) ? TIMEOUT : 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_ready(0) || (FLASH_SIZE > 0x100000 && wait_ready(BANK2_REGS)) ? TIMEOUT : 0;
}

static uint32_t begin(uint32_t bank, uint32_t *saved)
{
    if (wait_ready(bank)) {
        return TIMEOUT;
    }
    *saved = F(bank + CR);
    if (*saved & (PG | SER | BER | FW | START)) {
        return INVALID;
    }
    if (*saved & LOCK) {
        F(bank + KEYR) = 0x45670123u;
        F(bank + KEYR) = 0xcdef89abu;
        if (F(bank + CR) & LOCK) {
            return COMMAND_ERROR;
        }
    }
    F(bank + CCR) = EOP | ERRORS;
    return 0;
}

static uint32_t command_result(uint32_t bank)
{
    sync();
    if (wait_ready(bank)) {
        return TIMEOUT;
    }
    const uint32_t flags = F(bank + SR) & (EOP | ERRORS);
    F(bank + CCR) = flags;
    if (flags & WRPERR) {
        return PROTECTED;
    }
    return flags == EOP ? 0 : COMMAND_ERROR;
}

static uint32_t finish(uint32_t bank, uint32_t saved, uint32_t result)
{
    if (result != TIMEOUT || wait_ready(bank) == 0) {
        F(bank + CR) = saved & ~LOCK;
        F(bank + CR) = saved;
        sync();
        REG32(ICIALLU) = 0;
        sync();
    }
    return result;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t legal = ProbeXCheckRange(address, SECTOR);
    if (legal != 0) {
        return legal;
    }
    const uint32_t bank = bank_registers(address);
    uint32_t saved;
    const uint32_t status = begin(bank, &saved);
    if (status != 0) {
        return status;
    }
    const uint32_t sector = address_in_bank(address, bank) / SECTOR;
    const uint32_t cache = suspend_dcache();
    /* x8 parallelism is valid across the supply range on RM0433/RM0468 parts. */
    F(bank + CR) = (saved & ~(LOCK | PSIZE | SNB_MASK)) | SER | (sector << SNB_SHIFT) | START;
    const uint32_t result = finish(bank, saved, command_result(bank));
    if (cache & DC) {
        REG32(SCB_CCR) = cache;
        sync();
    }
    return result;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size) & (WORD - 1u)) || ((uintptr_t)data & 3u) ||
        size == 0 || size > CHUNK - (address & (CHUNK - 1u))) {
        return INVALID;
    }
    const uint32_t legal = ProbeXCheckRange(address & ~(SECTOR - 1u), SECTOR);
    if (legal != 0) {
        return legal;
    }
    const uint32_t bank = bank_registers(address);
    uint32_t saved;
    uint32_t status = begin(bank, &saved);
    if (status != 0) {
        return status;
    }
    const uint32_t cache = suspend_dcache();
    F(bank + CR) = (saved & ~(LOCK | PSIZE)) | PG;
    sync();
    for (uint32_t i = 0; status == 0 && i < size; i += WORD, data += WORD / 4) {
        uint32_t erased = UINT32_MAX;
        for (unsigned n = 0; n < WORD / 4; ++n) {
            erased &= data[n];
        }
        if (erased != UINT32_MAX) {
            for (unsigned n = 0; n < WORD / 4; ++n) {
                REG32(address + i + 4 * n) = data[n];
            }
            status = command_result(bank);
        }
    }
    status = finish(bank, saved, status);
    if (cache & DC) {
        REG32(SCB_CCR) = cache;
        sync();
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
    0x0101, FLASH_NAME, 1, BASE, FLASH_SIZE, CHUNK, 0, 0xff, 2000, 16000,
    {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
