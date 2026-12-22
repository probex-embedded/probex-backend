/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32F0 internal Flash, RM0091 and RM0360. Debug-only, no EraseChip.
 * The host binds the device ID and UID before each entry. Never enable
 * clocks, change latency, update option bytes or service a watchdog. */
#include <stdint.h>
#define REG(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define F(offset) REG(0x40022000u + (offset))

enum {
    BASE = 0x08000000, CHUNK = 256, KEYR = 4, SR = 12, CR = 16, AR = 20,
    OBR = 28, WRPR = 32, LOCK = 128, BUSY = 1, PGERR = 4, WRPERR = 16,
    EOP = 32, PG = 1, PER = 2, START = 64,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4,
};

#ifndef PRESERVE
#define PRESERVE 0u
#endif
#define MODE (F(CR) & PRESERVE)

static uint32_t ready(void)
{
#ifdef AT32_PAGE
    /* AT32 main Flash. Require HICK, no prefetch, sLib, boot extension,
     * read/write protection or hardware watchdog. */
    if ((REG(0xe000ed00) & 0xff0ffff0u) != 0x410fc240 ||
        (REG(0x40021014) & 3) || (REG(0x4002101c) & (1u << 11)) ||
        (REG(0x40021000) & 3) != 3 || (F(CR) & ~PRESERVE) != LOCK || F(SR) != 0 ||
        (F(0) & 0xf0) || (F(0x74) & 13))
        return INVALID;
    return (F(OBR) & 0x04000007) == 4 && F(WRPR) == UINT32_MAX ? 0 : PROTECTED;
#else
    if ((REG(0xe000ed00) & 0xff0ffff0u) != 0x410cc200 ||
        (REG(0x40021000) & 3) != 3 || (F(CR) & ~PRESERVE) != LOCK || F(SR) != 0)
        return INVALID;
    /* Reject hardware watchdog mode, option errors and both RDP levels. */
    return (F(OBR) & 0x107) == 0x100 ? 0 : PROTECTED;
#endif
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t mode)
{
    (void)clock;
    (void)mode;
    return address == BASE ? ready() : INVALID;
}

uint32_t UnInit(uint32_t mode)
{
    (void)mode;
    return ready();
}

static uint32_t check(uint32_t address, uint32_t size)
{
    uint32_t status = ready();
    if (status)
        return status;
#ifdef AT32_PAGE
    uint32_t pid = REG(0xe0042000);
    uint32_t kib = REG(0x1ffff7e0) & 0xffff;
    if ((REG(0x1ffff7f0) >> 24) != UID_SERIES || !AT32_PAGE)
        return INVALID;
    uint32_t total = kib << 10;
#else
    uint32_t total = (REG(0x1ffff7cc) & 0xffff) << 10;
#endif
    uint32_t offset = address - BASE;
    if (total > FLASH_SIZE || offset >= total || !size || size > total - offset)
        return INVALID;
    /* All groups covering main Flash must be writable. Include the tail
     * bit for high density devices. Avoid shifts by 32. */
    uint32_t groups = total >> 12;
    if (!groups)
        return INVALID;
    uint32_t mask = groups >= 32 ? UINT32_MAX : (1u << groups) - 1;
    return (~F(WRPR) & mask) ? PROTECTED : 0;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    return ((address | size) & (SECTOR - 1)) ? INVALID : check(address, size);
}

static uint32_t unlock(void)
{
    F(KEYR) = 0x45670123;
    F(KEYR) = 0xcdef89ab;
    return (F(CR) & ~PRESERVE) == 0 ? 0 : COMMAND_ERROR;
}

static uint32_t result(void)
{
    __asm__ volatile ("dsb" ::: "memory");
    for (uint32_t i = 0; i < 2000000; ++i) {
        uint32_t status = F(SR);
        if (!(status & BUSY)) {
            F(SR) = status & (PGERR | WRPERR | EOP);
            if (status & WRPERR)
                return PROTECTED;
            return status == EOP ? 0 : COMMAND_ERROR;
        }
    }
    return TIMEOUT;
}

static uint32_t finish(uint32_t status)
{
    /* Do not issue commands against a still busy controller. The host
     * quarantines this transaction and keeps the original sectors. */
    if (!(F(SR) & BUSY)) {
        F(CR) = MODE;
        F(CR) = MODE | LOCK;
    }
    return status;
}

uint32_t EraseSector(uint32_t address)
{
    uint32_t status = ProbeXCheckRange(address, SECTOR);
    if (status || (status = unlock()))
        return status;
    F(CR) = MODE | PER;
    F(AR) = address;
    F(CR) = MODE | PER | START;
    return finish(result());
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint16_t *data)
{
    if (!data || size != CHUNK || (address & (CHUNK - 1)) || ((uintptr_t)data & 1))
        return INVALID;
    uint32_t status = check(address, size);
    if (status || (status = unlock()))
        return status;
    F(CR) = MODE | PG;
    for (uint32_t i = 0; !status && i < CHUNK / 2; ++i) {
        if (data[i] != UINT16_MAX) {
            ((volatile uint16_t *)(uintptr_t)address)[i] = data[i];
            status = result();
        }
    }
    return finish(status);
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
