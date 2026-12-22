/* SPDX-License-Identifier: BSD-3-Clause */
/* Kinetis KL FTFA. Debug only. Keep the first two sectors intact. */
#include <stdint.h>
#define REG(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define BYTE(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define FSTAT BYTE(0x40020000)
#define CMD REG(0x40020004)
#define DATA REG(0x40020008)
enum { BASE = 0, SECTOR = 1024, CHUNK = 256, INVALID = 1, TIMEOUT = 2, ERROR = 3 };

static uint32_t ready(void)
{
    if ((REG(0x40048024) & SIM_MASK) != SIM_ID ||
        REG(0x4004804c) != SIM_DENSITY || !(REG(0x4004803c) & 1) ||
        (REG(0x40048040) & 0x100) || (REG(0x40048034) & (1 << 18)) ||
        (REG(0x40048100) & 12) || (REG(0xf000300c) & 0xe000) != 0xa000 ||
        BYTE(0x4007e003) != 1)
        return INVALID;
    return FSTAT == 0x80 && BYTE(0x40020001) == 0 && (BYTE(0x40020002) & 3) == 2 &&
           REG(0x40020010) == UINT32_MAX ? 0 : INVALID;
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

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    if (address < 2 * SECTOR || address >= FLASH_SIZE || size != SECTOR ||
        (address & (SECTOR - 1)))
        return INVALID;
    return ready();
}

static uint32_t command(uint32_t op, uint32_t data)
{
    uint32_t old_cmd = CMD, old_data = DATA;
    CMD = op;
    DATA = data;
    __asm__ volatile ("dsb" ::: "memory");
    FSTAT = 0x80;
    for (uint32_t n = 0; n < 2000000; ++n) {
        uint8_t status = FSTAT;
        if (status & 0x80) {
            CMD = old_cmd;
            DATA = old_data;
            return status == 0x80 ? 0 : ERROR;
        }
    }
    /* Never write a busy command buffer. */
    return TIMEOUT;
}

uint32_t EraseSector(uint32_t address)
{
    if (ProbeXCheckRange(address, SECTOR))
        return INVALID;
    return command(0x09000000 | address, 0);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (size != CHUNK || !data || ((uintptr_t)data & 3) || (address & (CHUNK - 1)) ||
        ProbeXCheckRange(address & ~(SECTOR - 1u), SECTOR))
        return INVALID;
    for (unsigned i = 0; i < CHUNK / 4; ++i) {
        if (data[i] == UINT32_MAX)
            continue;
        uint32_t status = command(0x06000000 | (address + 4 * i), data[i]);
        if (status)
            return status;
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
    0x0101, FLASH_NAME, 1, BASE, FLASH_SIZE, CHUNK, 0, 0xff, 1000, 2000,
    {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
