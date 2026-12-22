/* SPDX-License-Identifier: BSD-3-Clause */
/* NXP UM10850 and UM10914, chapter 4: flash through the factory ROM IAP. */
#include <stdint.h>

enum {
    PAGE = 256,
    SECTOR = 32 * 1024,
    CLOCK_KHZ = 12000,
    INVALID_ARGUMENT = 0x100,
    PREPARE_SECTOR = 50,
    COPY_RAM_TO_FLASH = 51,
    ERASE_PAGE = 59,
};

static uint32_t iap(uint32_t code, uint32_t a, uint32_t b, uint32_t c, uint32_t d)
{
    uint32_t command[5] = {code, a, b, c, d};
    uint32_t result[5];
    void (*rom)(uint32_t *, uint32_t *) = (void (*)(uint32_t *, uint32_t *))0x03000205u;
    rom(command, result);
    return result[0];
}

static uint32_t word(uint32_t address)
{
    return *(volatile const uint32_t *)(uintptr_t)address;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    /* The hpscript brings the IRC/FRO and AHB dividers to the IAP clock. */
    return address == 0 && word(PART_REGISTER) == PART_ID &&
           ((word(CLOCK_SELECT_A) | word(CLOCK_SELECT_A + 4)) & 3u) == 0 &&
           (word(CLOCK_DIVIDER) & 0xffu) == CLOCK_DIVIDE_BY_ONE ? 0 : INVALID_ARGUMENT;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return 0;
}

static int is_page(uint32_t address)
{
    return address < FLASH_SIZE && address % PAGE == 0;
}

uint32_t EraseSector(uint32_t address)
{
    if (!is_page(address)) {
        return INVALID_ARGUMENT;
    }
    uint32_t sector = address / SECTOR;
    uint32_t status = iap(PREPARE_SECTOR, sector, sector, 0, 0);
    uint32_t page = address / PAGE;
    return status != 0 ? status : iap(ERASE_PAGE, page, page, CLOCK_KHZ, 0);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!is_page(address) || size != PAGE || ((uintptr_t)data & 3u) != 0) {
        return INVALID_ARGUMENT;
    }
    uint32_t sector = address / SECTOR;
    uint32_t status = iap(PREPARE_SECTOR, sector, sector, 0, 0);
    return status != 0 ? status : iap(COPY_RAM_TO_FLASH, address, (uintptr_t)data, size, CLOCK_KHZ);
}

/* Describe the smallest independently erasable region to the CMSIS host. */
__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page_size, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[2];
} FlashDevice = {
    0x0101, "ProbeX " PART_LABEL " Main Flash", 1, 0, FLASH_SIZE, PAGE, 0,
    0xff, 1000, 2000, {{PAGE, 0}, {UINT32_MAX, UINT32_MAX}},
};
