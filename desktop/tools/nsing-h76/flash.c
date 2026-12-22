/* SPDX-License-Identifier: BSD-3-Clause */
/* NSING N32H7xx User Manual sections 2.3.5, 10.4 and 51.4.1.
 * ROM ABI: NSING Security Feature User Guide v1.2.0 and N32H760 download example. */
#include <stdint.h>

#define REG32(address) (*(volatile uint32_t *)(uintptr_t)(address))

enum {
    BASE = 0x15000000, SIZE = 1920u << 10, SECTOR = 4096,
    DBG_ID = 0x58035400, M4_RESET_RELEASE = 0x58030174,
    AXI_ENABLE = 0x5803014c, MMU_RTAD_CONFIG = 0x51105034, MMU_RTAD_RANGE = 0x51105084,
    ROM_INIT = 0x1fff7a01, ROM_PROGRAM = 0x1fff7b81, ROM_ERASE = 0x1fff7c81,
    PATCH_RDP = 0x1ff00011, PATCH_WRP = 0x1ff001a1, PATCH_SECURE_MODE = 0x1ff00701,
    INVALID_TARGET = 0x100, INVALID_RANGE = 0x101, PROTECTED = 0x102,
};

#define XSPI_CLOCKS (UINT32_C(3) << 30)

/* CMSIS FLM supplies the relocated data address in r9. */
struct State {
    uint32_t xspi_clocks;
};

__attribute__((used, section(".probex_static"))) static struct State scratch;

static struct State *state(void)
{
    struct State *pointer;
    __asm__("mov %0, r9" : "=r"(pointer));
    return pointer;
}

static void clocks(uint32_t xspi)
{
    REG32(AXI_ENABLE) = (REG32(AXI_ENABLE) & ~XSPI_CLOCKS) | xspi;
    __asm__ volatile ("dsb\nisb" ::: "memory");
}

static uint32_t query(uintptr_t address)
{
    return ((uint32_t (*)(void))address)();
}

static int in_code_flash(uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    return offset < SIZE && size != 0 && size <= SIZE - offset;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    const uint32_t id = REG32(DBG_ID);
    const uint32_t model = (id >> 12) & 0xfff;
    if (address != BASE || (model != 0x760 && model != 0x762 && model != 0x765) ||
        ((id >> 6) & 3u) != 1u || (REG32(M4_RESET_RELEASE) & 1u)) {
        return INVALID_TARGET;
    }
    const uint32_t original = REG32(AXI_ENABLE) & XSPI_CLOCKS;
    state()->xspi_clocks = original;
    clocks(XSPI_CLOCKS);
    ((void (*)(void))(uintptr_t)ROM_INIT)();
    if (query(PATCH_RDP) != 0 || query(PATCH_SECURE_MODE) != 0) {
        clocks(original);
        return PROTECTED;
    }
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    clocks(state()->xspi_clocks);
    return 0;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    if (!in_code_flash(address, size) || ((address | size) & (SECTOR - 1u))) {
        return INVALID_RANGE;
    }
    const uint32_t offset = address - BASE;
    const uint32_t end = offset + size - 1u;
    // WRP is active-low, starting at bit 1 with one bit per 128 KiB.
    const uint32_t mask = (UINT32_MAX << ((offset >> 17) + 1u)) &
                          (UINT32_MAX >> (30u - (end >> 17)));
    if ((query(PATCH_WRP) & mask) != mask) {
        return PROTECTED;
    }
    for (uint32_t i = 0; i < 4; i++) {
        const uint32_t config = REG32(MMU_RTAD_CONFIG + 4u * i);
        const uint32_t range = REG32(MMU_RTAD_RANGE + 4u * i);
        // The SDK RTAD example numbers sectors from the code Flash alias.
        const uint32_t first = range & 0x1fffu;
        const uint32_t last = (range >> 16) & 0x1fffu;
        if (((config & 1u) || !(config & 0x80u)) && first <= last &&
            first <= end / SECTOR && offset / SECTOR <= last) {
            return PROTECTED;
        }
    }
    return 0;
}

uint32_t EraseSector(uint32_t address)
{
    if (!in_code_flash(address, SECTOR) || (address & (SECTOR - 1u))) {
        return INVALID_RANGE;
    }
    return ((uint32_t (*)(uint32_t))(uintptr_t)ROM_ERASE)(address);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint8_t *data)
{
    if (!in_code_flash(address, size) || size > SECTOR - (address & (SECTOR - 1u))) {
        return INVALID_RANGE;
    }
    return ((uint32_t (*)(uint32_t, const uint8_t *, uint32_t))(uintptr_t)ROM_PROGRAM)(address, data, size);
}

__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[2];
} FlashDevice = {
    0x0101, "ProbeX N32H76x Code Flash", 5, BASE, SIZE, SECTOR, 0,
    0xff, 3000, 3000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
