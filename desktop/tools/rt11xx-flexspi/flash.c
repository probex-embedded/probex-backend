/* SPDX-License-Identifier: BSD-3-Clause */
/* FlexSPI1 A1 NOR via the i.MX RT1160/1170 boot ROM ABI. */
#include <stdint.h>

#include "../cortex-m7-cache.h"

enum {
    BASE = 0x30000000, SECTOR = 4096, PAGE = 256, INSTANCE = 1,
    DIGPROG = 0x40c84800, FLEXSPI_MCR0 = 0x400cc000,
    DEVICE_CONFIG = 0x400e4088,
    ROM_MIN = 0x00200000, ROM_END = 0x00240000,
    ROM_TABLE_A = 0x0020001c, ROM_TABLE_B = 0x0021001c,
    CFG_TAG = 0x42464346, QUERY_OPTIONS = 0xc0000001u,
    ROM_INIT = 1, ROM_PROGRAM = 2, ROM_ERASE = 4, ROM_XFER = 7, ROM_LUT = 8, ROM_CONFIG = 9,
    INVALID = 1, UNSUPPORTED_TARGET = 2, WRONG_FLASH = 3, PROTECTED_FLASH = 4, TIMEOUT = 5,
};

struct State {
    uint32_t config[128];
    uint32_t cache;
    const uint32_t *rom;
};

struct Transfer {
    uint32_t operation, address, sequence, sequences, parallel;
    const uint32_t *tx;
    uint32_t tx_size;
    uint32_t *rx;
    uint32_t rx_size;
};

typedef uint32_t (*GetConfig)(uint32_t, uint32_t *, uint32_t *);
typedef uint32_t (*InitNor)(uint32_t, uint32_t *);
typedef uint32_t (*UpdateLut)(uint32_t, uint32_t, const uint32_t *, uint32_t);
typedef uint32_t (*TransferNor)(uint32_t, struct Transfer *);
typedef uint32_t (*EraseNor)(uint32_t, uint32_t *, uint32_t, uint32_t);
typedef uint32_t (*ProgramNor)(uint32_t, uint32_t *, uint32_t, const uint32_t *);

__attribute__((used, section(".probex_static"))) static struct State scratch;

static struct State *state(void)
{
    struct State *pointer;
    __asm__("mov %0, r9" : "=r"(pointer));
    return pointer;
}

static int in_rom(uint32_t address, uint32_t length)
{
    return address >= ROM_MIN && address <= ROM_END - length;
}

static const uint32_t *nor_api(void)
{
#if RT1166
    const uint32_t table = ROM_TABLE_B;
#else
    const uint32_t table = (REG32(DIGPROG) & 0x10u) ? ROM_TABLE_B : ROM_TABLE_A;
#endif
    const uint32_t root = REG32(table);
    if ((root & 3u) || !in_rom(root, 16)) {
        return 0;
    }
    const uint32_t driver = REG32(root + 12);
    if ((driver & 3u) || !in_rom(driver, 40)) {
        return 0;
    }
    const uint32_t *entries = (const uint32_t *)(uintptr_t)driver;
    const uint32_t required = (1u << ROM_INIT) | (1u << ROM_PROGRAM) | (1u << ROM_ERASE) |
                              (1u << ROM_XFER) | (1u << ROM_LUT) | (1u << ROM_CONFIG);
    for (unsigned i = ROM_INIT; i <= ROM_CONFIG; ++i) {
        if (!(required & (1u << i))) {
            continue;
        }
        const uint32_t entry = entries[i];
        if (!(entry & 1u) || !in_rom(entry & ~1u, 2)) {
            return 0;
        }
    }
    return entries;
}

/* Each LUT instruction occupies 16 bits. Opcodes are CMD, RADDR, WRITE and READ. */
#define CMD(opcode) (0x400u | (opcode))
#define ADDR(bits) ((0x800u | (bits)) << 16)
#define READ(count) (0x2400u | (count))

static uint32_t read_register(const uint32_t *rom, uint32_t command, uint32_t count, uint32_t *data)
{
    const uint32_t lut[4] = { CMD(command) | (READ(count) << 16), 0, 0, 0 };
    struct Transfer transfer = { 3, 0, 15, 1, 0, 0, 0, data, count };
    const UpdateLut update = (UpdateLut)(uintptr_t)rom[ROM_LUT];
    uint32_t result = update(INSTANCE, 15, lut, 1);
    if (result == 0) {
        result = ((TransferNor)(uintptr_t)rom[ROM_XFER])(INSTANCE, &transfer);
    }
    const uint32_t restored = update(INSTANCE, 15, &state()->config[0x80 / 4 + 15 * 4], 1);
    return result ? result : restored;
}

static void restore_cache(void)
{
    REG32(ICIALLU) = 0;
    sync();
    REG32(SCB_CCR) = state()->cache;
    sync();
}

static void configure_linear_spi(uint32_t *config)
{
    /* Use the probed pin group in single-pad SDR at 30 MHz. The Winbond
     * profile uses dedicated 32-bit opcodes and leaves address mode alone. */
    config[0x0c / 4] &= 0xffffff00u;
    config[0x10 / 4] &= 0xffffff00u;
    config[0x1c / 4] &= 0xffffff00u;
    config[0x44 / 4] = 0x00010101u;
    config[0x70 / 4] = 4000;
    uint32_t *lut = &config[0x80 / 4];
#if FLASH_SIZE > (16 * 1024 * 1024)
    const uint32_t read = 0x13, erase = 0x21, program = 0x12, address_bits = 32;
#else
    const uint32_t read = 0x03, erase = 0x20, program = 0x02, address_bits = 24;
#endif
    lut[0] = CMD(read) | ADDR(address_bits);
    lut[1] = READ(4);
    lut[2] = lut[3] = 0;
    lut[4] = CMD(0x05) | (READ(1) << 16);
    lut[12] = CMD(0x06);
    lut[20] = CMD(erase) | ADDR(address_bits);
    lut[36] = CMD(program) | ADDR(address_bits);
    lut[37] = 0x2004;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    if (address != BASE || operation < 1 || operation > 3 ||
        ((REG32(0xe000ed00u) >> 4) & 0xfffu) != 0xc27u || (REG32(DEVICE_CONFIG) & 2u)) {
        return UNSUPPORTED_TARGET;
    }
    const uint32_t *rom = nor_api();
    if (!rom) {
        return UNSUPPORTED_TARGET;
    }
    struct State *work = state();
    work->rom = rom;
    work->cache = suspend_dcache();
    /* The application must not access XIP while ROM claims the controller. */
    volatile uint32_t *words = work->config;
    for (unsigned i = 0; i < 128; ++i) {
        words[i] = 0;
    }
    uint32_t options[2] = { QUERY_OPTIONS, 0 };
    uint32_t result = ((GetConfig)(uintptr_t)rom[ROM_CONFIG])(INSTANCE, work->config, options);
    if (result == 0 && (work->config[0] != CFG_TAG || work->config[0x50 / 4] != FLASH_SIZE ||
        (work->config[0x54 / 4] | work->config[0x58 / 4] | work->config[0x5c / 4]) != 0 ||
        work->config[0x1c0 / 4] != PAGE || work->config[0x1c4 / 4] != SECTOR)) {
        result = WRONG_FLASH;
    }
    if (result == 0) {
        configure_linear_spi(work->config);
        result = ((InitNor)(uintptr_t)rom[ROM_INIT])(INSTANCE, work->config);
    }
    uint32_t id = 0;
    if (result == 0) {
        result = read_register(rom, 0x9f, 3, &id);
        if (result == 0 && (id & 0xffffffu) != FLASH_ID) {
            result = WRONG_FLASH;
        }
    }
    uint32_t status = 0;
    if (result == 0 && operation != 3) {
        result = read_register(rom, 0x05, 1, &status);
        if (result == 0 && (status & 0x3du)) {
            result = PROTECTED_FLASH;
        }
    }
    if (result != 0) {
        restore_cache();
    }
    return result;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    REG32(FLEXSPI_MCR0) |= 1u;
    for (uint32_t count = 0; count < 2000000; ++count) {
        if (!(REG32(FLEXSPI_MCR0) & 1u)) {
            restore_cache();
            return 0;
        }
    }
    restore_cache();
    return TIMEOUT;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t offset = address - BASE;
    if (offset >= FLASH_SIZE || (offset & (SECTOR - 1))) {
        return INVALID;
    }
    struct State *work = state();
    return ((EraseNor)(uintptr_t)work->rom[ROM_ERASE])(INSTANCE, work->config, offset, SECTOR);
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    const uint32_t offset = address - BASE;
    if (offset >= FLASH_SIZE || (offset & (PAGE - 1)) || size != PAGE ||
        !data || ((uintptr_t)data & 3u)) {
        return INVALID;
    }
    struct State *work = state();
    return ((ProgramNor)(uintptr_t)work->rom[ROM_PROGRAM])(INSTANCE, work->config, offset, data);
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
    0x0101, FLASH_NAME, 5, BASE, FLASH_SIZE, PAGE, 0, 0xff, 2000, 6000,
    {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
