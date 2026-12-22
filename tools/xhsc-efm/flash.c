/* SPDX-License-Identifier: BSD-3-Clause */
/* EFM sequence and memory map from the HC32F467, HC32F4A2 and HC32F4A8 manuals. */
#include <stdint.h>

#define MMIO(address) (*(volatile uint32_t *)(uintptr_t)(address))
#define EFM(register) MMIO(0x40010400u + (register))

enum {
    DUAL_BANK = FLASH_SIZE > (1u << 20),
    ECC = WRITE_UNIT == 16,
    SECTOR = 8192, BANK_SIZE = 1u << 20, OTP_SIZE = 128u << 10,
    ACCESS = 0, KEY1 = 4, STOP = 0x14, READ_MODE = 0x18, MODE = 0x1c,
    STATUS = 0x20, CLEAR = 0x24, SWAP = 0x2c, READ_MODE2 = 0x30,
    CHIP_ID = 0x40, GROUP_LOCK = 0x180, SECTOR_PERMISSION = 0x190,
    ECC_CONTROL = 0x370, ECC_BANK_STRIDE = 0x40,
    OTP_ENABLE = ECC ? 0x03001ff0 : 0x03001ad8, OTP_LATCH = 0x03001800,
    BOOT_SWAP_CONFIG = 0x03002000,
    LOCK1 = 1u << 16, ACCELERATION = 0x70000, MODE_MASK = 7, BUS_RELEASE = 0x100,
    ERASE = 4, PROGRAM_READBACK = 2,
    READY = 0x100, DONE = 0x10, FLAGS = 0x3f,
    INVALID = 1, TIMEOUT = 2, CONTROLLER_ERROR = 3, PROTECTED = 4,
};

struct Map {
    uint32_t otp;
    uint32_t swap;
};

static int erased_unit(uint32_t address)
{
    uint32_t bits = MMIO(address);
    if (ECC) {
        bits &= MMIO(address + 4) & MMIO(address + 8) & MMIO(address + 12);
    }
    return bits == UINT32_MAX;
}

static struct Map mapping(void)
{
    struct Map map = { !erased_unit(OTP_ENABLE), 0 };
    if (DUAL_BANK) {
        // With OTP enabled the swap status describes a partial remap only in the option word.
        map.swap = map.otp ? ((MMIO(BOOT_SWAP_CONFIG) & 0x00ffffffu) == 0x005a5a5au) : (EFM(SWAP) & 1u);
    }
    return map;
}

static uint32_t physical(uint32_t address, struct Map map)
{
    if (map.swap && !(map.otp && (address & (BANK_SIZE - 1u)) < OTP_SIZE)) {
        return address ^ BANK_SIZE;
    }
    return address;
}

static uint32_t check_sector(uint32_t address, struct Map map)
{
    const uint32_t sector = address / SECTOR;
    const uint32_t bank = address / BANK_SIZE;
    const uint32_t group = sector / 32u;
    const uint32_t permission = 1u << (sector % 32u);
    if ((EFM(STOP) & (1u << bank)) ||
        (map.otp && address < OTP_SIZE && !erased_unit(OTP_LATCH + sector * WRITE_UNIT)) ||
        ((EFM(GROUP_LOCK) & (1u << group)) && !(EFM(SECTOR_PERMISSION + 4u * group) & permission))) {
        return PROTECTED;
    }
    if (ECC && ((EFM(READ_MODE2) & (1u << (16u * bank))) ||
                (EFM(ECC_CONTROL + ECC_BANK_STRIDE * bank) & 1u))) {
        return PROTECTED;
    }
    return 0;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    const uint32_t mode = EFM(MODE) & MODE_MASK;
    if (address != 0 || ((MMIO(0xe000ed00u) >> 4) & 0xfffu) != 0xc24u ||
        (EXPECTED_ID && EFM(CHIP_ID) != EXPECTED_ID) || (mode != 0 && mode != 7)) {
        return INVALID;
    }
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return 0;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    if (address >= FLASH_SIZE || size == 0 || size > FLASH_SIZE - address ||
        ((address | size) & (SECTOR - 1u))) {
        return INVALID;
    }
    const struct Map map = mapping();
    for (uint32_t pos = address; pos < address + size; pos += SECTOR) {
        const uint32_t result = check_sector(physical(pos, map), map);
        if (result) {
            return result;
        }
    }
    return 0;
}

struct Controller {
    uint32_t shift, access, read_mode, mode, permission, permission_reg;
};

static uint32_t wait_ready(uint32_t shift)
{
    for (unsigned poll = 0; poll < 2000000u; ++poll) {
        if (EFM(STATUS) & (READY << shift)) {
            return 0;
        }
    }
    return TIMEOUT;
}

static void restore(const struct Controller *saved)
{
    EFM(MODE) = saved->mode;
    EFM(saved->permission_reg) = saved->permission;
    EFM(READ_MODE) = saved->read_mode;
    if (saved->access == 0) {
        EFM(ACCESS) = 0;
    }
    __asm__ volatile ("dsb\nisb" ::: "memory");
}

static uint32_t begin(uint32_t address, uint32_t operation, struct Controller *saved)
{
    const struct Map map = mapping();
    const uint32_t target = physical(address, map);
    const uint32_t allowed = check_sector(target, map);
    if (allowed) {
        return allowed;
    }
    saved->shift = 16u * (target / BANK_SIZE);
    if (wait_ready(saved->shift)) {
        return TIMEOUT;
    }
    saved->access = EFM(ACCESS);
    saved->mode = EFM(MODE);
    saved->read_mode = EFM(READ_MODE);
    const uint32_t sector = target / SECTOR;
    saved->permission_reg = SECTOR_PERMISSION + 4u * (sector / 32u);
    saved->permission = EFM(saved->permission_reg);

    if (!saved->access) {
        EFM(ACCESS) = 0x0123;
        EFM(ACCESS) = 0x3210;
        if (EFM(ACCESS) != 1) {
            return CONTROLLER_ERROR;
        }
    }
    if (saved->mode & LOCK1) {
        EFM(KEY1) = 0x01234567;
        EFM(KEY1) = 0xfedcba98;
        if (EFM(MODE) & LOCK1) {
            if (!saved->access) {
                EFM(ACCESS) = 0;
            }
            return CONTROLLER_ERROR;
        }
    }
    const uint32_t flags = saved->shift ? FLAGS & ~1u : FLAGS;
    EFM(CLEAR) = flags << saved->shift;
    EFM(READ_MODE) = saved->read_mode & ~ACCELERATION;
    EFM(saved->permission_reg) = saved->permission | (1u << (sector % 32u));
    EFM(MODE) = BUS_RELEASE | operation;
    return 0;
}

static uint32_t complete(uint32_t shift)
{
    __asm__ volatile ("dsb" ::: "memory");
    for (unsigned poll = 0; poll < 2000000u; ++poll) {
        const uint32_t status = EFM(STATUS) >> shift;
        if ((status & READY) && (status & FLAGS)) {
            EFM(CLEAR) = (status & FLAGS) << shift;
            return (status & FLAGS) == DONE ? 0 : CONTROLLER_ERROR;
        }
    }
    return TIMEOUT;
}

uint32_t EraseSector(uint32_t address)
{
    if (address >= FLASH_SIZE || (address & (SECTOR - 1u))) {
        return INVALID;
    }
    struct Controller saved;
    const uint32_t result = begin(address, ERASE, &saved);
    if (result) {
        return result;
    }
    MMIO(address) = UINT32_MAX;
    const uint32_t status = complete(saved.shift);
    if (status != TIMEOUT || wait_ready(saved.shift) == 0) {
        restore(&saved);
    }
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (address >= FLASH_SIZE || size == 0 || size > SECTOR - (address & (SECTOR - 1u)) ||
        ((address | size) & (WRITE_UNIT - 1u)) || ((uintptr_t)data & 3u)) {
        return INVALID;
    }
    struct Controller saved;
    uint32_t result = begin(address, PROGRAM_READBACK, &saved);
    if (result) {
        return result;
    }
    for (uint32_t offset = 0; offset < size && result == 0; offset += WRITE_UNIT) {
        const uint32_t *words = data + offset / 4u;
        uint32_t bits = words[0];
        if (ECC) {
            bits &= words[1] & words[2] & words[3];
        }
        if (bits != UINT32_MAX) {
            const uint32_t destination = address + offset;
            MMIO(destination) = words[0];
            if (ECC) {
                MMIO(destination + 4) = words[1];
                MMIO(destination + 8) = words[2];
                MMIO(destination + 12) = words[3];
            }
            result = complete(saved.shift);
        }
    }
    if (result != TIMEOUT || wait_ready(saved.shift) == 0) {
        restore(&saved);
    }
    return result;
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
    0x0101, FLASH_LABEL, 1, 0, FLASH_SIZE, PAGE_SIZE, 0,
    0xff, 1000, 2000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
