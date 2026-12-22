/* SPDX-License-Identifier: BSD-3-Clause */
/* FMU command sequence adapted from MCUXpresso SDK flash_k4, Copyright 2018-2021,2025-2026 NXP. */
#include <stdint.h>

#ifdef WIRELESS_FLW
/* The SDK application linkers reserve 0x48000 of the 0x180000 array for NBU. */
#define APPLICATION_FLASH_BYTES 0x138000u
#define FLASH_LABEL "KW43-MCXW70 FLW"
#define FLASH_BASE 0x00800000u
#define FMU_BASE 0x40017000u
#else
#define FLASH_BASE 0u
#define FMU_BASE 0x40020000u
#endif

#ifndef APPLICATION_FLASH_BYTES
#define APPLICATION_FLASH_BYTES (1024u * 1024u)
#define FLASH_LABEL "MCX W71"
#define SID_MASK 0x0f0fe000u
#define SID_VALUE 0x020fe000u
#endif

enum {
    FLASH_SIZE = APPLICATION_FLASH_BYTES,
    SECTOR = 8192,
    HW_PAGE = 128,
    TRANSFER_SIZE = 1024,
    FSTAT = FMU_BASE,
    FCCOB0 = FMU_BASE + 0x10,
    FCCOB2 = FMU_BASE + 0x18,
    SID = 0x40014820,
    DESCRIPTORS = 0x40014400,
    CPCR2 = 0xe0080034,
    OCMDR0 = 0x40015400,
    ARRAY_BYTES = 0x180000,
    FLW_CTL = 0x4018c1e0,
    FLW_PBASE = 0x4018c1e4,
    FLW_ABASE = 0x4018c1e8,
    FLW_BCNT = 0x4018c1ec,
    FLW_BLOCK_SIZE = 0x8000,
    SYSCON_FMC0_CTRL = 0x4019e104,
    SYSCON_AUTHENTICATE = 0x4019ef00,
    FMC_DISABLE_CACHE_AND_PREFETCH = 0x0e30,
    FMC_CLEAR_CACHE = 0x0100,
    COMPLETE = 0x80,
    CLEAR_FLAGS = 0x10034, /* ECC, access, protection and command-abort flags. */
    ERROR_FLAGS = 0x10075,
    WRITE_ENABLE = 0x03000000,
    PHRASE_WRITE = 0x01000000,
    PAGE_WRITE = 0x02000000,
    READ_ERASED_SECTOR = 0x02,
    PROGRAM_PAGE = 0x23,
    ERASE_SECTOR = 0x42,
    INVALID = 0x100,
    TIMEOUT = 0x101,
    CACHE_MASK = 0x0f00,
    SPECULATION_MASK = 0x00f0,
};

#define WRITE_READY UINT32_C(0x80000000)
#define REG(address) (*(volatile uint32_t *)(uintptr_t)(address))

static uint32_t flash_address(uint32_t address, uint32_t length)
{
    uint32_t offset = address - FLASH_BASE;
    if (offset >= FLASH_SIZE || length > FLASH_SIZE - offset) {
        return UINT32_MAX;
    }
#ifdef WIRELESS_FLW
    /* Use the live TRDC mapping. A0 needs writes to the array address, and
       reads through the logical window see the same cells on all revisions. */
    if ((REG(FLW_CTL) & 0x80000000u) == 0 || REG(FLW_PBASE) != FLASH_BASE) {
        return UINT32_MAX;
    }
    uint32_t array_base = REG(FLW_ABASE);
    uint32_t available = (REG(FLW_BCNT) & 0x7fffu) * FLW_BLOCK_SIZE;
    if (array_base == 0 || array_base % FLW_BLOCK_SIZE != 0 || array_base >= ARRAY_BYTES ||
        available > ARRAY_BYTES - array_base || offset >= available || length > available - offset) {
        return UINT32_MAX;
    }
    return array_base + offset;
#else
    return address;
#endif
}

static void synchronize(void)
{
    __asm__ volatile("dsb sy\n\tisb sy" ::: "memory");
}

static uint32_t wait_for(uint32_t mask, uint32_t expected, int active)
{
    for (uint32_t attempts = 0; attempts < 8000000u; ++attempts) {
        uint32_t status = REG(FSTAT);
        uint32_t errors = status & ((status & COMPLETE) != 0 ? ERROR_FLAGS : ERROR_FLAGS & ~1u);
        if (active && errors != 0) {
            return 0x20000u | errors;
        }
        if ((status & mask) == expected) {
            return 0;
        }
    }
    return TIMEOUT;
}

static uint32_t begin(uint32_t command)
{
    uint32_t result = wait_for(COMPLETE, COMPLETE, 0);
    if (result == 0) {
        REG(FSTAT) = CLEAR_FLAGS;
        REG(FCCOB0) = command;
    }
    return result;
}

static uint32_t write_command(uint32_t command, uint32_t address, const uint32_t *data,
                              uint32_t words, uint32_t enable)
{
    uint32_t result = begin(command);
    if (result != 0) {
        return result;
    }
    REG(FSTAT) = COMPLETE;
    result = wait_for(WRITE_ENABLE, enable, 1);
    if (result != 0) {
        return result;
    }
    for (uint32_t i = 0; i < words; ++i) {
        REG(address + i * 4u) = data ? data[i] : 0;
    }
    result = wait_for(WRITE_READY, WRITE_READY, 1);
    if (result != 0) {
        return result;
    }
    REG(FSTAT) = WRITE_READY;
    return wait_for(COMPLETE, COMPLETE, 1);
}

/* The application FMU has its own cache and speculative reads. Save the
 * current configuration and restore it after invalidating the cached data. */
static uint32_t prepare_cache(void)
{
#ifdef WIRELESS_FLW
    const uint32_t original = REG(SYSCON_FMC0_CTRL);
    REG(SYSCON_AUTHENTICATE) = 0xaaaaaaaau;
    REG(SYSCON_FMC0_CTRL) = original | FMC_DISABLE_CACHE_AND_PREFETCH | FMC_CLEAR_CACHE;
#else
    uint32_t original = REG(OCMDR0);
    REG(CPCR2) |= 1u;
    REG(OCMDR0) = (original & ~CACHE_MASK) | 0x0100u;
    REG(OCMDR0) = (original & ~(CACHE_MASK | SPECULATION_MASK)) | 0x0830u;
#endif
    synchronize();
    return original;
}

static void restore_cache(uint32_t original)
{
#ifdef WIRELESS_FLW
    REG(SYSCON_AUTHENTICATE) = 0xaaaaaaaau;
    REG(SYSCON_FMC0_CTRL) |= FMC_CLEAR_CACHE;
    synchronize();
    REG(SYSCON_AUTHENTICATE) = 0xaaaaaaaau;
    REG(SYSCON_FMC0_CTRL) = original;
#else
    REG(CPCR2) |= 1u;
    REG(OCMDR0) = (REG(OCMDR0) & ~CACHE_MASK) | 0x0100u;
    synchronize();
    REG(OCMDR0) = original;
#endif
    synchronize();
}

#ifdef WIRELESS_FLW
uint32_t ProbeXCheckRange(uint32_t address, uint32_t size, uint32_t reserved)
{
    (void)reserved;
    return size && flash_address(address, size) != UINT32_MAX ? 0 : INVALID;
}
#endif

#ifdef FLASH_DESCRIPTOR
static int has_application_flash(void)
{
    for (unsigned index = 0; index < DESCRIPTOR_COUNT; ++index) {
        /* Type, size and the three-quarters flag are read-only. */
        if ((REG(DESCRIPTORS + index * 4u) & 0x1f00e000u) == FLASH_DESCRIPTOR) {
            return 1;
        }
    }
    return 0;
}
#endif

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != FLASH_BASE) {
        return INVALID;
    }
#ifdef WIRELESS_FLW
    if (flash_address(address, 1) == UINT32_MAX) {
        return INVALID;
    }
#else
    if ((REG(SID) & SID_MASK) != SID_VALUE) {
        return INVALID;
    }
#ifdef FLASH_DESCRIPTOR
    if (!has_application_flash()) {
        return INVALID;
    }
#endif
#endif
    return wait_for(COMPLETE, COMPLETE, 0);
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_for(COMPLETE, COMPLETE, 0);
}

uint32_t BlankCheck(uint32_t address, uint32_t length, uint32_t value)
{
    uint32_t physical = flash_address(address, length);
    if (address % SECTOR != 0 || length != SECTOR || value != 0xff || physical == UINT32_MAX) {
        return INVALID;
    }
    uint32_t result = begin(READ_ERASED_SECTOR);
    if (result == 0) {
        REG(FCCOB2) = physical;
        REG(FSTAT) = COMPLETE;
        result = wait_for(COMPLETE, COMPLETE, 1);
    }
    return result;
}

uint32_t EraseSector(uint32_t address)
{
    uint32_t physical = flash_address(address, SECTOR);
    if (address % SECTOR != 0 || physical == UINT32_MAX) {
        return INVALID;
    }
    uint32_t original = prepare_cache();
    uint32_t status = write_command(ERASE_SECTOR, physical, 0, 4, PHRASE_WRITE);
    restore_cache(original);
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    uint32_t physical = flash_address(address, size);
    if (physical == UINT32_MAX || address % HW_PAGE != 0 || size == 0 || size > TRANSFER_SIZE ||
        size % HW_PAGE != 0 || ((uintptr_t)data & 3u) != 0) {
        return INVALID;
    }
    uint32_t original = prepare_cache();
    uint32_t status = 0;
    for (uint32_t offset = 0; offset < size && status == 0; offset += HW_PAGE) {
        status = write_command(PROGRAM_PAGE, physical + offset, data + offset / 4u, HW_PAGE / 4u,
                               PAGE_WRITE);
    }
    restore_cache(original);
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
    0x0101, "ProbeX " FLASH_LABEL " Application Flash", 1, FLASH_BASE, FLASH_SIZE, TRANSFER_SIZE, 0,
    0xff, 2000, 2000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
