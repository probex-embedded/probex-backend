/* SPDX-License-Identifier: BSD-3-Clause */
/* Main Flash programming per the GD32E23x user manual, sections 2.3 and 2.4. */
#include <stdint.h>

enum {
    BASE = 0x08000000, PAGE = 1024, FMC = 0x40022000, DENSITY = 0x1ffff7e0,
    WS = 0, KEY = 0x04, STAT = 0x0c, CTL = 0x10, ADDR = 0x14, OBSTAT = 0x1c,
    BUSY = 1u, FLAGS = 0x3cu, ERRORS = 0x1cu,
    PG = 1u, PER = 1u << 1, START = 1u << 6, LOCK = 1u << 7,
    ACTIVE = 0x37u | START, PGW = 1u << 15, PROTECTION_LEVEL = 6u,
    INVALID = 1, TIMEOUT = 2, CONTROLLER_ERROR = 3,
};

static volatile uint32_t *word(uint32_t address)
{
    return (volatile uint32_t *)(uintptr_t)address;
}

static volatile uint32_t *reg(uint32_t offset)
{
    return word(FMC + offset);
}

static uint32_t capacity(void)
{
    uint32_t kib = *word(DENSITY) & 0xffffu;
    return (kib == 16 || kib == 32 || kib == 64) ? kib * 1024u : 0;
}

static int legal(uint32_t address, uint32_t length)
{
    uint32_t size = capacity();
    return address >= BASE && address - BASE < size && length != 0 &&
           length <= size - (address - BASE);
}

static uint32_t wait_idle(void)
{
    for (uint32_t polls = 0; polls < 2000000; ++polls) {
        if ((*reg(STAT) & BUSY) == 0) {
            return 0;
        }
    }
    return TIMEOUT;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    (void)operation;
    if (address != BASE || capacity() == 0 || (*reg(OBSTAT) & PROTECTION_LEVEL) != 0) {
        return INVALID;
    }
    uint32_t status = wait_idle();
    return status != 0 ? status : ((*reg(CTL) & ACTIVE) != 0 ? INVALID : 0);
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return wait_idle();
}

static uint32_t begin(uint32_t *saved)
{
    uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    *saved = *reg(CTL);
    if ((*saved & ACTIVE) != 0) {
        return INVALID;
    }
    if ((*saved & LOCK) != 0) {
        *reg(KEY) = 0x45670123u;
        *reg(KEY) = 0xcdef89abu;
        if ((*reg(CTL) & LOCK) != 0) {
            return CONTROLLER_ERROR;
        }
    }
    *reg(STAT) = FLAGS;
    return 0;
}

static uint32_t operation_result(void)
{
    uint32_t status = wait_idle();
    if (status != 0) {
        return status;
    }
    uint32_t errors = *reg(STAT) & ERRORS;
    *reg(STAT) = FLAGS;
    return errors != 0 ? CONTROLLER_ERROR : 0;
}

uint32_t EraseSector(uint32_t address)
{
    if ((address & (PAGE - 1)) != 0 || !legal(address, PAGE)) {
        return INVALID;
    }
    uint32_t control;
    uint32_t status = begin(&control);
    if (status == 0) {
        uint32_t old_address = *reg(ADDR);
        *reg(ADDR) = address;
        *reg(CTL) = (control & ~LOCK) | PER;
        *reg(CTL) = (control & ~LOCK) | PER | START;
        status = operation_result();
        if (status != TIMEOUT) {
            *reg(CTL) = control & ~LOCK;
            *reg(ADDR) = old_address;
            *reg(CTL) = control;
        }
    }
    return status;
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (((address | size | (uintptr_t)data) & 3u) != 0 || size > PAGE || !legal(address, size)) {
        return INVALID;
    }
    uint32_t control;
    uint32_t status = begin(&control);
    if (status == 0) {
        uint32_t old_ws = *reg(WS);
        *reg(WS) = old_ws & ~PGW;
        *reg(CTL) = (control & ~LOCK) | PG;
        for (uint32_t offset = 0; status == 0 && offset < size; offset += 4) {
            uint32_t value = *data++;
            if (value != UINT32_MAX) {
                *word(address + offset) = value;
                status = operation_result();
            }
        }
        if (status != TIMEOUT) {
            *reg(CTL) = control & ~LOCK;
            *reg(WS) = old_ws;
            *reg(CTL) = control;
        }
    }
    return status;
}

/* CMSIS FlashDevice record consumed by the desktop's existing ELF loader. */
__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page_size, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[2];
} FlashDevice = {
    0x0101, "ProbeX GD32E23x Main Flash", 1, BASE, 64 * 1024, PAGE, 0,
    0xff, 1000, 2000, {{PAGE, 0}, {UINT32_MAX, UINT32_MAX}},
};
