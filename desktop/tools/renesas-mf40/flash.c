/* SPDX-License-Identifier: BSD-3-Clause */
/* FACI commands follow the Renesas FSP r_flash_hp driver.
 * Copyright (c) 2020-2026 Renesas Electronics Corporation and/or its affiliates.
 */
#include <stdint.h>

enum {
    LEGACY = HP_KIND == 0, RA8 = HP_KIND == 2, MF4 = HP_KIND == 3,
    MAIN = RA8 ? 0x02000000 : 0, UPPER = MAIN + 0x00200000,
    BASE = HP_BANK == 2 ? UPPER : MAIN,
    MAX_SIZE = (HP_BANK == 0 ? 0x200000 : 0x100000) / (MF4 ? 4 : 1),
    SMALL = MF4 ? 2048 : 8192, LARGE = 32768, SMALL_REGION = 0x10000,
    LINE = MF4 ? 8 : 128, CHUNK = 1024, CPUID = 0xe000ed00u,
    SYS = 0x4001e000, SCKDIVCR = 0x20, SCKSCR = 0x26, MOCOCR = 0x38,
    OPCCR = 0xa0, SOPCCR = 0xaa, PRCR = RA8 ? 0x3fa : 0x3fe,
    FWEPROR = RA8 ? 0xa54 : 0x416,
    DIV_MASK = RA8 ? 15u : 7u, DIV_FCK = DIV_MASK << 28,
    FACI = RA8 ? 0x4011e000 : 0x407fe000, CMD = RA8 ? 0x40100000 : 0x407e0000,
    FASTAT = 0x10, FSADDR = 0x30, FMEPROT = 0x44, FSTATR = 0x80,
    FENTRYR = 0x84, FAWMON = 0xdc, FPCKAR = 0xe4,
    FCACHEE = 0x4001c100, FCACHEIV = FCACHEE + 4, PFBER = 0x407effc8,
    CCACHE = 0x40007000, CCACHE_FLUSH = CCACHE + 4,
    DUALSEL = RA8 ? 0x0300a110 : 0x0100a110,
    PNR = RA8 ? 0x030080f0 : 0x010080f0, FMIFRT = 0x407fb19c,
    READY = 0x8000, DBFULL = 0x400, SUSPENDED = 0x300, LOCKED = 0x10,
    ERRORS = 0xf07040, ILLEGAL = 0x4000,
    INVALID = 1, TIMEOUT = 2, CONTROLLER_ERROR = 3, PROTECTED = 4, CLOCK_ERROR = 5,
};

#define REG8(a) (*(volatile uint8_t *)(uintptr_t)(a))
#define REG16(a) (*(volatile uint16_t *)(uintptr_t)(a))
#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))
#define SYS8(offset) REG8(SYS + (offset))
#define F8(offset) REG8(FACI + (offset))
#define F16(offset) REG16(FACI + (offset))
#define F32(offset) REG32(FACI + (offset))
#define GROUP(a, b, c) ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16))

struct Part {
    uint32_t size;
    uint8_t dual, ccache;
};

static struct Part identify(void)
{
    struct Part part = {0, 0, 0};
    if (((REG32(CPUID) >> 4) & 0xfffu) != (LEGACY ? 0xc24 : RA8 ? 0xd23 : 0xd21)) {
        return part;
    }
    uint32_t pnr = PNR;
    if (LEGACY) {
        const uint32_t root = REG32(FMIFRT);
        if (root < 0x01000000 || root > 0x0100ffcc || (root & 3u)) {
            return part;
        }
        pnr = root + 0x24;
    }
    if (REG32(pnr) != 0x41463752u) {
        return part;
    }
    const uint32_t model = REG32(pnr + 4) & 0xffffffu;
    if (LEGACY) {
        if (model != GROUP('6','M','1') && model != GROUP('6','M','2') &&
            model != GROUP('6','M','3') && model != GROUP('6','T','1')) {
            return part;
        }
    } else if (RA8) {
        if (model != GROUP('8','D','1') && model != GROUP('8','E','1') && model != GROUP('8','E','2') &&
            model != GROUP('8','M','1') && model != GROUP('8','T','1')) {
            return part;
        }
        part.dual = 1;
    } else if (MF4) {
        if (model != GROUP('4','C','1') && model != GROUP('4','L','1')) {
            return part;
        }
        part.dual = 1;
        part.ccache = 1;
    } else {
        part.dual = model == GROUP('6','E','1') || model == GROUP('6','M','4') || model == GROUP('6','M','5');
        part.ccache = model != GROUP('4','E','1') && model != GROUP('4','M','2');
        if (!part.dual && model != GROUP('4','E','1') && model != GROUP('4','E','2') &&
            model != GROUP('4','M','2') && model != GROUP('4','M','3') && model != GROUP('4','T','1') &&
            model != GROUP('6','E','2') && model != GROUP('6','T','2') && model != GROUP('6','T','3')) {
            return part;
        }
    }
    const uint8_t density = (uint8_t)REG32(pnr + 8);
    if (MF4 && density != 'B' && density != 'D') {
        return part;
    }
    if (density >= 'B' && density <= 'H') {
        /* Each pair encodes a power of two and the following 1.5× density. */
        const uint32_t step = density - 'B';
        part.size = 0x040000u << (step / 2u);
        if (step & 1u) {
            part.size += part.size / 2u;
        }
        if (RA8 && density == 'H') {
            part.size -= LARGE;
        }
    } else if (density == '9') {
        part.size = 0x020000;
    }
    if (part.dual) {
        const uint32_t mode = REG32(DUALSEL) & 7u;
        if (mode != (HP_BANK == 0 ? 7u : 0u)) {
            part.size = 0;
        }
    } else if (HP_BANK != 0) {
        part.size = 0;
    }
    if (HP_BANK != 0) {
        part.size = (part.size & ~0xffffu) / 2u;
    }
    return part;
}

static uint32_t block_size(uint32_t address)
{
    return MF4 || address - BASE < SMALL_REGION ? SMALL : LARGE;
}

static int in_range(struct Part part, uint32_t address, uint32_t size)
{
    const uint32_t offset = address - BASE;
    return offset < part.size && size != 0 && size <= part.size - offset;
}

static int window_allows(uint32_t address, uint32_t size)
{
    if (!LEGACY) {
        return 1;
    }
    const uint32_t window = F32(FAWMON);
    const uint32_t start = (window & 0x7ffu) * SMALL;
    const uint32_t end = ((window >> 16) & 0x7ffu) * SMALL;
    return start == end || (address >= start && address + size <= end);
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    const struct Part part = identify();
    if (!in_range(part, address, size) || (address & (block_size(address) - 1u)) ||
        ((address + size) & (block_size(address + size - 1u) - 1u))) {
        return INVALID;
    }
    return window_allows(address, size) ? 0 : PROTECTED;
}

static int ready_for_programming(void)
{
    return F16(FENTRYR) == 0 && (F8(FASTAT) & LOCKED) == 0 &&
           (F32(FSTATR) & (READY | SUSPENDED | ERRORS)) == READY;
}

static int clock_available(void)
{
    const uint32_t div = REG32(SYS + SCKDIVCR);
    return (SYS8(OPCCR) & 0x13u) <= 1 && (SYS8(SOPCCR) & 0x11u) == 0 &&
           ((div >> 24) & DIV_MASK) <= 3u && (!LEGACY || ((div >> 28) & DIV_MASK) <= 1u);
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    if (address != BASE || identify().size == 0 || !ready_for_programming()) {
        return INVALID;
    }
    return operation == 3 || clock_available() ? 0 : CLOCK_ERROR;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return ready_for_programming() ? 0 : CONTROLLER_ERROR;
}

static int wait16(uint32_t address, uint16_t mask, uint16_t want)
{
    for (unsigned count = 0; count < 4096; ++count) {
        if ((REG16(address) & mask) == want) {
            return 1;
        }
    }
    return 0;
}

static int select_clock(uint8_t clock)
{
    SYS8(SCKSCR) = clock;
    for (unsigned count = 0; count < 4096; ++count) {
        if ((SYS8(SCKSCR) & 7u) == clock) {
            __asm__ volatile ("dsb\nisb" ::: "memory");
            return 1;
        }
    }
    return 0;
}

struct Controller {
    uint32_t dividers, ccache;
    uint16_t cache, protection, frequency;
    uint8_t source, moco, system_lock, write_permission;
};

static int restore_clock(const struct Controller *saved)
{
    if (!LEGACY) {
        REG32(SYS + SCKDIVCR) = saved->dividers;
        (void)REG32(SYS + SCKDIVCR);
    }
    const int restored = select_clock(saved->source);
    if (restored) {
        SYS8(MOCOCR) = saved->moco;
    }
    REG16(SYS + PRCR) = 0xa500u | saved->system_lock;
    return restored;
}

static int prepare_clock(struct Controller *saved)
{
    saved->dividers = REG32(SYS + SCKDIVCR);
    saved->source = SYS8(SCKSCR) & 7u;
    saved->moco = SYS8(MOCOCR);
    saved->system_lock = (uint8_t)REG16(SYS + PRCR);
    REG16(SYS + PRCR) = 0xa500u | saved->system_lock | 1u;
    if (saved->moco & 1u) {
        SYS8(MOCOCR) = 0;
        /* Delay for MOCO to stabilize even at the highest supported CPU frequency. */
        for (unsigned i = 0; i < 1024; ++i) {
            __asm__ volatile ("nop");
        }
    }
    if ((SYS8(MOCOCR) & 1u) || !select_clock(1)) {
        restore_clock(saved);
        return 0;
    }
    if (!LEGACY) {
        /* RA4C1/L1 require ICLK = FCLK at MOCO frequencies. */
        const uint32_t fck = MF4 ? ((saved->dividers >> 24) & DIV_MASK) : 1u;
        const uint32_t divider = fck << 28;
        REG32(SYS + SCKDIVCR) = (saved->dividers & ~DIV_FCK) | divider;
        if ((REG32(SYS + SCKDIVCR) & DIV_FCK) != divider) {
            restore_clock(saved);
            return 0;
        }
    }
    return 1;
}

static int wait_status(uint32_t bit, uint32_t value, uint32_t count)
{
    for (; count != 0; --count) {
        if ((F32(FSTATR) & bit) == value) {
            return 1;
        }
    }
    return 0;
}

static uint32_t finish_command(void)
{
    if (!wait_status(READY, READY, 5000000)) {
        return TIMEOUT;
    }
    return (F32(FSTATR) & ERRORS) || (F8(FASTAT) & LOCKED) ? CONTROLLER_ERROR : 0;
}

static uint32_t leave(struct Part part, const struct Controller *saved, uint32_t status)
{
    if (status != 0 && F16(FENTRYR) == 1) {
        if (status == TIMEOUT) {
            REG8(CMD) = 0xb3;
            if (!wait_status(READY, READY, 250000)) {
                return TIMEOUT;
            }
        }
        if (F32(FSTATR) & ILLEGAL) {
            (void)F8(FASTAT);
            F8(FASTAT) = 0;
        }
        REG8(CMD) = 0x50;
    }
    F16(FENTRYR) = 0xaa00;
    if (!wait16(FACI + FENTRYR, UINT16_MAX, 0)) {
        return CONTROLLER_ERROR;
    }
    if (!LEGACY) {
        F16(FMEPROT) = 0xd900u | saved->protection;
    }
    F16(FPCKAR) = 0x1e00u | saved->frequency;
    if (!MF4) {
        SYS8(FWEPROR) = saved->write_permission;
        REG16(FCACHEIV) = 1;
    } else {
        REG8(PFBER) = (uint8_t)saved->cache;
    }
    const int cache_ok = MF4 || wait16(FCACHEIV, 1, 0);
    if (LEGACY && cache_ok) {
        REG16(FCACHEE) = saved->cache;
    }
    if (part.ccache) {
        REG32(CCACHE_FLUSH) = 1;
        unsigned count = 0;
        while ((REG32(CCACHE_FLUSH) & 1u) && count < 4096) {
            ++count;
        }
        if (count == 4096) {
            status = CONTROLLER_ERROR;
        } else {
            REG32(CCACHE) = saved->ccache;
        }
    }
    if (RA8) {
        __asm__ volatile ("dsb" ::: "memory");
        REG32(0xe000ef50u) = 0; /* ICIALLU */
    }
    __asm__ volatile ("dsb\nisb" ::: "memory");
    return restore_clock(saved) && cache_ok ? status : CONTROLLER_ERROR;
}

static uint32_t enter(struct Part part, struct Controller *saved)
{
    if (!ready_for_programming()) {
        return CONTROLLER_ERROR;
    }
    if (!clock_available() || !prepare_clock(saved)) {
        return CLOCK_ERROR;
    }
    saved->write_permission = MF4 ? 0 : SYS8(FWEPROR) & 3u;
    saved->frequency = F16(FPCKAR) & 0xffu;
    saved->protection = LEGACY ? 0 : F16(FMEPROT) & 1u;
    saved->cache = LEGACY ? REG16(FCACHEE) : MF4 ? REG8(PFBER) : 0;
    saved->ccache = part.ccache ? REG32(CCACHE) : 0;
    if (LEGACY) {
        REG16(FCACHEE) = 0;
    } else if (MF4) {
        REG8(PFBER) = 0;
    }
    if (part.ccache) {
        REG32(CCACHE) = 0;
    }
    const uint32_t mhz = 8u >> (LEGACY ? (saved->dividers >> 28) & 7u :
                               MF4 ? (saved->dividers >> 24) & 7u : 1u);
    if (!MF4) {
        SYS8(FWEPROR) = 1;
    }
    F16(FPCKAR) = 0x1e00u | mhz;
    if ((!MF4 && (SYS8(FWEPROR) & 3u) != 1) || (F16(FPCKAR) & 0xffu) != mhz) {
        return leave(part, saved, CONTROLLER_ERROR);
    }
    if (!LEGACY) {
        F16(FMEPROT) = 0xd900;
    }
    __asm__ volatile ("dsb\nisb" ::: "memory");
    F16(FENTRYR) = 0xaa01;
    return wait16(FACI + FENTRYR, UINT16_MAX, 1) ? 0 : leave(part, saved, CONTROLLER_ERROR);
}

uint32_t EraseSector(uint32_t address)
{
    const struct Part part = identify();
    const uint32_t size = block_size(address);
    if ((address & (size - 1u)) || !in_range(part, address, size)) {
        return INVALID;
    }
    if (!window_allows(address, size)) {
        return PROTECTED;
    }
    struct Controller saved;
    const uint32_t status = enter(part, &saved);
    if (status != 0) {
        return status;
    }
    F32(FSADDR) = address;
    REG8(CMD) = 0x20;
    REG8(CMD) = 0xd0;
    return leave(part, &saved, finish_command());
}

static uint32_t program_line(uint32_t address, const uint16_t *data)
{
    F32(FSADDR) = address;
    REG8(CMD) = 0xe8;
    REG8(CMD) = LINE / 2;
    for (unsigned i = 0; i < LINE / 2; ++i) {
        REG16(CMD) = data[i];
        if (!MF4 && !wait_status(DBFULL, 0, 50000)) {
            return TIMEOUT;
        }
    }
    REG8(CMD) = 0xd0;
    return finish_command();
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint16_t *data)
{
    const struct Part part = identify();
    if (!data || ((address | size) & (LINE - 1u)) || ((uintptr_t)data & 1u) ||
        !in_range(part, address, size) || size > CHUNK - (address & (CHUNK - 1u))) {
        return INVALID;
    }
    if (!window_allows(address, size)) {
        return PROTECTED;
    }
    struct Controller saved;
    uint32_t status = enter(part, &saved);
    if (status != 0) {
        return status;
    }
    for (uint32_t offset = 0; status == 0 && offset < size; offset += LINE, data += LINE / 2) {
        for (unsigned i = 0; i < LINE / 2; ++i) {
            if (data[i] != UINT16_MAX) {
                status = program_line(address + offset, data);
                break;
            }
        }
    }
    return leave(part, &saved, status);
}

__attribute__((section(".flash_device"))) const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t base, size, page_size, reserved;
    uint8_t erased;
    uint32_t program_ms, erase_ms;
    struct { uint32_t size, offset; } sectors[MF4 ? 2 : 3];
} FlashDevice = {
    0x0101, FLASH_NAME, 1, BASE, MAX_SIZE, CHUNK, 0, 0xff, 2000, 6000,
    {
        {SMALL, 0},
#if HP_KIND != 3
        {LARGE, SMALL_REGION},
#endif
        {UINT32_MAX, UINT32_MAX},
    },
};
