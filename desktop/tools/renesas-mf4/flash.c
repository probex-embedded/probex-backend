/* SPDX-License-Identifier: BSD-3-Clause */
/* Code Flash command sequences follow the Renesas FSP r_flash_lp driver.
 * Copyright (c) 2020-2026 Renesas Electronics Corporation and/or its affiliates.
 */
#include <stdint.h>

enum {
    RA0 = 0, RA0E3 = 1, RA2 = 2, RA2L2 = 3, RA2A2 = 4, RA2A1 = 5, RA4_MF3 = 6,
    IS_RA0 = RA_TARGET <= RA0E3, MF3 = RA_TARGET >= RA2A1,
    FACI = 0x407ec000, SYS = 0x4001e000, CPUID = 0xe000ed00u,
    PNR = IS_RA0 ? 0x01011080 : RA_TARGET == RA2L2 ? 0x01011120 : 0x01001c10,
    FPMCR = 0x100, FASR = 0x104, FSARL = 0x108, FSARH = 0x110, FCR = 0x114,
    FEARL = 0x118, FEARH = 0x120, FRESETR = 0x124, FSTATR1 = 0x12c,
    FWBL0 = 0x130, FWBH0 = 0x138, FWBL1 = 0x140, FWBH1 = 0x144, FPR = 0x180, FAWSMR = 0x1c8,
    FAWEMR = 0x1d0, FISR = 0x1d8, FEXCR = 0x1dc, FSTATR2 = 0x1f0,
    FENTRYR = IS_RA0 ? 0x21a : MF3 ? 0x3fb2 : 0x3fb0, PFBER = 0x3fc8, FBKPGCR = 0x3fd0,
    FMIFRT = 0x407fb19c, FCACHEE = 0x4001c100, FCACHEIV = 0x4001c104,
    PRCR = IS_RA0 ? 0x8fe : 0x3fe, MOCOCR = IS_RA0 ? 0x809 : 0x38,
    MOCODIV = 0x819, HOCODIV = 0x818, FOCOSCR = 0x820, FMAINSCR = 0x821,
    ICLKSCR = 0x823, SCKDIVCR = 0x20, SCKSCR = 0x26, OPCCR = 0xa0, SOPCCR = 0xaa,
    READY = 0x40, PROCESSING = 0x80, FLASH_ERRORS = 0x17,
    WINDOW_MASK = MF3 ? 0xfff : 0x7ff, WINDOW_UNIT = MF3 ? 1024 : 2048,
    BLOCK = 2048, LINE = MF3 ? 8 : 4, CHUNK = 128, MAX_SIZE = 512 * 1024,
    INVALID = 1, TIMEOUT = 2, COMMAND_ERROR = 3, PROTECTED = 4, CLOCK_ERROR = 5,
};

#define REG8(address) (*(volatile uint8_t *)(uintptr_t)(address))
#define REG16(address) (*(volatile uint16_t *)(uintptr_t)(address))
#define REG32(address) (*(volatile uint32_t *)(uintptr_t)(address))
#define F8(offset) REG8(FACI + (offset))
#define F16(offset) REG16(FACI + (offset))
#define SYS8(offset) REG8(SYS + (offset))

static uint32_t capacity(void)
{
    if (((REG32(CPUID) >> 4) & 0xfffu) != (RA_TARGET == RA4_MF3 ? 0xc24 : 0xd20)) {
        return 0;
    }
    if (MF3) {
        /* MF3's factory table stores the part number in normal ASCII order. */
        const uint32_t root = REG32(FMIFRT);
        if (root != 0x01003c00 || REG32(root + 0x24) != 0x41463752u) {
            return 0;
        }
        const uint32_t series = REG32(root + 0x28) & 0xffffffu;
        const uint8_t density = (uint8_t)REG32(root + 0x2c);
        if (RA_TARGET == RA2A1 ? series == 0x314132u : series == 0x314d34u) {
            return density == 'B' ? 256 * 1024u : 0;
        }
        return RA_TARGET == RA4_MF3 && series == 0x315734u && density == 'D' ? 512 * 1024u : 0;
    }
    /* PNR stores the 13-character product number backwards in the low bytes. */
    const uint32_t family = REG32(PNR + 4);
    if (REG32(PNR + 8) != (IS_RA0 ? 0x37464130u : 0x37464132u) ||
        (REG32(PNR + 12) & 0xffu) != 'R') {
        return 0;
    }
    const uint32_t series = family >> 16;
    const int supported = RA_TARGET == RA0 ? series == 0x4531 || series == 0x4532 || series == 0x4c31 :
                          RA_TARGET == RA0E3 ? series == 0x4533 :
                          RA_TARGET == RA2L2 ? series == 0x4c32 :
                          RA_TARGET == RA2A2 ? series == 0x4132 :
                          series == 0x4531 || series == 0x4532 || series == 0x4533 ||
                          series == 0x4c31 || series == 0x5431;
    if (!supported) {
        return 0;
    }
    const uint8_t density = (uint8_t)family;
    if (density >= '3' && density <= '9' && (density & 1u)) {
        return (16 * 1024u) << ((density - '3') / 2u);
    }
    return density == 'B' ? 256 * 1024u : density == 'D' ? 512 * 1024u : 0;
}

static int in_range(uint32_t address, uint32_t size)
{
    const uint32_t limit = capacity();
    return address < limit && size != 0 && size <= limit - address;
}

static uint32_t clock_mhz(void)
{
    if (IS_RA0) {
        /* Validate the clock tree before changing any selectors. */
        const uint32_t main = SYS8(FMAINSCR) & 3u;
        const uint32_t iclk = SYS8(ICLKSCR) & 3u;
        if ((main != 0 && main != 3) || iclk != 0) {
            return 0;
        }
        if (RA_TARGET == RA0E3) {
            /* RA0E3 uses a fixed 32 MHz HOCO and has no MOCO. */
            const uint32_t div = SYS8(HOCODIV) & 7u;
            return main == 0 && div <= 5 ? 32u >> div : 0;
        }
        const uint32_t foco = SYS8(FOCOSCR) & 3u;
        return foco == 0 || foco == 3 ? 4u >> (SYS8(MOCODIV) & 3u) : 0;
    }
    const uint32_t div = REG32(SYS + SCKDIVCR);
    const uint32_t mhz = 8u >> ((div >> (MF3 ? 28 : 24)) & 7u);
    const uint8_t power = SYS8(OPCCR) & 0x13u;
    return (!MF3 || ((div >> 24) & 7u) <= 3u) && (SYS8(SOPCCR) & 0x11u) == 0 &&
           (power <= 1 || (power == 3 && mhz == 1)) ? mhz : 0;
}

static void delay_us(uint32_t us)
{
    /* The NOP and loop overhead make this conservative at the supported clock rates. */
    for (uint32_t i = us * 32u; i != 0; --i) {
        __asm__ volatile ("nop");
    }
}

static int sync_clock(uint32_t offset, uint8_t value)
{
    SYS8(offset) = value;
    const uint8_t mask = IS_RA0 ? 3 : 7;
    const uint8_t ready = IS_RA0 && value ? 3 : value;
    for (unsigned i = 0; i < 1024; ++i) {
        if ((SYS8(offset) & mask) == ready) {
            return 1;
        }
    }
    return 0;
}

struct Clock {
    uint8_t protection, moco, upstream, source;
};

static int restore_clock(const struct Clock *saved)
{
    if (RA_TARGET == RA0E3) {
        return 1;
    }
    int restored = sync_clock(IS_RA0 ? FMAINSCR : SCKSCR, saved->source);
    if (IS_RA0 && restored) {
        restored = sync_clock(FOCOSCR, saved->upstream);
    }
    if (restored) {
        SYS8(MOCOCR) = saved->moco;
    }
    REG16(SYS + PRCR) = 0xa500u | saved->protection;
    __asm__ volatile ("dsb\nisb" ::: "memory");
    return restored;
}

static int enter_clock(struct Clock *saved)
{
    if (RA_TARGET == RA0E3) {
        return 1;
    }
    saved->protection = (uint8_t)REG16(SYS + PRCR);
    saved->moco = SYS8(MOCOCR);
    saved->upstream = IS_RA0 ? SYS8(FOCOSCR) & 1u : 0;
    saved->source = IS_RA0 ? SYS8(FMAINSCR) & 1u : SYS8(SCKSCR) & 7u;
    REG16(SYS + PRCR) = 0xa500u | saved->protection | 1u;
    SYS8(MOCOCR) = 0;
    delay_us(2);
    if ((SYS8(MOCOCR) & 1u) == 0 && (!IS_RA0 || sync_clock(FOCOSCR, 1)) &&
        sync_clock(IS_RA0 ? FMAINSCR : SCKSCR, IS_RA0 ? 0 : 1)) {
        return 1;
    }
    restore_clock(saved);
    return 0;
}

static int controller_idle(void)
{
    return F16(FENTRYR) == 0 && (F8(FCR) & PROCESSING) == 0 &&
           (F8(FEXCR) & PROCESSING) == 0 && (F8(FASR) & 1u) == 0 &&
           (RA_TARGET != RA2A2 || (F16(FBKPGCR) & 1u) == 0);
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    if (address != 0 || capacity() == 0 || !controller_idle()) {
        return INVALID;
    }
    return operation != 3 && clock_mhz() == 0 ? CLOCK_ERROR : 0;
}

uint32_t UnInit(uint32_t operation)
{
    (void)operation;
    return controller_idle() ? 0 : COMMAND_ERROR;
}

static uint32_t check_window(uint32_t address, uint32_t size)
{
    if (((address | size) & (BLOCK - 1)) != 0 || !in_range(address, size)) {
        return INVALID;
    }
    const uint32_t start = (F16(FAWSMR) & WINDOW_MASK) * WINDOW_UNIT;
    const uint32_t end = (F16(FAWEMR) & WINDOW_MASK) * WINDOW_UNIT;
    return start == end || (address >= start && address + size <= end) ? 0 : PROTECTED;
}

uint32_t ProbeXCheckRange(uint32_t address, uint32_t size)
{
    /* RA0 read protection can return erased bytes when the contents are unreadable. */
    if (IS_RA0 && (REG32(0x00000404) & (1u << 28)) == 0) {
        return PROTECTED;
    }
    return check_window(address, size);
}

static int set_mode(uint8_t mode)
{
    F8(FPR) = 0xa5;
    F8(FPMCR) = mode;
    F8(FPMCR) = (uint8_t)~mode;
    F8(FPMCR) = mode;
    return F8(FPMCR) == mode;
}

struct Controller {
    struct Clock clock;
    uint32_t timeout;
    uint8_t settings, prefetch;
};

static uint32_t leave_programming(const struct Controller *saved, uint32_t status)
{
    if (status != 0) {
        F8(FRESETR) = 1;
        F8(FRESETR) = 0;
    }
    F8(FISR) = saved->settings;
    if (MF3) {
        set_mode(0x92);
        delay_us(3);
        set_mode(0x12);
    }
    const int read_mode = set_mode(0x08);
    delay_us(MF3 ? 6 : 16);
    F16(FENTRYR) = 0xaa00;
    const int left = F16(FENTRYR) == 0;
    if (!IS_RA0 && !MF3 && left) {
        F8(PFBER) = saved->prefetch;
    }
    int cache_restored = 1;
    if (MF3 && left) {
        REG16(FCACHEIV) = 1;
        cache_restored = 0;
        for (unsigned polls = 0; polls < 4096; ++polls) {
            if ((REG16(FCACHEIV) & 1u) == 0) {
                REG16(FCACHEE) = saved->prefetch;
                cache_restored = 1;
                break;
            }
        }
    }
    const int clock_restored = restore_clock(&saved->clock);
    return read_mode && left && clock_restored && cache_restored ? status : COMMAND_ERROR;
}

static uint32_t enter_programming(struct Controller *saved)
{
    const uint32_t mhz = clock_mhz();
    if (mhz == 0 || !controller_idle() || !enter_clock(&saved->clock)) {
        return CLOCK_ERROR;
    }
    const uint32_t cpu_mhz = MF3 ? 8u >> ((REG32(SYS + SCKDIVCR) >> 24) & 7u) : mhz;
    saved->timeout = cpu_mhz * 140000u;
    saved->settings = F8(FISR);
    saved->prefetch = IS_RA0 ? 0 : MF3 ? (uint8_t)REG16(FCACHEE) : F8(PFBER);
    if (MF3) {
        REG16(FCACHEE) = 0;
        __asm__ volatile ("dsb\nisb" ::: "memory");
    } else if (!IS_RA0) {
        F8(PFBER) = 0;
        __asm__ volatile ("dsb\nisb" ::: "memory");
    }
    F16(FENTRYR) = 0xaa01;
    if (F16(FENTRYR) != 1) {
        if (MF3) {
            REG16(FCACHEE) = saved->prefetch;
        } else if (!IS_RA0) {
            F8(PFBER) = saved->prefetch;
        }
        restore_clock(&saved->clock);
        return COMMAND_ERROR;
    }
    if (!set_mode(MF3 ? 0x12 : 0x02)) {
        return leave_programming(saved, COMMAND_ERROR);
    }
    delay_us(3);
    if (MF3) {
        const uint8_t lvpe = (SYS8(OPCCR) & 3u) == 0 ? 0 : 0x40;
        if (!set_mode(0x92 | lvpe) || !set_mode(0x82 | lvpe)) {
            return leave_programming(saved, COMMAND_ERROR);
        }
        delay_us(lvpe ? 4 : 6);
    }
    const uint8_t settings = (saved->settings & 0xc0u) | (uint8_t)(mhz - 1u);
    F8(FISR) = settings;
    return F8(FISR) == settings ? 0 : leave_programming(saved, COMMAND_ERROR);
}

static int wait_ready(uint32_t budget, uint8_t state)
{
    for (uint32_t i = 0; i < budget; ++i) {
        if ((F8(FSTATR1) & READY) == state) {
            return 1;
        }
    }
    return 0;
}

static uint32_t command(uint8_t value, uint32_t timeout)
{
    F8(FCR) = value;
    if (!wait_ready(timeout, READY)) {
        return TIMEOUT;
    }
    if (!MF3) {
        F8(FCR) = value & (uint8_t)~PROCESSING;
    }
    F8(FCR) = 0;
    if (!wait_ready(timeout, 0)) {
        return TIMEOUT;
    }
    const uint32_t status = MF3 ? F16(FSTATR2) : F8(FSTATR2);
    return status & FLASH_ERRORS ? COMMAND_ERROR : 0;
}

static void start_address(uint32_t address)
{
    F16(FSARH) = (uint16_t)(address >> 16);
    F16(FSARL) = (uint16_t)address;
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t legal = check_window(address, BLOCK);
    if (legal != 0) {
        return legal;
    }
    struct Controller saved;
    const uint32_t status = enter_programming(&saved);
    if (status != 0) {
        return status;
    }
    start_address(address);
    const uint32_t end = address + BLOCK - 1;
    F16(FEARH) = (uint16_t)(end >> 16);
    F16(FEARL) = (uint16_t)end;
    return leave_programming(&saved, command(0x84, saved.timeout));
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint32_t *data)
{
    if (!data || ((address | size) & (LINE - 1)) != 0 || ((uintptr_t)data & 3u) != 0 ||
        !in_range(address, size) || size > CHUNK - (address & (CHUNK - 1))) {
        return INVALID;
    }
    const uint32_t legal = check_window(address & ~(BLOCK - 1u), BLOCK);
    if (legal != 0) {
        return legal;
    }
    struct Controller saved;
    uint32_t status = enter_programming(&saved);
    if (status != 0) {
        return status;
    }
    for (uint32_t i = 0; status == 0 && i < size; i += LINE, data += LINE / 4) {
        const uint32_t value = *data;
        const uint32_t second = MF3 ? data[1] : UINT32_MAX;
        if (value != UINT32_MAX || second != UINT32_MAX) {
            start_address(address + i);
            F16(FWBL0) = (uint16_t)value;
            F16(FWBH0) = (uint16_t)(value >> 16);
            if (MF3) {
                F16(FWBL1) = (uint16_t)second;
                F16(FWBH1) = (uint16_t)(second >> 16);
            }
            status = command(0x81, saved.timeout);
        }
    }
    return leave_programming(&saved, status);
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
    0x0101, FLASH_NAME, 1, 0, MAX_SIZE, CHUNK, 0, 0xff, 2000, 2000,
    {{BLOCK, 0}, {UINT32_MAX, UINT32_MAX}},
};
