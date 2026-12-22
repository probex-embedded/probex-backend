/* SPDX-License-Identifier: BSD-3-Clause */
/* STM32H7RS XSPI2/NCS1 wiring from STM32CubeH7RS and NOR commands from
 * the STM32Cube Macronix component and Macronix AN1073. */
#include <stdbool.h>
#include "../cortex-m7-cache.h"

enum {
    BASE = 0x70000000, SECTOR = 4096, PAGE = 256,
    DBG_ID = 0x5c001000, NVSR = 0x52002200,
    XSPI = 0x5200a000, XSPIM = 0x5200b400, MCE2 = 0x5200bc00,
    GPIO = 0x58023400, PWR_CSR2 = 0x5802480c, RCC = 0x58024400,
    AHB4ENR = 0x140, AHB5ENR = 0x134, CCIPR1 = 0x4c,
    GPIO_EN = 1u << 13, XSPI_EN = 1u << 12, XSPIM_EN = 1u << 14,
    MUX_MASK = 0x13, PWR_XSPIM2 = 1u << 15, CLOCK_SELECT = 3u << 6,
    CR = 0x00, DCR1 = 0x08, DCR2 = 0x0c, DCR3 = 0x10, DCR4 = 0x14,
    SR = 0x20, FCR = 0x24, DLR = 0x40, AR = 0x48, DR = 0x50,
    CCR = 0x100, TCR = 0x108, IR = 0x110, WCCR = 0x180,
    ENABLE = 1, ABORT = 2, RX = 1u << 28, MAPPED = 3u << 28,
    DONE = 2, FIFO_READY = 4, TRANSFER_ERROR = 1, BUSY = 1u << 5,
    IDTR = 1u << 3, OPCODE_16 = 1u << 4, ADDTR = 1u << 11, ADDRESS_32 = 3u << 12,
    DDTR = 1u << 27, DQS = 1u << 29, DHQC = 1u << 28,
    RDID = 0x9f, RDSR = 0x05, RDSCUR = 0x2b, RDCR2 = 0x71, WREN = 0x06, WRDI = 0x04,
    READ4 = 0x13, OPI_READ = 0xec, DTR_READ = 0xee, ERASE4K = 0x21, PROGRAM = 0x12,
    WIP = 1, WEL = 2, BLOCK_PROTECTED = 0x3c, NOR_SUSPENDED = 0x0c,
    PROGRAM_FAILED = 0x20, ERASE_FAILED = 0x40,
    BAD_TARGET = 1, TRANSFER_FAILED = 2, PROTECTED = 3, WRONG_NOR = 4,
    DEVICE_SIZE = FLASH_SIZE == (32u << 20) ? 24 : 26,
};

enum Protocol { SPI, OCTAL_STR, OCTAL_DTR };

struct State {
    uint32_t ahb4, ahb5, kernel, power;
    uint32_t cr, dcr1, dcr2, dcr3, dcr4, dlr, ar, ccr, tcr, ir, wccr;
    uint32_t pins[6];
    uint32_t cache;
    enum Protocol protocol;
    bool controller_saved, pins_saved, cache_saved;
};

/* CMSIS FLM passes the relocated PrgData base in r9. */
__attribute__((used, section(".probex_static"))) static struct State scratch;

static struct State *state(void)
{
    struct State *result;
    __asm__("mov %0, r9" : "=r"(result));
    return result;
}

#define X(offset) REG32(XSPI + (offset))
#define R(offset) REG32(RCC + (offset))
#define G(offset) REG32(GPIO + (offset))

static void set_bits(volatile uint32_t *reg, uint32_t mask, uint32_t value)
{
    *reg = (*reg & ~mask) | value;
}

static bool wait_idle(void)
{
    for (unsigned i = 0; i < 200000u; ++i) {
        if (!(X(SR) & BUSY) && !(X(CR) & ABORT)) {
            return true;
        }
    }
    return false;
}

static bool wait_for(uint32_t event)
{
    for (unsigned i = 0; i < 200000u; ++i) {
        const uint32_t status = X(SR);
        if (status & TRANSFER_ERROR) {
            return false;
        }
        if (status & event) {
            return true;
        }
    }
    return false;
}

static uint32_t frame(enum Protocol protocol, bool address, bool data, bool receive)
{
    const bool octal = protocol != SPI;
    const bool dtr = protocol == OCTAL_DTR;
    const uint32_t lines = octal ? 4u : 1u;
    return lines | (octal ? OPCODE_16 : 0) | (dtr ? IDTR : 0) |
        (address ? (lines << 8) | ADDRESS_32 | (dtr ? ADDTR : 0) : 0) |
        (data ? (lines << 24) | (dtr ? DDTR | (receive ? DQS : 0) : 0) : 0);
}

static uint32_t instruction(enum Protocol protocol, uint8_t opcode)
{
    return protocol == SPI ? opcode : (uint32_t)opcode << 8 | (opcode ^ 0xffu);
}

static bool transfer(enum Protocol protocol, uint8_t opcode, bool addressed, uint32_t address,
                     unsigned dummy, uint8_t *input, const uint8_t *output, uint32_t count)
{
    if (!wait_idle()) {
        return false;
    }
    X(FCR) = DONE | TRANSFER_ERROR;
    X(CR) = ENABLE | (input ? RX : 0);
    if (count) {
        X(DLR) = count - 1u;
    }
    X(TCR) = dummy | (protocol == OCTAL_DTR ? DHQC : 0);
    X(CCR) = frame(protocol, addressed, count != 0, input != 0);
    X(IR) = instruction(protocol, opcode);
    if (addressed) {
        X(AR) = address;
    }
    volatile uint8_t *fifo = (volatile uint8_t *)(uintptr_t)(XSPI + DR);
    for (uint32_t i = 0; i < count; ++i) {
        if (!wait_for(FIFO_READY | (input ? DONE : 0))) {
            return false;
        }
        if (input) {
            input[i] = *fifo;
        } else {
            *fifo = output[i];
        }
    }
    return wait_for(DONE);
}

static unsigned register_dummy(enum Protocol protocol)
{
    return protocol == SPI ? 0u : (protocol == OCTAL_STR ? 4u : 5u);
}

static bool read_id(enum Protocol protocol, unsigned dummy)
{
    const unsigned step = protocol == OCTAL_DTR ? 2u : 1u;
    uint8_t bytes[6];
    if (!transfer(protocol, RDID, protocol != SPI, 0, dummy, bytes, 0, 3u * step)) {
        return false;
    }
    const uint32_t id = (uint32_t)bytes[0] << 16 | (uint32_t)bytes[step] << 8 | bytes[2u * step];
    return id == JEDEC_ID;
}

static bool read_register(enum Protocol protocol, uint8_t opcode, uint32_t address, uint8_t *value)
{
    uint8_t bytes[2];
    const uint32_t count = protocol == OCTAL_DTR ? 2u : 1u;
    if (!transfer(protocol, opcode, protocol != SPI || opcode == RDCR2,
                  address, register_dummy(protocol), bytes, 0, count)) {
        return false;
    }
    *value = bytes[0];
    return true;
}

static bool ready(enum Protocol protocol, uint8_t *status)
{
    for (unsigned i = 0; i < 300000u; ++i) {
        if (!read_register(protocol, RDSR, 0, status)) {
            return false;
        }
        if (!(*status & WIP)) {
            return true;
        }
    }
    return false;
}

static bool write_enable(enum Protocol protocol)
{
    uint8_t status;
    return transfer(protocol, WREN, false, 0, 0, 0, 0, 0) &&
        read_register(protocol, RDSR, 0, &status) &&
        (status & (WIP | WEL | BLOCK_PROTECTED)) == WEL;
}

static bool complete(enum Protocol protocol, uint8_t failure)
{
    uint8_t status, security;
    return ready(protocol, &status) && !(status & WEL) &&
        read_register(protocol, RDSCUR, 0, &security) && !(security & failure);
}

static void save_controller(struct State *s)
{
    s->cr = X(CR);
    s->dcr1 = X(DCR1);
    s->dcr2 = X(DCR2);
    s->dcr3 = X(DCR3);
    s->dcr4 = X(DCR4);
    s->dlr = X(DLR);
    s->ar = X(AR);
    s->ccr = X(CCR);
    s->tcr = X(TCR);
    s->ir = X(IR);
    s->wccr = X(WCCR);
    s->controller_saved = true;
}

static void configure_pins(struct State *s)
{
    s->pins[0] = G(0);
    s->pins[1] = G(4);
    s->pins[2] = G(8);
    s->pins[3] = G(12);
    s->pins[4] = G(0x20);
    s->pins[5] = G(0x24);
    s->pins_saved = true;
    /* PN0–PN6 and PN8–PN11, all AF9. Leave the PSRAM and other pins alone. */
    set_bits(&G(4), 0x0f7f, 0);
    set_bits(&G(8), 0x00ff3fff, 0x00551555);
    set_bits(&G(12), 0x00ff3fff, 1u << 2);
    set_bits(&G(0x20), 0x0fffffff, 0x09999999);
    set_bits(&G(0x24), 0x0000ffff, 0x00009999);
    set_bits(&G(0), 0x00ff3fff, 0x00aa2aaa);
}

static void restore_cache(const struct State *s, bool invalidate)
{
    if (invalidate) {
        REG32(ICIALLU) = 0;
        sync();
    }
    if (s->cache_saved && (s->cache & DC)) {
        REG32(SCB_CCR) = s->cache;
        sync();
    }
}

static uint32_t restore(struct State *s, uint32_t result, bool invalidate_cache)
{
    if (s->controller_saved) {
        if (X(CR) & ENABLE) {
            X(CR) |= ABORT;
            if (!wait_idle()) {
                restore_cache(s, invalidate_cache);
                return TRANSFER_FAILED;
            }
        }
        X(CR) = 0;
        X(DCR1) = s->dcr1;
        X(DCR2) = s->dcr2;
        X(DCR3) = s->dcr3;
        X(DCR4) = s->dcr4;
        X(DLR) = s->dlr;
        X(AR) = s->ar;
        X(TCR) = s->tcr;
        X(CCR) = s->ccr;
        X(IR) = s->ir;
        X(WCCR) = s->wccr;
        set_bits(&R(CCIPR1), CLOCK_SELECT, s->kernel & CLOCK_SELECT);
    }
    if (s->pins_saved) {
        G(0) = s->pins[0];
        G(4) = s->pins[1];
        G(8) = s->pins[2];
        G(12) = s->pins[3];
        G(0x20) = s->pins[4];
        G(0x24) = s->pins[5];
        set_bits(&REG32(PWR_CSR2), PWR_XSPIM2, s->power & PWR_XSPIM2);
    }
    if (s->controller_saved) {
        X(CR) = s->cr;
    }
    set_bits(&R(AHB4ENR), GPIO_EN, s->ahb4 & GPIO_EN);
    set_bits(&R(AHB5ENR), XSPI_EN | XSPIM_EN, s->ahb5 & (XSPI_EN | XSPIM_EN));
    sync();
    restore_cache(s, invalidate_cache);
    return result;
}

static bool encrypted_window(void)
{
    for (unsigned i = 0; i < 4; ++i) {
        if (REG32(MCE2 + 0x40u + 0x10u * i) & 1u) {
            return true;
        }
    }
    return false;
}

static bool map_read(enum Protocol protocol)
{
    uint8_t config = 0;
    if (protocol != SPI && !read_register(protocol, RDCR2, 0x300, &config)) {
        return false;
    }
    if (!wait_idle()) {
        return false;
    }
    const unsigned dummy = protocol == SPI ? 0 : 20u - 2u * (config & 7u);
    const uint8_t command = protocol == SPI ? READ4 : (protocol == OCTAL_STR ? OPI_READ : DTR_READ);
    X(CR) = ENABLE;
    X(TCR) = dummy | (protocol == OCTAL_DTR ? DHQC : 0);
    X(CCR) = frame(protocol, true, true, true);
    X(IR) = instruction(protocol, command);
    X(WCCR) = 0;
    X(CR) = ENABLE | MAPPED;
    sync();
    return true;
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    if (address != BASE || operation < 1 || operation > 3 ||
        (REG32(DBG_ID) & 0xfffu) != 0x485 || (REG32(NVSR) & 0xffu) != 0xb4) {
        return BAD_TARGET;
    }
    struct State *s = state();
    s->controller_saved = s->pins_saved = s->cache_saved = false;
    s->ahb4 = R(AHB4ENR);
    s->ahb5 = R(AHB5ENR);
    R(AHB5ENR) |= XSPI_EN | XSPIM_EN;
    (void)R(AHB5ENR);
    if ((REG32(XSPIM) & MUX_MASK) || encrypted_window()) {
        return restore(s, PROTECTED, false);
    }
    const uint32_t cr = X(CR);
    if ((cr & MAPPED) == MAPPED && (cr & ENABLE)) {
        X(CR) = cr | ABORT;
    }
    if (!wait_idle()) {
        return restore(s, TRANSFER_FAILED, false);
    }
    save_controller(s);
    s->cr = cr & ~ABORT;
    s->kernel = R(CCIPR1);
    s->power = REG32(PWR_CSR2);
    s->cache = suspend_dcache();
    s->cache_saved = true;

    R(AHB4ENR) |= GPIO_EN;
    (void)R(AHB4ENR);
    REG32(PWR_CSR2) |= PWR_XSPIM2;
    configure_pins(s);
    X(CR) = 0;
    R(CCIPR1) &= ~CLOCK_SELECT;
    /* HCLK / 32 keeps the pins within the conservative low-speed setup. */
    X(DCR1) = (1u << 24) | (DEVICE_SIZE << 16) | (3u << 8);
    X(DCR2) = 31;
    X(DCR3) = 0;
    X(DCR4) = 0;
    X(CR) = ENABLE;

    s->protocol = SPI;
    while (!read_id(s->protocol, register_dummy(s->protocol))) {
        X(CR) |= ABORT;
        if (!wait_idle()) {
            return restore(s, TRANSFER_FAILED, false);
        }
        if (s->protocol == OCTAL_DTR) {
            /* The STM32Cube DTR-ID path uses four dummy cycles. */
            if (!read_id(OCTAL_DTR, 4)) {
                return restore(s, WRONG_NOR, false);
            }
            break;
        }
        ++s->protocol;
    }
    uint8_t status, security;
    if (!ready(s->protocol, &status) || !read_register(s->protocol, RDSCUR, 0, &security)) {
        return restore(s, TRANSFER_FAILED, false);
    }
    if ((security & (NOR_SUSPENDED | 1u)) ||
        (operation != 3 && ((status & (BLOCK_PROTECTED | WEL)) ||
                            (security & (PROGRAM_FAILED | ERASE_FAILED))))) {
        return restore(s, PROTECTED, false);
    }
    if (operation == 3 && !map_read(s->protocol)) {
        return restore(s, TRANSFER_FAILED, false);
    }
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    struct State *s = state();
    uint32_t result = 0;
    if (operation != 3) {
        uint8_t status;
        if (!ready(s->protocol, &status)) {
            result = TRANSFER_FAILED;
        } else if ((status & WEL) &&
                   !transfer(s->protocol, WRDI, false, 0, 0, 0, 0, 0)) {
            result = TRANSFER_FAILED;
        }
    }
    return restore(s, result, operation != 3);
}

uint32_t EraseSector(uint32_t address)
{
    const uint32_t offset = address - BASE;
    if (offset >= FLASH_SIZE || offset % SECTOR) {
        return BAD_TARGET;
    }
    const enum Protocol protocol = state()->protocol;
    return write_enable(protocol) &&
        transfer(protocol, ERASE4K, true, offset, 0, 0, 0, 0) &&
        complete(protocol, ERASE_FAILED) ? 0 : TRANSFER_FAILED;
}

uint32_t ProgramPage(uint32_t address, uint32_t count, const uint8_t *bytes)
{
    const uint32_t offset = address - BASE;
    if (!bytes || offset >= FLASH_SIZE || !count || count > PAGE - offset % PAGE) {
        return BAD_TARGET;
    }
    const enum Protocol protocol = state()->protocol;
    if (protocol == OCTAL_DTR && ((offset | count) & 1u)) {
        return BAD_TARGET;
    }
    return write_enable(protocol) &&
        transfer(protocol, PROGRAM, true, offset, 0, 0, bytes, count) &&
        complete(protocol, PROGRAM_FAILED) ? 0 : TRANSFER_FAILED;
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
    0x0101, FLASH_NAME, 5, BASE, FLASH_SIZE, PAGE, 0,
    0xff, 1000, 5000, {{SECTOR, 0}, {UINT32_MAX, UINT32_MAX}},
};
