/* SPDX-License-Identifier: BSD-3-Clause */
/* RM0486 XSPI, RCC, GPIO and PWR registers, and the Macronix 1S-1S-1 command set. */
#include "stm32n657xx.h"
#include <stdbool.h>
#include <stdint.h>

enum {
    FLASH_BASE = 0x70000000u,
    PAGE_SIZE = 256,
    SECTOR_SIZE = 64 * 1024,
    DEVICE_BITS = FLASH_SIZE == (64u << 20) ? 25 : 26,
    RX = XSPI_CR_FMODE_0,
    MAPPED = XSPI_CR_FMODE_0 | XSPI_CR_FMODE_1,
    COMMAND = XSPI_CCR_IMODE_0,
    ADDRESS = XSPI_CCR_ADMODE_0 | XSPI_CCR_ADSIZE,
    DATA = XSPI_CCR_DMODE_0,
    READ_ID = 0x9f,
    READ_STATUS = 0x05,
    READ_SECURITY = 0x2b,
    WRITE_DISABLE = 0x04,
    WRITE_ENABLE = 0x06,
    READ_4B = 0x13,
    PROGRAM_4B = 0x12,
    ERASE_64K_4B = 0xdc,
    STATUS_WIP = 1,
    STATUS_WEL = 2,
    STATUS_BLOCK_PROTECTED = 0x3c,
    SECURITY_PROGRAM_FAILED = 0x20,
    SECURITY_ERASE_FAILED = 0x40,
};

static void set_bits(volatile uint32_t *reg, uint32_t mask, uint32_t value)
{
    *reg = (*reg & ~mask) | value;
}

static bool wait_idle(void)
{
    for (unsigned n = 0; n < 100000; ++n) {
        if (!(XSPI2_S->SR & XSPI_SR_BUSY)) {
            return true;
        }
    }
    return false;
}

static bool wait_transfer(uint32_t event)
{
    for (unsigned n = 0; n < 100000; ++n) {
        uint32_t status = XSPI2_S->SR;
        if (status & XSPI_SR_TEF) {
            break;
        }
        if (status & event) {
            return true;
        }
    }
    return false;
}

static bool command_start(uint8_t opcode, bool addressed, uint32_t offset, unsigned count, bool read)
{
    if (!wait_idle()) {
        return false;
    }
    XSPI2_S->FCR = XSPI_FCR_CTCF | XSPI_FCR_CTEF;
    set_bits(&XSPI2_S->CR, XSPI_CR_FMODE, read ? RX : 0);
    if (count) {
        XSPI2_S->DLR = count - 1;
    }
    XSPI2_S->CCR = COMMAND | (addressed ? ADDRESS : 0) | (count ? DATA : 0);
    XSPI2_S->IR = opcode;
    if (addressed) {
        XSPI2_S->AR = offset;
    }
    return true;
}

static bool read_register(uint8_t opcode, uint8_t *bytes, unsigned count)
{
    if (!command_start(opcode, false, 0, count, true)) {
        return false;
    }
    volatile uint8_t *fifo = (volatile uint8_t *)&XSPI2_S->DR;
    for (unsigned i = 0; i < count; ++i) {
        if (!wait_transfer(XSPI_SR_FTF | XSPI_SR_TCF)) {
            return false;
        }
        bytes[i] = *fifo;
    }
    return wait_transfer(XSPI_SR_TCF);
}

static bool write_enable(void)
{
    uint8_t status;
    if (!read_register(READ_STATUS, &status, 1) ||
        (status & (STATUS_WIP | STATUS_BLOCK_PROTECTED))) {
        return false;
    }
    return command_start(WRITE_ENABLE, false, 0, 0, false) &&
           wait_transfer(XSPI_SR_TCF) &&
           read_register(READ_STATUS, &status, 1) &&
           (status & (STATUS_WIP | STATUS_WEL | STATUS_BLOCK_PROTECTED)) == STATUS_WEL;
}

static bool wait_flash_ready(uint8_t failure)
{
    for (unsigned n = 0; n < 4000000; ++n) {
        uint8_t status;
        if (!read_register(READ_STATUS, &status, 1)) {
            return false;
        }
        if (!(status & STATUS_WIP)) {
            uint8_t security;
            return !(status & STATUS_WEL) &&
                   read_register(READ_SECURITY, &security, 1) &&
                   !(security & failure);
        }
    }
    return false;
}

static void configure_pins(void)
{
    /* MB1939 and MB1940 both route XSPI2 CS, CLK and IO0..7 to port N, AF9. */
    const uint32_t pins = 0x0f7fu;
    for (unsigned pin = 0; pin != 12; ++pin) {
        if (!(pins & (1u << pin))) {
            continue;
        }
        unsigned af = (pin % 8) * 4;
        set_bits(&GPION_S->AFR[pin / 8], 15u << af, 9u << af);
        set_bits(&GPION_S->OSPEEDR, 3u << (pin * 2), 1u << (pin * 2));
        set_bits(&GPION_S->PUPDR, 3u << (pin * 2), 0);
        GPION_S->OTYPER &= ~(1u << pin);
        set_bits(&GPION_S->MODER, 3u << (pin * 2), 2u << (pin * 2));
    }
}

uint32_t Init(uint32_t address, uint32_t clock, uint32_t operation)
{
    (void)clock;
    if (address != FLASH_BASE || operation < 1 || operation > 3) {
        return 1;
    }
    RCC_S->AHB4ENR |= RCC_AHB4ENR_PWREN | RCC_AHB4ENR_GPIONEN;
    RCC_S->AHB5ENR |= RCC_AHB5ENR_XSPI2EN | RCC_AHB5ENR_XSPIMEN;
    (void)RCC_S->AHB5ENR;
    if (XSPIM_S->CR & (XSPIM_CR_MUXEN | XSPIM_CR_MODE | XSPIM_CR_CSSEL_OVR_EN)) {
        /* The board uses the default independent port and chip select. */
        return 1;
    }
    PWR_S->SVMCR3 |= PWR_SVMCR3_VDDIO3SV | PWR_SVMCR3_VDDIO3VRSEL;
    RCC_S->AHB5RSTSR = RCC_AHB5RSTR_XSPI2RST;
    (void)RCC_S->AHB5RSTR;
    RCC_S->AHB5RSTCR = RCC_AHB5RSTR_XSPI2RST;
    /* Select HCLK and divide it by 16. No PLL or core clock changes needed. */
    RCC_S->CCIPR6 &= ~RCC_CCIPR6_XSPI2SEL;
    XSPI2_S->DCR1 = XSPI_DCR1_MTYP_0 | (DEVICE_BITS << XSPI_DCR1_DEVSIZE_Pos) |
                  (2u << XSPI_DCR1_CSHT_Pos);
    XSPI2_S->DCR2 = 15u << XSPI_DCR2_PRESCALER_Pos;
    XSPI2_S->CR = XSPI_CR_EN;
    configure_pins();

    uint8_t id[3];
    if (!read_register(READ_ID, id, sizeof(id)) ||
        ((uint32_t)id[0] << 16 | (uint32_t)id[1] << 8 | id[2]) != JEDEC_ID) {
        XSPI2_S->CR = 0;
        return 2;
    }
    if (operation == 3) {
        if (!wait_idle()) {
            return 1;
        }
        set_bits(&XSPI2_S->CR, XSPI_CR_FMODE, 0);
        XSPI2_S->CCR = COMMAND | ADDRESS | DATA;
        XSPI2_S->IR = READ_4B;
        XSPI2_S->WCCR = 0;
        set_bits(&XSPI2_S->CR, XSPI_CR_FMODE, MAPPED);
    }
    return 0;
}

uint32_t UnInit(uint32_t operation)
{
    uint32_t result = 0;
    XSPI2_S->CR |= XSPI_CR_ABORT;
    if (!wait_idle()) {
        return 1;
    }
    if (operation != 3) {
        uint8_t status;
        if (!read_register(READ_STATUS, &status, 1)) {
            result = 1;
        } else if ((status & STATUS_WEL) &&
                   !(command_start(WRITE_DISABLE, false, 0, 0, false) &&
                     wait_transfer(XSPI_SR_TCF) && wait_idle())) {
            result = 1;
        }
    }
    XSPI2_S->CR = 0;
    return result;
}

uint32_t EraseSector(uint32_t address)
{
    uint32_t offset = address - FLASH_BASE;
    if (offset >= FLASH_SIZE || offset % SECTOR_SIZE) {
        return 1;
    }
    return !(write_enable() && command_start(ERASE_64K_4B, true, offset, 0, false) &&
             wait_transfer(XSPI_SR_TCF) && wait_flash_ready(SECURITY_ERASE_FAILED));
}

uint32_t ProgramPage(uint32_t address, uint32_t size, const uint8_t *bytes)
{
    uint32_t offset = address - FLASH_BASE;
    if (!bytes || offset >= FLASH_SIZE || size == 0 || size > PAGE_SIZE - offset % PAGE_SIZE) {
        return 1;
    }
    if (!write_enable() || !command_start(PROGRAM_4B, true, offset, size, false)) {
        return 1;
    }
    volatile uint8_t *fifo = (volatile uint8_t *)&XSPI2_S->DR;
    for (uint32_t i = 0; i < size; ++i) {
        if (!wait_transfer(XSPI_SR_FTF)) {
            return 1;
        }
        *fifo = bytes[i];
    }
    return !(wait_transfer(XSPI_SR_TCF) && wait_flash_ready(SECURITY_PROGRAM_FAILED));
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
    0x0101, FLASH_LABEL, 5, FLASH_BASE, FLASH_SIZE, PAGE_SIZE, 0,
    0xff, 1000, 6000, {{SECTOR_SIZE, 0}, {UINT32_MAX, UINT32_MAX}},
};
