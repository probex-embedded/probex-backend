/* SPDX-License-Identifier: BSD-3-Clause */
#include <assert.h>
#include <stdint.h>
#include <string.h>

uint32_t code_init(uint32_t base, uint32_t size, uint32_t density);
uint32_t code_info(uint32_t base, uint32_t *info);
uint32_t code_erase(uint32_t base, uint32_t offset, uint32_t length);
uint32_t code_program(uint32_t base, uint32_t offset, const uint32_t *data, uint32_t length);
uint32_t code_read(uint32_t base, uint8_t *data, uint32_t offset, uint32_t length);
uint32_t code_deinit(void);

enum {
    BASE = 0x08000000, PAGE = 1024, LK = 0x80, ERRIE = 1 << 10, ENDF = 1 << 5,
};
static uint8_t flash[128 * PAGE];
static uint32_t density;
static uint32_t control;
static uint32_t page_address;
static uint32_t status;
static unsigned key_count;
static unsigned erased_pages;
static unsigned programmed_words;
static unsigned busy_reads;

uint32_t read_word(uint32_t address)
{
    switch (address) {
        case 0x1ffff7e0: return density;
        case 0x4002200c:
            if (busy_reads > 0U) {
                --busy_reads;
                return 1U;
            }
            return status;
        case 0x40022010: return control;
        case 0x4002201c: return 0;
        case 0x40022020: return UINT32_MAX;
        default: assert(0); return 0;
    }
}

uint8_t read_byte(uint32_t address)
{
    assert(address >= BASE && address - BASE < (density & 0xffffU) * PAGE);
    return flash[address - BASE];
}

void write_word(uint32_t address, uint32_t value)
{
    assert(busy_reads == 0U);
    switch (address) {
        case 0x40022004:
            assert(key_count < 2U);
            assert(value == (key_count++ == 0U ? 0x45670123U : 0xcdef89abU));
            if (key_count == 2U) {
                control &= ~LK;
            }
            return;
        case 0x4002200c:
            status &= ~value;
            return;
        case 0x40022010:
            if (value == 0x42U) {
                assert(control == 0x02U && page_address >= BASE && (page_address - BASE) % PAGE == 0U);
                memset(&flash[page_address - BASE], 0xff, PAGE);
                ++erased_pages;
                busy_reads = 2U;
                status = ENDF;
                value &= ~0x40U;
            }
            control = value;
            return;
        case 0x40022014:
            page_address = value;
            return;
        default:
            assert(address >= BASE && address % 4U == 0U && address - BASE + 4U <= (density & 0xffffU) * PAGE);
            assert(control == 1U);
            for (unsigned byte = 0U; byte < 4U; ++byte) {
                assert(flash[address - BASE + byte] == 0xffU);
                flash[address - BASE + byte] = (uint8_t)(value >> (8U * byte));
            }
            ++programmed_words;
            busy_reads = 2U;
            status = ENDF;
    }
}

int main(void)
{
    static const uint32_t geometries[] = { 0x00060010U, 0x000a0020U, 0x00140040U, 0x00200080U };
    for (unsigned variant = 0U; variant < sizeof(geometries) / sizeof(geometries[0]); ++variant) {
        density = geometries[variant];
        uint32_t size = (density & 0xffffU) * PAGE;
        uint32_t info[4];
        control = LK | ERRIE;
        key_count = erased_pages = programmed_words = 0U;
        memset(flash, 0x5a, sizeof(flash));
        assert(code_init(BASE, size, density) == 0U);
        assert(code_info(BASE, info) == 0U);
        assert(info[0] == size && info[1] == PAGE && info[2] == PAGE && info[3] == PAGE);

        /* Cross a 4 KiB protection group, while leaving the pages on both sides intact. */
        assert(code_erase(BASE, 3U * PAGE, 2U * PAGE) == 0U);
        assert(erased_pages == 2U && key_count == 2U);
        const uint32_t data[] = { 0x87654321U, UINT32_MAX, 0x1234abcdU };
        uint8_t found[sizeof(data)];
        const uint8_t expected[] = { 0x21U, 0x43U, 0x65U, 0x87U, 0xffU, 0xffU,
                                    0xffU, 0xffU, 0xcdU, 0xabU, 0x34U, 0x12U };
        assert(code_program(BASE, 4U * PAGE - 4U, data, sizeof(data)) == 0U);
        assert(programmed_words == 2U && code_read(BASE, found, 4U * PAGE - 4U, sizeof(found)) == 0U);
        assert(memcmp(found, expected, sizeof(expected)) == 0);
        assert(flash[3U * PAGE - 1U] == 0x5aU && flash[5U * PAGE] == 0x5aU);
        assert(code_deinit() == 0U && control == (LK | ERRIE));
    }
    return 0;
}
