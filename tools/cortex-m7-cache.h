/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PROBEX_CORTEX_M7_CACHE_H
#define PROBEX_CORTEX_M7_CACHE_H

#include <stdint.h>

enum {
    SCB_CCR = 0xe000ed14u, CCSIDR = 0xe000ed80u, CSSELR = 0xe000ed84u,
    ICIALLU = 0xe000ef50u, DCCISW = 0xe000ef74u, DC = 1 << 16,
};

#define REG32(a) (*(volatile uint32_t *)(uintptr_t)(a))

static void sync(void)
{
    __asm__ volatile ("dsb\nisb" ::: "memory");
}

/* Phase code, stack and buffer reside in DTCM. Cleaning the D-cache before
 * programming preserves application SRAM and prevents coalesced Flash writes. */
static uint32_t suspend_dcache(void)
{
    const uint32_t control = REG32(SCB_CCR);
    if (control & DC) {
        const uint32_t selected = REG32(CSSELR);
        REG32(CSSELR) = 0;
        sync();
        const uint32_t geometry = REG32(CCSIDR);
        const uint32_t ways = (geometry >> 3) & 0x3ffu;
        const uint32_t way_shift = ways ? (uint32_t)__builtin_clz(ways) : 0;
        const uint32_t set_shift = (geometry & 7u) + 4u;
        const uint32_t sets = (geometry >> 13) & 0x7fffu;
        REG32(SCB_CCR) = control & ~DC;
        sync();
        for (uint32_t set = 0; set <= sets; ++set) {
            for (uint32_t way = 0; way <= ways; ++way) {
                REG32(DCCISW) = (set << set_shift) | (way << way_shift);
            }
        }
        sync();
        REG32(CSSELR) = selected;
        sync();
    }
    return control;
}

#endif
