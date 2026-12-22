/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PROBER_FLASHLOADER_ERASE_H
#define PROBER_FLASHLOADER_ERASE_H

#include <stdbool.h>
#include <stdint.h>

static inline bool probex_flashloader_has_complete_block(uint32_t remaining,
                                                          uint32_t block_size)
{
    return block_size != 0U && remaining >= block_size;
}

#endif
