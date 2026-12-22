/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PROBER_FLASHLOADER_RUNTIME_H
#define PROBER_FLASHLOADER_RUNTIME_H
#include <stdint.h>

/* Exported only after flash_init has completed auto_config and normalized
 * clk_freq_for_non_read_cmd. No pointer into borrowed loader RAM is exported.
 * Function addresses refer to the target's BootROM, not to this loader image. */
#define PROBER_FLASH_RUNTIME_MAGIC 0x31585046u /* FPX1 */
#define PROBER_FLASH_RUNTIME_ABI 1u
#define PROBER_FLASH_RUNTIME_CONFIG_SIZE 256u
typedef struct {
    uint32_t magic, abi, size, rom_version, driver_version;
    uint32_t controller_base, flash_base, channel, hybrid;
    uint32_t erase_fn, program_fn, read_fn;
    uint8_t config[PROBER_FLASH_RUNTIME_CONFIG_SIZE];
} probex_flash_runtime_t;
_Static_assert(sizeof(probex_flash_runtime_t) == 304, "runtime export ABI changed");
#endif
