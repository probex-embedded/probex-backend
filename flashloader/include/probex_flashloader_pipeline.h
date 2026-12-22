/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PROBER_FLASHLOADER_PIPELINE_H
#define PROBER_FLASHLOADER_PIPELINE_H

#include <stddef.h>
#include <stdint.h>

#define PROBER_FLASH_PIPELINE_MAGIC 0x474E4950UL
#define PROBER_FLASH_PIPELINE_ABI_VERSION 1UL
#define PROBER_FLASH_PIPELINE_STATE_RESET 0UL
#define PROBER_FLASH_PIPELINE_STATE_RUNNING 1UL
#define PROBER_FLASH_PIPELINE_STATE_DONE 2UL
#define PROBER_FLASH_PIPELINE_STATE_FAILED 3UL
#define PROBER_FLASH_PIPELINE_RESULT_CANCELLED 0xFFFFFF01UL
#define PROBER_FLASH_PIPELINE_RESULT_TIMEOUT 0xFFFFFF02UL

typedef struct probex_flash_pipeline_control {
    uint32_t magic;                    /* 0x00 */
    uint32_t abi_version;              /* 0x04 */
    volatile uint32_t state;           /* 0x08 */
    volatile uint32_t cancel;          /* 0x0c */
    volatile uint32_t completed_sectors; /* 0x10 */
    volatile uint32_t active_slot;     /* 0x14 */
    volatile uint32_t slot_sequence[2]; /* 0x18 */
    volatile uint32_t result;          /* 0x20 */
    volatile uint32_t heartbeat;       /* 0x24 */
    volatile uint32_t failure_sector;  /* 0x28 */
    uint32_t reserved[5];              /* 0x2c */
} probex_flash_pipeline_control_t;

#if defined(__cplusplus)
static_assert(sizeof(probex_flash_pipeline_control_t) == 64U,
              "pipeline control size changed");
static_assert(offsetof(probex_flash_pipeline_control_t, slot_sequence) == 0x18U,
              "pipeline slot-sequence offset changed");
#else
_Static_assert(sizeof(probex_flash_pipeline_control_t) == 64U,
               "pipeline control size changed");
_Static_assert(offsetof(probex_flash_pipeline_control_t, slot_sequence) == 0x18U,
               "pipeline slot-sequence offset changed");
#endif

#endif
