/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PROBER_FLASHLOADER_COMPRESSION_H
#define PROBER_FLASHLOADER_COMPRESSION_H

#include <stddef.h>
#include <stdint.h>

#define PROBER_FLASH_COMPRESSED_MAGIC 0x43504950UL
#define PROBER_FLASH_COMPRESSED_ABI_VERSION 1UL
#define PROBER_FLASH_COMPRESSED_STATE_RUNNING 1UL
#define PROBER_FLASH_COMPRESSED_STATE_DONE 2UL
#define PROBER_FLASH_COMPRESSED_STATE_FAILED 3UL
#define PROBER_FLASH_COMPRESSED_ENCODING_RAW 0UL
#define PROBER_FLASH_COMPRESSED_ENCODING_PACKBITS 1UL
#define PROBER_FLASH_COMPRESSED_ENCODING_LZ4_BLOCK 2UL
#define PROBER_FLASH_COMPRESSED_RESULT_CANCELLED 0xFFFFFF01UL
#define PROBER_FLASH_COMPRESSED_RESULT_TIMEOUT 0xFFFFFF02UL
#define PROBER_FLASH_COMPRESSED_RESULT_DECODE 0xFFFFFF03UL

typedef struct probex_flash_compressed_control {
    uint32_t magic;                       /* 0x00 */
    uint32_t abi_version;                 /* 0x04 */
    volatile uint32_t state;              /* 0x08 */
    volatile uint32_t cancel;             /* 0x0c */
    volatile uint32_t completed_sectors;  /* 0x10 */
    volatile uint32_t active_slot;        /* 0x14 */
    volatile uint32_t slot_sequence[2];   /* 0x18 */
    volatile uint32_t slot_size[2];       /* 0x20 */
    volatile uint32_t slot_encoding[2];   /* 0x28 */
    volatile uint32_t result;             /* 0x30 */
    volatile uint32_t heartbeat;          /* 0x34 */
    volatile uint32_t failure_sector;     /* 0x38 */
    uint32_t wait_limit;                  /* 0x3c */
    volatile uint32_t raw_bytes;          /* 0x40 */
    volatile uint32_t wire_bytes;         /* 0x44 */
    uint32_t reserved[2];                 /* 0x48 */
} probex_flash_compressed_control_t;

#if defined(__cplusplus)
static_assert(sizeof(probex_flash_compressed_control_t) == 80U,
              "compressed control size changed");
#else
_Static_assert(sizeof(probex_flash_compressed_control_t) == 80U,
               "compressed control size changed");
#endif

#endif
