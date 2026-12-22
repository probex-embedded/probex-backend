/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef PROBER_FLASHLOADER_ABI_H
#define PROBER_FLASHLOADER_ABI_H

#include <stddef.h>
#include <stdint.h>

/* Little-endian bytes "PFLA" when stored by an RV32/RV64 target. */
#define PROBER_FLASHLOADER_MAGIC 0x414C4650UL
#define PROBER_FLASHLOADER_ABI_MAJOR 1U
#define PROBER_FLASHLOADER_ABI_MINOR 0U

#define PROBER_FLASHLOADER_CAP_INIT          (1UL << 0)
#define PROBER_FLASHLOADER_CAP_ERASE_RANGE   (1UL << 1)
#define PROBER_FLASHLOADER_CAP_PROGRAM       (1UL << 2)
#define PROBER_FLASHLOADER_CAP_VERIFY_RANGE  (1UL << 3)
#define PROBER_FLASHLOADER_CAP_FINISH        (1UL << 4)
#define PROBER_FLASHLOADER_CAP_CRC32_IEEE    (1UL << 5)
#define PROBER_FLASHLOADER_CAP_STRICT_COMPARE (1UL << 6)

#define PROBER_FLASHLOADER_REQUEST_NONE 0UL

typedef enum probex_flashloader_command {
    PROBER_FLASHLOADER_COMMAND_NONE = 0,
    PROBER_FLASHLOADER_COMMAND_INIT = 1,
    PROBER_FLASHLOADER_COMMAND_ERASE_RANGE = 2,
    PROBER_FLASHLOADER_COMMAND_PROGRAM = 3,
    PROBER_FLASHLOADER_COMMAND_VERIFY_RANGE = 4,
    PROBER_FLASHLOADER_COMMAND_FINISH = 5,
} probex_flashloader_command_t;

typedef enum probex_flashloader_state {
    PROBER_FLASHLOADER_STATE_RESET = 0,
    PROBER_FLASHLOADER_STATE_READY = 1,
    PROBER_FLASHLOADER_STATE_RUNNING = 2,
    PROBER_FLASHLOADER_STATE_DONE = 3,
    PROBER_FLASHLOADER_STATE_FAILED = 4,
    PROBER_FLASHLOADER_STATE_RECOVERY_REQUIRED = 5,
} probex_flashloader_state_t;

typedef enum probex_flashloader_result {
    PROBER_FLASHLOADER_RESULT_OK = 0,
    PROBER_FLASHLOADER_RESULT_INVALID_ABI = 1,
    PROBER_FLASHLOADER_RESULT_INVALID_COMMAND = 2,
    PROBER_FLASHLOADER_RESULT_INVALID_STATE = 3,
    PROBER_FLASHLOADER_RESULT_INVALID_RANGE = 4,
    PROBER_FLASHLOADER_RESULT_BUFFER_FAULT = 5,
    PROBER_FLASHLOADER_RESULT_TIMEOUT = 6,
    PROBER_FLASHLOADER_RESULT_CANCELLED = 7,
    PROBER_FLASHLOADER_RESULT_TARGET_ERROR = 8,
    PROBER_FLASHLOADER_RESULT_VERIFY_MISMATCH = 9,
    PROBER_FLASHLOADER_RESULT_INTERNAL_ERROR = 10,
} probex_flashloader_result_t;

typedef enum probex_flashloader_digest {
    PROBER_FLASHLOADER_DIGEST_NONE = 0,
    /* CRC-32/ISO-HDLC: poly 0x04C11DB7, reflected, init/final XOR 0xFFFFFFFF. */
    PROBER_FLASHLOADER_DIGEST_CRC32_IEEE = 1,
    PROBER_FLASHLOADER_DIGEST_SHA256 = 2,
    PROBER_FLASHLOADER_DIGEST_STRICT_COMPARE = 3,
} probex_flashloader_digest_t;

/*
 * Fixed-width little-endian mailbox shared by host/probe and target loader.
 *
 * Host-owned request fields:
 *   magic through data_capacity, plus digest_kind/digest_size/digest_words when
 *   VERIFY_RANGE supplies an expected digest.
 *
 * Loader-owned response fields:
 *   state, capabilities, result through failure_address, digest output, and
 *   all geometry fields. The loader writes state last when completing a command.
 *
 * A host reuses one resident loader, mailbox, and data buffer for a session. It
 * writes a new monotonically changing sequence value for each blocking command,
 * starts the loader entry point, and treats ebreak as transport completion. It
 * accepts the response only when sequence is unchanged and state is DONE or
 * FAILED. RECOVERY_REQUIRED forbids further flash commands until target reset.
 *
 * Addresses are split into low/high words to keep the ABI naturally aligned and
 * identical on RV32 and RV64. P0 commands use lengths no larger than UINT32_MAX.
 */
typedef struct probex_flashloader_mailbox {
    uint32_t magic;                    /* 0x00 */
    uint16_t abi_major;                /* 0x04 */
    uint16_t abi_minor;                /* 0x06 */
    uint32_t mailbox_size;             /* 0x08 */
    uint32_t sequence;                 /* 0x0c */
    uint32_t command;                  /* 0x10 */
    uint32_t state;                    /* 0x14 */
    uint32_t request_flags;            /* 0x18 */
    uint32_t capabilities;             /* 0x1c */
    uint32_t flash_address_low;        /* 0x20 */
    uint32_t flash_address_high;       /* 0x24 */
    uint32_t length;                   /* 0x28 */
    uint32_t data_address_low;         /* 0x2c */
    uint32_t data_address_high;        /* 0x30 */
    uint32_t data_capacity;            /* 0x34 */
    uint32_t result;                   /* 0x38 */
    uint32_t target_status;            /* 0x3c */
    uint32_t bytes_processed;          /* 0x40 */
    uint32_t heartbeat;                /* 0x44 */
    uint32_t failure_address_low;      /* 0x48 */
    uint32_t failure_address_high;     /* 0x4c */
    uint32_t digest_kind;              /* 0x50 */
    uint32_t digest_size;              /* 0x54 */
    uint32_t digest_words[8];          /* 0x58 */
    uint32_t flash_size_low;           /* 0x78 */
    uint32_t flash_size_high;          /* 0x7c */
    uint32_t page_size;                /* 0x80 */
    uint32_t program_alignment;        /* 0x84 */
    uint32_t sector_size;              /* 0x88 */
    uint32_t block_size;               /* 0x8c */
    uint32_t erase_value;              /* 0x90 */
    uint32_t reserved[3];              /* 0x94 */
} probex_flashloader_mailbox_t;

#if defined(__cplusplus)
static_assert(sizeof(probex_flashloader_mailbox_t) == 160U,
              "flashloader mailbox size changed");
static_assert(offsetof(probex_flashloader_mailbox_t, digest_words) == 0x58U,
              "flashloader digest offset changed");
static_assert(offsetof(probex_flashloader_mailbox_t, flash_size_low) == 0x78U,
              "flashloader geometry offset changed");
#else
_Static_assert(sizeof(probex_flashloader_mailbox_t) == 160U,
               "flashloader mailbox size changed");
_Static_assert(offsetof(probex_flashloader_mailbox_t, digest_words) == 0x58U,
               "flashloader digest offset changed");
_Static_assert(offsetof(probex_flashloader_mailbox_t, flash_size_low) == 0x78U,
               "flashloader geometry offset changed");
#endif

#endif
