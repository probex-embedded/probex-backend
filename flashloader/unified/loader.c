/*
 * Copyright (c) 2021,2026 HPMicro
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "board.h"
#include "hpm_common.h"
#include "hpm_l1c_drv.h"
#include "hpm_romapi.h"
#include "../include/probex_flashloader_pipeline.h"
#include "../include/probex_flashloader_compression.h"
#include "../include/probex_flashloader_erase.h"
#include "../include/probex_flashloader_runtime.h"

#define XPI0_MEM_START (0x80000000UL)
#define XPI1_MEM_START (0x90000000UL)
#define XPI_USE_PORT_B_MASK (0x100)
#define XPI_USE_PORT_A_MASK (0)
#define XPI_USE_PORT_SHIFT (0x8)
#define HPM6200_FPU_WORKAROUND_ROM_VERSION (0x56010000UL)

#define ROMAPI_SUPPORTS_HYBRIDXPI() (((ROM_API_TABLE_ROOT->xpi_nor_driver_if->version >= 0x56010300)) \
        && (ROM_API_TABLE_ROOT->xpi_nor_driver_if->enable_hybrid_xpi != NULL))

typedef struct {
    uint32_t total_sz_in_bytes;
    uint32_t page_sz_in_bytes;
    uint32_t sector_sz_in_bytes;
    uint32_t block_sz_in_bytes;
} hpm_flash_info_t;

__attribute__ ((section(".flash_algo.data"))) xpi_nor_config_t nor_config;
__attribute__ ((section(".flash_algo.data"))) bool xpi_inited = false;
__attribute__ ((section(".flash_algo.data"))) uint32_t channel = xpi_channel_a1;
__attribute__ ((section(".flash_algo.data"))) XPI_Type *xpi_base;
__attribute__ ((section(".flash_algo.data"))) uint32_t flash_window_base;
__attribute__ ((section(".flash_algo.data"))) uint32_t checksum_buffer[64];
__attribute__ ((section(".flash_algo.data"))) uint32_t saved_mcache_ctl;
__attribute__ ((section(".flash_algo.data"))) bool cache_context_saved = false;
__attribute__ ((section(".flash_algo.data"))) uint32_t saved_mstatus;
__attribute__ ((section(".flash_algo.data"))) uint32_t saved_fcsr;
__attribute__ ((section(".flash_algo.data"))) bool fpu_workaround_context_saved = false;
/* Set before entering a blocking ROM erase and cleared only after it returns.
 * A debugger timeout can halt the hart inside BootROM; this state lets the
 * recovery entry wait on the same NOR status without assuming CPU halt means
 * the peripheral is idle. */
__attribute__ ((section(".flash_algo.data"))) bool erase_in_progress = false;
__attribute__ ((section(".flash_algo.data"))) uint32_t erase_wait_address = 0U;

__attribute__ ((section(".flash_algo.text"))) void refresh_device_size(XPI_Type *base, xpi_nor_config_option_t *option)
{
    volatile uint32_t *dev_size = (volatile uint32_t *)((uint32_t)base + 0x60);
    bool enable_channelb = false;
    if (option->header.words > 1) {
        enable_channelb = option->option1.connection_sel == xpi_nor_connection_sel_chnb_cs0;
    }
    if (enable_channelb) {
        dev_size[0] = 0;
        dev_size[1] = 0;
    }
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_init(uint32_t flash_base, uint32_t header, uint32_t opt0, uint32_t opt1, uint32_t xpi_base_addr)
{
    uint32_t i = 0;
    xpi_nor_config_option_t cfg_option;
    hpm_stat_t stat = status_success;

    xpi_base = (XPI_Type *)xpi_base_addr;
    flash_window_base = flash_base;
    if (xpi_inited) {
        return stat;
    }

    /* HPM6200 BootROM 0x56010000 requires this during auto_config().
     * Keep the workaround local to the loader and restore its CSR state in
     * flash_deinit(); it does not claim ownership of the application's FPRs. */
    if ((ROM_API_TABLE_ROOT->version == HPM6200_FPU_WORKAROUND_ROM_VERSION)
            && !fpu_workaround_context_saved) {
        saved_mstatus = enable_fpu();
        saved_fcsr = read_fcsr();
        write_fcsr(0);
        fpu_workaround_context_saved = true;
    }

    /* Preserve the application's architectural memory view before the
     * debugger temporarily disables D-cache for BootROM/XPI coherency. */
    if (!cache_context_saved) {
        saved_mcache_ctl = l1c_get_control();
        if (l1c_dc_is_enabled()) {
            l1c_dc_writeback_all();
        }
        l1c_dc_disable();
        cache_context_saved = true;
    }
    for (i = 0; i < sizeof(cfg_option); i++) {
        *((uint8_t *)&cfg_option + i) = 0;
    }
    for (i = 0; i < sizeof(nor_config); i++) {
        *((uint8_t *)&nor_config + i) = 0;
    }

    cfg_option.header.U = header;
    cfg_option.option0.U = opt0;
    cfg_option.option1.U = opt1;

    if (opt1 & XPI_USE_PORT_B_MASK) {
        channel = xpi_channel_b1;
    } else {
        channel = xpi_channel_a1;
    }

    stat = ROM_API_TABLE_ROOT->xpi_nor_driver_if->auto_config(xpi_base, &nor_config, &cfg_option);
    if (stat) {
        return stat;
    }

    if (ROMAPI_SUPPORTS_HYBRIDXPI()) {
        ROM_API_TABLE_ROOT->xpi_nor_driver_if->enable_hybrid_xpi(xpi_base);
    }

    refresh_device_size(xpi_base, &cfg_option);

    nor_config.device_info.clk_freq_for_non_read_cmd = 0;
    if (!xpi_inited) {
        xpi_inited = true;
    }
    return stat;
}

/* A stable host ABI for the tiny runtime. Export before deinit/restoring the
 * borrowed ILM; never recover nor_config by guessing a linked symbol address. */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_export_runtime(
        probex_flash_runtime_t *out, uint32_t capacity)
{
    _Static_assert(sizeof(xpi_nor_config_t) == PROBER_FLASH_RUNTIME_CONFIG_SIZE,
                   "SDK NOR configuration ABI changed");
    if (!xpi_inited || !out || capacity < sizeof(*out)) {
        return status_invalid_argument;
    }
    out->magic = PROBER_FLASH_RUNTIME_MAGIC;
    out->abi = PROBER_FLASH_RUNTIME_ABI;
    out->size = sizeof(*out);
    out->rom_version = ROM_API_TABLE_ROOT->version;
    out->driver_version = ROM_API_TABLE_ROOT->xpi_nor_driver_if->version;
    out->controller_base = (uint32_t)xpi_base;
    out->flash_base = flash_window_base;
    out->channel = channel;
    out->hybrid = ROMAPI_SUPPORTS_HYBRIDXPI() ? 1u : 0u;
    out->erase_fn = (uint32_t)ROM_API_TABLE_ROOT->xpi_nor_driver_if->erase;
    out->program_fn = (uint32_t)ROM_API_TABLE_ROOT->xpi_nor_driver_if->program;
    out->read_fn = (uint32_t)ROM_API_TABLE_ROOT->xpi_nor_driver_if->read;
    for (uint32_t i = 0; i < sizeof(out->config); ++i) {
        out->config[i] = ((const uint8_t *)&nor_config)[i];
    }
    return status_success;
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_erase(uint32_t flash_base, uint32_t address, uint32_t size)
{
    hpm_stat_t stat = status_success;
    uint32_t left, start, block_size, align;

    left = size;
    start = address;
    if (ROMAPI_SUPPORTS_HYBRIDXPI()) {
        start += flash_base;
    }
    block_size = nor_config.device_info.block_size_kbytes * 1024U;
    if (block_size == 0U) {
        return status_invalid_argument;
    }
    if (left >= block_size) {
        align = block_size - (start % block_size);
        if (align != block_size) {
            erase_wait_address = start;
            erase_in_progress = true;
            stat = ROM_API_TABLE_ROOT->xpi_nor_driver_if->erase(xpi_base, channel, &nor_config, start, align);
            erase_in_progress = false;
            if (stat != status_success) {
                return stat;
            }
            left -= align;
            start += align;
        }
        while (probex_flashloader_has_complete_block(left, block_size)) {
            erase_wait_address = start;
            erase_in_progress = true;
            stat = ROM_API_TABLE_ROOT->xpi_nor_driver_if->erase_block(xpi_base, channel, &nor_config, start);
            erase_in_progress = false;
            if (stat != status_success) {
                break;
            }
            left -= block_size;
            start += block_size;
        }
    }
    if ((stat == status_success) && left) {
        erase_wait_address = start;
        erase_in_progress = true;
        stat = ROM_API_TABLE_ROOT->xpi_nor_driver_if->erase(xpi_base, channel, &nor_config, start, left);
        erase_in_progress = false;
    }
    return stat;
}

/* Recovery is intentionally narrow: wait for the ROM/NOR busy state associated
 * with the erase that was interrupted. It does not reissue erase, reset XPI,
 * or claim that a second INIT is proof of quiescence. */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_recover_erase(
    uint32_t flash_base, uint32_t address)
{
    (void)flash_base;
    (void)address;
    if (!erase_in_progress) {
        return status_invalid_argument;
    }
    hpm_stat_t stat = ROM_API_TABLE_ROOT->xpi_nor_driver_if->wait_busy(
        xpi_base, channel, &nor_config, erase_wait_address);
    if (stat == status_success) {
        erase_in_progress = false;
    }
    return stat;
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_program(uint32_t flash_base, uint32_t address, uint32_t *buf, uint32_t size)
{
    hpm_stat_t stat;

    if (ROMAPI_SUPPORTS_HYBRIDXPI()) {
        address += flash_base;
    }
    stat = ROM_API_TABLE_ROOT->xpi_nor_driver_if->program(xpi_base, channel, &nor_config, buf, address, size);
    return stat;
}

/*
 * Experimental performance entry. The caller initially owns both buffers and
 * publishes a sector by writing slot_sequence[slot] = sector_index + 1 only
 * after the complete buffer is visible through SBA. This routine clears that
 * sequence after the blocking ROM program call, returning ownership to the
 * caller. Buffers must be uncached/coherent target RAM; that property is
 * target-qualified by the destructive HIL before this entry is enabled in a
 * production profile.
 */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_program_ping_pong(
    uint32_t flash_base,
    uint32_t address,
    probex_flash_pipeline_control_t *control,
    uint32_t *buffer_a,
    uint32_t *buffer_b,
    uint32_t sector_size,
    uint32_t sector_count,
    uint32_t wait_limit)
{
    uint32_t sector;
    uint32_t stat = status_success;
    uint32_t *buffers[2];

    if ((control == NULL) || (buffer_a == NULL) || (buffer_b == NULL) ||
        (sector_size == 0U) || (sector_count == 0U) || (wait_limit == 0U) ||
        (control->magic != PROBER_FLASH_PIPELINE_MAGIC) ||
        (control->abi_version != PROBER_FLASH_PIPELINE_ABI_VERSION)) {
        return status_invalid_argument;
    }

    buffers[0] = buffer_a;
    buffers[1] = buffer_b;
    control->result = status_success;
    control->completed_sectors = 0U;
    control->active_slot = 0U;
    control->heartbeat = 0U;
    control->failure_sector = UINT32_MAX;
    control->state = PROBER_FLASH_PIPELINE_STATE_RUNNING;
    __asm__ volatile ("fence rw, rw" ::: "memory");

    for (sector = 0U; sector < sector_count; ++sector) {
        uint32_t slot = sector & 1U;
        uint32_t waits = 0U;

        control->active_slot = slot;
        while (control->slot_sequence[slot] != (sector + 1U)) {
            if (control->cancel != 0U) {
                stat = PROBER_FLASH_PIPELINE_RESULT_CANCELLED;
                goto failed;
            }
            if (++waits >= wait_limit) {
                stat = PROBER_FLASH_PIPELINE_RESULT_TIMEOUT;
                goto failed;
            }
            ++control->heartbeat;
            __asm__ volatile ("fence r, r" ::: "memory");
        }

        __asm__ volatile ("fence rw, rw" ::: "memory");
        stat = flash_program(flash_base, address + sector * sector_size,
                             buffers[slot], sector_size);
        if (stat != status_success) {
            goto failed;
        }
        __asm__ volatile ("fence rw, rw" ::: "memory");
        control->completed_sectors = sector + 1U;
        control->slot_sequence[slot] = 0U;
        ++control->heartbeat;
    }

    control->state = PROBER_FLASH_PIPELINE_STATE_DONE;
    __asm__ volatile ("fence rw, rw" ::: "memory");
    return status_success;

failed:
    control->failure_sector = sector;
    control->result = stat;
    control->state = PROBER_FLASH_PIPELINE_STATE_FAILED;
    __asm__ volatile ("fence rw, rw" ::: "memory");
    return stat;
}

static uint32_t decode_packbits(const uint8_t *source, uint32_t source_size,
                                uint8_t *destination, uint32_t destination_size)
{
    uint32_t input = 0U;
    uint32_t output = 0U;

    while (input < source_size) {
        uint32_t token = source[input++];
        uint32_t count = (token & 0x7FU) + 1U;
        if ((token & 0x80U) != 0U) {
            uint8_t value;
            if ((input >= source_size) || (count > destination_size - output)) {
                return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
            }
            value = source[input++];
            while (count-- != 0U) {
                destination[output++] = value;
            }
        } else {
            if ((count > source_size - input) || (count > destination_size - output)) {
                return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
            }
            while (count-- != 0U) {
                destination[output++] = source[input++];
            }
        }
    }
    return (output == destination_size) ? status_success
                                        : PROBER_FLASH_COMPRESSED_RESULT_DECODE;
}

static uint32_t decode_lz4_block(const uint8_t *source, uint32_t source_size,
                                 uint8_t *destination, uint32_t destination_size)
{
    uint32_t input = 0U;
    uint32_t output = 0U;

    while (input < source_size) {
        uint32_t token = source[input++];
        uint32_t literal_size = token >> 4U;
        uint32_t match_size;
        uint32_t offset;

        if (literal_size == 15U) {
            uint32_t extension;
            do {
                if (input >= source_size) {
                    return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
                }
                extension = source[input++];
                if (literal_size > UINT32_MAX - extension) {
                    return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
                }
                literal_size += extension;
            } while (extension == 255U);
        }
        if ((literal_size > source_size - input) ||
            (literal_size > destination_size - output)) {
            return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
        }
        while (literal_size-- != 0U) {
            destination[output++] = source[input++];
        }
        if (input == source_size) {
            break;
        }
        if (source_size - input < 2U) {
            return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
        }
        offset = (uint32_t)source[input] | ((uint32_t)source[input + 1U] << 8U);
        input += 2U;
        if ((offset == 0U) || (offset > output)) {
            return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
        }
        match_size = (token & 0x0FU) + 4U;
        if ((token & 0x0FU) == 15U) {
            uint32_t extension;
            do {
                if (input >= source_size) {
                    return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
                }
                extension = source[input++];
                if (match_size > UINT32_MAX - extension) {
                    return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
                }
                match_size += extension;
            } while (extension == 255U);
        }
        if (match_size > destination_size - output) {
            return PROBER_FLASH_COMPRESSED_RESULT_DECODE;
        }
        while (match_size-- != 0U) {
            destination[output] = destination[output - offset];
            ++output;
        }
    }
    return ((input == source_size) && (output == destination_size))
               ? status_success
               : PROBER_FLASH_COMPRESSED_RESULT_DECODE;
}

/* Experimental raw/PackBits/LZ4 two-slot transport for low JTAG clocks. */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_program_ping_pong_compressed(
    uint32_t flash_base,
    uint32_t address,
    probex_flash_compressed_control_t *control,
    uint8_t *buffer_a,
    uint8_t *buffer_b,
    uint8_t *decode_buffer,
    uint32_t sector_size,
    uint32_t sector_count)
{
    uint8_t *buffers[2];
    uint32_t sector;
    uint32_t stat = status_success;

    if ((control == NULL) || (buffer_a == NULL) || (buffer_b == NULL) ||
        (decode_buffer == NULL) || (sector_size == 0U) || (sector_count == 0U) ||
        (control->wait_limit == 0U) ||
        (control->magic != PROBER_FLASH_COMPRESSED_MAGIC) ||
        (control->abi_version != PROBER_FLASH_COMPRESSED_ABI_VERSION)) {
        return status_invalid_argument;
    }
    buffers[0] = buffer_a;
    buffers[1] = buffer_b;
    control->result = status_success;
    control->completed_sectors = 0U;
    control->heartbeat = 0U;
    control->failure_sector = UINT32_MAX;
    control->raw_bytes = 0U;
    control->wire_bytes = 0U;
    control->state = PROBER_FLASH_COMPRESSED_STATE_RUNNING;
    __asm__ volatile ("fence rw, rw" ::: "memory");

    for (sector = 0U; sector < sector_count; ++sector) {
        uint32_t slot = sector & 1U;
        uint32_t waits = 0U;
        uint32_t encoded_size;
        uint32_t encoding;
        const uint8_t *program_buffer;

        control->active_slot = slot;
        while (control->slot_sequence[slot] != (sector + 1U)) {
            if (control->cancel != 0U) {
                stat = PROBER_FLASH_COMPRESSED_RESULT_CANCELLED;
                goto failed_compressed;
            }
            if (++waits >= control->wait_limit) {
                stat = PROBER_FLASH_COMPRESSED_RESULT_TIMEOUT;
                goto failed_compressed;
            }
            ++control->heartbeat;
            __asm__ volatile ("fence r, r" ::: "memory");
        }
        __asm__ volatile ("fence rw, rw" ::: "memory");
        encoded_size = control->slot_size[slot];
        encoding = control->slot_encoding[slot];
        if ((encoded_size == 0U) ||
            (encoded_size > sector_size + ((sector_size + 127U) / 128U))) {
            stat = PROBER_FLASH_COMPRESSED_RESULT_DECODE;
            goto failed_compressed;
        }
        if (encoding == PROBER_FLASH_COMPRESSED_ENCODING_RAW) {
            if (encoded_size != sector_size) {
                stat = PROBER_FLASH_COMPRESSED_RESULT_DECODE;
                goto failed_compressed;
            }
            program_buffer = buffers[slot];
        } else if (encoding == PROBER_FLASH_COMPRESSED_ENCODING_PACKBITS) {
            stat = decode_packbits(buffers[slot], encoded_size, decode_buffer,
                                   sector_size);
            if (stat != status_success) {
                goto failed_compressed;
            }
            program_buffer = decode_buffer;
        } else if (encoding == PROBER_FLASH_COMPRESSED_ENCODING_LZ4_BLOCK) {
            stat = decode_lz4_block(buffers[slot], encoded_size, decode_buffer,
                                    sector_size);
            if (stat != status_success) {
                goto failed_compressed;
            }
            program_buffer = decode_buffer;
        } else {
            stat = PROBER_FLASH_COMPRESSED_RESULT_DECODE;
            goto failed_compressed;
        }
        stat = flash_program(flash_base, address + sector * sector_size,
                             (uint32_t *)program_buffer, sector_size);
        if (stat != status_success) {
            goto failed_compressed;
        }
        control->raw_bytes += sector_size;
        control->wire_bytes += encoded_size;
        control->completed_sectors = sector + 1U;
        control->slot_sequence[slot] = 0U;
        ++control->heartbeat;
        __asm__ volatile ("fence rw, rw" ::: "memory");
    }
    control->state = PROBER_FLASH_COMPRESSED_STATE_DONE;
    __asm__ volatile ("fence rw, rw" ::: "memory");
    return status_success;

failed_compressed:
    control->failure_sector = sector;
    control->result = stat;
    control->state = PROBER_FLASH_COMPRESSED_STATE_FAILED;
    __asm__ volatile ("fence rw, rw" ::: "memory");
    return stat;
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_read(uint32_t flash_base, uint32_t *buf, uint32_t address, uint32_t size)
{
    hpm_stat_t stat;

    if (ROMAPI_SUPPORTS_HYBRIDXPI()) {
        address += flash_base;
    }
    stat = rom_xpi_nor_read(xpi_base, channel, &nor_config, buf, address, size);
    return stat;
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_get_info(uint32_t flash_base, hpm_flash_info_t *flash_info)
{
    if (!flash_info) {
        return status_invalid_argument;
    }

    flash_info->total_sz_in_bytes = nor_config.device_info.size_in_kbytes << 10;
    flash_info->page_sz_in_bytes = nor_config.device_info.page_size;
    flash_info->sector_sz_in_bytes = nor_config.device_info.sector_size_kbytes << 10;
    flash_info->block_sz_in_bytes = nor_config.device_info.block_size_kbytes << 10;
    return status_success;
}

/* Read RDID and, for the documented 20 40 14 collision only, the read-only
 * 90h and 4bh identification commands. The UID itself is discarded.
 * Both commands use 1-1-1 extended SPI; restore the page-program LUT entry. */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_read_jedec_id(uint32_t flash_base, uint32_t *id)
{
    (void) flash_base;
    if (!xpi_inited || !id) {
        return status_invalid_argument;
    }
    if (nor_config.device_info.working_mode != xpi_working_mode_extend_spi) return 0xffff0001U;
    uint32_t sequence[4] = { XPI_INSTR_SEQ(XPI_PHASE_CMD_SDR, XPI_1PAD, 0x9f,
                                             XPI_PHASE_READ_SDR, XPI_1PAD, 4), 0, 0, 0 };
    xpi_xfer_ctx_t xfer = { 0 };
    xfer.channel = channel;
    xfer.cmd_type = xpi_apb_xfer_type_read;
    xfer.seq_idx = xpi_std_nor_seq_idx_page_program;
    xfer.seq_num = 1;
    xfer.buf = id;
    xfer.xfer_size = 16;
    for (uint32_t i = 0; i < 70; ++i) id[i] = 0;
    hpm_stat_t stat = ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, sequence, xfer.seq_idx, 1);
    if (stat == status_success) stat = ROM_API_TABLE_ROOT->xpi_driver_if->transfer_blocking(xpi_base, &xfer);
    if (stat == status_success && (id[0] & 0x00ffffffU) == 0x00144020U) {
        volatile uint32_t uid1[2] = {0, 0}, uid2[2] = {0, 0};
        sequence[0] = XPI_INSTR_SEQ(XPI_PHASE_CMD_SDR, XPI_1PAD, 0x90, XPI_PHASE_RADDR_SDR, XPI_1PAD, 24);
        sequence[1] = XPI_INSTR_SEQ(XPI_PHASE_READ_SDR, XPI_1PAD, 4, XPI_PHASE_STOP, XPI_1PAD, 0);
        xfer.buf = id + 68;
        xfer.xfer_size = 2;
        hpm_stat_t probe = ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, sequence, xfer.seq_idx, 1);
        if (probe == status_success) probe = ROM_API_TABLE_ROOT->xpi_driver_if->transfer_blocking(xpi_base, &xfer);
        if (probe == status_success) id[69] |= 1U;
        sequence[0] = XPI_INSTR_SEQ(XPI_PHASE_CMD_SDR, XPI_1PAD, 0x4b, XPI_PHASE_DUMMY_SDR, XPI_1PAD, 32);
        xfer.xfer_size = 8;
        xfer.buf = (uint32_t *)uid1;
        probe = ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, sequence, xfer.seq_idx, 1);
        if (probe == status_success) probe = ROM_API_TABLE_ROOT->xpi_driver_if->transfer_blocking(xpi_base, &xfer);
        if (probe == status_success) { xfer.buf = (uint32_t *)uid2; probe = ROM_API_TABLE_ROOT->xpi_driver_if->transfer_blocking(xpi_base, &xfer); }
        if (probe == status_success) {
            id[69] |= 2U;
            if (uid1[0] == uid2[0] && uid1[1] == uid2[1] && (uid1[0] | uid1[1]) != 0U && (uid1[0] & uid1[1]) != 0xffffffffU) id[69] |= 4U;
        }
        uid1[0] = uid1[1] = uid2[0] = uid2[1] = 0;
    }
    hpm_stat_t restored = ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, nor_config.instr_set[xfer.seq_idx].entry, xfer.seq_idx, 1);
    return stat == status_success ? restored : stat;
}

/* Read the SFDP address space, independently of the manufacturer probe. */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_read_sfdp(uint32_t flash_base, uint32_t address, uint32_t *buffer, uint32_t size)
{
    (void) flash_base;
    if (!xpi_inited || !buffer || size == 0 || size > 256 || address > 0xffffffU || size > 0x1000000U - address) return status_invalid_argument;
    if (nor_config.device_info.working_mode != xpi_working_mode_extend_spi) return 0xffff0001U;
    uint32_t sequence[4] = {
        XPI_INSTR_SEQ(XPI_PHASE_CMD_SDR, XPI_1PAD, 0x5a, XPI_PHASE_RADDR_SDR, XPI_1PAD, 24),
        XPI_INSTR_SEQ(XPI_PHASE_DUMMY_SDR, XPI_1PAD, 8, XPI_PHASE_READ_SDR, XPI_1PAD, 4), 0, 0
    };
    xpi_xfer_ctx_t xfer = {0};
    xfer.addr = address;
    xfer.channel = channel;
    xfer.cmd_type = xpi_apb_xfer_type_read;
    xfer.seq_idx = xpi_std_nor_seq_idx_page_program;
    xfer.seq_num = 1;
    xfer.buf = buffer;
    xfer.xfer_size = size;
    hpm_stat_t stat = ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, sequence, xfer.seq_idx, 1);
    if (stat == status_success) stat = ROM_API_TABLE_ROOT->xpi_driver_if->transfer_blocking(xpi_base, &xfer);
    hpm_stat_t restored = ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, nor_config.instr_set[xfer.seq_idx].entry, xfer.seq_idx, 1);
    return stat == status_success ? restored : stat;
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_erase_chip(uint32_t flash_base)
{
    return rom_xpi_nor_erase_chip(xpi_base, channel, &nor_config);
}

/*
 * Calculate CRC-32/ISO-HDLC over the flash contents without transferring the
 * region back to the host. The digest uses the reflected 0xEDB88320
 * polynomial, initial/final XOR 0xFFFFFFFF, and is returned as one native
 * little-endian uint32_t through checksum_out.
 */
__attribute__ ((section(".flash_algo.text"))) uint32_t flash_verify_checksum(
    uint32_t flash_base,
    uint32_t address,
    uint32_t size,
    uint32_t *checksum_out)
{
    uint32_t crc = 0xFFFFFFFFUL;
    uint32_t processed = 0;
    uint32_t flash_size = nor_config.device_info.size_in_kbytes << 10;

    if ((!xpi_inited)
            || (checksum_out == NULL)
            || (((uintptr_t)checksum_out & (sizeof(uint32_t) - 1U)) != 0U)
            || (address > flash_size)
            || (size > flash_size - address)) {
        return status_invalid_argument;
    }

    while (processed < size) {
        uint32_t chunk_size = size - processed;
        uint32_t i;
        hpm_stat_t stat;

        if (chunk_size > sizeof(checksum_buffer)) {
            chunk_size = sizeof(checksum_buffer);
        }
        stat = flash_read(flash_base, checksum_buffer, address + processed, chunk_size);
        if (stat != status_success) {
            return stat;
        }
        for (i = 0; i < chunk_size; i++) {
            uint32_t bit;
            crc ^= ((uint8_t *)checksum_buffer)[i];
            for (bit = 0; bit < 8U; bit++) {
                uint32_t mask = 0U - (crc & 1U);
                crc = (crc >> 1U) ^ (0xEDB88320UL & mask);
            }
        }
        processed += chunk_size;
    }

    *checksum_out = crc ^ 0xFFFFFFFFUL;
    return status_success;
}

__attribute__ ((section(".flash_algo.text"))) uint32_t flash_deinit(void)
{
    if (cache_context_saved) {
        /* No application code runs while D-cache is disabled. Discard stale
         * XIP data/instruction lines, then restore the original cache-control
         * word exactly. */
        l1c_dc_invalidate_all();
        l1c_fence_i();
        write_csr(CSR_MCACHE_CTL, saved_mcache_ctl);
        cache_context_saved = false;
    }
    if (fpu_workaround_context_saved) {
        uint32_t current_mstatus = enable_fpu();
        write_fcsr(saved_fcsr);
        current_mstatus = (current_mstatus & ~CSR_MSTATUS_FS_MASK)
                          | (saved_mstatus & CSR_MSTATUS_FS_MASK);
        write_csr(CSR_MSTATUS, current_mstatus);
        fpu_workaround_context_saved = false;
    }

    if (xpi_base != NULL) {
        /* Fill the default AHB write with dummy instruction. */
        uint32_t dummy_write_seq[4] = { 0, 0, 0, 0 };
        ROM_API_TABLE_ROOT->xpi_driver_if->update_instr_table(xpi_base, dummy_write_seq, 1, 1);
    }

    xpi_inited = false;
    return status_success;
}
