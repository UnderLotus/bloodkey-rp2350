/*
 * External QSPI Flash A/B 2-sector persistence for bloodkey-rp2350.
 *
 * Layout (top 8 KiB of 4 MiB QSPI Flash; firmware linker limit is 0x3FE000):
 *   Slot A : offset 0x3FE000 (XIP 0x103FE000), 4096 bytes
 *   Slot B : offset 0x3FF000 (XIP 0x103FF000), 4096 bytes
 *
 * Per-slot little-endian wire format (never raw struct dumps):
 *   [0..3]    : ASCII magic {'B','K','Y','1'}
 *   [4..5]    : version (u16 LE = 1)
 *   [6..7]    : reserved (u16 LE = 0)
 *   [8..11]   : generation (u32 LE)
 *   [12..15]  : payload_len (u32 LE, <= BKY_FLASH_MAX_PAYLOAD)
 *   [16..19]  : crc32 over bytes [0..15] + payload[0..payload_len-1] (u32 LE)
 *   [20..]    : payload bytes (zero-padded to 256-byte page boundary)
 *   [3840..]  : independent 256-byte commit page written ONLY after payload readback verify:
 *                 [0..3]   : ASCII magic {'C','M','T','1'}
 *                 [4..7]   : generation (u32 LE)
 *                 [8..11]  : payload_len (u32 LE)
 *                 [12..15] : crc32 (u32 LE)
 *                 [16..19] : ~crc32 (u32 LE)
 *                 [20..255]: 0xFF
 *
 * Strictly QSPI Flash only — NEVER accesses OTP.
 */

#include "hal_flash.h"

#include <string.h>
#include "hardware/flash.h"
#include "pico/flash.h"

_Static_assert(BKY_FLASH_SECTOR_SIZE == FLASH_SECTOR_SIZE, "sector size mismatch");
_Static_assert(BKY_FLASH_PAGE_SIZE == FLASH_PAGE_SIZE, "page size mismatch");
_Static_assert(BKY_FLASH_SLOT_B_OFFSET == BKY_FLASH_SLOT_A_OFFSET + FLASH_SECTOR_SIZE,
               "Slot A and B must occupy separate contiguous 4 KiB sectors");
_Static_assert(BKY_FLASH_SLOT_B_OFFSET + FLASH_SECTOR_SIZE == 0x00400000u,
               "A/B slots must end at 4 MiB flash boundary");

#define BKY_FLASH_FORMAT_VERSION 1u
#define BKY_FLASH_TIMEOUT_MS     1000u

static const uint8_t HDR_MAGIC[4]    = {'B', 'K', 'Y', '1'};
static const uint8_t COMMIT_MAGIC[4] = {'C', 'M', 'T', '1'};

/* SRAM staging buffers (flash_range_program must read from SRAM, never XIP). */
static uint8_t s_stage_payload[BKY_FLASH_COMMIT_OFFSET];
static uint8_t s_stage_commit[BKY_FLASH_PAGE_SIZE];

static volatile int s_flash_busy = 0;

typedef struct {
    uint32_t offset;
    uint32_t write_len;
} flash_op_ctx_t;

static inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (uint32_t b = 0; b < 8u; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return crc;
}

static uint32_t slot_compute_crc(const uint8_t *slot_base, uint32_t payload_len) {
    uint32_t crc = 0xFFFFFFFFu;
    crc = crc32_update(crc, slot_base, 16u);
    crc = crc32_update(crc, slot_base + BKY_FLASH_HEADER_SIZE, payload_len);
    return ~crc;
}

static const uint8_t *slot_xip_ptr(uint32_t offset) {
    return (const uint8_t *)(XIP_BASE + offset);
}

static int validate_slot(uint32_t offset, uint32_t *out_gen, uint32_t *out_len) {
    const uint8_t *base = slot_xip_ptr(offset);
    if (memcmp(base, HDR_MAGIC, 4u) != 0) {
        return 0;
    }
    if (read_le16(base + 4u) != BKY_FLASH_FORMAT_VERSION) {
        return 0;
    }
    if (read_le16(base + 6u) != 0u) {
        return 0;
    }

    uint32_t gen = read_le32(base + 8u);
    uint32_t payload_len = read_le32(base + 12u);
    uint32_t stored_crc = read_le32(base + 16u);

    if (gen == 0u || payload_len > BKY_FLASH_MAX_PAYLOAD) {
        return 0;
    }

    const uint8_t *cmt = base + BKY_FLASH_COMMIT_OFFSET;
    if (memcmp(cmt, COMMIT_MAGIC, 4u) != 0) {
        return 0;
    }
    if (read_le32(cmt + 4u) != gen ||
        read_le32(cmt + 8u) != payload_len ||
        read_le32(cmt + 12u) != stored_crc ||
        read_le32(cmt + 16u) != ~stored_crc) {
        return 0;
    }

    if (slot_compute_crc(base, payload_len) != stored_crc) {
        return 0;
    }

    if (out_gen != NULL) {
        *out_gen = gen;
    }
    if (out_len != NULL) {
        *out_len = payload_len;
    }
    return 1;
}

static void flash_erase_and_program_payload(void *param) {
    const flash_op_ctx_t *ctx = (const flash_op_ctx_t *)param;
    flash_range_erase(ctx->offset, BKY_FLASH_SECTOR_SIZE);
    flash_range_program(ctx->offset, s_stage_payload, ctx->write_len);
}

static void flash_program_commit_page(void *param) {
    const flash_op_ctx_t *ctx = (const flash_op_ctx_t *)param;
    flash_range_program(ctx->offset + BKY_FLASH_COMMIT_OFFSET,
                        s_stage_commit,
                        BKY_FLASH_PAGE_SIZE);
}

static void flash_erase_single_sector(void *param) {
    const flash_op_ctx_t *ctx = (const flash_op_ctx_t *)param;
    flash_range_erase(ctx->offset, BKY_FLASH_SECTOR_SIZE);
}

static int sector_is_erased(uint32_t offset) {
    const uint8_t *base = slot_xip_ptr(offset);
    for (uint32_t i = 0u; i < BKY_FLASH_SECTOR_SIZE; ++i) {
        if (base[i] != 0xFFu) {
            return 0;
        }
    }
    return 1;
}

static int select_best_slot(uint32_t *out_offset, uint32_t *out_gen, uint32_t *out_len) {
    uint32_t gen_a = 0, len_a = 0;
    uint32_t gen_b = 0, len_b = 0;
    int valid_a = validate_slot(BKY_FLASH_SLOT_A_OFFSET, &gen_a, &len_a);
    int valid_b = validate_slot(BKY_FLASH_SLOT_B_OFFSET, &gen_b, &len_b);

    if (!valid_a && !valid_b) {
        return 0;
    }

    /* Pick higher generation using wrap-safe signed delta. */
    int pick_b = 0;
    if (valid_b && !valid_a) {
        pick_b = 1;
    } else if (valid_a && valid_b && (int32_t)(gen_b - gen_a) > 0) {
        pick_b = 1;
    }

    if (pick_b) {
        if (out_offset) *out_offset = BKY_FLASH_SLOT_B_OFFSET;
        if (out_gen)    *out_gen = gen_b;
        if (out_len)    *out_len = len_b;
    } else {
        if (out_offset) *out_offset = BKY_FLASH_SLOT_A_OFFSET;
        if (out_gen)    *out_gen = gen_a;
        if (out_len)    *out_len = len_a;
    }
    return 1;
}

int hal_flash_init(void) {
    (void)flash_safe_execute_core_init();
    return 0;
}

int hal_flash_is_busy(void) {
    return s_flash_busy;
}

void hal_flash_get_status(hal_flash_status_t *out) {
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    uint32_t gen_a = 0, len_a = 0, gen_b = 0, len_b = 0;
    out->valid_a = (uint8_t)validate_slot(BKY_FLASH_SLOT_A_OFFSET, &gen_a, &len_a);
    out->valid_b = (uint8_t)validate_slot(BKY_FLASH_SLOT_B_OFFSET, &gen_b, &len_b);

    uint32_t active_off = 0;
    if (select_best_slot(&active_off, &out->generation, &out->payload_len)) {
        out->active_slot = (active_off == BKY_FLASH_SLOT_A_OFFSET) ? (uint8_t)'A' : (uint8_t)'B';
    }
}

uint8_t bky_hal_flash_load(uint8_t *out, size_t out_cap, uint32_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (out == NULL || out_len == NULL) {
        return 1u;
    }

    uint32_t active_off = 0, gen = 0, len = 0;
    if (!select_best_slot(&active_off, &gen, &len)) {
        /* Distinguish all-0xFF blank Flash (fresh device -> rc=2) from corrupt/non-empty Flash (rc=4). */
        if (sector_is_erased(BKY_FLASH_SLOT_A_OFFSET) &&
            sector_is_erased(BKY_FLASH_SLOT_B_OFFSET)) {
            return 2u;
        }
        return 4u;
    }
    (void)gen;

    if (len > out_cap) {
        return 3u;
    }

    if (len > 0u) {
        memcpy(out, slot_xip_ptr(active_off) + BKY_FLASH_HEADER_SIZE, len);
    }
    *out_len = len;
    return 0u;
}

uint8_t bky_hal_flash_store(const uint8_t *data, size_t data_len) {
    if ((data == NULL && data_len > 0u) || data_len > BKY_FLASH_MAX_PAYLOAD) {
        return 1u;
    }

    uint32_t active_off = 0, cur_gen = 0, cur_len = 0;
    int has_active = select_best_slot(&active_off, &cur_gen, &cur_len);
    (void)cur_len;

    uint32_t target_off = BKY_FLASH_SLOT_A_OFFSET;
    uint32_t next_gen = 1u;
    if (has_active) {
        target_off = (active_off == BKY_FLASH_SLOT_A_OFFSET)
                         ? BKY_FLASH_SLOT_B_OFFSET
                         : BKY_FLASH_SLOT_A_OFFSET;
        next_gen = cur_gen + 1u;
        if (next_gen == 0u) {
            return 2u; /* Refuse silent generation wrap */
        }
    }

    /* Round payload write length up to 256-byte page boundary, staying below commit page. */
    uint32_t raw_len = BKY_FLASH_HEADER_SIZE + (uint32_t)data_len;
    uint32_t aligned_len = (raw_len + (BKY_FLASH_PAGE_SIZE - 1u)) & ~(BKY_FLASH_PAGE_SIZE - 1u);
    if (aligned_len > BKY_FLASH_COMMIT_OFFSET) {
        return 1u;
    }

    memset(s_stage_payload, 0xFF, aligned_len);
    memcpy(s_stage_payload, HDR_MAGIC, 4u);
    write_le16(s_stage_payload + 4u, BKY_FLASH_FORMAT_VERSION);
    write_le16(s_stage_payload + 6u, 0u);
    write_le32(s_stage_payload + 8u, next_gen);
    write_le32(s_stage_payload + 12u, (uint32_t)data_len);
    if (data_len > 0u) {
        memcpy(s_stage_payload + BKY_FLASH_HEADER_SIZE, data, data_len);
    }
    uint32_t crc = slot_compute_crc(s_stage_payload, (uint32_t)data_len);
    write_le32(s_stage_payload + 16u, crc);

    memset(s_stage_commit, 0xFF, sizeof(s_stage_commit));
    memcpy(s_stage_commit, COMMIT_MAGIC, 4u);
    write_le32(s_stage_commit + 4u, next_gen);
    write_le32(s_stage_commit + 8u, (uint32_t)data_len);
    write_le32(s_stage_commit + 12u, crc);
    write_le32(s_stage_commit + 16u, ~crc);

    flash_op_ctx_t ctx = {
        .offset = target_off,
        .write_len = aligned_len,
    };

    s_flash_busy = 1;

    /* Phase 1: erase inactive sector and program header + payload pages. */
    int rc = flash_safe_execute(flash_erase_and_program_payload, &ctx, BKY_FLASH_TIMEOUT_MS);
    if (rc != PICO_OK) {
        s_flash_busy = 0;
        return 3u;
    }

    /* Verify payload pages on readback BEFORE writing commit page. */
    if (memcmp(slot_xip_ptr(target_off), s_stage_payload, aligned_len) != 0) {
        s_flash_busy = 0;
        return 4u;
    }

    /* Phase 2: write independent 256-byte commit page. */
    rc = flash_safe_execute(flash_program_commit_page, &ctx, BKY_FLASH_TIMEOUT_MS);
    if (rc != PICO_OK) {
        s_flash_busy = 0;
        return 5u;
    }

    /* Final readback verification using the exact boot selection logic. */
    uint32_t check_off = 0, check_gen = 0, check_len = 0;
    int ok = select_best_slot(&check_off, &check_gen, &check_len);
    s_flash_busy = 0;

    if (!ok || check_off != target_off || check_gen != next_gen || check_len != (uint32_t)data_len) {
        return 6u;
    }
    return 0u;
}

uint8_t bky_hal_flash_reset_store(const uint8_t *data, size_t data_len) {
    /* 1. Commit and verify the new empty Reset snapshot into the inactive slot first. */
    uint8_t rc = bky_hal_flash_store(data, data_len);
    if (rc != 0u) {
        return rc;
    }

    /* 2. Erase the OTHER slot so no previous credentials can ever resurrect if the new slot degrades. */
    uint32_t active_off = 0, gen = 0, len = 0;
    if (!select_best_slot(&active_off, &gen, &len)) {
        return 7u;
    }
    (void)gen;
    (void)len;

    uint32_t old_off = (active_off == BKY_FLASH_SLOT_A_OFFSET)
                           ? BKY_FLASH_SLOT_B_OFFSET
                           : BKY_FLASH_SLOT_A_OFFSET;

    flash_op_ctx_t erase_ctx = {
        .offset = old_off,
        .write_len = 0u,
    };

    s_flash_busy = 1;
    int erc = flash_safe_execute(flash_erase_single_sector, &erase_ctx, BKY_FLASH_TIMEOUT_MS);
    int erased_ok = (erc == PICO_OK) && sector_is_erased(old_off);
    s_flash_busy = 0;

    return erased_ok ? 0u : 8u;
}
