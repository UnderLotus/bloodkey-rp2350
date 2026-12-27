#ifndef BLOODKEY_HAL_FLASH_H
#define BLOODKEY_HAL_FLASH_H

#include <stdint.h>
#include "blood_ctap_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* External 4 MiB QSPI Flash A/B persistence region: [0x3FE000, 0x400000).
 * NEVER touches OTP. */
#define BKY_FLASH_SLOT_A_OFFSET 0x003FE000u
#define BKY_FLASH_SLOT_B_OFFSET 0x003FF000u
#define BKY_FLASH_SECTOR_SIZE   4096u
#define BKY_FLASH_PAGE_SIZE     256u
#define BKY_FLASH_HEADER_SIZE   20u
#define BKY_FLASH_COMMIT_OFFSET (BKY_FLASH_SECTOR_SIZE - BKY_FLASH_PAGE_SIZE)
#define BKY_FLASH_MAX_PAYLOAD   (BKY_FLASH_COMMIT_OFFSET - BKY_FLASH_HEADER_SIZE)

typedef struct {
    uint8_t  valid_a;
    uint8_t  valid_b;
    uint8_t  active_slot; /* 0 = none, 'A' = slot A, 'B' = slot B */
    uint32_t generation;
    uint32_t payload_len;
} hal_flash_status_t;

/* Read-only initialization & slot discovery (never writes Flash on boot). */
int hal_flash_init(void);

/* Returns 1 while a flash_safe_execute write/erase is in progress (mutex with BOOTSEL). */
int hal_flash_is_busy(void);

/* Populates current A/B slot metadata (read-only). */
void hal_flash_get_status(hal_flash_status_t *out);

#ifdef __cplusplus
}
#endif

#endif /* BLOODKEY_HAL_FLASH_H */
