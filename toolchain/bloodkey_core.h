#ifndef BLOODKEY_CORE_H
#define BLOODKEY_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Phase 1 pure-integer C ABI exports (ccc wrappers emitted by Blood) */
uint32_t blood_smoke_step(uint32_t tick, uint32_t seed);
uint32_t blood_smoke_checksum(uint32_t count, uint32_t seed);
uint32_t blood_led_rgb(uint32_t tick);

/* Step 2a bidirectional slice + extern callback ABI probe */
uint8_t blood_abi_probe(const uint8_t *req, size_t req_len,
                        uint8_t *resp, size_t resp_len,
                        uint32_t *out_len);
uint32_t bk_hal_probe_mix(const uint8_t *req, size_t req_len,
                          uint8_t *out, size_t out_len);

/* Minimal embedded trap diagnostics (recorded safely in RAM; never prints inside noreturn/IRQ) */
typedef struct {
    volatile uint32_t count;
    volatile uint32_t last_code;
    volatile uint32_t last_fn_id;
    volatile uint32_t last_expr_id;
} blood_trap_state_t;

extern blood_trap_state_t g_blood_trap_state;

#ifdef __cplusplus
}
#endif

#endif /* BLOODKEY_CORE_H */
