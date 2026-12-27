#include "bloodkey_core.h"
#include "pico/stdlib.h"
#include "pico/time.h"
#include <stdio.h>

#ifndef BLOODKEY_BUILD_ID
#define BLOODKEY_BUILD_ID "phase1-dev"
#endif

static const uint32_t ORACLE_SEED = 0x424B5931u; /* "BKY1" */

/* C callback invoked FROM Blood via `extern service ProbeHal`. */
uint32_t bk_hal_probe_mix(const uint8_t *req, size_t req_len,
                          uint8_t *out, size_t out_len) {
    if (!req || !out || out_len < req_len) {
        return 0;
    }
    for (size_t i = 0; i < req_len; ++i) {
        out[i] = (uint8_t)((req[i] + 0x11u) & 0xFFu);
    }
    return (uint32_t)req_len;
}

static uint32_t run_bidirectional_abi_probe(void) {
    /* Unaligned (+1) buffers surrounded by 0xCC guard bytes */
    uint8_t req_raw[8]  = {0xCC, 0x01, 0x22, 0x33, 0x44, 0xCC, 0xCC, 0xCC};
    uint8_t resp_raw[8] = {0xCC, 0x00, 0x00, 0x00, 0x00, 0xCC, 0xCC, 0xCC};
    uint32_t out_len = 0xDEADBEEFu;

    /* Case 1: Normal bidirectional transform (C -> Blood -> C -> Blood -> C) */
    uint8_t r1 = blood_abi_probe(req_raw + 1, 4, resp_raw + 1, 4, &out_len);
    if (r1 != 0x00u || out_len != 4u) return 1u;
    if (resp_raw[0] != 0xCCu || resp_raw[5] != 0xCCu) return 2u;
    for (size_t i = 0; i < 4; ++i) {
        uint8_t expect = (uint8_t)(((req_raw[1 + i] + 0x11u) & 0xFFu) ^ 0xA5u);
        if (resp_raw[1 + i] != expect) return 3u;
    }

    /* Case 2: 0x80 return value (verify unsigned zero-extension, no sign-ext bug) */
    req_raw[1] = 0x80u;
    uint8_t r2 = blood_abi_probe(req_raw + 1, 4, resp_raw + 1, 4, &out_len);
    if (r2 != 0x80u || out_len != 4u) return 4u;

    /* Case 3: 0xFF return value */
    req_raw[1] = 0xFFu;
    uint8_t r3 = blood_abi_probe(req_raw + 1, 4, resp_raw + 1, 4, &out_len);
    if (r3 != 0xFFu || out_len != 4u) return 5u;

    /* Case 4: Undersized resp buffer rejected cleanly with out_len cleared to 0 */
    out_len = 0x12345678u;
    uint8_t r4 = blood_abi_probe(req_raw + 1, 4, resp_raw + 1, 2, &out_len);
    if (r4 != 0xFFu || out_len != 0u) return 6u;

    return 0u; /* PASS */
}

/*
 * Safe maintenance loop on Blood trap:
 * Keeps USB background IRQ servicing alive so `picotool load -f -x` can always recover
 * without requiring a physical BOOTSEL press.
 */
void bloodkey_on_fatal_trap(uint32_t code, uint32_t fn_id, uint32_t expr_id) {
    for (;;) {
        if (stdio_usb_connected()) {
            printf("BKY_TRAP BUILD=%s CODE=%lu FN=0x%08lx EXPR=%lu\r\n",
                   BLOODKEY_BUILD_ID,
                   (unsigned long)code,
                   (unsigned long)fn_id,
                   (unsigned long)expr_id);
        }
        sleep_ms(1000);
    }
}

static void print_status(uint32_t tick, uint32_t step1, uint32_t csum64, uint32_t led, uint32_t probe_rc) {
    if (!stdio_usb_connected()) {
        return;
    }
    printf("BKY BUILD=%s ARCH=RP2350-Hazard3-RV32IMAC BLOOD=0.0.24 TICK=%lu "
           "STEP1=0x%08lx CSUM64=0x%08lx LED=0x%06lx PROBE=%lu TRAPS=%lu\r\n",
           BLOODKEY_BUILD_ID,
           (unsigned long)tick,
           (unsigned long)step1,
           (unsigned long)csum64,
           (unsigned long)led,
           (unsigned long)probe_rc,
           (unsigned long)g_blood_trap_state.count);
}

int main(void) {
    /* 1. Initialize USB CDC + picotool vendor reset BEFORE calling any Blood code. */
    stdio_init_all();

    /* 2. Compute deterministic Blood oracle vectors + bidirectional ABI probe on Hazard3. */
    const uint32_t oracle_step1 = blood_smoke_step(1u, ORACLE_SEED);
    const uint32_t oracle_csum64 = blood_smoke_checksum(64u, ORACLE_SEED);
    const uint32_t probe_rc = run_bidirectional_abi_probe();

    uint32_t tick = 0;
    absolute_time_t next_report = make_timeout_time_ms(500);

    for (;;) {
        /* Non-blocking CDC query: host test script can send '?' for immediate status. */
        int ch = getchar_timeout_us(0);
        if (ch == '?' || ch == 's') {
            uint32_t led = blood_led_rgb(tick);
            print_status(tick, oracle_step1, oracle_csum64, led, probe_rc);
        }

        if (absolute_time_diff_us(get_absolute_time(), next_report) <= 0) {
            uint32_t led = blood_led_rgb(tick);
            print_status(tick, oracle_step1, oracle_csum64, led, probe_rc);
            tick += 1u;
            next_report = make_timeout_time_ms(500);
        }

        /* Keep USB tasks responsive; never block waiting for a CDC terminal. */
        sleep_ms(10);
    }
}
