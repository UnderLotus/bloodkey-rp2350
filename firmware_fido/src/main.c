/*
 * Phase 3 C hardware shell main loop for bloodkey-rp2350.
 *
 * Single tud_task() owner in the main loop (pico_stdio_usb disabled).
 * Initializes USB (CDC + pico_usb_reset + FIDO2 HID) FIRST so picotool
 * hands-free updates remain reachable even if crypto or Blood fails.
 */

#include <stdio.h>
#include "pico/stdlib.h"
#include "tusb.h"

#include "bloodkey_core.h"
#include "blood_ctap_ffi.h"
#include "ctaphid.h"
#include "hal_crypto.h"
#include "hal_flash.h"
#include "hal_led.h"
#include "hal_presence.h"

#ifndef BLOODKEY_BUILD_ID
#define BLOODKEY_BUILD_ID "phase3-dev"
#endif

#ifndef BLOODKEY_USING_STUB
#define BLOODKEY_USING_STUB 1
#endif

#ifndef BLOODKEY_CDC_SIM_TOUCH
#define BLOODKEY_CDC_SIM_TOUCH 0
#endif

/* Non-blocking CDC write: drops bytes safely if host isn't reading so main loop never stalls. */
static void cdc_write_line(const char *s) {
    if (!tud_cdc_connected()) {
        return;
    }
    uint32_t avail = tud_cdc_write_available();
    size_t len = 0u;
    while (s[len] != '\0') {
        len++;
    }
    if (len > avail) {
        return;
    }
    tud_cdc_write(s, (uint32_t)len);
    tud_cdc_write_flush();
}

static void cdc_report_status(void) {
    hal_flash_status_t fs;
    hal_flash_get_status(&fs);

    char buf[160];
    snprintf(buf, sizeof(buf),
             "BKY_FIDO BUILD=%s CORE=%s CRYPTO=%s FLASH=%c GEN=%lu BYTES=%lu TRAPS=%lu SIM=%d\r\n",
             BLOODKEY_BUILD_ID,
             BLOODKEY_USING_STUB ? "stub" : "blood",
             hal_crypto_is_ready() ? "OK" : "FAIL",
             fs.active_slot ? (char)fs.active_slot : '-',
             (unsigned long)fs.generation,
             (unsigned long)fs.payload_len,
             (unsigned long)g_blood_trap_state.count,
             BLOODKEY_CDC_SIM_TOUCH);
    cdc_write_line(buf);
}

static volatile uint8_t s_usb_reset_pending = 0u;

/* TinyUSB device lifecycle callbacks: flag reset for main-loop teardown (never call Blood from IRQ). */
void tud_mount_cb(void) {
    s_usb_reset_pending = 1u;
}

void tud_umount_cb(void) {
    s_usb_reset_pending = 1u;
}

static void cdc_task(void) {
    uint8_t ran_selftest = 0u;
    while (tud_cdc_available() > 0u) {
        int ch = tud_cdc_read_char();
        if (ch < 0) {
            break;
        }
        if (ch == '?' || ch == 's') {
            cdc_report_status();
        } else if (ch == 'c') {
            if (ctaphid_is_busy() || ran_selftest) {
                cdc_write_line("BKY_CRYPTO_SELFTEST BUSY\r\n");
            } else {
                ran_selftest = 1u;
                int rc = hal_crypto_selftest();
                cdc_write_line(rc == 0 ? "BKY_CRYPTO_SELFTEST OK\r\n" : "BKY_CRYPTO_SELFTEST FAIL\r\n");
            }
        } else if (ch == 'f') {
            hal_flash_status_t fs;
            hal_flash_get_status(&fs);
            char buf[96];
            snprintf(buf, sizeof(buf),
                     "BKY_FLASH A=%u B=%u ACTIVE=%c GEN=%lu LEN=%lu\r\n",
                     (unsigned)fs.valid_a,
                     (unsigned)fs.valid_b,
                     fs.active_slot ? (char)fs.active_slot : '-',
                     (unsigned long)fs.generation,
                     (unsigned long)fs.payload_len);
            cdc_write_line(buf);
        } else if (ch == 'l') {
            hal_led_set_state(HAL_LED_DEMO);
            cdc_write_line("BKY_LED DEMO R->G->B\r\n");
        }
#if BLOODKEY_CDC_SIM_TOUCH
        else if (ch == 't') {
            hal_presence_sim_touch();
            cdc_write_line("BKY_SIM_TOUCH OK\r\n");
        }
#endif
    }
}

/* Safe trap handler: keeps TinyUSB + pico_usb_reset alive and reports trap info over CDC. */
void bloodkey_on_fatal_trap(uint32_t code, uint32_t fn_id, uint32_t expr_id) {
    hal_led_set_state(HAL_LED_TRAP);
    char msg[128];
    snprintf(msg, sizeof(msg),
             "BKY_TRAP BUILD=%s CODE=%lu FN=0x%08lx EXPR=%lu\r\n",
             BLOODKEY_BUILD_ID,
             (unsigned long)code,
             (unsigned long)fn_id,
             (unsigned long)expr_id);
    for (;;) {
        tud_task();
        hal_led_task();
        while (tud_cdc_available() > 0u) {
            int ch = tud_cdc_read_char();
            if (ch == '?' || ch == 's') {
                cdc_write_line(msg);
            }
        }
    }
}

int main(void) {
    /* 1. Initialize composite TinyUSB device (CDC + vendor reset + FIDO2 HID) FIRST. */
    tud_init(BOARD_TUD_RHPORT);

    /* 2. Initialize WS2812 status LED, read-only Flash A/B state, and hardware-seeded crypto. */
    hal_led_init();
    (void)hal_flash_init();
    (void)hal_crypto_init();

    /* 3. Initialize CTAPHID transport state machine. */
    ctaphid_init();

    uint8_t was_mounted = 0u;
    for (;;) {
        tud_task();
        uint8_t mounted = tud_mounted() ? 1u : 0u;
        if (s_usb_reset_pending || (was_mounted && !mounted)) {
            s_usb_reset_pending = 0u;
            ctaphid_on_usb_reset();
        }
        was_mounted = mounted;
        cdc_task();
        ctaphid_task();
        hal_led_task();
    }
}
