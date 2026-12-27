/*
 * Non-blocking PIO WS2812 RGB status LED driver for Waveshare RP2350-Zero / RP2350-One.
 *
 * Uses PICO_DEFAULT_WS2812_PIN (GPIO 16) with a 4-instruction pre-assembled PIO program
 * (800 kHz, T1=2 / T2=5 / T3=3, 10 cycles/bit). Waveshare RP2350 boards wire WS2812 in
 * RGB byte order by default (override via BLOODKEY_LED_ORDER_RGB=0 for GRB boards).
 *
 * Strictly non-blocking: pushes a single 32-bit word only when TX FIFO has room, never
 * stalls TinyUSB or Flash operations, and keeps brightness gentle (<= 0x28 / 255).
 */

#include "hal_led.h"

#include <stdbool.h>
#include "pico/stdlib.h"
#include "pico/time.h"
#include "hardware/clocks.h"
#include "hardware/pio.h"

#ifndef PICO_DEFAULT_WS2812_PIN
#define PICO_DEFAULT_WS2812_PIN 16u
#endif

#ifndef BLOODKEY_LED_ORDER_RGB
#define BLOODKEY_LED_ORDER_RGB 1
#endif

/* Standard 4-instruction ws2812 PIO program (side-set 1 bit, T1=2, T2=5, T3=3). */
#define WS2812_T1 2u
#define WS2812_T2 5u
#define WS2812_T3 3u

static const uint16_t ws2812_program_instructions[] = {
    0x6221u, /* 0: out    x, 1            side 0 [2] */
    0x1123u, /* 1: jmp    !x, 3           side 1 [1] */
    0x1400u, /* 2: jmp    0               side 1 [4] */
    0xa442u, /* 3: nop                    side 0 [4] */
};

static const struct pio_program ws2812_program = {
    .instructions = ws2812_program_instructions,
    .length       = 4u,
    .origin       = -1,
};

static PIO             s_pio = NULL;
static uint            s_sm = 0u;
static bool            s_ready = false;
static hal_led_state_t s_state = HAL_LED_IDLE;
static absolute_time_t s_state_started;
static absolute_time_t s_next_frame;
static uint32_t        s_last_word = 0xFFFFFFFFu;

static inline uint32_t pack_rgb(uint8_t r, uint8_t g, uint8_t b) {
#if BLOODKEY_LED_ORDER_RGB
    uint32_t c = ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
#else
    uint32_t c = ((uint32_t)g << 16) | ((uint32_t)r << 8) | (uint32_t)b;
#endif
    return c << 8;
}

static void led_put_rgb(uint8_t r, uint8_t g, uint8_t b) {
    if (!s_ready) {
        return;
    }
    uint32_t word = pack_rgb(r, g, b);
    if (word == s_last_word) {
        return;
    }
    if (pio_sm_is_tx_fifo_full(s_pio, s_sm)) {
        return;
    }
    pio_sm_put(s_pio, s_sm, word);
    s_last_word = word;
}

void hal_led_init(void) {
    uint offset = 0u;
    if (!pio_claim_free_sm_and_add_program_for_gpio_range(
            &ws2812_program, &s_pio, &s_sm, &offset, PICO_DEFAULT_WS2812_PIN, 1u, true)) {
        s_ready = false;
        return;
    }

    pio_gpio_init(s_pio, PICO_DEFAULT_WS2812_PIN);
    pio_sm_set_consecutive_pindirs(s_pio, s_sm, PICO_DEFAULT_WS2812_PIN, 1u, true);

    pio_sm_config c = pio_get_default_sm_config();
    sm_config_set_wrap(&c, offset + 0u, offset + 3u);
    sm_config_set_sideset(&c, 1u, false, false);
    sm_config_set_sideset_pins(&c, PICO_DEFAULT_WS2812_PIN);
    sm_config_set_out_shift(&c, false, true, 24u);
    sm_config_set_fifo_join(&c, PIO_FIFO_JOIN_TX);

    float cycles_per_bit = (float)(WS2812_T1 + WS2812_T2 + WS2812_T3);
    float div = (float)clock_get_hz(clk_sys) / (800000.0f * cycles_per_bit);
    sm_config_set_clkdiv(&c, div);

    pio_sm_init(s_pio, s_sm, offset, &c);
    pio_sm_set_enabled(s_pio, s_sm, true);

    s_ready = true;
    s_last_word = 0xFFFFFFFFu;
    s_state = HAL_LED_IDLE;
    s_state_started = get_absolute_time();
    s_next_frame = s_state_started;

    /* Initial gentle teal-green ready indicator */
    led_put_rgb(0x00u, 0x0Cu, 0x06u);
}

void hal_led_set_state(hal_led_state_t state) {
    if (s_state == HAL_LED_TRAP && state != HAL_LED_TRAP) {
        return; /* Fatal trap state latches until reboot */
    }
    s_state = state;
    s_state_started = get_absolute_time();
    s_next_frame = s_state_started;

    /* Push immediate feedback for instant visual response */
    switch (state) {
    case HAL_LED_IDLE:
        led_put_rgb(0x00u, 0x0Cu, 0x06u);
        break;
    case HAL_LED_WAIT_UP:
        led_put_rgb(0x00u, 0x08u, 0x28u);
        break;
    case HAL_LED_PROCESSING:
        led_put_rgb(0x22u, 0x14u, 0x00u);
        break;
    case HAL_LED_SUCCESS:
        led_put_rgb(0x00u, 0x2Cu, 0x06u);
        break;
    case HAL_LED_ERROR:
        led_put_rgb(0x2Cu, 0x04u, 0x00u);
        break;
    case HAL_LED_TRAP:
        led_put_rgb(0x2Cu, 0x00u, 0x00u);
        break;
    case HAL_LED_DEMO:
        led_put_rgb(0x24u, 0x00u, 0x00u);
        break;
    }
}

void hal_led_task(void) {
    if (!s_ready) {
        return;
    }

    absolute_time_t now = get_absolute_time();
    if (absolute_time_diff_us(now, s_next_frame) > 0) {
        return;
    }
    s_next_frame = delayed_by_ms(now, 40u);

    int64_t elapsed_ms = absolute_time_diff_us(s_state_started, now) / 1000;

    switch (s_state) {
    case HAL_LED_IDLE: {
        /* Subtle slow teal breathing (~3.2s period) */
        uint32_t phase = (uint32_t)((elapsed_ms / 40) % 80);
        uint32_t tri = (phase < 40u) ? phase : (80u - phase);
        uint8_t g = (uint8_t)(4u + (tri * 10u) / 40u);
        uint8_t b = (uint8_t)(2u + (tri * 5u) / 40u);
        led_put_rgb(0x00u, g, b);
        break;
    }

    case HAL_LED_WAIT_UP: {
        /* Crisp blue blink (~240ms period) signaling "press BOOT button now!" */
        bool hi = ((elapsed_ms / 120) % 2) == 0;
        if (hi) {
            led_put_rgb(0x00u, 0x08u, 0x2Cu);
        } else {
            led_put_rgb(0x00u, 0x01u, 0x05u);
        }
        break;
    }

    case HAL_LED_PROCESSING:
        led_put_rgb(0x22u, 0x14u, 0x00u);
        break;

    case HAL_LED_SUCCESS:
        if (elapsed_ms >= 450) {
            hal_led_set_state(HAL_LED_IDLE);
        } else {
            led_put_rgb(0x00u, 0x2Cu, 0x06u);
        }
        break;

    case HAL_LED_ERROR:
        if (elapsed_ms >= 450) {
            hal_led_set_state(HAL_LED_IDLE);
        } else {
            led_put_rgb(0x2Cu, 0x04u, 0x00u);
        }
        break;

    case HAL_LED_TRAP: {
        bool hi = ((elapsed_ms / 350) % 2) == 0;
        led_put_rgb(hi ? 0x2Cu : 0x02u, 0x00u, 0x00u);
        break;
    }

    case HAL_LED_DEMO:
        if (elapsed_ms < 350) {
            led_put_rgb(0x24u, 0x00u, 0x00u); /* Red */
        } else if (elapsed_ms < 700) {
            led_put_rgb(0x00u, 0x24u, 0x00u); /* Green */
        } else if (elapsed_ms < 1050) {
            led_put_rgb(0x00u, 0x00u, 0x24u); /* Blue */
        } else {
            hal_led_set_state(HAL_LED_IDLE);
        }
        break;
    }
}
