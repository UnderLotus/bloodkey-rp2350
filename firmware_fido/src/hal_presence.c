/*
 * RP2350 BOOTSEL button user-presence sampler.
 *
 * Strictly executes the QSPI CS Hi-Z + SIO_GPIO_HI_IN_QSPI_CSN_BITS read from
 * SRAM (__no_inline_not_in_flash_func) with interrupts disabled on the single core.
 * Mutually exclusive with Flash writes (skips sampling if hal_flash_is_busy()).
 * Edge-triggered after hal_presence_begin() so holding BOOTSEL across requests
 * cannot authorize a new transaction.
 */

#include "hal_presence.h"
#include "hal_flash.h"
#include "blood_ctap_ffi.h"

#include <stddef.h>
#include "pico.h"
#include "pico/time.h"
#include "hardware/regs/io_qspi.h"
#include "hardware/regs/sio.h"
#include "hardware/structs/io_qspi.h"
#include "hardware/structs/sio.h"
#include "hardware/sync.h"

_Static_assert(offsetof(io_qspi_hw_t, io[1].ctrl) == IO_QSPI_GPIO_QSPI_SS_CTRL_OFFSET,
               "io_qspi_hw->io[1].ctrl must map to GPIO_QSPI_SS_CTRL");

#define BKY_BOOTSEL_CS_INDEX        1u
#define BKY_PRESENCE_SAMPLE_MS      20u
#define BKY_PRESENCE_DEBOUNCE_COUNT 2u

static uint8_t         s_active = 0u;
static uint8_t         s_saw_release = 0u;
static uint8_t         s_debounce = 0u;
static uint8_t         s_confirmed = 0u;
static uint8_t         s_sim_edge = 0u;
static absolute_time_t s_next_sample;

/* Runs strictly from SRAM with zero XIP accesses while QSPI CS is floated. */
static uint8_t __no_inline_not_in_flash_func(sample_bootsel_raw)(void) {
    uint32_t flags = save_and_disable_interrupts();

    /* Override CS output enable to disabled (Hi-Z) */
    uint32_t prev_ctrl = io_qspi_hw->io[BKY_BOOTSEL_CS_INDEX].ctrl;
    uint32_t hiz_ctrl = (prev_ctrl & ~IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS) |
                        (IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_VALUE_DISABLE << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB);
    io_qspi_hw->io[BKY_BOOTSEL_CS_INDEX].ctrl = hiz_ctrl;

    /* Short settle delay using register loop (never calls XIP helpers) */
    for (volatile uint32_t i = 0; i < 64u; i++) {
        __asm__ volatile("nop");
    }

    /* RP2350 BOOTSEL button pulls QSPI_CSN low when pressed */
    uint8_t pressed = ((sio_hw->gpio_hi_in & SIO_GPIO_HI_IN_QSPI_CSN_BITS) == 0u) ? 1u : 0u;

    /* Restore CS control to original normal XIP ownership before re-enabling IRQs */
    io_qspi_hw->io[BKY_BOOTSEL_CS_INDEX].ctrl = prev_ctrl;
    __asm__ volatile("fence iorw, iorw" ::: "memory");

    restore_interrupts(flags);
    return pressed;
}

void hal_presence_begin(void) {
    s_active = 1u;
    s_debounce = 0u;
    s_confirmed = 0u;
    s_sim_edge = 0u;
    s_saw_release = 0u;

    if (!hal_flash_is_busy()) {
        /* If button is already released at request start, arm edge detector immediately. */
        s_saw_release = (sample_bootsel_raw() == 0u) ? 1u : 0u;
    }
    s_next_sample = make_timeout_time_ms(BKY_PRESENCE_SAMPLE_MS);
}

uint8_t hal_presence_poll(void) {
    if (!s_active) {
        return BLOOD_UP_EVENT_PENDING;
    }
    if (s_confirmed) {
        return BLOOD_UP_EVENT_CONFIRMED;
    }

#if BLOODKEY_CDC_SIM_TOUCH
    if (s_sim_edge) {
        s_sim_edge = 0u;
        s_confirmed = 1u;
        return BLOOD_UP_EVENT_CONFIRMED;
    }
#endif

    if (hal_flash_is_busy()) {
        return BLOOD_UP_EVENT_PENDING;
    }

    if (absolute_time_diff_us(get_absolute_time(), s_next_sample) > 0) {
        return BLOOD_UP_EVENT_PENDING;
    }
    s_next_sample = make_timeout_time_ms(BKY_PRESENCE_SAMPLE_MS);

    uint8_t pressed = sample_bootsel_raw();
    if (!s_saw_release) {
        if (!pressed) {
            s_saw_release = 1u;
        }
        return BLOOD_UP_EVENT_PENDING;
    }

    if (pressed) {
        if (s_debounce < BKY_PRESENCE_DEBOUNCE_COUNT) {
            s_debounce++;
        }
        if (s_debounce >= BKY_PRESENCE_DEBOUNCE_COUNT) {
            s_confirmed = 1u;
            return BLOOD_UP_EVENT_CONFIRMED;
        }
    } else {
        s_debounce = 0u;
    }

    return BLOOD_UP_EVENT_PENDING;
}

void hal_presence_cancel(void) {
    s_active = 0u;
    s_saw_release = 0u;
    s_debounce = 0u;
    s_confirmed = 0u;
    s_sim_edge = 0u;
}

#if BLOODKEY_CDC_SIM_TOUCH
void hal_presence_sim_touch(void) {
    if (s_active) {
        s_sim_edge = 1u;
    }
}
#endif
