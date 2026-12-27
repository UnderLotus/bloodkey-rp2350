#ifndef BLOODKEY_HAL_PRESENCE_H
#define BLOODKEY_HAL_PRESENCE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Arm a new edge-triggered user-presence wait for the active CTAP2 transaction.
 * If BOOTSEL is already held down when begin() is called, the user must release
 * it first so a stale press cannot authorize a new request. */
void hal_presence_begin(void);

/* Poll BOOTSEL (and optional compile-time CDC simulated touch).
 * Returns BLOOD_UP_EVENT_CONFIRMED (1) once per fresh edge after begin(), else 0. */
uint8_t hal_presence_poll(void);

/* Cancel/disarm any active user-presence wait. */
void hal_presence_cancel(void);

#if BLOODKEY_CDC_SIM_TOUCH
/* Lab testing only: inject a synthetic fresh edge when enabled at compile time. */
void hal_presence_sim_touch(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* BLOODKEY_HAL_PRESENCE_H */
