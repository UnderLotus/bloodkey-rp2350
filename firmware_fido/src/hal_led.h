#ifndef BLOODKEY_HAL_LED_H
#define BLOODKEY_HAL_LED_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    HAL_LED_IDLE = 0,       /* Soft dim teal/green: alive & ready */
    HAL_LED_WAIT_UP,        /* Pulsing bright blue: waiting for BOOT button touch */
    HAL_LED_PROCESSING,     /* Warm amber: crypto / Flash write in progress */
    HAL_LED_SUCCESS,        /* Bright green pulse (auto-returns to IDLE after ~450ms) */
    HAL_LED_ERROR,          /* Bright red-orange pulse (auto-returns to IDLE after ~450ms) */
    HAL_LED_TRAP,           /* Slow pure-red blink: Blood fatal trap maintenance mode */
    HAL_LED_DEMO,           /* Brief R -> G -> B color-order check (auto-returns to IDLE) */
} hal_led_state_t;

void hal_led_init(void);
void hal_led_set_state(hal_led_state_t state);
void hal_led_task(void);

#ifdef __cplusplus
}
#endif

#endif /* BLOODKEY_HAL_LED_H */
