/*
 * Minimal SRAM-only (no_flash) utility to clear legacy Flash sector 0
 * (e.g. a leftover RS-Key partition table at 0x10000000..0x10000FFF)
 * and immediately reboot cleanly into USB BOOTSEL mode.
 *
 * Strictly NEVER touches OTP, eFuses, or Secure Boot state.
 */

#include "hardware/flash.h"
#include "hardware/sync.h"
#include "pico/bootrom.h"
#include "pico/stdlib.h"

int main(void) {
    /* Erase only sector 0 (4 KiB) to remove legacy Flash partition table. */
    uint32_t ints = save_and_disable_interrupts();
    flash_range_erase(0, FLASH_SECTOR_SIZE);
    restore_interrupts(ints);

    /* Automatically re-enter clean USB BOOTSEL mode (no physical button press needed). */
    reset_usb_boot(0, 0);
    for (;;) {
        __asm__ volatile("wfi");
    }
}
