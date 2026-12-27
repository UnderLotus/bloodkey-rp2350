/*
 * Ultra-minimal embedded Blood runtime shim for RP2350 (Hazard3 RV32IMAC).
 *
 * Replaces Blood's ~202 KiB host runtime with ~600 bytes of static globals
 * (including the ABI-required 512-byte __blood_rt_tls block).
 * Trap handlers record diagnostics to RAM and enter a safe halt/reboot loop
 * without performing blocking USB CDC I/O from noreturn/IRQ contexts.
 */

#include "bloodkey_core.h"
#include <stddef.h>
#include <stdint.h>

blood_trap_state_t g_blood_trap_state = {0, 0, 0, 0};

/* Preserve Blood's 64-byte alignment promise for the empty-buffer sentinel. */
__attribute__((aligned(64))) uint8_t __blood_buf_empty[8] = {0};

/* Single-core Blood export-frame runtime globals (strictly non-reentrant, no IRQ entry). */
__attribute__((aligned(8))) void *__blood_arena_base = NULL;
__attribute__((aligned(8))) void *__blood_arena_drops = NULL;
__attribute__((aligned(8))) uint64_t __blood_arena_wm = 0;
__attribute__((aligned(16))) uint8_t __blood_rt_tls[512] = {0};

__attribute__((aligned(8))) const uint64_t __blood_arena_cap = 0;
__attribute__((aligned(8))) int64_t __blood_heap_allocs = 0;
__attribute__((aligned(8))) int64_t __blood_heap_bytes = 0;
__attribute__((aligned(8))) int64_t __blood_heap_deadline = -1;
__attribute__((aligned(8))) int64_t __blood_steps_left = -1;

/* Optional hook implemented by firmware to keep USB reset alive after a trap. */
__attribute__((weak)) void bloodkey_on_fatal_trap(uint32_t code, uint32_t fn_id, uint32_t expr_id) {
    (void)code;
    (void)fn_id;
    (void)expr_id;
    for (;;) {
        __asm__ volatile("wfi");
    }
}

static __attribute__((cold, noreturn, noinline))
void blood_record_and_halt(uint32_t code, uint32_t fn_id, uint32_t expr_id) {
    g_blood_trap_state.count += 1u;
    g_blood_trap_state.last_code = code;
    g_blood_trap_state.last_fn_id = fn_id;
    g_blood_trap_state.last_expr_id = expr_id;
    bloodkey_on_fatal_trap(code, fn_id, expr_id);
    for (;;) {
        __asm__ volatile("wfi");
    }
}

void __blood_export_enter(void *frame, void *meta, uint64_t flags) {
    (void)frame;
    (void)meta;
    (void)flags;
}

void __blood_export_leave(void *frame) {
    (void)frame;
}

void __blood_arena_foreign_exit(void) {}
void __blood_arena_restore(uint64_t mark) { (void)mark; }

void __blood_trap_assertion_failed(const void *loc) {
    blood_record_and_halt(1u, (uint32_t)(uintptr_t)loc, 0u);
}

void __blood_trap_assertion_failed_id(uint32_t fn_id, uint32_t expr_id) {
    blood_record_and_halt(1u, fn_id, expr_id);
}

void __blood_trap_bounds_check_id(uint32_t fn_id, uint32_t expr_id) {
    blood_record_and_halt(2u, fn_id, expr_id);
}

void __blood_trap_integer_overflow(const void *loc) {
    blood_record_and_halt(3u, (uint32_t)(uintptr_t)loc, 0u);
}

void __blood_trap_integer_overflow_id(uint32_t fn_id, uint32_t expr_id) {
    blood_record_and_halt(3u, fn_id, expr_id);
}

void __blood_trap_arena_out_of_memory(const void *loc) {
    blood_record_and_halt(4u, (uint32_t)(uintptr_t)loc, 0u);
}
