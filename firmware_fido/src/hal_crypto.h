#ifndef BLOODKEY_HAL_CRYPTO_H
#define BLOODKEY_HAL_CRYPTO_H

#include <stdint.h>
#include "blood_ctap_ffi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialize RP2350 hardware-seeded mbedTLS CTR_DRBG.
 * Fail-closed: returns 0 on success, non-zero on failure. */
int hal_crypto_init(void);

/* Returns 1 if hardware-seeded DRBG initialized successfully, 0 otherwise. */
int hal_crypto_is_ready(void);

/* Runs RAM-only SHA-256 + P-256 keygen + ASN.1 DER sign + verify self-test.
 * Returns 0 on success, non-zero on failure. */
int hal_crypto_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* BLOODKEY_HAL_CRYPTO_H */
