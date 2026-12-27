#ifndef BLOODKEY_MBEDTLS_CONFIG_H
#define BLOODKEY_MBEDTLS_CONFIG_H

/* Minimal mbedTLS 3.6.x configuration for BloodKey RP2350:
 * SHA-256, ECDSA P-256 (secp256r1) keygen + ASN.1 DER signing/verify,
 * and CTR_DRBG seeded exclusively from RP2350 hardware entropy.
 */

/* Platform & entropy */
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT
#define MBEDTLS_ENTROPY_C

/* Symmetric cipher required by CTR_DRBG and CTAP2 ClientPIN Protocol 1 */
#define MBEDTLS_AES_C
#define MBEDTLS_AES_ROM_TABLES
#define MBEDTLS_CIPHER_MODE_CBC
#define MBEDTLS_CTR_DRBG_C

/* Hashing */
#define MBEDTLS_SHA256_C
#define MBEDTLS_MD_C

/* Elliptic curve / ECDSA + ECDH P-256 */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDH_C

/* ASN.1 DER signature encoding/decoding */
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

/* Small footprint tuning */
#define MBEDTLS_ECP_WINDOW_SIZE            2
#define MBEDTLS_ECP_FIXED_POINT_OPTIM      0
#define MBEDTLS_MPI_MAX_SIZE               64

#endif /* BLOODKEY_MBEDTLS_CONFIG_H */
