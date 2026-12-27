#ifndef BLOOD_CTAP_FFI_H
#define BLOOD_CTAP_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Flat-buffer C <-> Blood CTAP2 FFI boundary (docs/architecture.md §2.2).
 *
 * Rules:
 *   - Request buffer holds  [cmd_byte, cbor_payload...] (max 1024 bytes).
 *   - Response buffer holds [cbor_payload...] only      (max 1023 bytes).
 *     The C transport layer prepends the 1-byte CTAP status code.
 *   - Slices cross as (ptr, size_t); fixed-size buffers cross as bare pointers (@ptr).
 *   - Never pass bool, enums, packed structs, or by-value aggregates across the boundary.
 */

#define BLOOD_CTAP_MAX_MSG_SIZE       1024u
#define BLOOD_CTAP_MAX_RESP_SIZE      1023u

/* Non-final step return codes from blood_ctap2_begin / blood_ctap2_poll */
#define BLOOD_CTAP_PENDING_PROCESSING 0xFDu
#define BLOOD_CTAP_PENDING_UP         0xFEu

/* CTAP2 status codes used by the C shell / transport */
#define BLOOD_CTAP2_OK                    0x00u
#define BLOOD_CTAP1_ERR_INVALID_COMMAND   0x01u
#define BLOOD_CTAP1_ERR_INVALID_LENGTH    0x03u
#define BLOOD_CTAP2_ERR_OPERATION_DENIED  0x27u
#define BLOOD_CTAP2_ERR_INVALID_CBOR      0x12u
#define BLOOD_CTAP2_ERR_KEEPALIVE_CANCEL  0x2Du
#define BLOOD_CTAP2_ERR_NOT_ALLOWED       0x30u
#define BLOOD_CTAP2_ERR_PROCESSING        0x21u
#define BLOOD_CTAP2_ERR_OTHER             0x7Fu

/* up_event values delivered to blood_ctap2_poll */
#define BLOOD_UP_EVENT_PENDING   0u
#define BLOOD_UP_EVENT_CONFIRMED 1u
#define BLOOD_UP_EVENT_TIMEOUT   2u
#define BLOOD_UP_EVENT_CANCELLED 3u
#define BLOOD_UP_EVENT_FAULT     4u

/* C -> Blood (ccc wrappers exported by Blood via @export) */
uint8_t blood_ctap2_begin(const uint8_t *req, size_t req_len);
uint8_t blood_ctap2_poll(uint8_t up_event, uint8_t *resp, size_t resp_cap, uint32_t *resp_len);
void    blood_ctap2_cancel(void);
void    blood_ctap2_usb_reset(void);

/* Blood -> C HAL services (extern service imports in Blood; 0 = OK, non-zero = failure) */
uint8_t bky_hal_sha256(const uint8_t *data, size_t data_len, uint8_t *out32);
uint8_t bky_hal_random(uint8_t *out, size_t out_len);
uint8_t bky_hal_p256_keygen(uint8_t *priv32, uint8_t *pub_x32, uint8_t *pub_y32);
uint8_t bky_hal_p256_sign_digest(const uint8_t *priv32, const uint8_t *digest32,
                                 uint8_t *der_out, size_t der_cap, uint32_t *der_len);
uint8_t bky_hal_p256_ecdh(const uint8_t *priv32, const uint8_t *peer_pub64, uint8_t *shared32);
uint8_t bky_hal_aes256_cbc(const uint8_t *key32, uint8_t encrypt,
                           const uint8_t *input, size_t in_len, uint8_t *output);
uint8_t bky_hal_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len, uint8_t *out32);
uint8_t bky_hal_flash_load(uint8_t *out, size_t out_cap, uint32_t *out_len);
uint8_t bky_hal_flash_store(const uint8_t *data, size_t data_len);
uint8_t bky_hal_flash_reset_store(const uint8_t *data, size_t data_len);
uint32_t bky_hal_uptime_ms(void);

#ifdef __cplusplus
}
#endif

#endif /* BLOOD_CTAP_FFI_H */
