/*
 * Thin C <-> Blood CTAP2 FFI bridge for firmware_fido.
 *
 * Adapts Blood's `bloodkey_ctap` exports/imports to firmware_fido's C HAL:
 *   - C -> Blood: `blood_ctap2_poll` wraps Blood's `blood_ctap2_poll_raw` (LE4 slice).
 *   - Blood -> C: `hal_*` symbols forward to `bky_hal_*` crypto & Flash A/B adapters,
 *     and `hal_load_tx` / `hal_save_tx` operate on a static SRAM transaction buffer.
 */

#include "blood_ctap_ffi.h"
#include <string.h>
#include "pico/time.h"

/* Raw Blood @export symbols from libblood_ctap.a */
extern uint32_t blood_ctap2_tx_size(void);
extern uint8_t  blood_ctap2_poll_raw(uint8_t up_event,
                                     uint8_t *resp, size_t resp_cap,
                                     uint8_t *resp_len_le4, size_t resp_len_cap);

/* Static SRAM buffer backing Blood's stateless CtapTxStore (TxContext + PinSession + AssertCursor). */
#define BLOOD_TX_BUF_CAP 1536u
static uint8_t s_tx_wire_buf[BLOOD_TX_BUF_CAP];

static void write_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static uint32_t read_le32(const uint8_t *src) {
    return (uint32_t)src[0]
         | ((uint32_t)src[1] << 8)
         | ((uint32_t)src[2] << 16)
         | ((uint32_t)src[3] << 24);
}

/* C -> Blood adapter matching blood_ctap_ffi.h */
uint8_t blood_ctap2_poll(uint8_t up_event, uint8_t *resp, size_t resp_cap, uint32_t *resp_len) {
    if (resp_len == NULL) {
        return BLOOD_CTAP2_ERR_OTHER;
    }
    *resp_len = 0u;

    uint8_t len_le[4] = {0, 0, 0, 0};
    uint8_t rc = blood_ctap2_poll_raw(up_event, resp, resp_cap, len_le, sizeof(len_le));
    uint32_t n = read_le32(len_le);
    if (n > resp_cap) {
        *resp_len = 0u;
        return BLOOD_CTAP2_ERR_OTHER;
    }
    *resp_len = n;
    return rc;
}

/* Blood -> C HAL adapters (extern service CtapHalExtern / CtapTxStore) */

uint8_t hal_random_bytes(uint8_t *out, uint32_t len) {
    return bky_hal_random(out, (size_t)len);
}

uint8_t hal_sha256(const uint8_t *data, uint32_t data_len, uint8_t *out32) {
    return bky_hal_sha256(data, (size_t)data_len, out32);
}

uint8_t hal_ecdsa_p256_keygen(uint8_t *priv32, uint8_t *pub64) {
    if (priv32 == NULL || pub64 == NULL) {
        return 1u;
    }
    return bky_hal_p256_keygen(priv32, pub64, pub64 + 32);
}

uint8_t hal_ecdsa_p256_sign(const uint8_t *priv32, const uint8_t *digest32,
                            uint8_t *der_out, uint32_t der_cap, uint8_t *der_len_le4) {
    if (der_len_le4 == NULL) {
        return 1u;
    }
    write_le32(der_len_le4, 0u);
    uint32_t der_len = 0u;
    uint8_t rc = bky_hal_p256_sign_digest(priv32, digest32, der_out, (size_t)der_cap, &der_len);
    if (rc != 0u || der_len > der_cap) {
        return 1u;
    }
    write_le32(der_len_le4, der_len);
    return 0u;
}

uint8_t hal_ecdh_p256(const uint8_t *priv32, const uint8_t *peer_pub64, uint8_t *shared32) {
    return bky_hal_p256_ecdh(priv32, peer_pub64, shared32);
}

uint8_t hal_aes256_cbc_crypt(const uint8_t *key32, uint8_t encrypt,
                             const uint8_t *input, uint32_t in_len, uint8_t *output) {
    return bky_hal_aes256_cbc(key32, encrypt, input, (size_t)in_len, output);
}

uint8_t hal_hmac_sha256(const uint8_t *key, uint32_t key_len,
                        const uint8_t *data, uint32_t data_len, uint8_t *out32) {
    return bky_hal_hmac_sha256(key, (size_t)key_len, data, (size_t)data_len, out32);
}

uint32_t bky_hal_uptime_ms(void) {
    return to_ms_since_boot(get_absolute_time());
}

uint32_t hal_uptime_ms(void) {
    return bky_hal_uptime_ms();
}

uint8_t hal_load_state(uint8_t *out, uint32_t cap, uint8_t *out_len_le4) {
    if (out_len_le4 == NULL) {
        return 1u;
    }
    write_le32(out_len_le4, 0u);
    uint32_t len = 0u;
    uint8_t rc = bky_hal_flash_load(out, (size_t)cap, &len);
    if (rc == 2u) {
        /* Fresh blank device (no persisted A/B slot yet): signal 0 bytes cleanly to Blood. */
        write_le32(out_len_le4, 0u);
        return 0u;
    }
    if (rc != 0u || len > cap) {
        return 1u;
    }
    write_le32(out_len_le4, len);
    return 0u;
}

uint8_t hal_save_state(const uint8_t *data, uint32_t len) {
    return bky_hal_flash_store(data, (size_t)len);
}

uint8_t hal_reset_state(const uint8_t *data, uint32_t len) {
    return bky_hal_flash_reset_store(data, (size_t)len);
}

uint8_t hal_poll_presence(uint32_t tx_id) {
    (void)tx_id;
    /* C main loop delivers presence transitions explicitly via blood_ctap2_poll(up_event, ...). */
    return BLOOD_UP_EVENT_PENDING;
}

uint8_t hal_load_tx(uint8_t *out, uint32_t len) {
    if (out == NULL || len > BLOOD_TX_BUF_CAP || len != blood_ctap2_tx_size()) {
        return 1u;
    }
    memcpy(out, s_tx_wire_buf, (size_t)len);
    return 0u;
}

uint8_t hal_save_tx(const uint8_t *data, uint32_t len) {
    if (data == NULL || len > BLOOD_TX_BUF_CAP || len != blood_ctap2_tx_size()) {
        return 1u;
    }
    memcpy(s_tx_wire_buf, data, (size_t)len);
    return 0u;
}
