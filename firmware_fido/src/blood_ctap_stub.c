/*
 * Standalone C fallback for blood_ctap2_{begin,poll,cancel} used when
 * BLOOD_CORE_ARCHIVE is not supplied. Allows building and verifying the
 * complete Phase 3 RP2350 C hardware shell offline.
 */

#include "blood_ctap_ffi.h"
#include <string.h>

/* Canonical CBOR for minimal GetInfo response (FIDO_2_0, 16B test AAGUID, maxMsgSize=1024):
 *   A3                         map(3)
 *     01 81 68 "FIDO_2_0"      versions: ["FIDO_2_0"]
 *     03 50 <16B AAGUID>       aaguid: h'...'
 *     05 19 04 00              maxMsgSize: 1024
 */
static const uint8_t STUB_GETINFO_CBOR[] = {
    0xA3u,
    0x01u, 0x81u, 0x68u, 'F', 'I', 'D', 'O', '_', '2', '_', '0',
    0x03u, 0x50u,
    0xB1u, 0x00u, 0xD4u, 0xE7u, 0x23u, 0x50u, 0x42u, 0x4Bu,
    0x59u, 0x31u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u,
    0x05u, 0x19u, 0x04u, 0x00u,
};

typedef enum {
    STUB_IDLE = 0,
    STUB_GETINFO,
    STUB_WAIT_UP,
    STUB_ERROR,
} stub_state_t;

static stub_state_t s_state = STUB_IDLE;
static uint8_t      s_error_code = BLOOD_CTAP1_ERR_INVALID_COMMAND;

uint8_t blood_ctap2_begin(const uint8_t *req, size_t req_len) {
    if (req == NULL || req_len == 0u || req_len > BLOOD_CTAP_MAX_MSG_SIZE) {
        s_state = STUB_ERROR;
        s_error_code = BLOOD_CTAP1_ERR_INVALID_LENGTH;
        return s_error_code;
    }

    uint8_t cmd = req[0];
    switch (cmd) {
    case 0x04u: /* authenticatorGetInfo */
        s_state = STUB_GETINFO;
        return BLOOD_CTAP2_OK;

    case 0x01u: /* authenticatorMakeCredential */
    case 0x02u: /* authenticatorGetAssertion */
    case 0x07u: /* authenticatorReset */
        s_state = STUB_WAIT_UP;
        return BLOOD_CTAP_PENDING_UP;

    default:
        s_state = STUB_ERROR;
        s_error_code = BLOOD_CTAP1_ERR_INVALID_COMMAND;
        return s_error_code;
    }
}

uint8_t blood_ctap2_poll(uint8_t up_event, uint8_t *resp, size_t resp_cap, uint32_t *resp_len) {
    if (resp_len != NULL) {
        *resp_len = 0u;
    }
    if (resp == NULL || resp_len == NULL) {
        return BLOOD_CTAP2_ERR_OTHER;
    }

    switch (s_state) {
    case STUB_GETINFO:
        s_state = STUB_IDLE;
        if (sizeof(STUB_GETINFO_CBOR) > resp_cap) {
            return BLOOD_CTAP2_ERR_OTHER;
        }
        memcpy(resp, STUB_GETINFO_CBOR, sizeof(STUB_GETINFO_CBOR));
        *resp_len = (uint32_t)sizeof(STUB_GETINFO_CBOR);
        return BLOOD_CTAP2_OK;

    case STUB_WAIT_UP:
        if (up_event == BLOOD_UP_EVENT_PENDING) {
            return BLOOD_CTAP_PENDING_UP;
        }
        s_state = STUB_IDLE;
        if (up_event == BLOOD_UP_EVENT_TIMEOUT ||
            up_event == BLOOD_UP_EVENT_CANCELLED) {
            return BLOOD_CTAP2_ERR_KEEPALIVE_CANCEL;
        }
        if (up_event != BLOOD_UP_EVENT_CONFIRMED) {
            return BLOOD_CTAP2_ERR_OPERATION_DENIED;
        }
        /* Stub never fabricates WebAuthn credentials/signatures. */
        return BLOOD_CTAP1_ERR_INVALID_COMMAND;

    case STUB_ERROR: {
        uint8_t err = s_error_code;
        s_state = STUB_IDLE;
        return err;
    }

    case STUB_IDLE:
    default:
        return BLOOD_CTAP2_ERR_OTHER;
    }
}

void blood_ctap2_cancel(void) {
    s_state = STUB_IDLE;
}

void blood_ctap2_usb_reset(void) {
    s_state = STUB_IDLE;
}
