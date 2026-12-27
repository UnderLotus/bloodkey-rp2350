/*
 * Non-blocking CTAPHID transport layer for bloodkey-rp2350.
 *
 * Packet framing:
 *   - 64-byte HID reports (no Report ID)
 *   - Init packet: 4B CID (BE) + 1B (0x80 | cmd) + 2B BCNT (BE) + up to 57B payload
 *   - Cont packet: 4B CID (BE) + 1B seq (0..127) + up to 59B payload
 *   - Max assembled message size: 1024 bytes (matches CTAP2 maxMsgSize)
 *
 * TinyUSB callback strictly copies the 64-byte report into a static ring buffer.
 * All framing, Blood stepping, touch polling, keepalive emission, and TX
 * fragmentation run cooperatively from ctaphid_task() in the main loop.
 */

#include "ctaphid.h"
#include "blood_ctap_ffi.h"
#include "hal_led.h"
#include "hal_presence.h"

#include <string.h>
#include "pico/time.h"
#include "tusb.h"

#define CTAPHID_RX_RING_DEPTH      8u
#define CTAPHID_ASSEMBLY_TIMEOUT_MS 500u
#define CTAPHID_KEEPALIVE_MS       100u
#define CTAPHID_UP_TIMEOUT_MS      30000u

/* Incoming HID report ring buffer (single producer in USB task, single consumer in main loop). */
static uint8_t s_rx_ring[CTAPHID_RX_RING_DEPTH][CTAPHID_PACKET_SIZE];
static uint8_t s_rx_head = 0u;
static uint8_t s_rx_tail = 0u;
static uint8_t s_rx_count = 0u;

/* Monotonic CID allocator (skips 0 and 0xFFFFFFFF). */
static uint32_t s_next_cid = 1u;
static uint32_t s_cursor_cid = 0u;
static uint32_t s_cm_cid = 0u;

/* Multi-packet RX assembly state. */
static struct {
    uint8_t         active;
    uint32_t        cid;
    uint8_t         cmd;
    uint16_t        expected_len;
    uint16_t        received_len;
    uint8_t         next_seq;
    absolute_time_t deadline;
    uint8_t         buf[CTAPHID_MAX_MSG_SIZE];
} s_asm;

/* Active CTAP2 Blood transaction state. */
static struct {
    uint8_t         active;
    uint8_t         pending_code; /* 0xFE UPNEEDED or 0xFD PROCESSING */
    uint8_t         up_armed;
    uint32_t        cid;
    absolute_time_t next_keepalive;
    absolute_time_t up_deadline;
    uint8_t         req_buf[CTAPHID_MAX_MSG_SIZE];
    uint16_t        req_len;
    uint8_t         resp_buf[CTAPHID_MAX_MSG_SIZE]; /* [status, cbor_payload...] */
} s_txn;

/* Fragmented TX state (streams one 64B packet per tud_hid_ready()). */
static struct {
    uint8_t  active;
    uint32_t cid;
    uint8_t  cmd;
    uint16_t total_len;
    uint16_t sent_len;
    uint8_t  next_seq;
    uint8_t  buf[CTAPHID_MAX_MSG_SIZE];
} s_tx;

/* One pending keepalive frame (sent ahead of normal TX when waiting for UP/processing). */
static struct {
    uint8_t  pending;
    uint32_t cid;
    uint8_t  status;
} s_keepalive;

static inline uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static inline uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t alloc_cid(void) {
    uint32_t cid = s_next_cid++;
    if (s_next_cid == 0u || s_next_cid == CTAPHID_BROADCAST_CID) {
        s_next_cid = 1u;
    }
    if (cid == 0u || cid == CTAPHID_BROADCAST_CID) {
        cid = s_next_cid++;
    }
    return cid;
}

static void queue_tx(uint32_t cid, uint8_t cmd, const uint8_t *data, uint16_t len) {
    if (len > CTAPHID_MAX_MSG_SIZE) {
        len = CTAPHID_MAX_MSG_SIZE;
    }
    s_tx.active = 1u;
    s_tx.cid = cid;
    s_tx.cmd = cmd;
    s_tx.total_len = len;
    s_tx.sent_len = 0u;
    s_tx.next_seq = 0u;
    if (len > 0u && data != NULL) {
        memcpy(s_tx.buf, data, len);
    }
}

static void queue_error(uint32_t cid, uint8_t err_code) {
    queue_tx(cid, CTAPHID_ERROR, &err_code, 1u);
}

static void abort_txn(void) {
    s_cursor_cid = 0u;
    s_cm_cid = 0u;
    if (s_txn.active) {
        blood_ctap2_cancel();
        if (s_txn.up_armed) {
            hal_presence_cancel();
        }
        s_txn.active = 0u;
        s_txn.up_armed = 0u;
        s_txn.pending_code = 0u;
        s_keepalive.pending = 0u;
        hal_led_set_state(HAL_LED_ERROR);
    }
}

static void finish_txn_with_status(uint8_t status, const uint8_t *cbor, uint32_t cbor_len) {
    if (s_txn.up_armed) {
        hal_presence_cancel();
        s_txn.up_armed = 0u;
    }

    uint32_t max_cbor = CTAPHID_MAX_MSG_SIZE - 1u;
    if (cbor_len > max_cbor) {
        status = BLOOD_CTAP2_ERR_OTHER;
        cbor_len = 0u;
    }

    s_txn.resp_buf[0] = status;
    if (cbor_len > 0u && cbor != NULL && cbor != (s_txn.resp_buf + 1u)) {
        memcpy(s_txn.resp_buf + 1u, cbor, cbor_len);
    }

    uint32_t cid = s_txn.cid;
    uint8_t finished_cmd = (s_txn.req_len > 0u) ? s_txn.req_buf[0] : 0u;
    if (status == BLOOD_CTAP2_OK && finished_cmd == 0x02u) {
        s_cursor_cid = cid;
    } else if (status != BLOOD_CTAP2_OK || finished_cmd != 0x08u) {
        s_cursor_cid = 0u;
    }
    if (status == BLOOD_CTAP2_OK && finished_cmd == 0x41u) {
        s_cm_cid = cid;
    } else if (status != BLOOD_CTAP2_OK || finished_cmd != 0x41u) {
        s_cm_cid = 0u;
    }
    s_txn.active = 0u;
    s_txn.pending_code = 0u;
    s_keepalive.pending = 0u;
    hal_led_set_state(status == BLOOD_CTAP2_OK ? HAL_LED_SUCCESS : HAL_LED_ERROR);
    queue_tx(cid, CTAPHID_CBOR, s_txn.resp_buf, (uint16_t)(1u + cbor_len));
}

static void handle_init_cmd(uint32_t cid, const uint8_t *payload, uint16_t len) {
    if (len != 8u) {
        queue_error(cid, CTAPHID_ERR_INVALID_LEN);
        return;
    }

    uint32_t resp_cid;
    if (cid == CTAPHID_BROADCAST_CID) {
        resp_cid = alloc_cid();
    } else if (cid == 0u) {
        queue_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
        return;
    } else {
        /* Same-CID INIT resyncs/aborts any active assembly or transaction on that channel. */
        if (s_asm.active && s_asm.cid == cid) {
            s_asm.active = 0u;
        }
        if (s_txn.active && s_txn.cid == cid) {
            abort_txn();
        }
        resp_cid = cid;
    }

    uint8_t resp[17];
    memcpy(resp, payload, 8u);           /* echo 8-byte nonce */
    write_be32(resp + 8u, resp_cid);     /* assigned CID (big-endian) */
    resp[12] = 2u;                       /* CTAPHID protocol version 2 */
    resp[13] = 0u;                       /* major device version */
    resp[14] = 1u;                       /* minor device version */
    resp[15] = 0u;                       /* build device version */
    resp[16] = (uint8_t)(CTAPHID_CAPABILITY_CBOR | CTAPHID_CAPABILITY_NMSG);

    queue_tx(cid, CTAPHID_INIT, resp, sizeof(resp));
}

static void dispatch_message(uint32_t cid, uint8_t cmd, const uint8_t *payload, uint16_t len) {
    if (cmd == CTAPHID_INIT) {
        handle_init_cmd(cid, payload, len);
        return;
    }

    if (cid == 0u || cid == CTAPHID_BROADCAST_CID) {
        queue_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
        return;
    }

    if (cmd == CTAPHID_CANCEL) {
        /* Per CTAPHID spec, CANCEL aborts a matching active transaction and emits
         * CTAP2_ERR_KEEPALIVE_CANCEL on the original CBOR command (no separate CANCEL reply). */
        if (s_txn.active && s_txn.cid == cid) {
            abort_txn();
            uint8_t err_status = BLOOD_CTAP2_ERR_KEEPALIVE_CANCEL;
            queue_tx(cid, CTAPHID_CBOR, &err_status, 1u);
        }
        return;
    }

    if (s_txn.active && s_txn.cid != cid) {
        queue_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
        return;
    }

    switch (cmd) {
    case CTAPHID_PING:
        queue_tx(cid, CTAPHID_PING, payload, len);
        break;

    case CTAPHID_CBOR: {
        if (s_txn.active) {
            queue_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
            return;
        }
        if (len == 0u || len > CTAPHID_MAX_MSG_SIZE) {
            queue_error(cid, CTAPHID_ERR_INVALID_LEN);
            return;
        }

        memcpy(s_txn.req_buf, payload, len);
        s_txn.req_len = len;
        s_txn.cid = cid;
        s_txn.up_armed = 0u;

        /* CTAP 2.0 §6.6: authenticatorReset (0x07) is only allowed within 10s of power-up/boot. */
        if (s_txn.req_buf[0] == 0x07u && to_ms_since_boot(get_absolute_time()) > 10000u) {
            finish_txn_with_status(BLOOD_CTAP2_ERR_NOT_ALLOWED, NULL, 0u);
            break;
        }

        /* CTAP 2.0 §6.3: GetNextAssertion (0x08) must arrive on the same CID as GetAssertion. */
        if (s_txn.req_buf[0] == 0x08u) {
            if (s_cursor_cid == 0u || cid != s_cursor_cid) {
                finish_txn_with_status(BLOOD_CTAP2_ERR_NOT_ALLOWED, NULL, 0u);
                break;
            }
        } else {
            s_cursor_cid = 0u;
        }

        /* CTAP 2.1_PRE §6.8: isolate credentialMgmtPreview (0x41) pagination cursor per HID CID. */
        if (s_txn.req_buf[0] == 0x41u) {
            if (s_cm_cid != 0u && cid != s_cm_cid) {
                blood_ctap2_cancel();
                s_cm_cid = 0u;
            }
        } else {
            s_cm_cid = 0u;
        }

        uint8_t rc = blood_ctap2_begin(s_txn.req_buf, s_txn.req_len);
        if (rc == BLOOD_CTAP_PENDING_UP || rc == BLOOD_CTAP_PENDING_PROCESSING) {
            s_txn.active = 1u;
            s_txn.pending_code = rc;
            s_txn.next_keepalive = make_timeout_time_ms(CTAPHID_KEEPALIVE_MS);
            s_txn.up_deadline = make_timeout_time_ms(CTAPHID_UP_TIMEOUT_MS);
            if (rc == BLOOD_CTAP_PENDING_UP) {
                hal_presence_begin();
                s_txn.up_armed = 1u;
                hal_led_set_state(HAL_LED_WAIT_UP);
            } else {
                hal_led_set_state(HAL_LED_PROCESSING);
            }
            /* Step once immediately in case core has an instant result/error. */
            uint32_t resp_len = 0u;
            uint8_t poll_rc = blood_ctap2_poll(BLOOD_UP_EVENT_PENDING,
                                               s_txn.resp_buf + 1u,
                                               CTAPHID_MAX_MSG_SIZE - 1u,
                                               &resp_len);
            if (poll_rc != BLOOD_CTAP_PENDING_UP && poll_rc != BLOOD_CTAP_PENDING_PROCESSING) {
                finish_txn_with_status(poll_rc, s_txn.resp_buf + 1u, resp_len);
            } else {
                s_txn.pending_code = poll_rc;
            }
        } else {
            /* blood_ctap2_begin returned an immediate final CTAP2 status/error (tx remains IDLE). */
            finish_txn_with_status(rc, NULL, 0u);
        }
        break;
    }

    default:
        queue_error(cid, CTAPHID_ERR_INVALID_CMD);
        break;
    }
}

static void process_rx_packet(const uint8_t pkt[CTAPHID_PACKET_SIZE]) {
    uint32_t cid = read_be32(pkt);
    uint8_t byte4 = pkt[4];

    if (cid == 0u) {
        queue_error(cid, CTAPHID_ERR_INVALID_CHANNEL);
        return;
    }

    if ((byte4 & 0x80u) != 0u) {
        /* Initialization packet */
        uint8_t cmd = (uint8_t)(byte4 & 0x7Fu);
        uint16_t bcnt = read_be16(pkt + 5u);

        /* Enforce active transaction ownership BEFORE letting another CID occupy s_asm. */
        if (s_txn.active) {
            if (cid == s_txn.cid && (cmd == CTAPHID_CANCEL || cmd == CTAPHID_INIT)) {
                /* Active owner may always CANCEL or INIT-resync immediately even if s_asm was busy. */
                s_asm.active = 0u;
            } else if (cid != s_txn.cid && !(cid == CTAPHID_BROADCAST_CID && cmd == CTAPHID_INIT)) {
                queue_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
                return;
            }
        }

        if (s_asm.active) {
            if (cid == s_asm.cid && cmd == CTAPHID_INIT) {
                /* Same-CID INIT aborts assembly and resyncs */
                s_asm.active = 0u;
            } else if (cid != s_asm.cid) {
                queue_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
                return;
            } else {
                /* Unexpected INIT packet during ongoing assembly on same CID */
                s_asm.active = 0u;
                queue_error(cid, CTAPHID_ERR_INVALID_SEQ);
                return;
            }
        }

        if (bcnt > CTAPHID_MAX_MSG_SIZE) {
            queue_error(cid, CTAPHID_ERR_INVALID_LEN);
            return;
        }

        if (bcnt <= CTAPHID_INIT_PAYLOAD_SIZE) {
            dispatch_message(cid, cmd, pkt + 7u, bcnt);
        } else {
            s_asm.active = 1u;
            s_asm.cid = cid;
            s_asm.cmd = cmd;
            s_asm.expected_len = bcnt;
            s_asm.received_len = CTAPHID_INIT_PAYLOAD_SIZE;
            s_asm.next_seq = 0u;
            s_asm.deadline = make_timeout_time_ms(CTAPHID_ASSEMBLY_TIMEOUT_MS);
            memcpy(s_asm.buf, pkt + 7u, CTAPHID_INIT_PAYLOAD_SIZE);
        }
    } else {
        /* Continuation packet */
        uint8_t seq = byte4;
        if (!s_asm.active) {
            return; /* Spurious continuation packet ignored per spec */
        }
        if (cid != s_asm.cid) {
            queue_error(cid, CTAPHID_ERR_CHANNEL_BUSY);
            return;
        }
        if (seq != s_asm.next_seq) {
            s_asm.active = 0u;
            queue_error(cid, CTAPHID_ERR_INVALID_SEQ);
            return;
        }

        uint16_t rem = (uint16_t)(s_asm.expected_len - s_asm.received_len);
        uint16_t copy_len = (rem < CTAPHID_CONT_PAYLOAD_SIZE) ? rem : CTAPHID_CONT_PAYLOAD_SIZE;
        memcpy(s_asm.buf + s_asm.received_len, pkt + 5u, copy_len);
        s_asm.received_len = (uint16_t)(s_asm.received_len + copy_len);
        s_asm.next_seq++;
        s_asm.deadline = make_timeout_time_ms(CTAPHID_ASSEMBLY_TIMEOUT_MS);

        if (s_asm.received_len >= s_asm.expected_len) {
            uint32_t msg_cid = s_asm.cid;
            uint8_t msg_cmd = s_asm.cmd;
            uint16_t msg_len = s_asm.expected_len;
            s_asm.active = 0u;
            dispatch_message(msg_cid, msg_cmd, s_asm.buf, msg_len);
        }
    }
}

static void pump_tx(void) {
    if (!tud_hid_ready()) {
        return;
    }

    if (s_keepalive.pending) {
        uint8_t pkt[CTAPHID_PACKET_SIZE];
        memset(pkt, 0, sizeof(pkt));
        write_be32(pkt, s_keepalive.cid);
        pkt[4] = (uint8_t)(0x80u | CTAPHID_KEEPALIVE);
        pkt[5] = 0u;
        pkt[6] = 1u;
        pkt[7] = s_keepalive.status;
        if (tud_hid_report(0u, pkt, CTAPHID_PACKET_SIZE)) {
            s_keepalive.pending = 0u;
        }
        return;
    }

    if (!s_tx.active) {
        return;
    }

    uint8_t pkt[CTAPHID_PACKET_SIZE];
    memset(pkt, 0, sizeof(pkt));
    write_be32(pkt, s_tx.cid);

    if (s_tx.sent_len == 0u) {
        pkt[4] = (uint8_t)(0x80u | s_tx.cmd);
        pkt[5] = (uint8_t)((s_tx.total_len >> 8) & 0xFFu);
        pkt[6] = (uint8_t)(s_tx.total_len & 0xFFu);
        uint16_t chunk = (s_tx.total_len < CTAPHID_INIT_PAYLOAD_SIZE)
                             ? s_tx.total_len
                             : CTAPHID_INIT_PAYLOAD_SIZE;
        if (chunk > 0u) {
            memcpy(pkt + 7u, s_tx.buf, chunk);
        }
        if (tud_hid_report(0u, pkt, CTAPHID_PACKET_SIZE)) {
            s_tx.sent_len = chunk;
            if (s_tx.sent_len >= s_tx.total_len) {
                s_tx.active = 0u;
            }
        }
    } else {
        pkt[4] = s_tx.next_seq;
        uint16_t rem = (uint16_t)(s_tx.total_len - s_tx.sent_len);
        uint16_t chunk = (rem < CTAPHID_CONT_PAYLOAD_SIZE) ? rem : CTAPHID_CONT_PAYLOAD_SIZE;
        memcpy(pkt + 5u, s_tx.buf + s_tx.sent_len, chunk);
        if (tud_hid_report(0u, pkt, CTAPHID_PACKET_SIZE)) {
            s_tx.sent_len = (uint16_t)(s_tx.sent_len + chunk);
            s_tx.next_seq++;
            if (s_tx.sent_len >= s_tx.total_len) {
                s_tx.active = 0u;
            }
        }
    }
}

void ctaphid_init(void) {
    memset(&s_asm, 0, sizeof(s_asm));
    memset(&s_txn, 0, sizeof(s_txn));
    memset(&s_tx, 0, sizeof(s_tx));
    memset(&s_keepalive, 0, sizeof(s_keepalive));
    s_rx_head = 0u;
    s_rx_tail = 0u;
    s_rx_count = 0u;
    s_next_cid = 1u;
    s_cursor_cid = 0u;
    s_cm_cid = 0u;
}

void ctaphid_on_usb_reset(void) {
    /* Must run on main loop (never from IRQ): cancel tx + clear cursor/token without clearing PIN lockout. */
    blood_ctap2_usb_reset();
    hal_presence_cancel();
    ctaphid_init();
    hal_led_set_state(HAL_LED_IDLE);
}

int ctaphid_is_busy(void) {
    return (s_txn.active || s_asm.active || s_tx.active) ? 1 : 0;
}

void ctaphid_on_hid_report(const uint8_t *report, uint16_t len) {
    if (report == NULL || len != CTAPHID_PACKET_SIZE || s_rx_count >= CTAPHID_RX_RING_DEPTH) {
        return;
    }
    uint8_t *slot = s_rx_ring[s_rx_head];
    memcpy(slot, report, CTAPHID_PACKET_SIZE);
    s_rx_head = (uint8_t)((s_rx_head + 1u) % CTAPHID_RX_RING_DEPTH);
    s_rx_count++;
}

void ctaphid_task(void) {
    /* 1. Handle assembly timeout. */
    if (s_asm.active && absolute_time_diff_us(get_absolute_time(), s_asm.deadline) <= 0) {
        uint32_t cid = s_asm.cid;
        s_asm.active = 0u;
        queue_error(cid, CTAPHID_ERR_MSG_TIMEOUT);
    }

    /* 2. Dequeue and process received HID packets when TX slot is free. */
    while (s_rx_count > 0u && !s_tx.active) {
        uint8_t pkt[CTAPHID_PACKET_SIZE];
        memcpy(pkt, s_rx_ring[s_rx_tail], CTAPHID_PACKET_SIZE);
        s_rx_tail = (uint8_t)((s_rx_tail + 1u) % CTAPHID_RX_RING_DEPTH);
        s_rx_count--;
        process_rx_packet(pkt);
    }

    /* 3. Advance active non-blocking Blood CTAP2 transaction. */
    if (s_txn.active && !s_tx.active) {
        uint8_t up_event = BLOOD_UP_EVENT_PENDING;
        if (s_txn.up_armed) {
            up_event = hal_presence_poll();
        }
        if (absolute_time_diff_us(get_absolute_time(), s_txn.up_deadline) <= 0) {
            up_event = BLOOD_UP_EVENT_TIMEOUT;
        }

        uint32_t resp_len = 0u;
        uint8_t rc = blood_ctap2_poll(up_event,
                                      s_txn.resp_buf + 1u,
                                      CTAPHID_MAX_MSG_SIZE - 1u,
                                      &resp_len);

        if (rc == BLOOD_CTAP_PENDING_UP || rc == BLOOD_CTAP_PENDING_PROCESSING) {
            if (up_event == BLOOD_UP_EVENT_TIMEOUT) {
                finish_txn_with_status(BLOOD_CTAP2_ERR_OPERATION_DENIED, NULL, 0u);
            } else {
                s_txn.pending_code = rc;
                if (rc == BLOOD_CTAP_PENDING_UP && !s_txn.up_armed) {
                    hal_presence_begin();
                    s_txn.up_armed = 1u;
                    hal_led_set_state(HAL_LED_WAIT_UP);
                }
                if (absolute_time_diff_us(get_absolute_time(), s_txn.next_keepalive) <= 0) {
                    s_keepalive.pending = 1u;
                    s_keepalive.cid = s_txn.cid;
                    s_keepalive.status = (rc == BLOOD_CTAP_PENDING_UP)
                                             ? CTAPHID_KEEPALIVE_UPNEEDED
                                             : CTAPHID_KEEPALIVE_PROCESSING;
                    s_txn.next_keepalive = make_timeout_time_ms(CTAPHID_KEEPALIVE_MS);
                }
            }
        } else {
            finish_txn_with_status(rc, s_txn.resp_buf + 1u, resp_len);
        }
    }

    /* 4. Emit one 64-byte HID IN packet if endpoint is ready. */
    pump_tx();
}

/* TinyUSB HID callbacks */
uint16_t tud_hid_get_report_cb(uint8_t instance,
                               uint8_t report_id,
                               hid_report_type_t report_type,
                               uint8_t *buffer,
                               uint16_t reqlen) {
    (void)instance;
    (void)report_id;
    (void)report_type;
    (void)buffer;
    (void)reqlen;
    return 0u;
}

void tud_hid_set_report_cb(uint8_t instance,
                           uint8_t report_id,
                           hid_report_type_t report_type,
                           uint8_t const *buffer,
                           uint16_t bufsize) {
    (void)instance;
    /* Only accept exact 64-byte Output reports with no Report ID (report_id == 0). */
    if (report_id != 0u || bufsize != CTAPHID_PACKET_SIZE) {
        return;
    }
    if (report_type != HID_REPORT_TYPE_INVALID && report_type != HID_REPORT_TYPE_OUTPUT) {
        return;
    }
    /* Strictly non-blocking: enqueue 64-byte report into static ring buffer. */
    ctaphid_on_hid_report(buffer, bufsize);
}
