#ifndef BLOODKEY_CTAPHID_H
#define BLOODKEY_CTAPHID_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CTAPHID_PACKET_SIZE       64u
#define CTAPHID_INIT_PAYLOAD_SIZE 57u
#define CTAPHID_CONT_PAYLOAD_SIZE 59u
#define CTAPHID_MAX_MSG_SIZE      1024u
#define CTAPHID_BROADCAST_CID     0xFFFFFFFFu

/* CTAPHID command codes (without TYPE_INIT bit 0x80) */
#define CTAPHID_MSG               0x03u
#define CTAPHID_CBOR              0x10u
#define CTAPHID_INIT              0x06u
#define CTAPHID_PING              0x01u
#define CTAPHID_CANCEL            0x11u
#define CTAPHID_ERROR             0x3Fu
#define CTAPHID_KEEPALIVE         0x3Bu
#define CTAPHID_WINK              0x08u
#define CTAPHID_LOCK              0x04u

/* CTAPHID error codes */
#define CTAPHID_ERR_INVALID_CMD     0x01u
#define CTAPHID_ERR_INVALID_PAR     0x02u
#define CTAPHID_ERR_INVALID_LEN     0x03u
#define CTAPHID_ERR_INVALID_SEQ     0x04u
#define CTAPHID_ERR_MSG_TIMEOUT     0x05u
#define CTAPHID_ERR_CHANNEL_BUSY    0x06u
#define CTAPHID_ERR_LOCK_REQUIRED   0x0Au
#define CTAPHID_ERR_INVALID_CHANNEL 0x0Bu
#define CTAPHID_ERR_OTHER           0x7Fu

/* CTAPHID_KEEPALIVE status codes */
#define CTAPHID_KEEPALIVE_PROCESSING 0x01u
#define CTAPHID_KEEPALIVE_UPNEEDED   0x02u

/* CTAPHID_INIT capability flags */
#define CTAPHID_CAPABILITY_WINK 0x01u
#define CTAPHID_CAPABILITY_CBOR 0x04u
#define CTAPHID_CAPABILITY_NMSG 0x08u

void ctaphid_init(void);
void ctaphid_task(void);
void ctaphid_on_usb_reset(void);
int  ctaphid_is_busy(void);

/* Non-blocking enqueue called from TinyUSB HID OUT callback. */
void ctaphid_on_hid_report(const uint8_t *report, uint16_t len);

#ifdef __cplusplus
}
#endif

#endif /* BLOODKEY_CTAPHID_H */
