/*
 * 4-interface composite TinyUSB device descriptors for bloodkey-rp2350:
 *   ITF 0 & 1 : USB CDC ACM (debug log + optional lab commands)
 *   ITF 2     : pico_usb_reset Vendor Reset (picotool hands-free updates)
 *   ITF 3     : FIDO2 CTAPHID (Usage Page 0xF1D0, Usage 0x01, 64B IN/OUT, no Report ID)
 */

#include <stdint.h>
#include <string.h>
#include "tusb.h"
#include "pico/unique_id.h"
#include "pico/usb_reset.h"

#ifndef USBD_VID
#define USBD_VID 0x2E8Au
#endif

#ifndef USBD_PID
#define USBD_PID 0x0009u
#endif

#ifndef USBD_MANUFACTURER
#define USBD_MANUFACTURER "BloodKey"
#endif

#ifndef USBD_PRODUCT
#define USBD_PRODUCT "BloodKey RP2350 FIDO2"
#endif

#ifndef USBD_SERIAL
#define USBD_SERIAL "BKY-RP2350-0001"
#endif

enum {
    USBD_ITF_CDC       = 0, /* occupies 0 and 1 */
    USBD_ITF_RPI_RESET = 2,
    USBD_ITF_FIDO_HID  = 3,
    USBD_ITF_COUNT     = 4,
};

_Static_assert(USBD_ITF_RPI_RESET == PICO_USB_RESET_MS_OS_20_DESCRIPTOR_ITF,
               "USBD_ITF_RPI_RESET must match PICO_USB_RESET_MS_OS_20_DESCRIPTOR_ITF");

#define USBD_CDC_EP_CMD       0x81u
#define USBD_CDC_EP_OUT       0x02u
#define USBD_CDC_EP_IN        0x82u
#define USBD_CDC_CMD_MAX_SIZE 8u
#define USBD_CDC_EP_SIZE      64u

#define USBD_FIDO_EP_OUT      0x03u
#define USBD_FIDO_EP_IN       0x83u
#define USBD_FIDO_EP_SIZE     64u
#define USBD_FIDO_INTERVAL_MS 5u

enum {
    USBD_STR_LANGID    = 0,
    USBD_STR_MANUF     = 1,
    USBD_STR_PRODUCT   = 2,
    USBD_STR_SERIAL    = 3,
    USBD_STR_CDC       = 4,
    USBD_STR_RPI_RESET = 5,
    USBD_STR_FIDO_HID  = 6,
};

/* Standard FIDO2/CTAPHID report descriptor:
 * Usage Page 0xF1D0, Usage 0x01, 64-byte Input & Output reports, NO Report ID. */
static const uint8_t desc_hid_report_fido[] = {
    0x06, 0xD0, 0xF1, /* Usage Page (FIDO Alliance 0xF1D0) */
    0x09, 0x01,       /* Usage (U2F/FIDO HID Device 0x01) */
    0xA1, 0x01,       /* Collection (Application) */
    0x09, 0x20,       /*   Usage (Data In) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x26, 0xFF, 0x00, /*   Logical Maximum (255) */
    0x75, 0x08,       /*   Report Size (8) */
    0x95, 0x40,       /*   Report Count (64) */
    0x81, 0x02,       /*   Input (Data, Var, Abs) */
    0x09, 0x21,       /*   Usage (Data Out) */
    0x15, 0x00,       /*   Logical Minimum (0) */
    0x26, 0xFF, 0x00, /*   Logical Maximum (255) */
    0x75, 0x08,       /*   Report Size (8) */
    0x95, 0x40,       /*   Report Count (64) */
    0x91, 0x02,       /*   Output (Data, Var, Abs) */
    0xC0,             /* End Collection */
};

_Static_assert(sizeof(desc_hid_report_fido) == 34u, "CTAPHID report descriptor must be 34 bytes");

#define USBD_DESC_TOTAL_LEN (TUD_CONFIG_DESC_LEN + TUD_CDC_DESC_LEN + \
                             TUD_RPI_RESET_DESC_LEN + TUD_HID_INOUT_DESC_LEN)

static const tusb_desc_device_t usbd_desc_device = {
    .bLength            = sizeof(tusb_desc_device_t),
    .bDescriptorType    = TUSB_DESC_DEVICE,
    .bcdUSB             = 0x0210u, /* Required for BOS / MS OS 2.0 descriptor */
    .bDeviceClass       = TUSB_CLASS_MISC,
    .bDeviceSubClass    = MISC_SUBCLASS_COMMON,
    .bDeviceProtocol    = MISC_PROTOCOL_IAD,
    .bMaxPacketSize0    = CFG_TUD_ENDPOINT0_SIZE,
    .idVendor           = USBD_VID,
    .idProduct          = USBD_PID,
    .bcdDevice          = 0x0100u,
    .iManufacturer      = USBD_STR_MANUF,
    .iProduct           = USBD_STR_PRODUCT,
    .iSerialNumber      = USBD_STR_SERIAL,
    .bNumConfigurations = 1u,
};

static const uint8_t usbd_desc_cfg[USBD_DESC_TOTAL_LEN] = {
    TUD_CONFIG_DESCRIPTOR(1, USBD_ITF_COUNT, USBD_STR_LANGID, USBD_DESC_TOTAL_LEN,
                          0, 250),

    /* ITF 0 & 1: CDC ACM */
    TUD_CDC_DESCRIPTOR(USBD_ITF_CDC, USBD_STR_CDC,
                       USBD_CDC_EP_CMD, USBD_CDC_CMD_MAX_SIZE,
                       USBD_CDC_EP_OUT, USBD_CDC_EP_IN, USBD_CDC_EP_SIZE),

    /* ITF 2: Raspberry Pi USB Vendor Reset (picotool) */
    TUD_RPI_RESET_DESCRIPTOR(USBD_ITF_RPI_RESET, USBD_STR_RPI_RESET),

    /* ITF 3: FIDO2 CTAPHID (64-byte IN & OUT interrupt endpoints, no Report ID) */
    TUD_HID_INOUT_DESCRIPTOR(USBD_ITF_FIDO_HID, USBD_STR_FIDO_HID,
                             HID_ITF_PROTOCOL_NONE,
                             sizeof(desc_hid_report_fido),
                             USBD_FIDO_EP_OUT, USBD_FIDO_EP_IN,
                             USBD_FIDO_EP_SIZE, USBD_FIDO_INTERVAL_MS),
};

static const char *const usbd_desc_str[] = {
    [USBD_STR_MANUF]     = USBD_MANUFACTURER,
    [USBD_STR_PRODUCT]   = USBD_PRODUCT,
    [USBD_STR_SERIAL]    = USBD_SERIAL,
    [USBD_STR_CDC]       = "BloodKey CDC",
    [USBD_STR_RPI_RESET] = "Reset",
    [USBD_STR_FIDO_HID]  = "BloodKey FIDO2",
};

const uint8_t *tud_descriptor_device_cb(void) {
    return (const uint8_t *)&usbd_desc_device;
}

const uint8_t *tud_descriptor_configuration_cb(uint8_t index) {
    (void)index;
    return usbd_desc_cfg;
}

const uint8_t *tud_hid_descriptor_report_cb(uint8_t instance) {
    (void)instance;
    return desc_hid_report_fido;
}

const uint16_t *tud_descriptor_string_cb(uint8_t index, uint16_t langid) {
    (void)langid;
    static uint16_t desc_str[32];
    static char board_serial[2 * PICO_UNIQUE_BOARD_ID_SIZE_BYTES + 1];
    uint8_t len = 0;

    if (index == 0) {
        desc_str[1] = 0x0409u;
        len = 1;
    } else if (index == USBD_STR_SERIAL) {
        if (board_serial[0] == '\0') {
            pico_get_unique_board_id_string(board_serial, sizeof(board_serial));
        }
        while (len < 31u && board_serial[len] != '\0') {
            desc_str[1u + len] = (uint8_t)board_serial[len];
            len++;
        }
    } else {
        if (index >= (sizeof(usbd_desc_str) / sizeof(usbd_desc_str[0]))) {
            return NULL;
        }
        const char *str = usbd_desc_str[index];
        if (!str) {
            return NULL;
        }
        while (len < 31u && str[len] != '\0') {
            desc_str[1u + len] = (uint8_t)str[len];
            len++;
        }
    }

    desc_str[0] = (uint16_t)(((uint16_t)TUSB_DESC_STRING << 8) | (uint16_t)(2u * len + 2u));
    return desc_str;
}

/* Single application class driver callback registering pico_usb_reset. */
usbd_class_driver_t const *usbd_app_driver_get_cb(uint8_t *driver_count) {
    *driver_count = 1u;
    return &usb_reset_interface_driver;
}
