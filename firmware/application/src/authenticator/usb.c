/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "transport.h"
#include "app_usbd_hid_generic.h"
#include "app_error.h"
#include "app_timer.h"
#include <string.h>
static void handler(app_usbd_class_inst_t const *inst, app_usbd_hid_user_event_t event);
APP_USBD_HID_GENERIC_SUBCLASS_REPORT_DESC(fido_report,
                                          {0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20,
                                           0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40,
                                           0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00,
                                           0x75, 0x08, 0x95, 0x40, 0x91, 0x02, 0xc0});
static const app_usbd_hid_subclass_desc_t *reports[] = {&fido_report};
APP_USBD_HID_GENERIC_GLOBAL_DEF(fido_hid, 2, handler, (NRF_DRV_USBD_EPIN3, NRF_DRV_USBD_EPOUT3),
                                reports, 1, 64, 0, APP_USBD_HID_SUBCLASS_NONE,
                                APP_USBD_HID_PROTO_GENERIC);
APP_TIMER_DEF(auth_poll_timer);
/* Wake the main loop for keepalives and timeouts even while the host is idle. */
static void poll_wakeup(void *context) { (void)context; }
void auth_usb_start(void) {
    APP_ERROR_CHECK(app_timer_start(auth_poll_timer, APP_TIMER_TICKS(50), NULL));
}
void auth_usb_stop(void) {
    APP_ERROR_CHECK(app_timer_stop(auth_poll_timer));
    auth_usb_reset();
}
static bool sending;
static uint8_t packet[64];
static void handler(app_usbd_class_inst_t const *inst, app_usbd_hid_user_event_t event) {
    (void)inst;
    if (event == APP_USBD_HID_USER_EVT_IN_REPORT_DONE)
        sending = false;
    if (event == APP_USBD_HID_USER_EVT_OUT_REPORT_READY) {
        size_t n;
        const uint8_t *p = app_usbd_hid_generic_out_report_get(&fido_hid, &n);
        if (n == 64)
            auth_hid_receive(p);
    }
}
bool auth_hid_send(const uint8_t report[64]) {
    if (sending)
        return false;
    memcpy(packet, report, 64);
    if (app_usbd_hid_generic_in_report_set(&fido_hid, packet, 64) != NRF_SUCCESS)
        return false;
    sending = true;
    return true;
}
void auth_usb_append(void) {
    APP_ERROR_CHECK(app_timer_create(&auth_poll_timer, APP_TIMER_MODE_REPEATED, poll_wakeup));
    APP_ERROR_CHECK(app_usbd_class_append(app_usbd_hid_generic_class_inst_get(&fido_hid)));
}
void auth_usb_reset(void) {
    sending = false;
    auth_hid_reset();
}
