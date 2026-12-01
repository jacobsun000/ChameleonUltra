/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AUTH_TRANSPORT_H
#define AUTH_TRANSPORT_H
#include <stdbool.h>
#include <stdint.h>
#define AUTH_USB 1
#define AUTH_NFC 2
bool auth_transport_claim(unsigned owner);
void auth_transport_release(unsigned owner);
void auth_hid_receive(const uint8_t report[64]);
void auth_hid_poll(void);
void auth_hid_reset(void);
/* Hardware adapter must copy or retain the packet until transfer completion. */
bool auth_hid_send(const uint8_t report[64]);
void auth_usb_append(void);
void auth_usb_reset(void);
void auth_usb_start(void);
void auth_usb_stop(void);
#endif
