/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AUTH_NFC_H
#define AUTH_NFC_H
#include "tag_emulation.h"
#include "nfc_14a.h"
int auth_nfc_load(tag_specific_type_t type, tag_data_buffer_t *buffer);
int auth_nfc_save(tag_specific_type_t type, tag_data_buffer_t *buffer);
bool auth_nfc_factory(uint8_t slot, tag_specific_type_t type);
nfc_tag_14a_coll_res_reference_t *auth_nfc_coll(void);
void auth_nfc_poll(void);
#endif
