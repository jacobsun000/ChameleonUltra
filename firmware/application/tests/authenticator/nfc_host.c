/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "nfc.h"
#include "tag_persistence.h"
#include <string.h>
static nfc_tag_14a_handler_t handler;
static uint8_t output[64];
static size_t output_len;
void nfc_tag_14a_set_handler(nfc_tag_14a_handler_t *h) { handler = *h; }
void nfc_tag_14a_tx_bytes(const uint8_t *data, size_t n, bool crc) {
    (void)crc;
    if (n <= 64) {
        memcpy(output, data, n);
        output_len = n;
    }
}
static uint16_t crc_a(const uint8_t *p, size_t n) {
    uint16_t crc = 0x6363;
    while (n--) {
        uint8_t c = *p++ ^ (uint8_t)crc;
        c ^= c << 4;
        crc = (crc >> 8) ^ ((uint16_t)c << 8) ^ ((uint16_t)c << 3) ^ (c >> 4);
    }
    return crc;
}
bool nfc_tag_14a_checks_crc(uint8_t *p, size_t n) {
    if (n < 2)
        return false;
    return crc_a(p, n - 2) == ((uint16_t)p[n - 2] | ((uint16_t)p[n - 1] << 8));
}
void get_fds_map_by_slot_sense_type_for_dump(uint8_t slot, int sense, fds_slot_record_map_t *map) {
    (void)slot;
    (void)sense;
    map->id = map->key = 1;
}
bool fds_write_sync(uint16_t id, uint16_t key, uint16_t size, void *data) {
    (void)id;
    (void)key;
    (void)size;
    (void)data;
    return true;
}
void test_nfc_start(void) {
    static uint8_t buffer[512];
    tag_data_buffer_t b = {sizeof(buffer), buffer};
    auth_nfc_load(0, &b);
    auth_nfc_poll();
}
void test_nfc_reset(void) {
    handler.cb_reset();
    auth_nfc_poll();
}
size_t test_nfc_frame(const uint8_t *p, size_t n, uint8_t *out) {
    uint8_t frame[64];
    if (n > 62)
        return 0;
    memcpy(frame, p, n);
    uint16_t crc = crc_a(p, n);
    frame[n] = crc;
    frame[n + 1] = crc >> 8;
    output_len = 0;
    handler.cb_state(frame, (n + 2) * 8);
    memcpy(out, output, output_len);
    return output_len;
}
