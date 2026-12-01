/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "transport.h"
#include <string.h>
static unsigned count;
static unsigned char packets[128][64];
bool auth_hid_send(const uint8_t p[64]) {
    if (count == 128)
        return false;
    memcpy(packets[count++], p, 64);
    return true;
}
void test_hid_clear(void) { count = 0; }
unsigned test_hid_count(void) { return count; }
void test_hid_packet(unsigned i, uint8_t *p) {
    if (i < count)
        memcpy(p, packets[i], 64);
}
