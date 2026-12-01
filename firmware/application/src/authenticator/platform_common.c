/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "platform.h"
void auth_wipe(void *p, size_t n) {
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}
bool auth_equal(const void *a, const void *b, size_t n) {
    const uint8_t *x = a, *y = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= x[i] ^ y[i];
    return diff == 0;
}

/* Per-record checksum detects corrupt flash without changing global FDS settings
 * (enabling FDS CRC globally would reject pre-existing card records). This is
 * error detection, not protection against an attacker who can rewrite flash. */
#include <string.h>
int auth_load(uint16_t key, void *data, size_t size) {
    uint32_t record[256];
    uint8_t digest[32];
    if (size > sizeof(record) - 32 || size % 4)
        return -1;
    int rc = auth_storage_load(key, record, size + 32);
    if (rc == 1) {
        if (!auth_sha256((uint8_t *)record, size, digest) ||
            !auth_equal(digest, (uint8_t *)record + size, 32))
            rc = -1;
        else
            memcpy(data, record, size);
    }
    auth_wipe(record, sizeof(record));
    auth_wipe(digest, sizeof(digest));
    return rc;
}
bool auth_save(uint16_t key, const void *data, size_t size) {
    uint32_t record[256];
    if (size > sizeof(record) - 32 || size % 4)
        return false;
    memcpy(record, data, size);
    bool ok = auth_sha256((uint8_t *)record, size, (uint8_t *)record + size) &&
              auth_storage_save(key, record, size + 32);
    auth_wipe(record, sizeof(record));
    return ok;
}
