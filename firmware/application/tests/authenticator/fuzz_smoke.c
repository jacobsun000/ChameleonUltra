/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "authenticator.h"
#include <stdint.h>
#include <string.h>
#include <assert.h>
void test_erase(void);
int main(void) {
    test_erase();
    assert(authenticator_init());
    uint32_t random = 12345;
    uint8_t input[AUTH_MAX_MESSAGE + 1], out[AUTH_MAX_MESSAGE];
    for (unsigned test = 0; test < 20000; test++) {
        random = random * 1664525u + 1013904223u;
        size_t len = random % sizeof(input);
        for (size_t i = 0; i < len; i++) {
            random = random * 1664525u + 1013904223u;
            input[i] = random >> 24;
        }
        const uint8_t commands[] = {1, 2, 4, 6, 7, 8, 0x40, 0x42};
        input[0] = commands[test % 8];
        size_t n = authenticator_request(input, len, out, sizeof(out));
        assert(n <= sizeof(out) || n == AUTH_PENDING);
        authenticator_cancel();
    }
    return 0;
}
