/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "oath_sha1.h"
#include "platform.h"
#include <string.h>
static uint32_t rol(uint32_t n, unsigned bits) { return (n << bits) | (n >> (32 - bits)); }
static void block(uint32_t h[5], const uint8_t p[64]) {
    uint32_t w[80];
    for (unsigned i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (unsigned i = 16; i < 80; i++)
        w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (unsigned i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    auth_wipe(w, sizeof(w));
}
static void sha1(const uint8_t *p, size_t n, uint8_t out[20]) {
    uint32_t h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    uint64_t bits = (uint64_t)n * 8;
    while (n >= 64) {
        block(h, p);
        p += 64;
        n -= 64;
    }
    uint8_t tail[128] = {0};
    memcpy(tail, p, n);
    tail[n] = 0x80;
    size_t size = n < 56 ? 64 : 128;
    for (unsigned i = 0; i < 8; i++)
        tail[size - 1 - i] = (uint8_t)(bits >> (i * 8));
    block(h, tail);
    if (size == 128)
        block(h, tail + 64);
    for (unsigned i = 0; i < 20; i++)
        out[i] = (uint8_t)(h[i / 4] >> (24 - 8 * (i % 4)));
    auth_wipe(h, sizeof(h));
    auth_wipe(tail, sizeof(tail));
}
void oath_hmac_sha1(const uint8_t *key, size_t n, const uint8_t challenge[8], uint8_t out[20]) {
    uint8_t in[84] = {0}, digest[20];
    /* Callers limit seeds to one SHA-1 block. */
    if (n > 64) {
        sha1(key, n, digest);
        key = digest;
        n = 20;
    }
    for (unsigned i = 0; i < 64; i++)
        in[i] = (i < n ? key[i] : 0) ^ 0x36;
    memcpy(in + 64, challenge, 8);
    sha1(in, 72, out);
    for (unsigned i = 0; i < 64; i++)
        in[i] = (i < n ? key[i] : 0) ^ 0x5c;
    memcpy(in + 64, out, 20);
    sha1(in, 84, out);
    auth_wipe(in, sizeof(in));
    auth_wipe(digest, sizeof(digest));
}
