/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "transport.h"
#include "authenticator.h"
#include "platform.h"
#include <string.h>
#define BROADCAST UINT32_MAX
#define QUEUE 32
static uint8_t queue[QUEUE][64];
static unsigned qread, qcount;
static uint32_t channels[8], next_channel = 1;
static unsigned channel_count, channel_cursor;
static uint32_t cid, started, last_keepalive;
static uint8_t command, sequence;
static uint8_t request[AUTH_MAX_MESSAGE], response[AUTH_MAX_MESSAGE];
static size_t expected, received;
static bool assembling, executing;
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put32(uint8_t *p, uint32_t n) {
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(n >> (24 - i * 8));
}
static bool known(uint32_t c) {
    for (unsigned i = 0; i < channel_count; i++)
        if (channels[i] == c)
            return true;
    return false;
}
static void flush(void) {
    if (qcount && auth_hid_send(queue[qread])) {
        auth_wipe(queue[qread], 64);
        qread = (qread + 1) % QUEUE;
        qcount--;
    }
}
static bool reply(uint32_t c, uint8_t cmd, const uint8_t *data, size_t n) {
    size_t packets = 1 + (n > 57 ? (n - 57 + 58) / 59 : 0);
    if (packets > QUEUE - qcount)
        return false;
    size_t sent = 0;
    uint8_t seq = 0;
    for (size_t i = 0; i < packets; i++) {
        uint8_t *p = queue[(qread + qcount++) % QUEUE];
        memset(p, 0, 64);
        put32(p, c);
        size_t off;
        if (!i) {
            p[4] = cmd | 0x80;
            p[5] = (uint8_t)(n >> 8);
            p[6] = (uint8_t)n;
            off = 7;
        } else {
            p[4] = seq++;
            off = 5;
        }
        size_t len = n - sent;
        if (len > 64 - off)
            len = 64 - off;
        if (len)
            memcpy(p + off, data + sent, len);
        sent += len;
    }
    flush();
    return true;
}
static void error(uint32_t c, uint8_t code) { reply(c, 0x3f, &code, 1); }
static void clear(void) {
    assembling = false;
    executing = false;
    auth_wipe(request, sizeof(request));
    auth_transport_release(AUTH_USB);
}
void auth_hid_reset(void) {
    clear();
    qcount = qread = channel_count = 0;
    memset(channels, 0, sizeof(channels));
}
void auth_hid_receive(const uint8_t p[64]) {
    uint32_t c = get32(p);
    uint8_t cmd = p[4];
    if (c == 0) {
        error(c, 0x0b);
        return;
    }
    if (cmd == 0x86) {
        if (p[5] || p[6] != 8) {
            error(c, 3);
            return;
        }
        if (c != BROADCAST && !known(c)) {
            error(c, 0x0b);
            return;
        }
        uint32_t allocated = c;
        if (c == BROADCAST) {
            allocated = next_channel++;
            if (!allocated || allocated >= 0x80000000u) {
                next_channel = 2;
                allocated = 1;
            }
            if (channel_count < 8)
                channels[channel_count++] = allocated;
            else {
                unsigned slot = channel_cursor++ % 8;
                if ((assembling || executing) && channels[slot] == cid)
                    slot = (slot + 1) % 8;
                channels[slot] = allocated;
            }
        } else if ((assembling || executing) && cid == c)
            clear();
        uint8_t result[17];
        memcpy(result, p + 7, 8);
        put32(result + 8, allocated);
        result[12] = 2;
        result[13] = 0;
        result[14] = 1;
        result[15] = 0;
        result[16] = 0x0c; /* CBOR, NMSG */
        reply(c, 6, result, sizeof(result));
        return;
    }
    if (c == BROADCAST || !known(c)) {
        error(c, 0x0b);
        return;
    }
    if (cmd == 0x91) {
        if (p[5] || p[6]) {
            error(c, 3);
            return;
        }
        if (executing && cid == c) {
            authenticator_cancel();
            uint8_t cancelled = 0x2d;
            clear();
            reply(c, 0x10, &cancelled, 1);
        }
        return;
    }
    if ((assembling || executing) && c != cid) {
        error(c, 6);
        return;
    }
    if (cmd & 0x80) {
        if (executing) {
            error(c, 6);
            return;
        }
        if (assembling) {
            error(c, 4);
            clear();
            return;
        }
        if (cmd != 0x81 && cmd != 0x90) {
            error(c, 1);
            return;
        }
        size_t n = ((size_t)p[5] << 8) | p[6];
        if (n > AUTH_MAX_MESSAGE || (cmd == 0x90 && !n)) {
            error(c, 3);
            return;
        }
        if (!auth_transport_claim(AUTH_USB)) {
            error(c, 6);
            return;
        }
        cid = c;
        command = cmd & 0x7f;
        expected = n;
        received = n < 57 ? n : 57;
        memcpy(request, p + 7, received);
        sequence = 0;
        started = auth_millis();
        assembling = received < expected;
    } else {
        if (!assembling)
            return;
        if (cmd != sequence++) {
            error(c, 4);
            clear();
            return;
        }
        size_t n = expected - received;
        if (n > 59)
            n = 59;
        memcpy(request + received, p + 5, n);
        received += n;
        started = auth_millis();
        assembling = received < expected;
    }
    if (!assembling)
        executing = true;
}
void auth_hid_poll(void) {
    flush();
    uint32_t now = auth_millis();
    if (assembling && (uint32_t)(now - started) > 3000) {
        error(cid, 5);
        clear();
    }
    if (!executing || qcount > 8)
        return;
    if (command == 1) {
        if (reply(cid, 1, request, expected))
            clear();
        return;
    }
    authenticator_set_session(cid);
    size_t n = authenticator_request(request, expected, response, sizeof(response));
    if (n == AUTH_PENDING) {
        if ((uint32_t)(now - last_keepalive) >= 100) {
            uint8_t status = 2;
            reply(cid, 0x3b, &status, 1);
            last_keepalive = now;
        }
    } else {
        reply(cid, 0x10, response, n);
        auth_wipe(response, sizeof(response));
        clear();
    }
}
