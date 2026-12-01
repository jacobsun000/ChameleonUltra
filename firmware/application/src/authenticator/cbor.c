/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "cbor.h"
#include <string.h>
#include <limits.h>
static bool head(cb_view v, unsigned *type, uint64_t *n, size_t *off) {
    if (!v.size)
        return false;
    *type = v.data[0] >> 5;
    unsigned a = v.data[0] & 31;
    *off = 1;
    if (a < 24) {
        *n = a;
        return true;
    }
    if (a > 27)
        return false;
    size_t bytes = (size_t)1 << (a - 24);
    if (bytes > v.size - 1)
        return false;
    *n = 0;
    for (size_t i = 0; i < bytes; i++)
        *n = (*n << 8) | v.data[(*off)++];
    return *n >= (bytes == 1 ? 24 : (UINT64_C(1) << (8 * (bytes / 2))));
}
static bool utf8(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n;) {
        uint32_t cp = p[i++];
        unsigned extra = 0;
        if (cp >= 0xc2 && cp <= 0xdf) {
            cp &= 31;
            extra = 1;
        } else if (cp >= 0xe0 && cp <= 0xef) {
            cp &= 15;
            extra = 2;
        } else if (cp >= 0xf0 && cp <= 0xf4) {
            cp &= 7;
            extra = 3;
        } else if (cp >= 0x80)
            return false;
        if (extra > n - i)
            return false;
        for (unsigned j = 0; j < extra; j++) {
            uint8_t c = p[i++];
            if ((c & 0xc0) != 0x80)
                return false;
            cp = (cp << 6) | (c & 63);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            return false;
    }
    return true;
}
static bool skip(cb_view v, size_t *used, unsigned depth) {
    unsigned t;
    uint64_t n;
    size_t o;
    if (depth > 8 || !head(v, &t, &n, &o))
        return false;
    if (t == 2 || t == 3) {
        if (n > v.size - o)
            return false;
        if (t == 3 && !utf8(v.data + o, (size_t)n))
            return false;
        o += (size_t)n;
    } else if (t == 4 || t == 5) {
        if (n > (v.size - o) / (t == 5 ? 2 : 1))
            return false;
        if (t == 5)
            n *= 2;
        const uint8_t *previous = NULL;
        size_t previous_size = 0;
        for (uint64_t i = 0; i < n; i++) {
            size_t s;
            if (!skip((cb_view){v.data + o, v.size - o}, &s, depth + 1))
                return false;
            if (t == 5 && !(i & 1)) {
                /* CTAP requires canonical map ordering and unique keys. */
                if (previous && (s < previous_size ||
                                 (s == previous_size && memcmp(previous, v.data + o, s) >= 0)))
                    return false;
                previous = v.data + o;
                previous_size = s;
            }
            o += s;
        }
    } else if (t > 1 && !(t == 7 && (n == 20 || n == 21 || n == 22)))
        return false;
    *used = o;
    return true;
}
bool cb_validate(cb_view v) {
    size_t n;
    return skip(v, &n, 0) && n == v.size;
}
bool cb_int(cb_view v, int64_t *value) {
    unsigned t;
    uint64_t n;
    size_t o;
    if (!head(v, &t, &n, &o) || t > 1 || o != v.size || n > INT64_MAX)
        return false;
    *value = t ? -1 - (int64_t)n : (int64_t)n;
    return true;
}
bool cb_bytes(cb_view v, unsigned type, cb_view *value) {
    unsigned t;
    uint64_t n;
    size_t o;
    if (!head(v, &t, &n, &o) || t != type || n != v.size - o)
        return false;
    *value = (cb_view){v.data + o, (size_t)n};
    return true;
}
bool cb_bool(cb_view v, bool *value) {
    if (v.size != 1 || (v.data[0] != 0xf4 && v.data[0] != 0xf5))
        return false;
    *value = v.data[0] == 0xf5;
    return true;
}
bool cb_count(cb_view v, unsigned type, size_t *count) {
    unsigned t;
    uint64_t n;
    size_t o;
    if (!head(v, &t, &n, &o) || t != type || n > SIZE_MAX)
        return false;
    *count = (size_t)n;
    return true;
}
static bool lookup(cb_view v, int key, const char *text, cb_view *value) {
    unsigned t;
    uint64_t n;
    size_t o;
    if (!head(v, &t, &n, &o) || t != 5 || !cb_validate(v))
        return false;
    bool found = false;
    for (uint64_t i = 0; i < n; i++) {
        size_t s;
        cb_view k = {v.data + o, v.size - o};
        if (!skip(k, &s, 0))
            return false;
        k.size = s;
        o += s;
        cb_view x = {v.data + o, v.size - o};
        if (!skip(x, &s, 0))
            return false;
        x.size = s;
        o += s;
        int64_t number;
        cb_view str;
        bool match = text ? (cb_bytes(k, 3, &str) && str.size == strlen(text) &&
                             !memcmp(str.data, text, str.size))
                          : (cb_int(k, &number) && number == key);
        if (match) {
            if (found)
                return false;
            *value = x;
            found = true;
        }
    }
    return found;
}
bool cb_get(cb_view v, int key, cb_view *value) { return lookup(v, key, NULL, value); }
bool cb_get_text(cb_view v, const char *key, cb_view *value) { return lookup(v, 0, key, value); }
bool cb_item(cb_view v, size_t index, cb_view *value) {
    unsigned t;
    uint64_t n;
    size_t o;
    if (!head(v, &t, &n, &o) || t != 4 || index >= n)
        return false;
    for (size_t i = 0; i <= index; i++) {
        size_t s;
        cb_view x = {v.data + o, v.size - o};
        if (!skip(x, &s, 0))
            return false;
        if (i == index) {
            x.size = s;
            *value = x;
            return true;
        }
        o += s;
    }
    return false;
}
void cb_raw(cb_writer *w, const void *p, size_t n) {
    if (w->failed || n > w->size - w->used) {
        w->failed = true;
        return;
    }
    if (n)
        memcpy(w->data + w->used, p, n);
    w->used += n;
}
void cb_head(cb_writer *w, unsigned type, uint64_t n) {
    uint8_t b[9];
    size_t len = 1;
    if (n < 24)
        b[0] = (uint8_t)((type << 5) | n);
    else {
        unsigned count = n <= UINT8_MAX ? 1 : n <= UINT16_MAX ? 2 : n <= UINT32_MAX ? 4 : 8;
        b[0] = (uint8_t)((type << 5) | (count == 1 ? 24 : count == 2 ? 25 : count == 4 ? 26 : 27));
        for (unsigned i = count; i; i--)
            b[len++] = (uint8_t)(n >> ((i - 1) * 8));
    }
    cb_raw(w, b, len);
}
void cb_put_int(cb_writer *w, int64_t n) {
    cb_head(w, n < 0 ? 1 : 0, n < 0 ? (uint64_t)(-(n + 1)) : (uint64_t)n);
}
void cb_put_bytes(cb_writer *w, const void *p, size_t n) {
    cb_head(w, 2, n);
    cb_raw(w, p, n);
}
void cb_put_text(cb_writer *w, const char *s) {
    size_t n = strlen(s);
    cb_head(w, 3, n);
    cb_raw(w, s, n);
}
void cb_put_bool(cb_writer *w, bool b) {
    uint8_t n = b ? 0xf5 : 0xf4;
    cb_raw(w, &n, 1);
}
