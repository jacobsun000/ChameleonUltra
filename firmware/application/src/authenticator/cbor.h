/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AUTH_CBOR_H
#define AUTH_CBOR_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
/* Bounded, allocation-free CTAP CBOR. Indefinite lengths and tags are rejected. */
typedef struct {
    const uint8_t *data;
    size_t size;
} cb_view;
typedef struct {
    uint8_t *data;
    size_t size, used;
    bool failed;
} cb_writer;
bool cb_validate(cb_view v);
bool cb_get(cb_view map, int key, cb_view *value);
bool cb_get_text(cb_view map, const char *key, cb_view *value);
bool cb_int(cb_view v, int64_t *value);
bool cb_bytes(cb_view v, unsigned type, cb_view *value);
bool cb_bool(cb_view v, bool *value);
bool cb_item(cb_view array, size_t index, cb_view *value);
bool cb_count(cb_view v, unsigned type, size_t *count);
void cb_head(cb_writer *w, unsigned type, uint64_t n);
void cb_put_int(cb_writer *w, int64_t n);
void cb_put_bytes(cb_writer *w, const void *p, size_t n);
void cb_put_text(cb_writer *w, const char *s);
void cb_put_bool(cb_writer *w, bool b);
void cb_raw(cb_writer *w, const void *p, size_t n);
#endif
