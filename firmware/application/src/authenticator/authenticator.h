/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AUTHENTICATOR_H
#define AUTHENTICATOR_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define AUTH_MAX_MESSAGE 1200
#define AUTH_CREDENTIALS 16
#define AUTH_OATH_ACCOUNTS 16
/* Returns false on storage/RNG failure; no authentication is allowed in that case. */
bool authenticator_init(void);
/* Request retries after AUTH_PENDING need identical bytes and transport ownership.
 * Only one transport may own a transaction at a time. */
#define AUTH_PENDING 0xffff
size_t authenticator_request(const uint8_t *request, size_t n, uint8_t *out, size_t capacity);
bool authenticator_touch(void);
void authenticator_cancel(void);
void authenticator_end_transaction(void);
void authenticator_set_session(uint32_t session);
void authenticator_tick(void);
#endif
