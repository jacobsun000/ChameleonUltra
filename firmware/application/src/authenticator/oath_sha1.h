/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AUTH_OATH_SHA1_H
#define AUTH_OATH_SHA1_H
#include <stdint.h>
#include <stddef.h>
/* SHA-1 is used only for RFC 4226 compatibility, never for FIDO signatures. */
void oath_hmac_sha1(const uint8_t *key, size_t n, const uint8_t challenge[8], uint8_t out[20]);
#endif
