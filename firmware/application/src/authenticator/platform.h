/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef AUTH_PLATFORM_H
#define AUTH_PLATFORM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
bool auth_random(uint8_t *out, size_t n);
bool auth_sha256(const uint8_t *in, size_t n, uint8_t out[32]);
bool auth_hmac(const uint8_t *key, size_t kn, const uint8_t *in, size_t n, uint8_t out[32]);
bool auth_keypair(uint8_t priv[32], uint8_t pub[64]);
bool auth_sign(const uint8_t priv[32], const uint8_t hash[32], uint8_t sig[64]);
bool auth_ecdh(const uint8_t priv[32], const uint8_t pub[64], uint8_t shared[32]);
bool auth_aes(bool encrypt, const uint8_t key[32], const uint8_t *in, size_t n, uint8_t *out);
/* Records are word-aligned. Missing and corrupt records must be distinguished. */
int auth_load(uint16_t key, void *data, size_t size); /* 1 present, 0 missing, -1 error */
bool auth_save(uint16_t key, const void *data, size_t size);
int auth_storage_load(uint16_t key, void *data, size_t size);
bool auth_storage_save(uint16_t key, const void *data, size_t size);
uint32_t auth_millis(void);
void auth_wipe(void *p, size_t n);
bool auth_equal(const void *a, const void *b, size_t n);
#endif
