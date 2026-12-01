/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "platform.h"
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string.h>
static uint8_t records[0x220][1024];
static size_t sizes[0x220];
static uint32_t now;
static bool fail_write;
void test_time(uint32_t ms) { now = ms; }
void test_fail_write(bool fail) { fail_write = fail; }
void test_erase(void) {
    memset(records, 0, sizeof(records));
    memset(sizes, 0, sizeof(sizes));
    now = 0;
    fail_write = false;
}
bool auth_random(uint8_t *out, size_t n) { return RAND_bytes(out, n) == 1; }
bool auth_sha256(const uint8_t *p, size_t n, uint8_t out[32]) { return SHA256(p, n, out) != NULL; }
bool auth_hmac(const uint8_t *k, size_t kn, const uint8_t *p, size_t n, uint8_t out[32]) {
    unsigned len = 32;
    return HMAC(EVP_sha256(), k, kn, p, n, out, &len) != NULL;
}
static EC_KEY *private_key(const uint8_t priv[32]) {
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    BIGNUM *b = BN_bin2bn(priv, 32, NULL);
    if (!k || !b || !EC_KEY_set_private_key(k, b)) {
        EC_KEY_free(k);
        k = NULL;
    }
    BN_clear_free(b);
    return k;
}
bool auth_keypair(uint8_t priv[32], uint8_t pub[64]) {
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    uint8_t p[65];
    bool ok = k && EC_KEY_generate_key(k) &&
              BN_bn2binpad(EC_KEY_get0_private_key(k), priv, 32) == 32 &&
              EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k),
                                 POINT_CONVERSION_UNCOMPRESSED, p, 65, NULL) == 65;
    if (ok)
        memcpy(pub, p + 1, 64);
    EC_KEY_free(k);
    return ok;
}
bool auth_sign(const uint8_t priv[32], const uint8_t hash[32], uint8_t sig[64]) {
    EC_KEY *k = private_key(priv);
    if (!k)
        return false;
    ECDSA_SIG *s = ECDSA_do_sign(hash, 32, k);
    const BIGNUM *r, *v;
    bool ok = false;
    if (s) {
        ECDSA_SIG_get0(s, &r, &v);
        ok = BN_bn2binpad(r, sig, 32) == 32 && BN_bn2binpad(v, sig + 32, 32) == 32;
    }
    ECDSA_SIG_free(s);
    EC_KEY_free(k);
    return ok;
}
bool auth_ecdh(const uint8_t priv[32], const uint8_t pub[64], uint8_t shared[32]) {
    EC_KEY *k = private_key(priv);
    if (!k)
        return false;
    const EC_GROUP *g = EC_KEY_get0_group(k);
    EC_POINT *p = EC_POINT_new(g);
    uint8_t raw[65] = {4};
    memcpy(raw + 1, pub, 64);
    bool ok = p && EC_POINT_oct2point(g, p, raw, 65, NULL) &&
              EC_POINT_is_on_curve(g, p, NULL) == 1 &&
              ECDH_compute_key(shared, 32, p, k, NULL) == 32;
    EC_POINT_free(p);
    EC_KEY_free(k);
    return ok;
}
bool auth_aes(bool encrypt, const uint8_t key[32], const uint8_t *in, size_t n, uint8_t *out) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    uint8_t iv[16] = {0};
    int len, tail;
    bool ok = c && EVP_CipherInit_ex(c, EVP_aes_256_cbc(), NULL, key, iv, encrypt) &&
              EVP_CIPHER_CTX_set_padding(c, 0) && EVP_CipherUpdate(c, out, &len, in, n) &&
              EVP_CipherFinal_ex(c, out + len, &tail);
    EVP_CIPHER_CTX_free(c);
    return ok;
}
int auth_storage_load(uint16_t key, void *data, size_t size) {
    if (key >= 0x220)
        return -1;
    if (!sizes[key])
        return 0;
    if (sizes[key] != size)
        return -1;
    memcpy(data, records[key], size);
    return 1;
}
bool auth_storage_save(uint16_t key, const void *data, size_t size) {
    if (fail_write || key >= 0x220 || size > 1024 || size % 4)
        return false;
    memcpy(records[key], data, size);
    sizes[key] = size;
    return true;
}
uint32_t auth_millis(void) { return now; }

void test_corrupt_record(unsigned key) {
    if (key < 0x220 && sizes[key])
        records[key][0] ^= 1;
}
