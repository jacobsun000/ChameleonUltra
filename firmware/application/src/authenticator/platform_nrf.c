/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "platform.h"
#include "fds_util.h"
#include "app_timer.h"
#include "nrf_crypto.h"
#include "ocrypto_aes_cbc.h"
#include <string.h>
#define AUTH_FILE_ID 0x1300
bool auth_random(uint8_t *out, size_t n) {
    return nrf_crypto_rng_vector_generate(out, n) == NRF_SUCCESS;
}
bool auth_sha256(const uint8_t *in, size_t n, uint8_t out[32]) {
    nrf_crypto_hash_context_t ctx;
    size_t len = 32;
    return nrf_crypto_hash_calculate(&ctx, &g_nrf_crypto_hash_sha256_info, in, n, out, &len) ==
           NRF_SUCCESS;
}
bool auth_hmac(const uint8_t *key, size_t kn, const uint8_t *in, size_t n, uint8_t out[32]) {
    nrf_crypto_hmac_context_t ctx;
    size_t len = 32;
    bool ok = nrf_crypto_hmac_calculate(&ctx, &g_nrf_crypto_hmac_sha256_info, out, &len, key, kn,
                                        in, n) == NRF_SUCCESS;
    auth_wipe(&ctx, sizeof(ctx));
    return ok;
}
bool auth_keypair(uint8_t priv[32], uint8_t pub[64]) {
    nrf_crypto_ecc_private_key_t sk = {0};
    nrf_crypto_ecc_public_key_t pk = {0};
    nrf_crypto_ecc_key_pair_generate_context_t ctx;
    size_t sn = 32, pn = 64;
    bool ok = nrf_crypto_ecc_key_pair_generate(&ctx, &g_nrf_crypto_ecc_secp256r1_curve_info, &sk,
                                               &pk) == NRF_SUCCESS &&
              nrf_crypto_ecc_private_key_to_raw(&sk, priv, &sn) == NRF_SUCCESS &&
              nrf_crypto_ecc_public_key_to_raw(&pk, pub, &pn) == NRF_SUCCESS;
    nrf_crypto_ecc_private_key_free(&sk);
    nrf_crypto_ecc_public_key_free(&pk);
    auth_wipe(&sk, sizeof(sk));
    auth_wipe(&ctx, sizeof(ctx));
    return ok;
}
bool auth_sign(const uint8_t priv[32], const uint8_t hash[32], uint8_t sig[64]) {
    nrf_crypto_ecc_private_key_t sk = {0};
    nrf_crypto_ecdsa_sign_context_t ctx;
    size_t n = 64;
    bool ok = nrf_crypto_ecc_private_key_from_raw(&g_nrf_crypto_ecc_secp256r1_curve_info, &sk, priv,
                                                  32) == NRF_SUCCESS &&
              nrf_crypto_ecdsa_sign(&ctx, &sk, hash, 32, sig, &n) == NRF_SUCCESS;
    nrf_crypto_ecc_private_key_free(&sk);
    auth_wipe(&sk, sizeof(sk));
    auth_wipe(&ctx, sizeof(ctx));
    return ok;
}
bool auth_ecdh(const uint8_t priv[32], const uint8_t pub[64], uint8_t shared[32]) {
    nrf_crypto_ecc_private_key_t sk = {0};
    nrf_crypto_ecc_public_key_t pk = {0};
    nrf_crypto_ecdh_context_t ctx;
    size_t n = 32;
    bool ok = nrf_crypto_ecc_private_key_from_raw(&g_nrf_crypto_ecc_secp256r1_curve_info, &sk, priv,
                                                  32) == NRF_SUCCESS &&
              nrf_crypto_ecc_public_key_from_raw(&g_nrf_crypto_ecc_secp256r1_curve_info, &pk, pub,
                                                 64) == NRF_SUCCESS &&
              nrf_crypto_ecdh_compute(&ctx, &sk, &pk, shared, &n) == NRF_SUCCESS;
    nrf_crypto_ecc_private_key_free(&sk);
    nrf_crypto_ecc_public_key_free(&pk);
    auth_wipe(&sk, sizeof(sk));
    auth_wipe(&ctx, sizeof(ctx));
    return ok;
}
bool auth_aes(bool encrypt, const uint8_t key[32], const uint8_t *in, size_t n, uint8_t *out) {
    const uint8_t iv[16] = {0};
    if (!n || n % 16)
        return false;
    /* The CC310 SDK backend only exposes AES-128. Oberon supports AES-256. */
    if (encrypt)
        ocrypto_aes_cbc_encrypt(out, in, n, key, 32, iv);
    else
        ocrypto_aes_cbc_decrypt(out, in, n, key, 32, iv);
    return true;
}
int auth_storage_load(uint16_t key, void *data, size_t size) {
    fds_record_desc_t desc = {0};
    fds_find_token_t token = {0};
    ret_code_t rc = fds_record_find(AUTH_FILE_ID, key, &desc, &token);
    if (rc == FDS_ERR_NOT_FOUND)
        return 0;
    if (rc != NRF_SUCCESS)
        return -1;
    fds_flash_record_t record;
    if (fds_record_open(&desc, &record) != NRF_SUCCESS)
        return -1;
    bool valid = record.p_header->length_words * 4 == size;
    if (valid)
        memcpy(data, record.p_data, size);
    if (fds_record_close(&desc) != NRF_SUCCESS)
        return -1;
    return valid ? 1 : -1;
}
bool auth_storage_save(uint16_t key, const void *data, size_t size) {
    return !(size & 3) && size <= UINT16_MAX &&
           fds_write_sync(AUTH_FILE_ID, key, (uint16_t)size, (void *)data);
}
uint32_t auth_millis(void) {
    /* Extend the 24-bit RTC across wrap; poll at least once per RTC period. */
    static uint32_t last;
    static uint64_t ticks;
    uint32_t now = app_timer_cnt_get();
    ticks += app_timer_cnt_diff_compute(now, last);
    last = now;
    return (uint32_t)(ticks * 1000 * (APP_TIMER_CONFIG_RTC_FREQUENCY + 1) / 32768);
}
