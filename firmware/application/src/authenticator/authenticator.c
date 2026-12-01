/* SPDX-License-Identifier: GPL-2.0-or-later
 * Experimental CTAP2.0 authenticator. ES256, PIN protocol 1, resident credentials.
 * Vendor commands 0x40/0x42 provide PIN-authenticated credential/OATH management.
 * No device attestation identity is claimed (fmt=none).
 */
#include "authenticator.h"
#include "platform.h"
#include "cbor.h"
#include <string.h>
#define OK 0
#define INVALID_COMMAND 0x01
#define INVALID_LENGTH 0x03
#define INVALID_CBOR 0x12
#define MISSING 0x14
#define EXCLUDED 0x19
#define UNSUPPORTED_ALG 0x26
#define DENIED 0x27
#define FULL 0x28
#define UNSUPPORTED_OPTION 0x2b
#define INVALID_OPTION 0x2c
#define NO_CREDENTIALS 0x2e
#define TIMEOUT 0x2f
#define NOT_ALLOWED 0x30
#define PIN_INVALID 0x31
#define PIN_BLOCKED 0x32
#define PIN_AUTH_INVALID 0x33
#define PIN_AUTH_BLOCKED 0x34
#define PIN_NOT_SET 0x35
#define PIN_REQUIRED 0x36
#define PIN_POLICY 0x37
#define OTHER 0x7f
#define STATE_MAGIC 0x41555431u
#define CRED_KEY(i) (0x100 + (i))
#define OATH_KEY(i) (0x200 + (i))
typedef struct {
    uint32_t magic, epoch, counter;
    uint8_t pin_hash[32], pin_set, retries, reserved[2];
} state_t;
typedef struct {
    uint32_t epoch;
    uint8_t id[32], rp_hash[32], priv[32], pub[64];
    uint8_t user_id[64], user_len, resident, reserved[2];
    char rp[254], name[66];
} credential_t;
typedef struct {
    uint32_t epoch;
    uint8_t secret[64], secret_len, digits, hotp, reserved;
    uint64_t counter;
    char name[64];
} oath_t;
static state_t state;
static credential_t credentials[AUTH_CREDENTIALS];
static oath_t accounts[AUTH_OATH_ACCOUNTS];
static bool ready;
static uint8_t agreement_priv[32], agreement_pub[64], token[32];
static bool token_valid;
static uint32_t token_time, boot_time;
static unsigned pin_failures;
static uint8_t pending_hash[32];
static bool waiting, touched;
static uint32_t wait_started;
static unsigned matches[AUTH_CREDENTIALS], match_count, match_next;
static uint8_t assertion_hash[32];
static bool assertion_uv;
static uint32_t assertion_time, session_id;
static const uint8_t aaguid[16] = {0x43, 0x68, 0x61, 0x6d, 0x65, 0x6c, 0x65, 0x6f,
                                   0x6e, 0,    0,    0,    0,    0,    0,    1};
static bool save_state(void) {
    if (auth_save(1, &state, sizeof(state)))
        return true;
    ready = false;
    return false;
}
static bool active(const credential_t *c) { return c->epoch == state.epoch; }
static bool oath_active(const oath_t *a) { return a->epoch == state.epoch; }
static bool bytes_key(cb_view v, int key, cb_view *b) {
    cb_view x;
    return cb_get(v, key, &x) && cb_bytes(x, 2, b);
}
static bool int_key(cb_view v, int key, int64_t *n) {
    cb_view x;
    return cb_get(v, key, &x) && cb_int(x, n);
}
static bool text_field(cb_view v, const char *key, char *out, size_t cap) {
    cb_view x, b;
    if (!cb_get_text(v, key, &x) || !cb_bytes(x, 3, &b) || !b.size || b.size >= cap ||
        memchr(b.data, 0, b.size))
        return false;
    memcpy(out, b.data, b.size);
    out[b.size] = 0;
    return true;
}
static void key(cb_writer *w, int n) { cb_put_int(w, n); }
static void cose(cb_writer *w, const uint8_t pub[64], int alg) {
    cb_head(w, 5, 5);
    key(w, 1);
    cb_put_int(w, 2);
    key(w, 3);
    cb_put_int(w, alg);
    key(w, -1);
    cb_put_int(w, 1);
    key(w, -2);
    cb_put_bytes(w, pub, 32);
    key(w, -3);
    cb_put_bytes(w, pub + 32, 32);
}
static void descriptor(cb_writer *w, const credential_t *c) {
    cb_head(w, 5, 2);
    cb_put_text(w, "id");
    cb_put_bytes(w, c->id, 32);
    cb_put_text(w, "type");
    cb_put_text(w, "public-key");
}
static bool new_agreement(void) { return auth_keypair(agreement_priv, agreement_pub); }
bool authenticator_init(void) {
    ready = false;
    waiting = false;
    token_valid = false;
    pin_failures = 0;
    match_count = 0;
    memset(&state, 0, sizeof(state));
    int loaded = auth_load(1, &state, sizeof(state));
    if (loaded < 0)
        return false;
    if (!loaded) {
        state.magic = STATE_MAGIC;
        state.retries = 8;
        if (!auth_random((uint8_t *)&state.epoch, 4))
            return false;
        if (!state.epoch)
            state.epoch = 1;
        if (!save_state())
            return false;
    }
    if (state.magic != STATE_MAGIC || !state.epoch || state.pin_set > 1 || state.retries > 8)
        return false;
    for (unsigned i = 0; i < AUTH_CREDENTIALS; i++) {
        memset(&credentials[i], 0, sizeof(credentials[i]));
        if (auth_load(CRED_KEY(i), &credentials[i], sizeof(credentials[i])) < 0)
            return false;
        credential_t *c = &credentials[i];
        if (active(c) && (c->user_len > 64 || !c->user_len || c->resident > 1 ||
                          !memchr(c->rp, 0, sizeof(c->rp)) || !memchr(c->name, 0, sizeof(c->name))))
            return false;
    }
    for (unsigned i = 0; i < AUTH_OATH_ACCOUNTS; i++) {
        memset(&accounts[i], 0, sizeof(accounts[i]));
        if (auth_load(OATH_KEY(i), &accounts[i], sizeof(accounts[i])) < 0)
            return false;
        oath_t *a = &accounts[i];
        if (oath_active(a) &&
            (!a->secret_len || a->secret_len > 64 || (a->digits != 6 && a->digits != 8) ||
             a->hotp > 1 || !memchr(a->name, 0, 64)))
            return false;
    }
    if (!new_agreement() || !auth_random(token, sizeof(token)))
        return false;
    boot_time = auth_millis();
    ready = true;
    return true;
}
void authenticator_tick(void) {
    if (token_valid && (uint32_t)(auth_millis() - token_time) > 30000) {
        token_valid = false;
        auth_wipe(token, sizeof(token));
    }
    if (match_count && (uint32_t)(auth_millis() - assertion_time) > 30000)
        match_count = 0;
}
bool authenticator_touch(void) {
    if (!waiting)
        return false;
    touched = true;
    return true;
}
void authenticator_end_transaction(void) {
    waiting = false;
    touched = false;
    auth_wipe(pending_hash, 32);
}
void authenticator_cancel(void) {
    authenticator_end_transaction();
    match_count = 0;
}
void authenticator_set_session(uint32_t session) {
    if (session_id != session)
        match_count = 0;
    session_id = session;
}
static int presence(const uint8_t hash[32]) {
    if (!waiting) {
        memcpy(pending_hash, hash, 32);
        waiting = true;
        touched = false;
        wait_started = auth_millis();
        return -1;
    }
    if (!auth_equal(pending_hash, hash, 32))
        return DENIED;
    if ((uint32_t)(auth_millis() - wait_started) > 30000) {
        waiting = false;
        return TIMEOUT;
    }
    if (!touched)
        return -1;
    waiting = false;
    touched = false;
    return OK;
}
static int verify_token(cb_view v, int authkey, int protocolkey, const uint8_t *message, size_t n) {
    cb_view mac;
    int64_t protocol;
    uint8_t expected[32];
    if (!state.pin_set)
        return PIN_NOT_SET;
    if (!state.retries)
        return PIN_BLOCKED;
    if (pin_failures >= 3)
        return PIN_AUTH_BLOCKED;
    if (!bytes_key(v, authkey, &mac) || !int_key(v, protocolkey, &protocol) || protocol != 1 ||
        mac.size != 16)
        return PIN_AUTH_INVALID;
    if (!token_valid || !auth_hmac(token, 32, message, n, expected))
        return PIN_AUTH_INVALID;
    bool ok = auth_equal(mac.data, expected, 16);
    auth_wipe(expected, 32);
    return ok ? OK : PIN_AUTH_INVALID;
}
static int request_uv(cb_view v, int authkey, int protocolkey, const uint8_t hash[32], bool *uv) {
    cb_view x;
    *uv = false;
    if (cb_get(v, authkey, &x)) {
        int rc = verify_token(v, authkey, protocolkey, hash, 32);
        if (rc)
            return rc;
        *uv = true;
    }
    return OK;
}
static int get_info(cb_writer *w) {
    cb_head(w, 5, 8);
    key(w, 1);
    cb_head(w, 4, 1);
    cb_put_text(w, "FIDO_2_0");
    key(w, 3);
    cb_put_bytes(w, aaguid, 16);
    key(w, 4);
    cb_head(w, 5, 4);
    cb_put_text(w, "rk");
    cb_put_bool(w, true);
    cb_put_text(w, "up");
    cb_put_bool(w, true);
    cb_put_text(w, "plat");
    cb_put_bool(w, false);
    cb_put_text(w, "clientPin");
    cb_put_bool(w, state.pin_set);
    key(w, 5);
    cb_put_int(w, AUTH_MAX_MESSAGE);
    key(w, 6);
    cb_head(w, 4, 1);
    cb_put_int(w, 1);
    key(w, 7);
    cb_put_int(w, AUTH_CREDENTIALS);
    key(w, 8);
    cb_put_int(w, 32);
    key(w, 9);
    cb_head(w, 4, 2);
    cb_put_text(w, "usb");
    cb_put_text(w, "nfc");
    return OK;
}
static bool shared_secret(cb_view v, uint8_t shared[32]) {
    cb_view map, x, y;
    int64_t kty, alg, curve;
    uint8_t pub[64], raw[32];
    if (!cb_get(v, 3, &map) || !int_key(map, 1, &kty) || kty != 2 || !int_key(map, 3, &alg) ||
        alg != -25 || !int_key(map, -1, &curve) || curve != 1 || !bytes_key(map, -2, &x) ||
        x.size != 32 || !bytes_key(map, -3, &y) || y.size != 32)
        return false;
    memcpy(pub, x.data, 32);
    memcpy(pub + 32, y.data, 32);
    bool ok = auth_ecdh(agreement_priv, pub, raw) && auth_sha256(raw, 32, shared);
    auth_wipe(raw, 32);
    return ok;
}
static int check_pin(const uint8_t shared[32], cb_view enc) {
    uint8_t hash[16];
    if (!state.pin_set)
        return PIN_NOT_SET;
    if (!state.retries)
        return PIN_BLOCKED;
    if (pin_failures >= 3)
        return PIN_AUTH_BLOCKED;
    if (enc.size != 16)
        return INVALID_LENGTH;
    /* Persist the attempt before testing, so power loss cannot bypass lockout. */
    state.retries--;
    if (!save_state())
        return OTHER;
    bool ok = auth_aes(false, shared, enc.data, 16, hash) && auth_equal(hash, state.pin_hash, 16);
    auth_wipe(hash, 16);
    if (!ok) {
        token_valid = false;
        auth_wipe(token, 32);
        pin_failures++;
        if (!new_agreement()) {
            ready = false;
            return OTHER;
        }
        if (!state.retries)
            return PIN_BLOCKED;
        return pin_failures >= 3 ? PIN_AUTH_BLOCKED : PIN_INVALID;
    }
    state.retries = 8;
    pin_failures = 0;
    return save_state() ? OK : OTHER;
}
static bool valid_pin(const uint8_t *p, size_t n) {
    /* Strict UTF-8, at least four Unicode scalar values, at most 63 bytes. */
    size_t count = 0;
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
        } else if (cp >= 0x80 || cp == 0)
            return false;
        unsigned k = extra;
        if (extra > n - i)
            return false;
        while (k--) {
            uint8_t c = p[i++];
            if ((c & 0xc0) != 0x80)
                return false;
            cp = (cp << 6) | (c & 63);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) ||
            (extra == 3 && cp < 0x10000) || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
            return false;
        count++;
    }
    return count >= 4 && n <= 63;
}
static int client_pin(cb_view v, cb_writer *w) {
    int64_t protocol, sub;
    if (!int_key(v, 1, &protocol) || protocol != 1 || !int_key(v, 2, &sub))
        return INVALID_CBOR;
    if (sub == 1) {
        cb_head(w, 5, 1);
        key(w, 3);
        cb_put_int(w, state.retries);
        return OK;
    }
    if (sub == 2) {
        cb_head(w, 5, 1);
        key(w, 1);
        cose(w, agreement_pub, -25);
        return OK;
    }
    if (sub != 3 && sub != 4 && sub != 5)
        return INVALID_COMMAND;
    uint8_t shared[32] = {0}, plain[64] = {0}, mac[32] = {0}, joined[80] = {0}, encrypted[32] = {0};
    cb_view newpin = {0}, pinmac = {0}, oldpin = {0};
    int rc = INVALID_CBOR;
    if (!shared_secret(v, shared))
        goto done;
    if (sub == 5) {
        if (!bytes_key(v, 6, &oldpin))
            goto done;
        rc = check_pin(shared, oldpin);
        if (rc)
            goto done;
        if (!auth_random(token, 32) || !auth_aes(true, shared, token, 32, encrypted)) {
            rc = OTHER;
            goto done;
        }
        token_valid = true;
        token_time = auth_millis();
        cb_head(w, 5, 1);
        key(w, 2);
        cb_put_bytes(w, encrypted, 32);
        rc = OK;
        goto done;
    }
    if (sub == 3 && state.pin_set) {
        rc = NOT_ALLOWED;
        goto done;
    }
    if (!bytes_key(v, 5, &newpin) || newpin.size != 64 || !bytes_key(v, 4, &pinmac) ||
        pinmac.size != 16)
        goto done;
    memcpy(joined, newpin.data, 64);
    if (sub == 4) {
        if (!bytes_key(v, 6, &oldpin) || oldpin.size != 16)
            goto done;
        memcpy(joined + 64, oldpin.data, 16);
    }
    if (!auth_hmac(shared, 32, joined, sub == 4 ? 80 : 64, mac) ||
        !auth_equal(mac, pinmac.data, 16)) {
        rc = PIN_AUTH_INVALID;
        goto done;
    }
    if (sub == 4) {
        rc = check_pin(shared, oldpin);
        if (rc)
            goto done;
    }
    if (!auth_aes(false, shared, newpin.data, 64, plain)) {
        rc = OTHER;
        goto done;
    }
    size_t length = 0;
    while (length < 64 && plain[length])
        length++;
    if (!valid_pin(plain, length)) {
        rc = PIN_POLICY;
        goto done;
    }
    for (size_t i = length; i < 64; i++)
        if (plain[i]) {
            rc = PIN_POLICY;
            goto done;
        }
    if (!auth_sha256(plain, length, state.pin_hash)) {
        rc = OTHER;
        goto done;
    }
    state.pin_set = 1;
    state.retries = 8;
    pin_failures = 0;
    token_valid = false;
    auth_wipe(token, 32);
    rc = save_state() ? OK : OTHER;
done:
    auth_wipe(shared, sizeof(shared));
    auth_wipe(plain, sizeof(plain));
    auth_wipe(mac, sizeof(mac));
    auth_wipe(joined, sizeof(joined));
    auth_wipe(encrypted, sizeof(encrypted));
    return rc;
}
static bool list_contains(cb_view list, const credential_t *c) {
    size_t n;
    if (!cb_count(list, 4, &n))
        return false;
    for (size_t i = 0; i < n; i++) {
        cb_view item, id, b;
        char type[16];
        if (cb_item(list, i, &item) && cb_get_text(item, "id", &id) && cb_bytes(id, 2, &b) &&
            b.size == 32 && text_field(item, "type", type, sizeof(type)) &&
            !strcmp(type, "public-key") && auth_equal(c->id, b.data, 32))
            return true;
    }
    return false;
}
static int option(cb_view options, const char *name, bool *value) {
    cb_view x;
    if (!cb_get_text(options, name, &x))
        return OK;
    return cb_bool(x, value) ? OK : INVALID_CBOR;
}
static int make_credential(cb_view v, cb_writer *w, const uint8_t request_hash[32]) {
    cb_view ch, rp, user, params, uid, uidbytes, options = {0}, exclude = {0}, x;
    credential_t c;
    memset(&c, 0, sizeof(c));
    if (!bytes_key(v, 1, &ch) || ch.size != 32 || !cb_get(v, 2, &rp) || !cb_get(v, 3, &user) ||
        !cb_get(v, 4, &params))
        return MISSING;
    if (!text_field(rp, "id", c.rp, sizeof(c.rp)) || !cb_get_text(user, "id", &uid) ||
        !cb_bytes(uid, 2, &uidbytes) || !uidbytes.size || uidbytes.size > 64)
        return INVALID_CBOR;
    c.user_len = uidbytes.size;
    memcpy(c.user_id, uidbytes.data, c.user_len);
    if (cb_get_text(user, "name", &x) && !text_field(user, "name", c.name, sizeof(c.name)))
        return INVALID_LENGTH;
    size_t count;
    bool es256 = false;
    if (!cb_count(params, 4, &count))
        return INVALID_CBOR;
    for (size_t i = 0; i < count; i++) {
        cb_view p, a;
        int64_t alg;
        char type[16];
        if (cb_item(params, i, &p) && cb_get_text(p, "alg", &a) && cb_int(a, &alg) && alg == -7 &&
            text_field(p, "type", type, sizeof(type)) && !strcmp(type, "public-key"))
            es256 = true;
    }
    if (!es256)
        return UNSUPPORTED_ALG;
    bool rk = false, uv_requested = false, uv = false, up = true;
    if (cb_get(v, 7, &options)) {
        if (option(options, "rk", &rk) || option(options, "uv", &uv_requested) ||
            option(options, "up", &up))
            return INVALID_CBOR;
        if (!up)
            return INVALID_OPTION;
    }
    int rc = request_uv(v, 8, 9, ch.data, &uv);
    if (rc)
        return rc;
    if (uv_requested && !uv)
        return state.pin_set ? PIN_REQUIRED : UNSUPPORTED_OPTION;
    if (state.pin_set && !uv)
        return PIN_REQUIRED;
    if (!auth_sha256((uint8_t *)c.rp, strlen(c.rp), c.rp_hash))
        return OTHER;
    if (cb_get(v, 5, &exclude)) {
        if (!cb_count(exclude, 4, &count))
            return INVALID_CBOR;
        for (unsigned i = 0; i < AUTH_CREDENTIALS; i++)
            if (active(&credentials[i]) && auth_equal(c.rp_hash, credentials[i].rp_hash, 32) &&
                list_contains(exclude, &credentials[i])) {
                rc = presence(request_hash);
                return rc == OK ? EXCLUDED : rc;
            }
    }
    int slot = -1;
    for (unsigned i = 0; i < AUTH_CREDENTIALS; i++) {
        if (!active(&credentials[i]) && slot < 0)
            slot = i;
        if (rk && active(&credentials[i]) && credentials[i].resident &&
            auth_equal(c.rp_hash, credentials[i].rp_hash, 32) &&
            c.user_len == credentials[i].user_len &&
            auth_equal(c.user_id, credentials[i].user_id, c.user_len)) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        return FULL;
    rc = presence(request_hash);
    if (rc)
        return rc;
    if (!auth_random(c.id, 32) || !auth_keypair(c.priv, c.pub)) {
        auth_wipe(&c, sizeof(c));
        return OTHER;
    }
    c.epoch = state.epoch;
    c.resident = rk;
    if (!auth_save(CRED_KEY(slot), &c, sizeof(c))) {
        auth_wipe(&c, sizeof(c));
        return OTHER;
    }
    credentials[slot] = c;
    uint8_t data[256];
    cb_writer dw = {data, sizeof(data), 0, false};
    cb_raw(&dw, c.rp_hash, 32);
    uint8_t flags = 0x41 | (uv ? 4 : 0), counter[4] = {0}, len[2] = {0, 32};
    cb_raw(&dw, &flags, 1);
    cb_raw(&dw, counter, 4);
    cb_raw(&dw, aaguid, 16);
    cb_raw(&dw, len, 2);
    cb_raw(&dw, c.id, 32);
    cose(&dw, c.pub, -7);
    cb_head(w, 5, 3);
    key(w, 1);
    cb_put_text(w, "none");
    key(w, 2);
    cb_put_bytes(w, data, dw.used);
    key(w, 3);
    cb_head(w, 5, 0);
    auth_wipe(&c, sizeof(c));
    return dw.failed ? OTHER : OK;
}
static size_t der_signature(const uint8_t raw[64], uint8_t der[72]) {
    size_t o = 2;
    der[0] = 0x30;
    for (unsigned k = 0; k < 2; k++) {
        const uint8_t *p = raw + k * 32;
        size_t n = 32;
        while (n > 1 && *p == 0) {
            p++;
            n--;
        }
        bool pad = (*p & 0x80) != 0;
        der[o++] = 2;
        der[o++] = (uint8_t)(n + pad);
        if (pad)
            der[o++] = 0;
        memcpy(der + o, p, n);
        o += n;
    }
    der[1] = (uint8_t)(o - 2);
    return o;
}
static int assertion(cb_writer *w, unsigned index, bool first) {
    credential_t *c = &credentials[index];
    if (state.counter == UINT32_MAX)
        return OTHER;
    state.counter++;
    if (!save_state())
        return OTHER;
    uint8_t data[69], digest[32], sig[64], der[72];
    memcpy(data, c->rp_hash, 32);
    data[32] = 1 | (assertion_uv ? 4 : 0);
    for (unsigned i = 0; i < 4; i++)
        data[33 + i] = (uint8_t)(state.counter >> (24 - i * 8));
    memcpy(data + 37, assertion_hash, 32);
    if (!auth_sha256(data, sizeof(data), digest) || !auth_sign(c->priv, digest, sig))
        return OTHER;
    size_t sn = der_signature(sig, der);
    bool user = c->resident;
    cb_head(w, 5, 3 + user + (first && match_count > 1));
    key(w, 1);
    descriptor(w, c);
    key(w, 2);
    cb_put_bytes(w, data, 37);
    key(w, 3);
    cb_put_bytes(w, der, sn);
    if (user) {
        key(w, 4);
        cb_head(w, 5, assertion_uv && c->name[0] ? 2 : 1);
        cb_put_text(w, "id");
        cb_put_bytes(w, c->user_id, c->user_len);
        if (assertion_uv && c->name[0]) {
            cb_put_text(w, "name");
            cb_put_text(w, c->name);
        }
    }
    if (first && match_count > 1) {
        key(w, 5);
        cb_put_int(w, match_count);
    }
    assertion_time = auth_millis();
    return OK;
}
static int get_assertion(cb_view v, cb_writer *w, const uint8_t request_hash[32]) {
    cb_view rp, ch, options, allow = {0};
    char rpstr[254];
    uint8_t rp_hash[32];
    if (!cb_get(v, 1, &rp) || !cb_bytes(rp, 3, &rp) || !rp.size || rp.size >= sizeof(rpstr) ||
        memchr(rp.data, 0, rp.size) || !bytes_key(v, 2, &ch) || ch.size != 32)
        return MISSING;
    if (!auth_sha256(rp.data, rp.size, rp_hash))
        return OTHER;
    bool uv = false, want_uv = false, up = true, rk = false;
    if (cb_get(v, 5, &options)) {
        if (option(options, "uv", &want_uv) || option(options, "up", &up) ||
            option(options, "rk", &rk))
            return INVALID_CBOR;
        if (rk)
            return INVALID_OPTION;
    }
    /* Silent assertions are not supported: never sign without a fresh gesture. */
    if (!up)
        return UNSUPPORTED_OPTION;
    int rc = request_uv(v, 6, 7, ch.data, &uv);
    if (rc)
        return rc;
    if (want_uv && !uv)
        return state.pin_set ? PIN_REQUIRED : UNSUPPORTED_OPTION;
    bool has_allow = cb_get(v, 3, &allow);
    size_t count = 0;
    if (has_allow && !cb_count(allow, 4, &count))
        return INVALID_CBOR;
    match_count = 0;
    match_next = 0;
    for (unsigned i = 0; i < AUTH_CREDENTIALS; i++)
        if (active(&credentials[i]) && auth_equal(rp_hash, credentials[i].rp_hash, 32) &&
            ((has_allow && count) ? list_contains(allow, &credentials[i])
                                  : credentials[i].resident))
            matches[match_count++] = i;
    if (!match_count)
        return NO_CREDENTIALS;
    /* Account discovery requires PIN verification to avoid disclosing user handles. */
    if ((!has_allow || !count) && !uv)
        return state.pin_set ? PIN_REQUIRED : PIN_NOT_SET;
    rc = presence(request_hash);
    if (rc)
        return rc;
    memcpy(assertion_hash, ch.data, 32);
    assertion_uv = uv;
    match_next = 1;
    return assertion(w, matches[0], true);
}
static int reset(const uint8_t hash[32]) {
    if ((uint32_t)(auth_millis() - boot_time) > 10000)
        return NOT_ALLOWED;
    int rc = presence(hash);
    if (rc)
        return rc;
    state_t old = state;
    memset(&state, 0, sizeof(state));
    state.magic = STATE_MAGIC;
    state.retries = 8;
    if (old.epoch == UINT32_MAX) {
        state = old;
        return OTHER;
    }
    state.epoch = old.epoch + 1;
    if (!save_state())
        return OTHER;
    auth_wipe(&old, sizeof(old));
    auth_wipe(credentials, sizeof(credentials));
    auth_wipe(accounts, sizeof(accounts));
    token_valid = false;
    auth_wipe(token, 32);
    pin_failures = 0;
    match_count = 0;
    if (!new_agreement()) {
        ready = false;
        return OTHER;
    }
    return OK;
}
#include "oath_sha1.h"
/* Vendor envelope: {1: payload bstr, 2: protocol=1, 3: HMAC(token,
 * commandByte || payload)[0:16]}. Every operation requires PIN and fresh touch.
 * Payload is a CBOR map with 1=subcommand. Credential: 1=list,2=delete (2=id).
 * OATH: 1=list,2=put,3=delete,4=calculate. Fields: 2=name,3=seed,
 * 4=digits,5=HOTP boolean,6=counter/time-step. No secret read/export command.
 */
static int management(uint8_t command, cb_view v, cb_writer *w, const uint8_t request_hash[32]) {
    cb_view payload;
    uint8_t signed_data[AUTH_MAX_MESSAGE];
    if (!bytes_key(v, 1, &payload) || payload.size >= sizeof(signed_data) || !cb_validate(payload))
        return INVALID_CBOR;
    signed_data[0] = command;
    memcpy(signed_data + 1, payload.data, payload.size);
    int rc = verify_token(v, 3, 2, signed_data, payload.size + 1);
    auth_wipe(signed_data, sizeof(signed_data));
    if (rc)
        return rc;
    int64_t sub;
    if (!int_key(payload, 1, &sub))
        return MISSING;
    rc = presence(request_hash);
    if (rc)
        return rc;
    int64_t offset = 0;
    cb_view offset_value;
    if (cb_get(payload, 7, &offset_value) &&
        (!cb_int(offset_value, &offset) || offset < 0 || offset > AUTH_CREDENTIALS))
        return INVALID_CBOR;
    if (command == 0x40) {
        if (sub == 1) {
            unsigned count = 0, seen = 0;
            for (unsigned i = 0; i < AUTH_CREDENTIALS; i++)
                if (active(&credentials[i]) && seen++ >= (unsigned)offset && count < 2)
                    count++;
            cb_head(w, 4, count);
            seen = 0;
            unsigned emitted = 0;
            for (unsigned i = 0; i < AUTH_CREDENTIALS; i++)
                if (active(&credentials[i]) && seen++ >= (unsigned)offset && emitted++ < count) {
                    credential_t *c = &credentials[i];
                    cb_head(w, 5, 4);
                    key(w, 1);
                    cb_put_bytes(w, c->id, 32);
                    key(w, 2);
                    cb_put_text(w, c->rp);
                    key(w, 3);
                    cb_put_text(w, c->name);
                    key(w, 4);
                    cb_put_bool(w, c->resident);
                }
            return OK;
        }
        if (sub == 2) {
            cb_view id;
            if (!bytes_key(payload, 2, &id) || id.size != 32)
                return MISSING;
            for (unsigned i = 0; i < AUTH_CREDENTIALS; i++)
                if (active(&credentials[i]) && auth_equal(id.data, credentials[i].id, 32)) {
                    credential_t blank = {0};
                    if (!auth_save(CRED_KEY(i), &blank, sizeof(blank)))
                        return OTHER;
                    auth_wipe(&credentials[i], sizeof(credentials[i]));
                    match_count = 0;
                    return OK;
                }
            return NO_CREDENTIALS;
        }
        return INVALID_COMMAND;
    }
    if (sub == 1) {
        unsigned count = 0, seen = 0;
        for (unsigned i = 0; i < AUTH_OATH_ACCOUNTS; i++)
            if (oath_active(&accounts[i]) && seen++ >= (unsigned)offset && count < 4)
                count++;
        cb_head(w, 4, count);
        seen = 0;
        unsigned emitted = 0;
        for (unsigned i = 0; i < AUTH_OATH_ACCOUNTS; i++)
            if (oath_active(&accounts[i]) && seen++ >= (unsigned)offset && emitted++ < count) {
                cb_head(w, 5, 3);
                key(w, 2);
                cb_put_text(w, accounts[i].name);
                key(w, 4);
                cb_put_int(w, accounts[i].digits);
                key(w, 5);
                cb_put_bool(w, accounts[i].hotp);
            }
        return OK;
    }
    char name[64] = {0};
    cb_view x, namebytes;
    if (!cb_get(payload, 2, &x) || !cb_bytes(x, 3, &namebytes) || !namebytes.size ||
        namebytes.size >= 64 || memchr(namebytes.data, 0, namebytes.size))
        return MISSING;
    memcpy(name, namebytes.data, namebytes.size);
    name[namebytes.size] = 0;
    int slot = -1, empty = -1;
    for (unsigned i = 0; i < AUTH_OATH_ACCOUNTS; i++) {
        if (!oath_active(&accounts[i])) {
            if (empty < 0)
                empty = i;
        } else if (!strcmp(accounts[i].name, name))
            slot = i;
    }
    if (sub == 2) {
        if (slot < 0)
            slot = empty;
        if (slot < 0)
            return FULL;
        cb_view seed;
        int64_t digits = 6, counter = 0;
        bool hotp = false;
        if (!bytes_key(payload, 3, &seed) || !seed.size || seed.size > 64)
            return INVALID_LENGTH;
        if (cb_get(payload, 4, &x) && (!cb_int(x, &digits) || (digits != 6 && digits != 8)))
            return INVALID_CBOR;
        if (cb_get(payload, 5, &x) && !cb_bool(x, &hotp))
            return INVALID_CBOR;
        if (cb_get(payload, 6, &x) && (!cb_int(x, &counter) || counter < 0))
            return INVALID_CBOR;
        oath_t a = {0};
        a.epoch = state.epoch;
        memcpy(a.name, name, sizeof(name));
        memcpy(a.secret, seed.data, seed.size);
        a.secret_len = seed.size;
        a.digits = digits;
        a.hotp = hotp;
        a.counter = counter;
        bool ok = auth_save(OATH_KEY(slot), &a, sizeof(a));
        if (ok)
            accounts[slot] = a;
        auth_wipe(&a, sizeof(a));
        return ok ? OK : OTHER;
    }
    if (slot < 0)
        return NO_CREDENTIALS;
    if (sub == 3) {
        oath_t blank = {0};
        if (!auth_save(OATH_KEY(slot), &blank, sizeof(blank)))
            return OTHER;
        auth_wipe(&accounts[slot], sizeof(accounts[slot]));
        return OK;
    }
    if (sub == 4) {
        oath_t *a = &accounts[slot];
        uint64_t counter = a->counter;
        if (!a->hotp) {
            int64_t step;
            if (!int_key(payload, 6, &step) || step < 0)
                return MISSING;
            counter = step;
        }
        if (a->hotp) {
            if (counter == UINT64_MAX)
                return OTHER;
            oath_t next = *a;
            next.counter++;
            bool ok = auth_save(OATH_KEY(slot), &next, sizeof(next));
            if (ok)
                *a = next;
            auth_wipe(&next, sizeof(next));
            if (!ok)
                return OTHER;
        }
        uint8_t challenge[8], digest[20];
        for (unsigned i = 0; i < 8; i++)
            challenge[7 - i] = (uint8_t)(counter >> (i * 8));
        oath_hmac_sha1(a->secret, a->secret_len, challenge, digest);
        unsigned o = digest[19] & 15;
        uint32_t value = ((uint32_t)(digest[o] & 127) << 24) | ((uint32_t)digest[o + 1] << 16) |
                         ((uint32_t)digest[o + 2] << 8) | digest[o + 3];
        value %= a->digits == 6 ? 1000000 : 100000000;
        cb_head(w, 5, 2);
        key(w, 1);
        cb_put_int(w, value);
        key(w, 2);
        cb_put_int(w, a->digits);
        auth_wipe(digest, sizeof(digest));
        return OK;
    }
    return INVALID_COMMAND;
}
size_t authenticator_request(const uint8_t *request, size_t n, uint8_t *out, size_t capacity) {
    if (!capacity)
        return 0;
    out[0] = OTHER;
    if (!ready)
        return 1;
    authenticator_tick();
    if (!n || n > AUTH_MAX_MESSAGE) {
        out[0] = INVALID_LENGTH;
        return 1;
    }
    cb_view v = {request + 1, n - 1};
    if (n > 1 && !cb_validate(v)) {
        out[0] = INVALID_CBOR;
        return 1;
    }
    uint8_t request_hash[32];
    if (!auth_sha256(request, n, request_hash))
        return 1;
    if (waiting && !auth_equal(request_hash, pending_hash, 32)) {
        out[0] = DENIED;
        return 1;
    }
    cb_writer w = {out + 1, capacity - 1, 0, false};
    int rc;
    if (request[0] != 2 && request[0] != 8)
        match_count = 0;
    switch (request[0]) {
    case 1:
        rc = make_credential(v, &w, request_hash);
        break;
    case 2:
        rc = get_assertion(v, &w, request_hash);
        break;
    case 4:
        rc = n == 1 ? get_info(&w) : INVALID_LENGTH;
        break;
    case 6:
        rc = client_pin(v, &w);
        break;
    case 7:
        rc = n == 1 ? reset(request_hash) : INVALID_LENGTH;
        break;
    case 8:
        if (n != 1)
            rc = INVALID_LENGTH;
        else if (!match_count || match_next >= match_count)
            rc = NOT_ALLOWED;
        else
            rc = assertion(&w, matches[match_next++], false);
        break;
    case 0x40:
    case 0x42:
        rc = management(request[0], v, &w, request_hash);
        break;
    default:
        rc = INVALID_COMMAND;
        break;
    }
    if (rc < 0)
        return AUTH_PENDING;
    if (w.failed)
        rc = OTHER;
    out[0] = (uint8_t)rc;
    if (rc) {
        auth_wipe(out + 1, w.used);
        return 1;
    }
    return w.used + 1;
}
