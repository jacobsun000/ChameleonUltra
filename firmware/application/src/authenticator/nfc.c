/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "nfc.h"
#include "transport.h"
#include "authenticator.h"
#include "platform.h"
#include "tag_persistence.h"
#include "fds_util.h"
#include "app_util_platform.h"
#include <string.h>
/* Always transmit frames <=16 bytes (the minimum reader FSD). The reader may
 * send up to our advertised FSC=64. Chaining avoids assuming a reader's FSD. */
static nfc_tag_14a_coll_res_entity_t *coll;
static nfc_tag_14a_coll_res_reference_t reference;
static volatile uint32_t generation;
static uint32_t seen_generation;
static volatile bool mailbox, answer_ready;
static uint8_t rx[AUTH_MAX_MESSAGE + 16], answer[258], last_frame[16];
static size_t rx_len, answer_len, answer_pos, last_len;
static uint8_t rx_next, tx_next, cid;
static bool has_cid, tx_chained, selected;
static uint8_t command[AUTH_MAX_MESSAGE], result[AUTH_MAX_MESSAGE];
static size_t command_len, result_len, result_pos;
static bool processing, claimed;
static uint32_t transaction_time;
static void reset_isr(void) {
    generation++;
    mailbox = false;
    answer_ready = false;
    rx_len = answer_len = answer_pos = last_len = 0;
    rx_next = tx_next = cid = 0;
    has_cid = tx_chained = false;
}
static void send_control(uint8_t pcb, bool wtx) {
    uint8_t p[3];
    size_t n = 0;
    p[n++] = pcb | (has_cid ? 8 : 0);
    if (has_cid)
        p[n++] = cid;
    if (wtx)
        p[n++] = 10;
    nfc_tag_14a_tx_bytes(p, n, true);
}
static void send_fragment(void) {
    size_t off = 1;
    last_frame[0] = 2 | tx_next | (has_cid ? 8 : 0);
    if (has_cid)
        last_frame[off++] = cid;
    size_t n = answer_len - answer_pos, cap = 14 - off;
    if (n > cap)
        n = cap;
    tx_chained = answer_pos + n < answer_len;
    if (tx_chained)
        last_frame[0] |= 0x10;
    memcpy(last_frame + off, answer + answer_pos, n);
    answer_pos += n;
    last_len = off + n;
    nfc_tag_14a_tx_bytes(last_frame, last_len, true);
    tx_next ^= 1;
    if (!tx_chained)
        answer_ready = false;
}
static void frame(uint8_t *p, uint16_t bits) {
    if (bits % 8 || bits < 24)
        return;
    size_t n = bits / 8;
    if (n > 64 || !nfc_tag_14a_checks_crc(p, n))
        return;
    n -= 2;
    uint8_t pcb = p[0];
    size_t off = 1;
    bool with_cid = (pcb & 8) != 0;
    if (with_cid) {
        if (n < 2 || p[1] > 14)
            return;
        if (has_cid && p[1] != cid)
            return;
        has_cid = true;
        cid = p[off++];
    } else if (has_cid)
        return;
    if ((pcb & 0xf7) == 0xc2) {
        nfc_tag_14a_tx_bytes(p, n, true);
        reset_isr();
        return;
    }
    if ((pcb & 0xf7) == 0xf2) {
        if (n != off + 1 || p[off] != 10)
            return;
        if (answer_ready)
            send_fragment();
        else if (mailbox)
            send_control(0xf2, true);
        return;
    }
    if ((pcb & 0xe6) == 0xa2) {
        if (n != off)
            return;
        if ((pcb & 0x10) || (pcb & 1) != tx_next) {
            if (last_len)
                nfc_tag_14a_tx_bytes(last_frame, last_len, true);
        } else if (tx_chained && answer_ready)
            send_fragment();
        return;
    }
    if ((pcb & 0xe6) != 2 || (pcb & 4) || n <= off)
        return;
    if ((pcb & 1) != rx_next) {
        if (last_len)
            nfc_tag_14a_tx_bytes(last_frame, last_len, true);
        else
            send_control(0xa2 | rx_next, false);
        return;
    }
    if (mailbox || answer_ready || tx_chained)
        return;
    if (n - off > sizeof(rx) - rx_len) {
        reset_isr();
        return;
    }
    memcpy(rx + rx_len, p + off, n - off);
    rx_len += n - off;
    rx_next ^= 1;
    if (pcb & 0x10) {
        last_len = 0;
        send_control(0xa2 | rx_next, false);
        return;
    }
    __DMB();
    mailbox = true;
    send_control(0xf2, true);
}
static void respond(const uint8_t *p, size_t n, uint16_t sw, uint32_t gen) {
    CRITICAL_REGION_ENTER();
    if (generation == gen && mailbox && n <= sizeof(answer) - 2) {
        if (n)
            memcpy(answer, p, n);
        answer[n] = (uint8_t)(sw >> 8);
        answer[n + 1] = (uint8_t)sw;
        answer_len = n + 2;
        answer_pos = 0;
        rx_len = 0;
        mailbox = false;
        __DMB();
        answer_ready = true;
    }
    CRITICAL_REGION_EXIT();
}
static void result_chunk(uint32_t gen, size_t limit) {
    size_t n = result_len - result_pos;
    if (limit > 240)
        limit = 240;
    if (n > limit)
        n = limit;
    size_t remaining = result_len - result_pos - n;
    respond(result + result_pos, n,
            remaining ? (0x6100 | (remaining < 256 ? remaining : 0)) : 0x9000, gen);
    result_pos += n;
}
void auth_nfc_poll(void) {
    uint32_t gen = generation;
    if (gen != seen_generation) {
        if (claimed)
            auth_transport_release(AUTH_NFC);
        claimed = processing = selected = false;
        command_len = result_len = result_pos = 0;
        seen_generation = gen;
        auth_wipe(command, sizeof(command));
        auth_wipe(result, sizeof(result));
    }
    if (processing) {
        if ((uint32_t)(auth_millis() - transaction_time) > 30000) {
            auth_transport_release(AUTH_NFC);
            claimed = processing = false;
            command_len = 0;
            respond(NULL, 0, 0x6400, gen);
            return;
        }
        authenticator_set_session(0x80000000u | gen);
        size_t n = authenticator_request(command, command_len, result, sizeof(result));
        if (n == AUTH_PENDING)
            return;
        result_len = n;
        result_pos = 0;
        processing = false;
        command_len = 0;
        auth_transport_release(AUTH_NFC);
        claimed = false;
        result_chunk(gen, 240);
        return;
    }
    if (!mailbox)
        return;
    uint8_t apdu[AUTH_MAX_MESSAGE + 16];
    size_t n;
    CRITICAL_REGION_ENTER();
    n = rx_len;
    memcpy(apdu, rx, n);
    CRITICAL_REGION_EXIT();
    if (gen != generation)
        return;
    if (n < 4) {
        respond(NULL, 0, 0x6700, gen);
        return;
    }
    size_t off = 5, lc = 0;
    if (n > 5) {
        lc = apdu[4];
        if (!lc) {
            if (n < 7) {
                respond(NULL, 0, 0x6700, gen);
                return;
            }
            lc = ((size_t)apdu[5] << 8) | apdu[6];
            off = 7;
        }
        if (lc > n - off || n - off - lc > 2) {
            respond(NULL, 0, 0x6700, gen);
            return;
        }
    }
    static const uint8_t aid[] = {0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01};
    if (apdu[0] == 0 && apdu[1] == 0xa4 && apdu[2] == 4 && apdu[3] == 0) {
        selected = lc == sizeof(aid) && !memcmp(apdu + off, aid, sizeof(aid));
        command_len = 0;
        result_len = result_pos = 0;
        respond(selected ? (const uint8_t *)"FIDO_2_0" : NULL, selected ? 8 : 0,
                selected ? 0x9000 : 0x6a82, gen);
        return;
    }
    if (!selected) {
        respond(NULL, 0, 0x6999, gen);
        return;
    }
    if (apdu[0] == 0 && apdu[1] == 0xc0 && apdu[2] == 0 && apdu[3] == 0 && n == 5) {
        if (result_pos >= result_len)
            respond(NULL, 0, 0x6985, gen);
        else
            result_chunk(gen, apdu[4] ? apdu[4] : 256);
        return;
    }
    if ((apdu[0] != 0x80 && apdu[0] != 0x90) || apdu[1] != 0x10 || apdu[2] != 0 || apdu[3] != 0) {
        command_len = 0;
        respond(NULL, 0, 0x6d00, gen);
        return;
    }
    if (!lc || lc > sizeof(command) - command_len) {
        command_len = 0;
        respond(NULL, 0, 0x6700, gen);
        return;
    }
    memcpy(command + command_len, apdu + off, lc);
    command_len += lc;
    if (apdu[0] == 0x90) {
        respond(NULL, 0, 0x9000, gen);
        return;
    }
    if (!auth_transport_claim(AUTH_NFC)) {
        command_len = 0;
        respond(NULL, 0, 0x6985, gen);
        return;
    }
    claimed = processing = true;
    transaction_time = auth_millis();
    auth_wipe(apdu, sizeof(apdu));
}
nfc_tag_14a_coll_res_reference_t *auth_nfc_coll(void) {
    if (!coll)
        return NULL;
    reference.sak = coll->sak;
    reference.atqa = coll->atqa;
    reference.uid = coll->uid;
    reference.size = &coll->size;
    reference.ats = &coll->ats;
    return &reference;
}
int auth_nfc_load(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    (void)type;
    if (buffer->length < sizeof(*coll))
        return sizeof(*coll);
    coll = (nfc_tag_14a_coll_res_entity_t *)buffer->buffer;
    nfc_tag_14a_handler_t h = {
        .get_coll_res = auth_nfc_coll, .cb_state = frame, .cb_reset = reset_isr};
    reset_isr();
    nfc_tag_14a_set_handler(&h);
    return sizeof(*coll);
}
int auth_nfc_save(tag_specific_type_t type, tag_data_buffer_t *buffer) {
    (void)type;
    (void)buffer;
    return sizeof(*coll);
}
bool auth_nfc_factory(uint8_t slot, tag_specific_type_t type) {
    (void)type;
    union {
        nfc_tag_14a_coll_res_entity_t coll;
        uint32_t align[(sizeof(nfc_tag_14a_coll_res_entity_t) + 3) / 4];
    } data = {0};
    data.coll.size = 4;
    data.coll.uid[0] = 8;
    data.coll.uid[1] = 0x46;
    data.coll.uid[2] = 0x49;
    data.coll.uid[3] = 0x44;
    data.coll.atqa[0] = 4;
    data.coll.sak[0] = 0x20;
    const uint8_t ats[] = {3, 0x25, 0x80};
    data.coll.ats.length = sizeof(ats);
    memcpy(data.coll.ats.data, ats, sizeof(ats));
    fds_slot_record_map_t map;
    get_fds_map_by_slot_sense_type_for_dump(slot, TAG_SENSE_HF, &map);
    return fds_write_sync(map.id, map.key, sizeof(data), &data);
}
