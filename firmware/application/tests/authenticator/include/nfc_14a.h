#ifndef TEST_NFC_14A_H
#define TEST_NFC_14A_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef struct {
    uint8_t data[255], length;
} nfc_14a_ats_t;
typedef struct {
    int size;
    uint8_t atqa[2], sak[1], uid[10];
    nfc_14a_ats_t ats;
} nfc_tag_14a_coll_res_entity_t;
typedef struct {
    int *size;
    uint8_t *atqa, *sak, *uid;
    nfc_14a_ats_t *ats;
} nfc_tag_14a_coll_res_reference_t;
typedef struct {
    void (*cb_reset)(void);
    void (*cb_state)(uint8_t *, uint16_t);
    nfc_tag_14a_coll_res_reference_t *(*get_coll_res)(void);
} nfc_tag_14a_handler_t;
void nfc_tag_14a_set_handler(nfc_tag_14a_handler_t *h);
void nfc_tag_14a_tx_bytes(const uint8_t *data, size_t n, bool crc);
bool nfc_tag_14a_checks_crc(uint8_t *data, size_t n);
#endif
