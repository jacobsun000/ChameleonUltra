#ifndef TEST_TAG_EMULATION_H
#define TEST_TAG_EMULATION_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef int tag_specific_type_t;
typedef struct {
    size_t length;
    uint8_t *buffer;
} tag_data_buffer_t;
#define TAG_SENSE_HF 2
#endif
