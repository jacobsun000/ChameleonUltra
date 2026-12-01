#include <stdint.h>
typedef struct {
    uint16_t id, key;
} fds_slot_record_map_t;
void get_fds_map_by_slot_sense_type_for_dump(uint8_t slot, int sense, fds_slot_record_map_t *map);
