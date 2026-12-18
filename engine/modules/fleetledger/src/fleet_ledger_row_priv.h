/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: shared field-validation seam between legacy and hash-PQ fleet ledger rows. */
#ifndef ZCL_FLEET_LEDGER_ROW_PRIV_H
#define ZCL_FLEET_LEDGER_ROW_PRIV_H

#include "fleetledger/fleet_ledger.h"

struct zcl_fleet_row_fields {
    uint64_t seq;
    uint8_t kind;
    uint16_t subject;
    uint8_t pair_count;
    uint8_t note_len;
    uint8_t story_len;
    const struct zcl_fleet_pair *pair;
    const char *note;
    const char *story;
};

/* Validate common semantic bounds, printable note/story bytes, canonical pair
 * ordering and experiment-enum completeness for any row version. */
enum zcl_fleet_status
zcl_fleet_row_validate_fields(const struct zcl_fleet_row_fields *fields);

#endif /* ZCL_FLEET_LEDGER_ROW_PRIV_H */
