/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rhett Creighton
 *
 * bg_validation_store_sqlite — sqlite implementation of
 * bg_validation_store_port.
 *
 * The methods below persist the crash-resume cursor, skip tally, and coverage
 * semantics version over the node-DB state-kv path. The existing cursor key
 * and get/set-int semantics remain backward-readable.
 */

#include "adapters/outbound/persistence/bg_validation_store_sqlite.h"

#include "models/database.h"
#include "base/serialize_le.h"
#include <limits.h>
#include <string.h>

#include <stdint.h>

/* The single state key the cursor lives under: "bg_validation_height".
 * Fixed by contract so an existing on-disk cursor is read back unchanged. */
#define BGV_PROGRESS_KEY "bg_validation_height"

/* Separate key for the cumulative "non-coinbase tx not script-verified
 * because undo was missing/mismatched" tally. Keeps the verified claim
 * honest across restarts without disturbing the resume cursor. */
#define BGV_SKIPS_KEY "bg_validation_skipped_no_undo"
#define BGV_COVERAGE_VERSION_KEY "bg_validation_coverage_version"
#define BGV_WITNESS_KEY "bg_validation_genesis_witness_v1"

/* `self` aliases the node_db* directly — there is no wrapper struct. */
static inline struct node_db *ndb_of(void *self)
{
    return (struct node_db *)self;
}

static bool bgv_load_int(struct node_db *ndb, const char *key, int64_t *out)
{
    uint8_t bytes[sizeof(int64_t) + 1];
    size_t n = 0;
    if (!node_db_state_get(ndb, key, bytes, sizeof bytes, &n) || n != sizeof(int64_t))
        return false;
    memcpy(out, bytes, sizeof(*out));
    return true;
}

static bool bgv_load_progress(void *self, int *out)
{
    struct node_db *ndb = ndb_of(self);
    if (!ndb || !ndb->open || !out)
        return false;
    int64_t val = 0;
    if (!bgv_load_int(ndb, BGV_PROGRESS_KEY, &val) || val < -1 || val > INT_MAX)
        return false;
    *out = (int)val;
    return true;
}

static bool bgv_save_progress(void *self, int height)
{
    struct node_db *ndb = ndb_of(self);
    if (!ndb || !ndb->open)
        return false;
    if (height < 0) {
        const uint8_t invalid = 0;
        if (!node_db_state_set(ndb, BGV_WITNESS_KEY, &invalid, 1)) return false;
    }
    return node_db_state_set_int(ndb, BGV_PROGRESS_KEY, (int64_t)height);
}

static bool bgv_load_skips(void *self, int64_t *out)
{
    struct node_db *ndb = ndb_of(self);
    if (!ndb || !ndb->open || !out)
        return false;
    int64_t val = 0;
    if (!bgv_load_int(ndb, BGV_SKIPS_KEY, &val) || val < 0)
        return false;
    *out = val;
    return true;
}

static bool bgv_save_skips(void *self, int64_t skips)
{
    struct node_db *ndb = ndb_of(self);
    if (!ndb || !ndb->open)
        return false;
    return node_db_state_set_int(ndb, BGV_SKIPS_KEY, skips);
}

static bool bgv_load_coverage_version(void *self, int64_t *out)
{
    struct node_db *ndb = ndb_of(self);
    int64_t val = 0;
    if (!ndb || !ndb->open || !out ||
        !bgv_load_int(ndb, BGV_COVERAGE_VERSION_KEY, &val) || val < 0)
        return false;
    *out = val;
    return true;
}

static bool bgv_save_coverage_version(void *self, int64_t version)
{
    struct node_db *ndb = ndb_of(self);
    return ndb && ndb->open &&
           node_db_state_set_int(ndb, BGV_COVERAGE_VERSION_KEY, version);
}

static bool bgv_load_witness(void *self, int *height, uint8_t hash[32], int64_t *coverage)
{
    struct node_db *ndb = ndb_of(self);
    uint8_t record[49];
    size_t n = 0;
    if (!ndb || !ndb->open || !height || !hash || !coverage ||
        !node_db_state_get(ndb, BGV_WITNESS_KEY, record, sizeof record, &n) ||
        n != 48 || zcl_read_u32_le(record) != 1 ||
        zcl_read_u32_le(record + 4) > INT_MAX ||
        zcl_read_u64_le(record + 40) > INT64_MAX)
        return false;
    *height = (int)zcl_read_u32_le(record + 4);
    memcpy(hash, record + 8, 32);
    *coverage = (int64_t)zcl_read_u64_le(record + 40);
    return true;
}

static bool bgv_save_witness(void *self, int height, const uint8_t hash[32], int64_t coverage)
{
    struct node_db *ndb = ndb_of(self);
    if (!ndb || !ndb->open || height < 0 || !hash || coverage < 0) return false;
    uint8_t record[48];
    zcl_write_u32_le(record, 1);
    zcl_write_u32_le(record + 4, (uint32_t)height);
    memcpy(record + 8, hash, 32);
    zcl_write_u64_le(record + 40, (uint64_t)coverage);
    return node_db_state_set(ndb, BGV_WITNESS_KEY, record, sizeof record);
}

bool bg_validation_store_sqlite_bind(struct node_db *ndb,
                                     struct bg_validation_store_port *out_port)
{
    if (!out_port)
        return false;
    *out_port = (struct bg_validation_store_port){
        .self          = ndb,
        .load_progress = bgv_load_progress,
        .save_progress = bgv_save_progress,
        .load_skips    = bgv_load_skips,
        .save_skips    = bgv_save_skips,
        .load_coverage_version = bgv_load_coverage_version,
        .save_coverage_version = bgv_save_coverage_version,
        .load_witness = bgv_load_witness,
        .save_witness = bgv_save_witness,
    };
    return true;
}
