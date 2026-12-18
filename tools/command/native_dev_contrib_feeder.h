/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic disjoint volunteer-job feeder. Callers own every
 *          buffer. The scratch block from zcl_dev_contrib_feeder_scratch_size
 *          must be max-aligned and is only borrowed for the run. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_FEEDER_H
#define ZCL_NATIVE_DEV_CONTRIB_FEEDER_H

#include "command/native_contrib_schema.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct json_value;

enum {
    ZCL_DEV_CONTRIB_FEEDER_JOBS_MAX = 32,
    ZCL_DEV_CONTRIB_FEEDER_TTL_DEFAULT = 86400,
    ZCL_DEV_CONTRIB_FEEDER_TARGET_DEFAULT = 6
};

/* ttl_s 0 and target_open 0 select the defaults. A non-zero value outside
 * 300..604800 or 1..32 fails the run. area and pinned may be NULL or empty.
 * board NULL or board_len 0 means an empty board. */
struct zcl_dev_contrib_feeder_in {
    const char *backlog;
    size_t backlog_len;
    const char *board;
    size_t board_len;
    const char *base_commit;
    int64_t now;
    int ttl_s;
    int target_open;
    const char *area;
    const char *pinned;
};

struct zcl_dev_contrib_feeder_out {
    bool ok;
    char error[32];
    char base_commit[41];
    int64_t now;
    int target_open;
    int currently_open;
    int emitted_count;
    int skipped_landed;
    int skipped_already_open;
    int skipped_path_conflict;
    int rejected_restricted;
    int rejected_invalid;
    struct zcl_contrib_job jobs[ZCL_DEV_CONTRIB_FEEDER_JOBS_MAX];
};

size_t zcl_dev_contrib_feeder_scratch_size(void);

/* On failure ok is false and error holds a short token. jobs are unusable. */
bool zcl_dev_contrib_feeder_run(const struct zcl_dev_contrib_feeder_in *req,
                                struct zcl_dev_contrib_feeder_out *out,
                                void *scratch, size_t scratch_len);

/* dst must already be json_init'd. Emits zcl.contrib_feeder.v1. */
bool zcl_dev_contrib_feeder_to_json(const struct zcl_dev_contrib_feeder_out *out,
                                    struct json_value *dst);

#endif
