/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private scratch layout for the disjoint volunteer-job feeder. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_FEEDER_PRIV_H
#define ZCL_NATIVE_DEV_CONTRIB_FEEDER_PRIV_H

#include "command/native_dev_contrib_feeder.h"

#include "json/json.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    /* Matches FH_CARDS and the dev.fleet.contrib.feed max_harvest schema. */
    FEED_CARDS_MAX = 64,
    FEED_POSTS_MAX = 48,
    FEED_PINS_MAX = 8,
    FEED_VERIFY = 16384
};

enum feed_klass {
    FEED_POOL = 0,
    FEED_RESTRICTED,
    FEED_INVALID,
    FEED_FILTER,
    FEED_LANDED,
    FEED_OPEN,
    FEED_CONFLICT,
    FEED_EMITTED
};

struct feed_card {
    int priority;
    int klass;
    char card_id[ZCL_CONTRIB_ID_MAX + 1];
    struct zcl_contrib_job job;
};

struct feed_post {
    char kind[8];
    char author[65];
    char card_id[ZCL_CONTRIB_ID_MAX + 1];
    char status[16];
    int64_t expires_at;
    int area;
    int npaths;
    char paths[ZCL_CONTRIB_PATHS_MAX][ZCL_CONTRIB_PATH_MAX + 1];
};

/* Caller-owned scratch from zcl_dev_contrib_feeder_scratch_size: the command
 * allocates it with zcl_reply_alloc and tests use the heap. It is not a
 * stack local; cards[64] plus posts is several hundred KiB. */
struct feed_mem {
    struct json_value doc;
    int ncards;
    int nposts;
    int npins;
    int area_filter;
    int areas[ZCL_CONTRIB_AREA_COUNT];
    int64_t expires;
    char pins[FEED_PINS_MAX][65];
    char verify[FEED_VERIFY];
    struct feed_card cards[FEED_CARDS_MAX];
    struct feed_post posts[FEED_POSTS_MAX];
};

static inline bool feed_fail(struct zcl_dev_contrib_feeder_out *out, const char *why)
{
    size_t n = strlen(why);
    out->ok = false;
    if (n >= sizeof out->error) n = sizeof out->error - 1;
    memcpy(out->error, why, n);
    out->error[n] = '\0';
    return false;
}

/* Fills cards and posts. On false, out->error is set and doc stays freeable. */
bool zcl_dev_contrib_feeder_load(struct feed_mem *m,
                                 const struct zcl_dev_contrib_feeder_in *req,
                                 struct zcl_dev_contrib_feeder_out *out);

/* Parses the board snapshot already checked for a missing or empty buffer. */
bool zcl_dev_contrib_feeder_load_board(struct feed_mem *m,
                                       const struct zcl_dev_contrib_feeder_in *req,
                                       struct zcl_dev_contrib_feeder_out *out);

#endif
