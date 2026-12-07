/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Deterministic weekly volunteer impact and recruitment digest. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_DIGEST_H
#define ZCL_NATIVE_DEV_CONTRIB_DIGEST_H

#include "native_contrib_stats.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct zcl_contrib_open_area {
    char area[24];
    int open_count;
};

struct zcl_contrib_digest_who {
    char display_name[48];
    int landed_window;
    int total_landed;
    bool first_timer;
};

struct zcl_contrib_digest_summary {
    int window_days;
    int landed_window;
    int64_t assertions_window;
    int64_t defects_window;
    int64_t repros_window;
    int active_contributors;
    int first_timers;
    struct zcl_contrib_digest_who top_who[5];
    size_t top_who_count;
    struct zcl_contrib_open_area needed[3];
    size_t needed_count;
};

bool zcl_dev_contrib_digest_compute(const struct zcl_contrib_stats_ledger *ledger,
                                    const struct zcl_contrib_open_area *open_areas,
                                    size_t open_count, int64_t now_unix,
                                    int window_days,
                                    struct zcl_contrib_digest_summary *out);

size_t zcl_dev_contrib_digest_format(const struct zcl_contrib_digest_summary *sum,
                                     char *out, size_t cap);

#endif
