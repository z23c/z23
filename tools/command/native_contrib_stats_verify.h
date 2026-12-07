/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Optional git verification for fleet.contrib.stats. */
#ifndef ZCL_NATIVE_CONTRIB_STATS_VERIFY_H
#define ZCL_NATIVE_CONTRIB_STATS_VERIFY_H

#include <stddef.h>
#include <stdint.h>

struct json_value;

struct zcl_contrib_stats_verify_out {
    char ref[129];
    char root[513];
    int64_t checked;
    int64_t passed;
    int64_t failed;
    int64_t unverified;
};

/* 0 verify off, 1 ready (root and ref filled), 2 bad repo, 3 bad ref,
 * 4 the verify flag itself is unusable. Does not spawn git. */
int zcl_contrib_stats_verify_args(const struct json_value *in,
                                  struct zcl_contrib_stats_verify_out *out);

/* 1 counts filled, 4 the verdict file could not be verified. */
int zcl_contrib_stats_verify_file(const char *verdicts,
                                  struct zcl_contrib_stats_verify_out *out);

#endif
