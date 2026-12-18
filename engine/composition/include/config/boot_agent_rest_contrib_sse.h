/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Thread-safe contributor verdict ring for the agent event stream. */
#ifndef ZCL_CONFIG_BOOT_AGENT_REST_CONTRIB_SSE_H
#define ZCL_CONFIG_BOOT_AGENT_REST_CONTRIB_SSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct boot_contrib_verdict_frame {
    uint64_t seq;
    int64_t decided_at_unix;
    char card_id[64];
    char contributor_key[65];
    char outcome[24]; /* "landed" | "rejected" | "needs_changes" */
    char reason_code[48];
    char landed_commit[41];
    int tier;
    int rank;
};

/* Copies frame, keeps printable ASCII, and assigns the next seq >= 1. */
bool boot_contrib_sse_publish(const struct boot_contrib_verdict_frame *frame);
/* Copies frames with seq > after_seq. A non-empty key keeps that contributor. */
bool boot_contrib_sse_drain(uint64_t after_seq, const char *key_filter_64hex,
                            struct boot_contrib_verdict_frame *out, size_t max_out,
                            size_t *count_out);
/* Writes one zcl.contrib_verdict_sse.v1 object. False when it does not fit. */
bool boot_contrib_sse_format_data(const struct boot_contrib_verdict_frame *frame,
                                  char *out, size_t cap);
/* Tails a verdict JSONL file. A null offset uses the process cursor under the
 * tail lock. A non-null offset stays caller-owned. Missing files are idle.
 * Symlinks and embedded NULs fail. */
bool boot_contrib_sse_poll_verdicts_file(const char *path, uint64_t *offset_in_out);

#ifdef ZCL_TESTING
void boot_contrib_sse_test_reset(void);
#endif

#endif
