/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: The live manual review slot and its request-bound completion interface. */
#ifndef ZCL_CONFIG_BOOT_ZCODE_REVIEWER_H
#define ZCL_CONFIG_BOOT_ZCODE_REVIEWER_H

#include <stddef.h>
#include <stdint.h>

enum boot_review_status {
    BOOT_REVIEW_OFFLINE,
    BOOT_REVIEW_IDLE,
    BOOT_REVIEW_WAITING,
    BOOT_REVIEW_ASSIGNED,
    BOOT_REVIEW_SUBMITTED,
    BOOT_REVIEW_STALE,
    BOOT_REVIEW_REFUSED,
};

struct boot_review_view {
    uint8_t request_root[32];
    uint8_t task_root[32];
    uint8_t candidate_root[32];
    uint8_t proof_set_root[32];
    uint8_t context_root[32];
    uint8_t receipt_root[32];
    int64_t deadline_unix;
    char source_path[4096];
    char evidence_path[4096];
};

/* Local operator opt-in lasts up to 600 seconds. An assigned slot keeps
 * its original deadline and binding on repeated opens. */
struct json_value;
bool boot_zcode_reviewer_json_root(struct json_value *object, const char *key,
                                    const uint8_t root[32]);

enum boot_review_status boot_zcode_reviewer_open(struct boot_review_view *out);
enum boot_review_status boot_zcode_reviewer_show(struct boot_review_view *out);

/* expected names the exact request, candidate and proof set displayed to
 * the reviewer. Findings are 1..4096 bytes; verdict is a zcode review verdict.
 * SUBMITTED requires a queued signed result for the still-live request. */
enum boot_review_status boot_zcode_reviewer_complete(
    const struct boot_review_view *expected, uint8_t verdict,
    const uint8_t *findings, size_t findings_len, struct boot_review_view *out);

#endif
