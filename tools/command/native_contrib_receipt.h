/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: 74-column pure-ASCII verified impact receipt and the Markdown
 * SVG badge embed. The caller owns every buffer. No heap, no store. */
#ifndef ZCL_NATIVE_CONTRIB_RECEIPT_H
#define ZCL_NATIVE_CONTRIB_RECEIPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Fixed fields are NUL-terminated inside their arrays.
 * commit_oid: 8..40 lowercase hex.
 * mission_id: 1..31 bytes of [a-z0-9-].
 * author_pubkey: 64 lowercase hex.
 * reviewer_pubkey and each verifier: empty or 64 lowercase hex.
 * first_try_land_bps: 0..10000. attempt_number 1 is 1st-try. */
struct zcl_contrib_receipt_input {
    char commit_oid[41];
    char mission_id[32];
    uint32_t mission_cleared;
    uint32_t mission_total;
    uint32_t volunteer_mission_cleared;
    uint32_t win32_cards_cleared;
    int32_t assertions_added;
    int64_t binary_bytes_delta;
    int64_t sync_ms_delta;
    char author_pubkey[65];
    char reviewer_pubkey[65];
    char verifier_pubkeys[2][65];
    uint8_t attempt_number;
    uint32_t effective_tokens;
    uint32_t first_try_land_bps;
    uint32_t active_streak_days;
};

/* Boxed lines are exactly 74 bytes. The proof URL follows the box because
 * it is longer than 74 columns. Success writes the byte count excluding
 * the NUL. Failure returns false, plants a NUL at out[0] when the buffer
 * can hold one, and stores 0 in *written_out when that pointer is set. */
bool zcl_contrib_receipt_format_ascii(const struct zcl_contrib_receipt_input *in,
                                      char *out, size_t out_cap,
                                      size_t *written_out);

/* Non-empty pubkey_hex must be 64 lowercase hex and selects the key badge.
 * Otherwise a non-empty mission_id must be [a-z0-9-]{1,31}. Both empty,
 * invalid, or injection-bearing inputs fail closed. */
bool zcl_contrib_badge_markdown(const char *pubkey_hex, const char *mission_id,
                                char *out, size_t out_cap, size_t *written_out);

#endif
