/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pure-C23 before/after impact delta and anti-gaming reducer.
 * Caller owns every buffer. No heap, no store, Win32-portable. */
#ifndef ZCL_NATIVE_CONTRIB_IMPACT_DELTA_H
#define ZCL_NATIVE_CONTRIB_IMPACT_DELTA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One landed slice. verdict_id is 64 lowercase hex SHA3-256.
 * Pubkeys are 64 lowercase hex or empty where the role is unset.
 * Negative binary_bytes_delta is a leaner binary.
 * Negative sync_ms_delta is a faster sync.
 * weighted_impact_pts is 0 when a C card did not change the token stream. */
struct zcl_contrib_impact_delta_v1 {
    char verdict_id[65];
    char landed_commit_oid[41];
    char mission_id[32];
    int64_t landed_at_unix;
    char proposer_pubkey[65];
    char author_pubkey[65];
    char reviewer_pubkey[65];
    char verifier_pubkeys[2][65];
    uint32_t win32_cards_cleared;
    int32_t assertions_added;
    uint32_t warnings_eliminated;
    int64_t binary_bytes_delta;
    int64_t sync_ms_delta;
    uint32_t ci_seconds_saved_est;
    uint8_t attempt_number;
    uint32_t brief_bytes;
    uint32_t diff_bytes;
    uint32_t reported_tokens;
    uint32_t effective_tokens;
    uint8_t c_lex_changed;
    uint8_t is_doc_card;
    uint8_t review_defect_confirmed;
    uint32_t base_impact_pts;
    uint32_t weighted_impact_pts;
};

/* Share of one mission catalog row cleared by the volunteer. */
struct zcl_contrib_mission_share {
    char mission_id[32];
    uint32_t cleared_by_volunteer;
    uint32_t mission_total_cards;
    uint32_t mission_pct_bps;
};

/* Reduced profile for one pubkey. landed_slices counts authored lands.
 * Points follow role shares. Physical totals follow the author only. */
struct zcl_contrib_profile_v3 {
    char pubkey[65];
    uint32_t landed_slices;
    uint32_t first_try_slices;
    uint32_t proposals_landed;
    uint32_t reviews_landed;
    uint32_t defects_caught_in_review;
    uint32_t patches_verified_cpu;
    uint32_t win32_cards_cleared;
    int64_t assertions_added;
    uint32_t warnings_eliminated;
    int64_t binary_bytes_delta;
    int64_t sync_ms_delta;
    uint64_t ci_seconds_saved_est;
    uint64_t total_weighted_impact_pts;
    uint64_t total_effective_tokens;
    uint32_t first_try_land_bps;
    uint32_t impact_per_10k_tokens;
    uint32_t active_streak_days;
    size_t mission_count;
    struct zcl_contrib_mission_share missions[8];
};

/* Comment- and whitespace-insensitive SHA3-256 of a C token stream.
 * String and character literals, including backslash escapes, stay intact.
 * Writes 64 lowercase hex plus NUL. Returns false on a bad argument or an
 * unterminated comment, string, or character literal. */
bool zcl_c23_lex_fingerprint_sha3(const char *src, size_t len,
                                 char out_hex[65]);

/* max(reported, brief/3 + 2*diff + 1500*max(1, attempt)), clamped. */
uint32_t zcl_contrib_effective_tokens(uint32_t reported_tokens,
                                     uint32_t brief_bytes,
                                     uint32_t diff_bytes,
                                     uint8_t attempt_number);

/* True when both ranges are valid and the edit hits the cited lines
 * expanded by 8 lines on each side, inclusive. */
bool zcl_contrib_review_defect_confirmed(int cited_start, int cited_end,
                                        int edit_start, int edit_end);

/* Checks hex ids and role separation, then fills effective_tokens and
 * weighted_impact_pts. A failed call leaves those two fields unchanged. */
bool zcl_contrib_delta_finalize(struct zcl_contrib_impact_delta_v1 *d);

/* Fold deltas for target_pubkey. Identical verdict_id values count once.
 * Point shares are 20 proposer / 60 author / 10 split across verifiers /
 * 10 reviewer, integer division, and an empty role is not reassigned.
 * Proposer and author are the same key when both shares land on one key. */
bool zcl_contrib_profile_v3_reduce(
    const struct zcl_contrib_impact_delta_v1 *deltas, size_t count,
    const char *target_pubkey, const char *const *mission_ids,
    const uint32_t *mission_totals, size_t mission_catalog_count,
    int64_t now_unix, struct zcl_contrib_profile_v3 *out);

#endif
