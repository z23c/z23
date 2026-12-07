/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shareable pure-ASCII and Markdown volunteer impact card.
 * The caller owns every buffer; this header has no store of its own. */
#ifndef ZCL_NATIVE_CONTRIB_CARD_H
#define ZCL_NATIVE_CONTRIB_CARD_H

#include <stddef.h>
#include <stdint.h>

enum zcl_contrib_card_format {
    ZCL_CCARD_ASCII = 0,
    ZCL_CCARD_MARKDOWN = 1
};

/* Used when proof_base_url is empty. */
#define ZCL_CCARD_PROOF_BASE_URL "https://z23.sh/explorer/contrib"

/* Area room name and per-area landed/assertion totals. */
struct zcl_contrib_card_area {
    char area[24];
    int landed;
    int assertions;
};

/* Driver name, landed slices, and median turnaround seconds. */
struct zcl_contrib_card_driver {
    char driver[16];
    int landed;
    int64_t median_s;
};

/* Every string is caller-owned fixed storage and is sanitized before
 * render: control bytes (and, in Markdown, | ` [ ] ( ) too) are dropped so
 * an untrusted handle can never break the layout or inject a link. */
struct zcl_contrib_card_input {
    char pubkey_hex[65];   /* 64 lowercase hex + NUL, or empty/invalid */
    char handle[33];
    int tier;              /* 0..5: Scout..Centurion */
    int landed_slices;
    int first_try_pct;
    int current_streak_days;
    int64_t assertions_added;
    int64_t defects_resolved;
    int64_t commons_repros;
    int64_t est_minutes_saved;
    struct zcl_contrib_card_area areas[4];
    size_t area_count;
    struct zcl_contrib_card_driver drivers[4];
    size_t driver_count;
    char proof_base_url[128];  /* empty selects ZCL_CCARD_PROOF_BASE_URL */
};

/* Renders the card into out. Returns the exact byte count written
 * (excluding the trailing NUL), or 0 on invalid input or truncation
 * (out[0] is '\0' on every failure; fail-closed, never a partial card).
 * Invalid input covers !in || !out || cap < 2, an unknown format, a tier
 * outside 0..5, area_count/driver_count above 4, and a non-empty
 * proof_base_url that is not a clean https URL. */
size_t zcl_contrib_card_format(const struct zcl_contrib_card_input *in,
                               enum zcl_contrib_card_format fmt,
                               char *out, size_t cap);

#endif
