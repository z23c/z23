/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: the compact outcome projection of `dev land status`. An agent polls
 *          status many times per landing, so the default reply carries only the
 *          newest DLSC_ROWS outcome rows, each reduced to what decides the next
 *          step. `json:true` requests full outcome rows. Both forms bound
 *          their row lists by serialized size. */

#ifndef ZCL_NATIVE_DEV_LAND_STATUS_COMPACT_H
#define ZCL_NATIVE_DEV_LAND_STATUS_COMPACT_H

#include <stdbool.h>
#include <stddef.h>

#include "command/native_dev_land_internal.h"
#include "json/json.h"

#define DLSC_ROWS 3u
#define DLSC_DETAIL_MAX 200u
#define DLSC_EXCERPT_MAX 1200u
#define DLSC_SCREEN_CAP 16384u

/* Index of the first of `n` oldest-first outcome rows the compact form keeps. */
size_t dlsc_first(size_t n);

/* Append one compact row: seq, state, tip(12), attempt; tip_pushed(12) when
 * landed; dimension, detail (capped, never split mid-character) and log_path
 * for every other state. */
bool dlsc_push_row(struct json_value *arr, const struct dl_row *r);

/* Fit the selected outcome, newest outcome suffix, and newest queued suffix
 * into the remaining data allowance, retaining oldest-first order within
 * each suffix. outcome_count includes rows omitted by compact projection. */
bool dlsc_fit_rows(struct json_value *data, size_t budget,
                   const struct dl_row *rows, size_t nrows, size_t queued_count,
                   const struct json_value *outcomes, size_t outcome_count,
                   bool selected_outcome, bool compact, const char *excerpt);

/* "Did MY submission land?" The caller names its row by seq (what submit
 * returned), else by tip (full or >= 12 hex prefix of the SUBMITTED commit),
 * else by note. The lookup spans the live queue and the whole outcome ledger,
 * so the answer never depends on how many rows landed since. */
enum dlsc_where { DLSC_UNKNOWN, DLSC_QUEUED, DLSC_IN_FLIGHT, DLSC_OUTCOME };

struct dlsc_hit {
    const char *unit_dir; /* optional borrowed input for this exact sequence */
    bool active;
    long long seq;      /* by-seq lookup, 0 when absent */
    char tip[65];       /* by-tip lookup prefix, "" when absent */
    char note[DL_NOTE_MAX + 1];
    bool bad_tip;       /* a tip key that is not >= 12 hex characters */
    bool q_found;
    long long q_seq;
    char q_state[16];
    char q_base[80], q_local[80], q_tree[80], q_intent[176];
    char q_target[65], q_proof[65], q_member[80];
    bool q_signed;
    long long published_seq;
    char published_tip[80];
    bool o_found;
    struct dl_row o_row;
    struct dl_row published_row;
};

/* Read seq, tip and note from the request input (all optional). */
void dlsc_hit_init(struct dlsc_hit *hit, const struct json_value *input);
/* Offer one live queue row. */
void dlsc_hit_queue(struct dlsc_hit *hit, const struct dl_row *r);
/* Offer one outcome ledger row; the newest match wins. */
void dlsc_hit_outcome(struct dlsc_hit *hit, const struct dl_row *r);
/* Where the submission is now: the newest of the queue and ledger matches. */
enum dlsc_where dlsc_hit_where(const struct dlsc_hit *hit);
/* True when outcome row `r` is the hit row that the reply lists first. */
bool dlsc_hit_is_listed(const struct dlsc_hit *hit, const struct dl_row *r);
/* Append `mine`, including next_action and available in-flight or outcome evidence. */
bool dlsc_push_mine(struct json_value *data, const struct dlsc_hit *hit);
bool dlsc_push_submissions(struct json_value *data, const struct dlsc_hit *hits, size_t count);
/* The brief reply for a poller that only wants the answer: replaces `data`
 * with {leaf, queued_count, queued_omitted, in_flight {seq, phase, elapsed_s},
 * mine, incident}. The
 * outcome tail, screen, steer and notes are dropped; ask without brief for
 * them. Leaves `data` untouched and returns false when it cannot encode. */
bool dlsc_brief_replace(struct json_value *data);

/* Two independent rings share the ordinary ten-row status scratch. */
enum { DLSC_LANDED = 5, DLSC_FAILED = 3 };
struct dlsc_recent {
    struct dl_row *rows;
    const struct dl_row *flight;
    size_t landed, failed;
};

bool dlsc_record_recent(const struct dl_row *row, void *context);
bool dlsc_coordinator(struct json_value *data, const struct dlsc_recent *recent,
                      const struct dl_row *rows, size_t nrows, size_t queued,
                      long long now, const char *incident, size_t budget);

#endif
