/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: live volunteer telemetry spool, budget verdict, and pause sentinel.
 * Callers own every buffer. This header has no store of its own. */
#ifndef ZCL_NATIVE_CONTRIB_TELEMETRY_H
#define ZCL_NATIVE_CONTRIB_TELEMETRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zcl_contrib_fsm_state {
    ZCL_CFSM_IDLE = 0,
    ZCL_CFSM_PROBING,
    ZCL_CFSM_SELECTING,
    ZCL_CFSM_CLAIMING,
    ZCL_CFSM_EXECUTING,
    ZCL_CFSM_PREFLIGHTING,
    ZCL_CFSM_PUBLISHING,
    ZCL_CFSM_AWAITING_VERDICT,
    ZCL_CFSM_COOLDOWN,
    ZCL_CFSM_PAUSED,
    ZCL_CFSM_DONE,
    ZCL_CFSM_COUNT
};

/* Rotate the JSONL spool to a sibling ".1" at this size, before the next line. */
enum { ZCL_CTEL_ROTATE_BYTES = 16 * 1024 * 1024 };

/* Names match enum order. Out-of-range returns "unknown". */
static inline const char *zcl_contrib_fsm_name(enum zcl_contrib_fsm_state state)
{
    static const char *const names[] = {
        "idle", "probing", "selecting", "claiming", "executing",
        "preflighting", "publishing", "awaiting_verdict", "cooldown",
        "paused", "done"
    };
    static_assert(sizeof names / sizeof names[0] == (size_t)ZCL_CFSM_COUNT,
                  "fsm name table");
    if ((unsigned)state >= (unsigned)ZCL_CFSM_COUNT)
        return "unknown";
    return names[state];
}

/* schema zcl.contrib_telemetry_event.v1. Arrays include the trailing NUL. */
struct zcl_contrib_telemetry_event {
    int64_t ts_unix;
    enum zcl_contrib_fsm_state state;
    char outcome[32];
    char card_id[64];
    char area[32];
    char driver[16];
    int64_t turnaround_s;
    int64_t tokens_used;
    int64_t elapsed_s;
    char landed_commit[41];
    char reason[64];
};

/* schema zcl.contrib_live_status.v1. Arrays include the trailing NUL. */
struct zcl_contrib_live_status {
    int64_t updated_at_unix;
    enum zcl_contrib_fsm_state state;
    char pubkey[65];
    char handle[33];
    char driver[16];
    char compute_mode[24];
    char active_card_id[64];
    int64_t step_started_unix;
    int tier;
    int rank;
    int total_ranked;
    int64_t landed_commits;
    int64_t current_streak;
    int64_t preflight_caught_total;
    int64_t lines_added;
    int64_t lines_deleted;
    int64_t jobs_24h;
    int64_t tokens_24h;
    int64_t minutes_24h;
    int64_t submissions_1h;
    int consecutive_local_fails;
    bool paused;
    char pause_reason[64];
};

/* circuit_breaker_fails <= 0 selects the default of 5. */
struct zcl_contrib_budget_limits {
    int64_t max_jobs_per_day;
    int64_t max_tokens_per_day;
    int64_t max_driver_minutes_per_day;
    int64_t max_submissions_per_hour;
    int circuit_breaker_fails;
};

struct zcl_contrib_budget_verdict {
    bool allowed;
    bool engage_circuit_breaker;
    int64_t cooldown_s;
    char reason[64];
};

/* Append one printable-ASCII JSONL line (< 4096 bytes) to an owner-only 0600
 * file. Refuses a symlink. Rotates path to path.1 when size >= 16 MiB. */
bool zcl_contrib_telemetry_append(const char *jsonl_path,
                                  const struct zcl_contrib_telemetry_event *ev);

/* Atomic 0600 replace (staging file, then rename). Refuses a symlink. */
bool zcl_contrib_telemetry_write_status(const char *status_path,
                                        const struct zcl_contrib_live_status *st);

/* Pure trailing-24h and trailing-1h budget plus the local-failure breaker.
 * Window is age < 86400s (a 25h-old event is outside). Returns false only
 * when out is NULL or the limits are unusable; the verdict otherwise says
 * whether work may start. */
bool zcl_contrib_telemetry_eval_budget(
    const struct zcl_contrib_telemetry_event *events, size_t n_events,
    int64_t now_unix, const struct zcl_contrib_budget_limits *lim,
    struct zcl_contrib_budget_verdict *out);

/* Parse up to max_out most-recent events. Rejects embedded NUL and any line
 * that is not strict zcl.contrib_telemetry_event.v1. */
bool zcl_contrib_telemetry_read_recent(const char *jsonl_path,
                                       struct zcl_contrib_telemetry_event *out,
                                       size_t max_out, size_t *count_out);

/* immediate false is drain (finish the current card, start nothing new). */
bool zcl_contrib_pause_set(const char *pause_path, bool immediate,
                           const char *reason);
/* True when a valid sentinel is present. False when absent or unreadable. */
bool zcl_contrib_pause_check(const char *pause_path, bool *immediate_out,
                             char *reason_out, size_t cap);
bool zcl_contrib_pause_clear(const char *pause_path);

/* Canonical outcome class used by the spool and by `contrib me`.
 * 0 is unknown and must not be tallied.
 * 1 landed/submitted, 2 driver_fail/local_fail, 3 net_err,
 * 4 rejected/yielded_tie/yielded, 5 preflight_caught/paused. */
int zcl_contrib_telemetry_outcome_kind(const char *outcome);

/* Pure-ASCII live scorecard. Never writes past cap. cap 0 or a NULL out
 * returns 0. Returns the bytes stored, excluding the trailing NUL. */
size_t zcl_contrib_scorecard_render(const struct zcl_contrib_live_status *st,
                                    const struct zcl_contrib_budget_limits *lim,
                                    const struct zcl_contrib_telemetry_event *recent,
                                    size_t n_recent, char *out, size_t cap);

#endif
