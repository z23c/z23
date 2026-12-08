/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private tick context shared by the autopilot translation units. */
#ifndef ZCL_NATIVE_CONTRIB_AUTOPILOT_PRIV_H
#define ZCL_NATIVE_CONTRIB_AUTOPILOT_PRIV_H

#include "command/native_contrib_autopilot.h"
#include "command/native_contrib_probe.h"
#include "command/native_contrib_runner.h"

enum {
    AP_CONT = 100,
    AP_PATH = 1024,
    AP_EV_MAX = 128,
    /* Non-quota local_fail / driver_fail window. Quota streaks use 2h and 6h. */
    AP_DRIVER_FAILOVER_COOLDOWN_S = 1800
};

struct ap_ctx {
    const struct zcl_contrib_autopilot_cfg *cfg;
    const struct zcl_contrib_autopilot_candidate *cands;
    size_t ncand;
    struct zcl_contrib_autopilot_result *out;
    struct zcl_contrib_live_status status;
    char pause_path[AP_PATH];
    char tel_path[AP_PATH];
    char status_path[AP_PATH];
    char driver_id[16];
    char driver_bin[AP_PATH];
    char bundle[AP_PATH];
    char compute_mode[24];
    const struct zcl_contrib_autopilot_candidate *chosen;
    struct zcl_contrib_probe_result probe;
    int have_probe;
    int force_offload;
    int64_t caught;
    int fails;
};

int ap_fail(struct ap_ctx *c, const char *why);
void ap_put(char *dst, size_t cap, const char *src);
int ap_join(char *out, size_t cap, const char *dir, const char *leaf);
int ap_path_safe(const char *path);
int ap_ensure_dir(const char *path);
int ap_exists(const char *path);
void ap_status_fill(struct ap_ctx *c, enum zcl_contrib_fsm_state st);
int ap_status_write(struct ap_ctx *c);
int ap_event(struct ap_ctx *c, enum zcl_contrib_fsm_state st,
             const char *outcome, const char *reason, int64_t tokens);
void ap_load_counts(struct ap_ctx *c);
int ap_load_events(struct ap_ctx *c, struct zcl_contrib_telemetry_event *ev,
                   size_t max, size_t *n);
int ap_finish_idle(struct ap_ctx *c, const char *why, int oc);
int ap_prepare(const struct zcl_contrib_autopilot_cfg *cfg,
               const struct zcl_contrib_autopilot_candidate *cands,
               size_t ncand, struct zcl_contrib_autopilot_result *out,
               struct ap_ctx *c);
int ap_pause(struct ap_ctx *c);
int ap_budget(struct ap_ctx *c);
int ap_probe(struct ap_ctx *c);
int ap_driver_ready(const struct zcl_contrib_driver_probe *d);
const struct zcl_contrib_driver_probe *
ap_driver_row(const struct zcl_contrib_probe_result *pr, const char *id);
int ap_copy_driver(const struct zcl_contrib_driver_probe *d, char *out_id,
                   size_t id_cap, char *out_bin, size_t bin_cap);
/* Seconds the newest local_fail or driver_fail keeps this driver out.
 * 0 when that newest event is not a failure. One quota, rate_limit, or 429
 * failure is 1800; two consecutive quota failures are 7200; three or more
 * are 21600. Any other failure stays at AP_DRIVER_FAILOVER_COOLDOWN_S.
 * Events may arrive in any timestamp order. */
int64_t ap_driver_cooldown_s(const struct zcl_contrib_telemetry_event *ev,
                             size_t n, const char *id);
/* 1 while the newest failure for id is still inside ap_driver_cooldown_s.
 * Age is (uint64_t)now - (uint64_t)ts after ts <= now. A future stamp is cold. */
int ap_driver_cooling(const struct zcl_contrib_telemetry_event *ev, size_t n,
                      const char *id, int64_t now);
int ap_driver_cooling_adaptive(const struct zcl_contrib_telemetry_event *ev,
                               size_t n, const char *id, int64_t now);
/* 1 when card_id is non-empty and id has local_fail or driver_fail on that
 * card with age < 86400s. Other cards are unaffected. */
int ap_driver_card_blocked(const struct zcl_contrib_telemetry_event *ev,
                           size_t n, const char *card_id, const char *id,
                           int64_t now_unix);
/* Tier-fit bonus plus pure-integer efficiency. difficulty is "S", "M", or "L". */
int64_t ap_driver_score_for_card(const struct zcl_contrib_telemetry_event *ev,
                                 size_t n, const char *id,
                                 const char *difficulty);
/* Auto mode skips a driver while ap_driver_cooling is set. A non-empty
 * driver_override is never replaced. Returns 1 and fills the outs, 0 when no
 * ready driver remains, or -1 for an unknown override. Failure leaves out_id
 * and out_bin untouched. When every ready driver is cooling, the oldest
 * failure is still used. */
int ap_pick_driver_from_probe(const struct zcl_contrib_probe_result *pr,
                              const char *driver_override,
                              const struct zcl_contrib_telemetry_event *events,
                              size_t nev, int64_t now_unix,
                              char *out_id, size_t id_cap,
                              char *out_bin, size_t bin_cap);
/* Card-aware pick. driver_override always wins. A non-empty difficulty ranks
 * ready drivers that are neither cooling nor blocked on card_id by
 * tier-fit plus efficiency, tie-broken by probe order. No eligible driver
 * returns 0. An empty card and empty difficulty delegates to
 * ap_pick_driver_from_probe. The tick probes first, then ap_refine calls
 * this once the winning card is known and no driver override is set. */
int ap_pick_driver_for_card(const struct zcl_contrib_probe_result *pr,
                            const char *driver_override, const char *card_id,
                            const char *difficulty,
                            const struct zcl_contrib_telemetry_event *events,
                            size_t nev, int64_t now_unix, char *out_id,
                            size_t id_cap, char *out_bin, size_t bin_cap);
int zcl_contrib_autopilot_pick_driver_for_card(
    const struct zcl_contrib_probe_result *pr, const char *driver_override,
    const char *card_id, const char *difficulty,
    const struct zcl_contrib_telemetry_event *events, size_t nev,
    int64_t now_unix, char *out_id, size_t id_cap, char *out_bin,
    size_t bin_cap);
int ap_select(struct ap_ctx *c);
int ap_refine(struct ap_ctx *c);
int ap_claim(struct ap_ctx *c);
int ap_execute(struct ap_ctx *c);
const char *ap_area_name(enum zcl_contrib_area area);
void ap_feedback_guardrails(struct ap_ctx *c);
void ap_feedback_on_fail(struct ap_ctx *c,
                         const struct zcl_contrib_run_result *res);
void ap_feedback_on_success(struct ap_ctx *c);

#endif
