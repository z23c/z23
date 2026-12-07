/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private tick context shared by the autopilot translation units. */
#ifndef ZCL_NATIVE_CONTRIB_AUTOPILOT_PRIV_H
#define ZCL_NATIVE_CONTRIB_AUTOPILOT_PRIV_H

#include "command/native_contrib_autopilot.h"

enum { AP_CONT = 100, AP_PATH = 1024, AP_EV_MAX = 128 };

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
int ap_select(struct ap_ctx *c);
int ap_claim(struct ap_ctx *c);
int ap_execute(struct ap_ctx *c);

#endif
