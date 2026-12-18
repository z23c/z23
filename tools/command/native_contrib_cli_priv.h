/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared path and reply helpers for the contrib CLI leaves. */
#ifndef ZCL_NATIVE_CONTRIB_CLI_PRIV_H
#define ZCL_NATIVE_CONTRIB_CLI_PRIV_H

#include "native_command.h"
#include "native_contrib_telemetry.h"

#include <stddef.h>

enum {
    CCL_KIND_BAD = -1,
    CCL_KIND_ABSENT = 0,
    CCL_KIND_FILE = 1,
    CCL_KIND_DIR = 2
};

void ccl_fail(struct zcl_command_reply *reply, const char *code,
              const char *message);
int ccl_opt_str(const struct json_value *in, const char *key, const char **out);
int ccl_flag(const struct json_value *in, const char *key, int *out, int def);
int ccl_path_ok(const char *path);
int ccl_store_path(char *dst, size_t cap, const char *src);
int ccl_state_dir(const char *explicit, char *dst, size_t cap);
int ccl_join(char *dst, size_t cap, const char *dir, const char *leaf);
int ccl_kind(const char *path);
int ccl_slurp(struct zcl_command_reply *reply, const char *path, char **out,
              size_t *out_len);
int ccl_key64(const char *text);
int ccl_reason_ok(const char *text);

/* 0 when status.json is absent or applied. 2 when it is unreadable.
 * A pause sentinel (paused != 0) keeps ZCL_CFSM_PAUSED. Explicit key and
 * handle already stored on st are left in place. */
int ccl_me_live_apply(struct zcl_command_reply *reply, const char *dir,
                      struct zcl_contrib_live_status *st, int paused,
                      int have_key, int have_handle);

/* Aggregate ev[0..n_ev) into data["drivers"]. Always emits an array.
 * Returns 0 on refusal. Temporary JSON values are released on every path. */
int ccl_me_emit_drivers(struct json_value *data,
                        const struct zcl_contrib_telemetry_event *ev,
                        size_t n_ev);

#endif
