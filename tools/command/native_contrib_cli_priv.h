/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared path and reply helpers for the contrib CLI leaves. */
#ifndef ZCL_NATIVE_CONTRIB_CLI_PRIV_H
#define ZCL_NATIVE_CONTRIB_CLI_PRIV_H

#include "native_command.h"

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

#endif
