/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: allowlisted driver argv, scrubbed env, and local diff preflight. */
#ifndef ZCL_NATIVE_CONTRIB_DRIVER_H
#define ZCL_NATIVE_CONTRIB_DRIVER_H

#include "command/native_contrib_schema.h"
#include "command/native_contrib_spawn.h"
#include "command/native_dev_contrib_qualify.h"

#include <stdbool.h>
#include <stddef.h>

typedef struct zcl_dev_contrib_qual_report zcl_contrib_diff_report;

enum {
    ZCL_CONTRIB_ENV_SLOTS = 12,
    ZCL_CONTRIB_ENV_BYTES = 1024,
    ZCL_CONTRIB_DIFF_MAX = 256 * 1024
};

struct zcl_contrib_driver_env {
    char text[ZCL_CONTRIB_ENV_SLOTS][ZCL_CONTRIB_ENV_BYTES];
    char *envp[ZCL_CONTRIB_ENV_SLOTS + 1];
    size_t count;
};

size_t zcl_contrib_driver_count(void);
const char *zcl_contrib_driver_id_at(size_t index);
const char *zcl_contrib_driver_auth_env(const char *driver_id);
const char *zcl_contrib_driver_auth_tag(const char *driver_id);

/* Fixed allowlisted argv. The brief is a path, never prompt text. No shell. */
int zcl_contrib_driver_build_argv(const char *driver_id,
                                  const char *resolved_bin,
                                  const char *worktree_dir,
                                  const char *brief_path,
                                  const char *model_opt,
                                  char **argv_out, size_t max_argv);

/* PATH, HOME, USER, TMPDIR, four fixed scrub keys, and one auth variable.
 * scratch_tmp, when set, replaces TMPDIR. Every other variable is dropped. */
int zcl_contrib_driver_build_envp(const char *driver_id,
                                  const char *scratch_tmp,
                                  struct zcl_contrib_driver_env *out);

/* In-place redaction of sk-, xai-, AIza, and Bearer tokens. cap is the
 * buffer capacity; the text is NUL-terminated inside it. */
void zcl_contrib_driver_scrub_secrets(char *buf, size_t cap);

/* In-memory shield: size cap, non-empty diff, restricted paths, owned scope,
 * and the qualify anti-padding rules. */
bool zcl_contrib_driver_run_preflight(const char *diff_bytes, size_t diff_len,
                                      const struct zcl_contrib_job *job,
                                      zcl_contrib_diff_report *out_report);

/* Spawn resolved_bin with the given argv and envp. Captures are scrubbed
 * before return. timeout_ms <= 0 selects 1500 ms. */
int zcl_contrib_driver_exec_bounded(const char *resolved_bin,
                                    char *const argv[], char *const envp[],
                                    int timeout_ms,
                                    struct zcl_contrib_capture *out);

#endif
