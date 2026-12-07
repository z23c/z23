/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private helpers for the volunteer runner lifecycle. */
#ifndef ZCL_NATIVE_CONTRIB_RUNNER_PRIV_H
#define ZCL_NATIVE_CONTRIB_RUNNER_PRIV_H

#include "command/native_contrib_runner.h"

enum {
    ZCL_CR_PATH = 768,
    ZCL_CR_GIT_MS = 30000,
    ZCL_CR_BUNDLE_MAX = 256 * 1024
};

struct zcl_cr_paths {
    char scratch[ZCL_CR_PATH];
    char tmp[ZCL_CR_PATH];
    char brief[ZCL_CR_PATH];
    char wt[ZCL_CR_PATH];
    char diff[ZCL_CR_PATH];
    char bundle[ZCL_CR_PATH];
    char git[ZCL_CR_PATH];
    int live;
};

enum zcl_contrib_run_status zcl_cr_stamp(struct zcl_contrib_run_result *out,
                                        enum zcl_contrib_run_status st,
                                        const char *code, const char *detail);

int zcl_cr_join(char *out, size_t cap, const char *dir, const char *name);
int zcl_cr_is_datadir(const char *root);
int zcl_cr_scratch_open(struct zcl_cr_paths *p, const char *parent);
void zcl_cr_scratch_drop(struct zcl_cr_paths *p, const char *repo);
int zcl_cr_write_0600(const char *path, const void *buf, size_t n);
int zcl_cr_sha3_hex(const void *buf, size_t n, char out[65]);
int zcl_cr_sha3_file(const char *path, size_t limit, size_t *nbytes,
                     char out[65]);
int zcl_cr_publish_0600(const char *src, const char *dst);
int zcl_cr_load_diff(const char *path, const unsigned char **bytes, size_t *n);

int zcl_cr_resolve_git(char *out, size_t cap);
int zcl_cr_worktree_add(const struct zcl_cr_paths *p, const char *repo,
                        const char *commit);
void zcl_cr_worktree_remove(const struct zcl_cr_paths *p, const char *repo);
void zcl_cr_worktree_prune(const struct zcl_cr_paths *p, const char *repo);
int zcl_cr_status(const struct zcl_cr_paths *p, struct zcl_contrib_capture *cap);
int zcl_cr_diff_file(const struct zcl_cr_paths *p);
int zcl_cr_make_bundle(const struct zcl_cr_paths *p,
                       const struct zcl_contrib_job *job);

#endif
