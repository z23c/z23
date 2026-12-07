/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared fixture for the volunteer runner end-to-end cases. */
#ifndef CONTRIB_RUNNER_E2E_H
#define CONTRIB_RUNNER_E2E_H

#include "command/native_contrib_runner.h"

#include <limits.h>

struct cr_fix {
    char root[PATH_MAX];
    char repo[PATH_MAX];
    char scratch[PATH_MAX];
    char bundle[PATH_MAX];
    char driver[PATH_MAX];
    char git[512];
    char sha[48];
    int live;
};

int cr_join(char *out, size_t cap, const char *a, const char *b);
int cr_open(struct cr_fix *f, const char *tag);
int cr_init(struct cr_fix *f, const char *rel, const char *body);
void cr_drop(struct cr_fix *f);
int cr_write_exec(const char *path, const char *body);
int cr_write_repair(const char *bin, const char *proof);
void cr_hex_fill(char *d, int n, char c);
void cr_fill_pol(struct zcl_contrib_worker_policy *p, const char *glob);
void cr_fill_job(struct zcl_contrib_job *j, const char *sha, const char *path,
                 const char *focus);
void cr_fill_req(struct zcl_contrib_run_request *r, const struct cr_fix *f,
                 const struct zcl_contrib_worker_policy *p,
                 const struct zcl_contrib_job *j, const char *pub,
                 const char *bundle);
int cr_tree_ok(const struct cr_fix *f);
int cr_happy_ok(const struct zcl_contrib_run_result *out, const struct cr_fix *f);
int cr_repair_ok(const struct zcl_contrib_run_result *out, const struct cr_fix *f,
                 const char *proof);

#endif
