/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the shared base tree behind `z23-lint precheck` without --base.
 * precheck_base_open resolves merge-base(HEAD, origin/main) in the current
 * tree, takes an exclusive flock on <cache>/base.lock (held until
 * precheck_base_close), and leaves <cache>/base-tree checked out detached at
 * that sha. <cache> is $ZCL_PRECHECK_CACHE, default
 * $HOME/.cache/development-scratch/z23/precheck, each with a subdirectory per
 * clone (hash of the git common dir). Base gate results are kept in
 * <cache>/base-native-<sha>-<binary>.txt (binary = verified running-image digest), one
 * `gate rc` line each.
 */
#ifndef LINTC_PRECHECK_BASE_H
#define LINTC_PRECHECK_BASE_H

#include <limits.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

struct precheck_base {
    int lock_fd;
    bool cache_results;
    char sha[72];
    char tree[PATH_MAX];
    char results[PATH_MAX];
};

#define PRECHECK_BASE_TAG_CAP 80
/* Bounded complete-stream hashing only; this establishes no image authority. */
bool precheck_base_digest_stream(FILE *file, uint64_t size, char out[65]);
/* The <binary> part of the results name. Unverified images use a PID tag
 * for diagnostics only: their baseline results are neither loaded nor stored;
 * an insufficient buffer returns NULL, never a truncated reusable identity. */
const char *precheck_base_binary_tag(char *out, size_t cap);
/* 0 on success; else 3 (base unavailable) with a one-line reason in why. */
int precheck_base_open(struct precheck_base *b, char *why, size_t wcap);
void precheck_base_close(struct precheck_base *b);
/* 0 and *rc when the cached results hold gate name, else 1. */
int precheck_base_lookup(const struct precheck_base *b, const char *name,
                         int *rc);
/* Adds the gates the file lacks (temp file + rename). 0 on success. */
int precheck_base_store(const struct precheck_base *b,
                        const char *const *names, const int *rcs, size_t n);
/* git with an argv array (NULL-terminated args), run in dir (NULL = cwd).
 * stdout goes to out (NUL-terminated, trailing whitespace trimmed; out may be
 * NULL); stderr is discarded. Returns the exit code, -1 on spawn/read failure
 * or stdout overflow. */
int precheck_base_git(const char *dir, const char *const *args, char *out,
                      size_t cap);

#endif
