/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: reject porcelain paths outside the job or on the intake denylist. */
#include "command/native_contrib_runner_priv.h"
#include "command/native_dev_intake_contrib.h"

#include <string.h>

static void copy_bad(char *bad, size_t cap, const char *path, size_t n)
{
    size_t keep;
    if (!bad || cap == 0) return;
    keep = n;
    if (keep + 1 > cap) keep = cap - 1;
    if (path && keep) memcpy(bad, path, keep);
    bad[keep] = '\0';
}

static int owned(const struct zcl_contrib_job *job, const char *path)
{
    size_t i;
    for (i = 0; i < job->owned_path_count && i < ZCL_CONTRIB_PATHS_MAX; i++)
        if (strcmp(job->owned_paths[i], path) == 0) return 1;
    return 0;
}

static int admit(const struct zcl_contrib_job *job, const char *path, size_t n,
                 char *bad, size_t bad_cap)
{
    char tmp[ZCL_CONTRIB_PATH_MAX + 1];
    if (n == 0 || n > ZCL_CONTRIB_PATH_MAX) {
        copy_bad(bad, bad_cap, path, n);
        return 0;
    }
    memcpy(tmp, path, n);
    tmp[n] = '\0';
    if (zcl_dev_intake_contrib_restricted(tmp) || !owned(job, tmp)) {
        copy_bad(bad, bad_cap, tmp, n);
        return 0;
    }
    return 1;
}

static int next_rec(const char *s, size_t len, size_t *i, const char **rec,
                    size_t *rn)
{
    size_t j;
    if (*i >= len) return 0;
    j = *i;
    while (j < len && s[j] != '\0') j++;
    if (j >= len) return -1;
    *rec = s + *i;
    *rn = j - *i;
    *i = j + 1;
    return 1;
}

static int is_pair(char x, char y)
{
    if (x == 'R' || x == 'C') return 1;
    return y == 'R' || y == 'C';
}

static int take_header(const struct zcl_contrib_job *job, const char *rec,
                       size_t rn, char *bad, size_t bad_cap, int *need_tail)
{
    if (rn < 4 || rec[2] != ' ') {
        copy_bad(bad, bad_cap, "", 0);
        return 0;
    }
    if (!admit(job, rec + 3, rn - 3, bad, bad_cap)) return 0;
    *need_tail = is_pair(rec[0], rec[1]);
    return 1;
}

bool zcl_contrib_runner_check_untracked(const char *porcelain_z, size_t len,
                                       const struct zcl_contrib_job *job,
                                       char *bad_path, size_t bad_cap)
{
    size_t i = 0;
    int need_tail = 0;
    if (!job || !bad_path || bad_cap == 0) return false;
    bad_path[0] = '\0';
    if (job->owned_path_count > ZCL_CONTRIB_PATHS_MAX) return false;
    if (len == 0) return true;
    if (!porcelain_z) return false;
    while (i <= len) {
        const char *rec = NULL;
        size_t rn = 0;
        int got = next_rec(porcelain_z, len, &i, &rec, &rn);
        if (got == 0) return !need_tail;
        if (got < 0) return false;
        if (!need_tail) {
            if (!take_header(job, rec, rn, bad_path, bad_cap, &need_tail))
                return false;
            continue;
        }
        if (!admit(job, rec, rn, bad_path, bad_cap)) return false;
        need_tail = 0;
    }
    return !need_tail;
}
