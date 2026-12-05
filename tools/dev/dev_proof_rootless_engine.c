/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Assemble private writable grants for opted-in proof children. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof_rootless_engine.h"
#include "platform/state_root.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

bool zcl_dev_rootless_confinement_armed(void)
{
    const char *rootless = getenv("ZCL_DEV_PROOF_ROOTLESS");
    const char *warm = getenv("ZCL_DEV_PROOF_WARM_STORE");
    const char *mmr = getenv("ZCL_DEV_PROOF_VERDICT_MMR");
    return (rootless && !strcmp(rootless, "1")) || (warm && *warm) || (mmr && *mmr);
}

#ifndef _WIN32
static bool contains(const char *root, const char *path)
{
    size_t n = strlen(root);
    return !strcmp(root, "/") ||
        (!strncmp(root, path, n) && (!path[n] || path[n] == '/'));
}

static bool overlap(const char *a, const char *b)
{
    return contains(a, b) || contains(b, a);
}

static bool absolute_clean(const char *path)
{
    if (!path || path[0] != '/' || strlen(path) >= 4096) return false;
    if (!path[1]) return true;
    const char *part = path + 1;
    do {
        size_t n = strcspn(part, "/");
        if (!n || (n == 1 && part[0] == '.') ||
            (n == 2 && !strncmp(part, "..", 2))) return false;
        part += n;
        if (!*part) return true;
        ++part;
    } while (*part);
    return false;
}

/* Missing protected leaves remain protected through their nearest real
 * ancestor. Resolve every existing component, including symlink aliases. */
static bool canonical(const char *path, char out[4096], bool must_exist)
{
    if (!absolute_clean(path)) return false;
    if (realpath(path, out)) return true;
    if (must_exist || errno != ENOENT) return false;
    struct stat link;
    if (lstat(path, &link) == 0) return false;
    char parent[4096], resolved[4096];
    (void)snprintf(parent, sizeof(parent), "%s", path);
    for (;;) {
        char *slash = strrchr(parent, '/');
        if (!slash) return false;
        size_t offset = (size_t)(slash - parent);
        if (!offset) parent[1] = 0;
        else *slash = 0;
        if (realpath(parent, resolved)) {
            const char *suffix = path + offset;
            if (!strcmp(resolved, "/")) ++suffix;
            return snprintf(out, 4096, "%s%s", resolved, suffix) < 4096;
        }
        if (errno != ENOENT || !offset || lstat(parent, &link) == 0) return false;
    }
}

static bool fail(char *why, size_t cap, const char *message)
{
    if (why && cap) (void)snprintf(why, cap, "%s", message);
    errno = EINVAL;
    return false;
}

static bool protected_path(const struct zcl_dev_rootless_engine_policy *out,
                           const char *path)
{
    char resolved[4096];
    if (!canonical(path, resolved, false)) return false;
    for (size_t i = 0; i < 4; ++i)
        if (out->paths[i][0] && overlap(out->paths[i], resolved)) return false;
    for (size_t i = 0; i < out->policy.ro_count; ++i)
        if (overlap(out->ro_dirs[i], resolved)) return false;
    return true;
}

static bool protected_land(const struct zcl_dev_rootless_engine_policy *out,
                           const char *state)
{
    char land[4096], wt[4096], resolved_land[4096], resolved_wt[4096];
    if (snprintf(land, sizeof(land), "%s/land", state) >= (int)sizeof(land) ||
        snprintf(wt, sizeof(wt), "%s/land/wt", state) >= (int)sizeof(wt) ||
        !canonical(land, resolved_land, false) ||
        !canonical(wt, resolved_wt, false)) return false;
    for (size_t i = 0; i < 4; ++i) {
        if (!out->paths[i][0] || !overlap(out->paths[i], resolved_land)) continue;
        if (!contains(resolved_wt, out->paths[i]) || !strcmp(out->paths[i], resolved_wt))
            return false;
    }
    for (size_t i = 0; i < out->policy.ro_count; ++i)
        if (overlap(out->ro_dirs[i], resolved_land)) return false;
    return true;
}

static bool protected_state(const struct zcl_dev_rootless_engine_policy *out,
                            const char *state)
{
    static const char *const leaves[] = {"signer", "proof-signer", "warm", "vmmr"};
    char path[4096];
    if (!absolute_clean(state)) return false;
    for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); ++i) {
        if (snprintf(path, sizeof(path), "%s/%s", state, leaves[i]) >= (int)sizeof(path) ||
            !protected_path(out, path)) return false;
    }
    return protected_land(out, state);
}

static bool protected_overrides(const struct zcl_dev_rootless_engine_policy *out)
{
    static const char *const names[] = {"ZCL_DEV_PROOF_SIGNER_DIR", "ZCL_DEV_PROOF_WARM_STORE", "ZCL_DEV_PROOF_VERDICT_MMR"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        const char *path = getenv(names[i]);
        if (path && *path && !protected_path(out, path)) return false;
    }
    char root[4096];
    return platform_state_root_existing(root, sizeof(root)) && protected_state(out, root);
}

static bool read_grants(struct zcl_dev_rootless_engine_policy *out)
{
    static const char *const roots[] = {"/usr", "/bin", "/sbin", "/lib", "/lib64",
        "/etc", "/System", "/Library"};
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); ++i) {
        char resolved[4096];
        if (!realpath(roots[i], resolved)) {
            if (errno == ENOENT) continue;
            return false;
        }
        for (size_t j = 0; j < 4; ++j)
            if (out->paths[j][0] && overlap(resolved, out->paths[j])) return false;
        size_t n = out->policy.ro_count;
        (void)snprintf(out->read_paths[n], sizeof(out->read_paths[n]), "%s", resolved);
        out->ro_dirs[n] = out->read_paths[n];
        ++out->policy.ro_count;
    }
    return true;
}

static bool writable_paths(const char *generation, const char *logs,
                           const char *scratch, struct zcl_dev_rootless_engine_policy *out)
{
    const char *paths[] = {generation, logs, scratch,
#ifdef __linux__
        "/dev/shm"
#else
        NULL
#endif
    };
    for (size_t i = 0; i < 4; ++i) {
        if (i >= 2 && (!paths[i] || !*paths[i])) continue;
        struct stat st;
        if (!canonical(paths[i], out->paths[i], true) ||
            !strcmp(out->paths[i], "/") || stat(out->paths[i], &st) || !S_ISDIR(st.st_mode))
            return false;
    }
    return true;
}
#endif

bool zcl_dev_rootless_build_policy(const char *generation, const char *logs,
    const char *scratch, const char *state, struct zcl_dev_rootless_engine_policy *out,
    char *why, size_t cap)
{
#ifdef _WIN32
    (void)generation; (void)logs; (void)scratch; (void)state; (void)out;
    if (why && cap) (void)snprintf(why, cap, "rootless proofs unavailable on Windows");
    return false;
#else
    if (why && cap) why[0] = 0;
    if (!out) return fail(why, cap, "rootless policy output is NULL");
    memset(out, 0, sizeof(*out));
    if (!writable_paths(generation, logs, scratch, out))
        return fail(why, cap, "rootless writable directory is invalid");
    if (!protected_state(out, state) || !protected_overrides(out))
        return fail(why, cap, "rootless writable grants overlap protected state or cannot resolve it");
    out->policy.scratch_rw_dir = out->paths[0];
    out->policy.extra_rw_dir = out->paths[1];
    for (size_t i = 2; i < 4; ++i)
        if (out->paths[i][0])
            out->additional_rw_dirs[out->policy.additional_rw_count++] = out->paths[i];
    out->policy.additional_rw_dirs = out->additional_rw_dirs;
    out->policy.ro_dirs = out->ro_dirs;
    out->policy.allow_exec = true;
    if (!read_grants(out) || !protected_state(out, state) || !protected_overrides(out)) return fail(why, cap, "rootless read grants overlap writable paths");
    return true;
#endif
}

#ifndef _WIN32
static bool fresh_log(const char *log_path, const char *logs)
{
    char log[4096], dir[4096];
    struct stat st;
    if (!canonical(log_path, log, false) || !canonical(logs, dir, true) ||
        !contains(dir, log) || !strcmp(dir, log)) return false;
    errno = 0;
    return lstat(log_path, &st) != 0 && errno == ENOENT;
}

static bool start(struct zcl_dev_proof_step *step, const char *root,
    const char *log_path, const char *const argv[], const struct zcl_dev_proof_budget *budget,
    int fd, const char *logs, const char *scratch, const char *state)
{
    if (!zcl_dev_rootless_confinement_armed()) {
        if (fd >= 0) return zcl_dev_proof_step_start_fd(step, root, log_path, argv, budget, fd);
        return zcl_dev_proof_step_start(step, root, log_path, argv, budget);
    }
    if (!fresh_log(log_path, logs)) {
        (void)fprintf(stderr, "proof step: rootless log must be fresh beneath the log directory\n");
        errno = EINVAL;
        return false;
    }
    struct zcl_dev_rootless_engine_policy out;
    char why[256];
    if (!zcl_dev_rootless_build_policy(root, logs, scratch, state, &out, why, sizeof(why))) {
        (void)fprintf(stderr, "proof step: rootless policy failed: %s\n", why);
        return false;
    }
    if (fd >= 0) return zcl_dev_proof_step_start_exact_confined(step, root,
        log_path, argv, budget, fd, &out.policy);
    return zcl_dev_proof_step_start_confined(step, root, log_path, argv, budget, &out.policy);
}

bool zcl_dev_rootless_step_start(struct zcl_dev_proof_step *step,
    const char *root, const char *log_path, const char *const argv[],
    const struct zcl_dev_proof_budget *budget, const char *logs,
    const char *scratch, const char *state)
{
    return start(step, root, log_path, argv, budget, -1, logs, scratch, state);
}

bool zcl_dev_rootless_step_start_exact(struct zcl_dev_proof_step *step,
    const char *root, const char *log_path, const char *const argv[],
    const struct zcl_dev_proof_budget *budget, int fd,
    const char *logs, const char *scratch, const char *state)
{
    if (fd < 0) { errno = EINVAL; return false; }
    return start(step, root, log_path, argv, budget, fd, logs, scratch, state);
}

int zcl_dev_rootless_run_watched(const char *root, const char *log_path,
    const char *const argv[], const struct zcl_dev_proof_budget *budget,
    struct zcl_dev_proof_step_report *report, const char *logs,
    const char *scratch, const char *state)
{
    if (!zcl_dev_rootless_confinement_armed())
        return zcl_dev_proof_run_watched(root, log_path, argv, budget, report);
    struct zcl_dev_proof_step step = {0};
    if (!zcl_dev_rootless_step_start(&step, root, log_path, argv, budget, logs, scratch, state)) {
        if (report) {
            *report = step.report;
            report->rc = -1;
            report->budget_ms = budget ? budget->budget_ms : 0;
        }
        return -1;
    }
    (void)zcl_dev_proof_steps_wait(&step, 1);
    if (report) *report = step.report;
    return step.report.rc;
}
#endif
