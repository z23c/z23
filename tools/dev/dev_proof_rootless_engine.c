/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Assemble private writable grants for opted-in proof children. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof_rootless_engine.h"
#include "devloop.h"
#include "platform/private_directory.h"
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
                           const char *path, bool reserved)
{
    char resolved[4096];
    if (!canonical(path, resolved, false)) return false;
    for (size_t i = 0; i < 4; ++i)
        if (out->paths[i][0] && overlap(out->paths[i], resolved)) return false;
    for (size_t i = 0; i < out->policy.ro_count; ++i)
        if (overlap(out->ro_dirs[i], resolved)) return false;
    if (out->worktree[0] && overlap(out->worktree, resolved)) {
        struct stat st;
        /* A checkout-local proof state reserves these names even when
         * absent. An existing private leaf or an override stays unreadable. */
        if (!reserved || lstat(resolved, &st) == 0 || errno != ENOENT)
            return false;
    }
    return true;
}

static bool land_paths(const char *state, char land[4096], char wt[4096])
{
    char path[4096];
    return absolute_clean(state) &&
        snprintf(path, sizeof(path), "%s/land", state) < (int)sizeof(path) &&
        canonical(path, land, false) &&
        snprintf(wt, 4096, "%s/wt", land) < 4096;
}

static bool protected_land_writes(const struct zcl_dev_rootless_engine_policy *out,
                                  const char *land, const char *wt)
{
    char build[4096];
    if (snprintf(build, sizeof(build), "%s/build", wt) >= (int)sizeof(build))
        return false;
    for (size_t i = 0; i < 4; ++i) {
        if (i == 1 && out->logs_fd_only && contains(wt, out->paths[i])) continue;
        if (out->paths[i][0] && overlap(out->paths[i], land) &&
            !contains(build, out->paths[i])) return false;
    }
    return true;
}

static bool protected_land(const struct zcl_dev_rootless_engine_policy *out,
                           const char *state)
{
    char land[4096], wt[4096];
    if (!land_paths(state, land, wt) || !protected_land_writes(out, land, wt))
        return false;
    for (size_t i = 0; i < out->policy.ro_count; ++i)
        if (overlap(out->ro_dirs[i], land)) return false;
    if (!out->worktree[0] || !overlap(out->worktree, land) ||
        !strcmp(out->worktree, wt)) return true;
    struct stat st;
    return contains(out->worktree, land) &&
        lstat(land, &st) != 0 && errno == ENOENT;
}

static bool protected_state(const struct zcl_dev_rootless_engine_policy *out,
                            const char *state)
{
    static const char *const leaves[] = {"signer", "proof-signer", "warm", "vmmr"};
    char path[4096];
    if (!absolute_clean(state)) return false;
    for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); ++i) {
        if (snprintf(path, sizeof(path), "%s/%s", state, leaves[i]) >= (int)sizeof(path) ||
            !protected_path(out, path, true)) return false;
    }
    return protected_land(out, state);
}

static bool protected_overrides(const struct zcl_dev_rootless_engine_policy *out)
{
    static const char *const names[] = {"ZCL_DEV_PROOF_SIGNER_DIR", "ZCL_DEV_PROOF_WARM_STORE", "ZCL_DEV_PROOF_VERDICT_MMR"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        const char *path = getenv(names[i]);
        if (path && *path && !protected_path(out, path, false)) return false;
    }
    char root[4096];
    return platform_state_root_existing(root, sizeof(root)) && protected_state(out, root);
}

static bool add_read_root(struct zcl_dev_rootless_engine_policy *out,
                           const char *resolved)
{
    for (size_t i = 0; i < out->policy.ro_count; ++i)
        if (contains(out->ro_dirs[i], resolved)) return true;
    for (size_t i = 0; i < 4; ++i) {
        if (!out->paths[i][0]) continue;
        if (contains(out->paths[i], resolved)) return true;
        if (contains(resolved, out->paths[i])) return false;
    }
    if (out->worktree[0] && contains(out->worktree, resolved)) return true;
    size_t n = out->policy.ro_count;
    if (n >= sizeof(out->ro_dirs) / sizeof(out->ro_dirs[0])) return false;
    (void)snprintf(out->read_paths[n], sizeof(out->read_paths[n]), "%s", resolved);
    out->ro_dirs[n] = out->read_paths[n];
    ++out->policy.ro_count;
    return true;
}

static bool overlaps_writable(const struct zcl_dev_rootless_engine_policy *out,
                              const char *resolved)
{
    for (size_t i = 0; i < 4; ++i)
        if (out->paths[i][0] && overlap(out->paths[i], resolved)) return true;
    return false;
}

static bool git_read_grant(struct zcl_dev_rootless_engine_policy *out,
                            const char *root, const char *option)
{
    const char *argv[] = {"git", "rev-parse", "--path-format=absolute", option, NULL};
    struct zcl_devloop_process_result result = {0};
    if (!zcl_devloop_process_run(root, argv, 5000, &result) ||
        result.exit_code || result.term_signal || result.timed_out ||
        result.cancelled || result.output_truncated || result.output_len < 2 ||
        result.output[result.output_len - 1] != '\n')
        return false;
    result.output[result.output_len - 1] = 0;
    char resolved[4096];
    return canonical(result.output, resolved, true) &&
        !overlaps_writable(out, resolved) && add_read_root(out, resolved);
}

static bool git_read_grants(struct zcl_dev_rootless_engine_policy *out,
                            const char *root)
{
    char dotgit[4096];
    struct stat st;
    if (snprintf(dotgit, sizeof(dotgit), "%s/.git", root) >= (int)sizeof(dotgit))
        return false;
    if (lstat(dotgit, &st) != 0) return errno == ENOENT;
    if (S_ISDIR(st.st_mode)) return true;
    if (!S_ISREG(st.st_mode)) return false;
    /* A linked worktree stores its index and shared objects outside the
     * checkout. Source identity reads both through Git during Make. */
    return git_read_grant(out, root, "--git-common-dir") &&
           git_read_grant(out, root, "--git-dir");
}

static bool compiler_sibling_grants(struct zcl_dev_rootless_engine_policy *out,
                                     const char *prefix)
{
    static const char *const siblings[] = {"lib", "lib64", "include"};
    char path[4096], resolved[4096];
    for (size_t i = 0; i < sizeof(siblings) / sizeof(siblings[0]); ++i) {
        if (snprintf(path, sizeof(path), "%s/%s", prefix, siblings[i]) >= (int)sizeof(path))
            return false;
        if (realpath(path, resolved)) {
            if (overlaps_writable(out, resolved) || !add_read_root(out, resolved)) return false;
        } else if (errno != ENOENT) return false;
    }
    return true;
}

static bool compiler_read_grant(struct zcl_dev_rootless_engine_policy *out, const char *cc)
{
    /* Make may export a wrapper command line to harnesses. Only the
     * supported single absolute compiler path supplies extra read grants. */
    if (!cc || cc[0] != '/' || strpbrk(cc, " \t\r\n")) return true;
    char bin[4096];
    if (!canonical(cc, bin, true)) return false;
    char *slash = strrchr(bin, '/');
    if (!slash || slash == bin) return false;
    *slash = 0;
    if (overlaps_writable(out, bin) || !add_read_root(out, bin)) return false;
    slash = strrchr(bin, '/');
    if (!slash || strcmp(slash, "/bin")) return true;
    *slash = 0;
    return compiler_sibling_grants(out, bin);
}

static bool compiler_read_grants(struct zcl_dev_rootless_engine_policy *out)
{
    /* The scheduler can supply a host compiler and LLVM tools alongside CC. */
    static const char *const names[] = {
        "CC", "HOST_CC", "CXX", "AR", "RANLIB", "VENDOR_CC", "VENDOR_AR", "VENDOR_RANLIB",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (!compiler_read_grant(out, getenv(names[i]))) return false;
    return true;
}

#if defined(__linux__)
static bool linux_data_grant(struct zcl_dev_rootless_engine_policy *out,
                             const char *path)
{
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT;
    return S_ISDIR(st.st_mode) && !overlaps_writable(out, path) &&
        add_read_root(out, path);
}
#endif

static bool data_read_grants(struct zcl_dev_rootless_engine_policy *out)
{
    static const char *const names[] = {
        "ZCL_TEST_BG_UNDO_HISTORY", "ZCL_TEST_BG_UNDO_VIEW", "ZCL_TEST_GELI_FIXTURE_PACKET",
        "ZCL_TEST_FREEBSD_PORT_FIXTURE_KERNEL", "ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL",
        "ZCL_TEST_FREEBSD_RELEASE_KERNEL", "ZCL_TEST_FREEBSD_RELEASE_DISK",
    };
    size_t start = out->policy.ro_count;
#if defined(__linux__)
    /* Make leases read procfs ancestry, and the vitals runner enumerates
     * procfs and sysfs. Keep these in the read-only tail of the policy. */
    if (!linux_data_grant(out, "/proc") || !linux_data_grant(out, "/sys")) return false;
#endif
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        const char *path = getenv(names[i]);
        if (!path || !*path) continue;
        char resolved[4096];
        if (!canonical(path, resolved, true) || overlaps_writable(out, resolved) ||
            !add_read_root(out, resolved))
            return false;
    }
    out->policy.ro_data_count = out->policy.ro_count - start;
    return true;
}

static bool excludes_home(const struct zcl_dev_rootless_engine_policy *out)
{
    char home[4096];
    if (!canonical(getenv("HOME"), home, true)) return true;
    for (size_t i = 0; i < 4; ++i)
        if (out->paths[i][0] && contains(out->paths[i], home)) return false;
    for (size_t i = 0; i < out->policy.ro_count; ++i)
        if (contains(out->ro_dirs[i], home)) return false;
    return !out->worktree[0] || !contains(out->worktree, home);
}

static bool read_grants(struct zcl_dev_rootless_engine_policy *out,
                        const char *root)
{
    static const char *const roots[] = {"/usr", "/bin", "/sbin", "/lib", "/lib64",
        "/etc", "/System", "/Library"};
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); ++i) {
        char resolved[4096];
        if (!realpath(roots[i], resolved)) {
            if (errno == ENOENT) continue;
            return false;
        }
        if (overlaps_writable(out, resolved) || !add_read_root(out, resolved)) return false;
    }
    return git_read_grants(out, root) && compiler_read_grants(out) && data_read_grants(out);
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

/* The trusted launcher opens the fresh stdio log before confinement.
 * Keep all other landing logs outside the child's filesystem write grants. */
static bool scope_land_worktree(struct zcl_dev_rootless_engine_policy *out,
                                const char *state)
{
    char land[4096], wt[4096];
    if (!land_paths(state, land, wt)) return false;
    if (contains(wt, out->paths[1])) out->logs_fd_only = true;
    if (strcmp(out->paths[0], wt)) return true;
    char build[4096], resolved[4096];
    if (snprintf(build, sizeof(build), "%s/build", wt) >= (int)sizeof(build) ||
        !canonical(build, resolved, false) || strcmp(build, resolved))
        return false;
    (void)snprintf(out->worktree, sizeof(out->worktree), "%s", wt);
    (void)snprintf(out->paths[0], sizeof(out->paths[0]), "%s", build);
    if (!strcmp(out->paths[2], wt)) out->paths[2][0] = 0;
    return true;
}

static bool ensure_worktree_build(const struct zcl_dev_rootless_engine_policy *out)
{
    if (!out->worktree[0]) return true;
    const char *path = out->paths[0];
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return false;
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Landing worktree logs can be inside the checkout and open by fd only.
 * Use the private development state root in that layout. */
static bool select_child_temp(struct zcl_dev_rootless_engine_policy *out,
                              const char *dev_state, bool *create)
{
    const char *root = out->worktree[0] ? out->worktree : out->paths[0];
    char *temp = out->paths[2];
    *create = !temp[0] || contains(root, temp);
    if (!*create) return true;

    bool use_logs = !out->logs_fd_only && !contains(root, out->paths[1]);
    char parent[4096];
    if (!canonical(use_logs ? out->paths[1] : dev_state, parent, true)) return false;
    int n = snprintf(temp, sizeof(out->paths[2]), "%s/%s", parent,
                     use_logs ? "tmp" : "proof-tmp");
    return n > 0 && (size_t)n < sizeof(out->paths[2]) && !contains(root, temp);
}

static bool finish_policy(struct zcl_dev_rootless_engine_policy *out,
                          const char *state, const char *dev_state, char *why, size_t cap)
{
    bool create_temp;
    if (!select_child_temp(out, dev_state, &create_temp))
        return fail(why, cap, "rootless child temp directory must be outside the checkout");
    out->policy.scratch_rw_dir = out->paths[2];
    out->policy.extra_rw_dir = out->logs_fd_only ? NULL : out->paths[1];
    out->policy.worktree_ro_dir = out->worktree[0] ? out->worktree : NULL;
    out->additional_rw_dirs[out->policy.additional_rw_count++] = out->paths[0];
    if (out->paths[3][0])
        out->additional_rw_dirs[out->policy.additional_rw_count++] = out->paths[3];
    out->policy.additional_rw_dirs = out->additional_rw_dirs;
    out->policy.ro_dirs = out->ro_dirs;
    out->policy.allow_exec = true;
#if defined(__linux__)
    out->policy.isolate_git_config = true;
#endif
    if (!read_grants(out, out->worktree[0] ? out->worktree : out->paths[0]) ||
        !excludes_home(out) || !protected_state(out, state) || !protected_overrides(out))
        return fail(why, cap, "rootless read grants are invalid or overlap protected state");
    if (!ensure_worktree_build(out))
        return fail(why, cap, "rootless landing build directory is invalid");
    if (create_temp && !platform_private_directory_ensure(out->policy.scratch_rw_dir))
        return fail(why, cap, "rootless private child temp directory is invalid");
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
    char dev_state[4096];
    if (!platform_state_root_existing(dev_state, sizeof(dev_state)) ||
        !scope_land_worktree(out, state) || !scope_land_worktree(out, dev_state))
        return fail(why, cap, "rootless landing worktree layout is invalid");
    if (!protected_state(out, state) || !protected_overrides(out))
        return fail(why, cap, "rootless writable grants overlap protected state or cannot resolve it");
    return finish_policy(out, state, dev_state, why, cap);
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
