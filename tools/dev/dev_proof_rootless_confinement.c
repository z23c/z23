/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Validate and install the proof child's rootless filesystem grants. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "dev_proof_rootless_confinement.h"

#include "platform/os_sandbox.h"

#include <stdio.h>
#include <string.h>

#if defined(__linux__) || defined(__APPLE__)
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <linux/magic.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#if __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#define ZCL_PROOF_HAVE_LANDLOCK 1
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#define SYS_landlock_add_rule 445
#define SYS_landlock_restrict_self 446
#endif
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#endif
#endif

enum zcl_dev_proof_rootless_backend zcl_dev_proof_rootless_backend(void)
{
#if defined(__linux__)
    /* ABI 3 is the first that blocks truncate(2) on read-only paths. */
    if (os_sandbox_landlock_abi() >= 3)
        return ZCL_DEV_PROOF_ROOTLESS_LANDLOCK;
#elif defined(__APPLE__)
    if (os_sandbox_package_confinement() == OS_SANDBOX_PACKAGE_CONFINEMENT_SEATBELT)
        return ZCL_DEV_PROOF_ROOTLESS_SEATBELT;
#endif
    return ZCL_DEV_PROOF_ROOTLESS_NONE;
}

const char *zcl_dev_proof_rootless_backend_name(enum zcl_dev_proof_rootless_backend b)
{
    switch (b) {
    case ZCL_DEV_PROOF_ROOTLESS_LANDLOCK: return "landlock";
    case ZCL_DEV_PROOF_ROOTLESS_SEATBELT: return "seatbelt";
    default: return "none";
    }
}

#if defined(__linux__) || defined(__APPLE__)
/* Match the existing Seatbelt package profile's limit on both backends. */
enum { MAX_PROOF_GRANTS = 128 };

#if defined(__linux__)
static const struct {
    const char *path;
    unsigned int minor_number;
    bool writable;
} proof_devices[] = {
    {"/dev/null", 3, true},
    {"/dev/zero", 5, false},
    {"/dev/full", 7, true},
    {"/dev/random", 8, false},
    {"/dev/urandom", 9, false},
};

static bool valid_proof_device(const struct os_sandbox_path_rule *rule,
                               const struct stat *st)
{
    if (!S_ISCHR(st->st_mode) || major(st->st_rdev) != 1 ||
        rule->allow_create || rule->allow_execute) return false;
    for (size_t i = 0; i < sizeof(proof_devices) / sizeof(proof_devices[0]); ++i)
        if (minor(st->st_rdev) == proof_devices[i].minor_number &&
            rule->allow_write == proof_devices[i].writable &&
            strcmp(rule->path, proof_devices[i].path) == 0) return true;
    return false;
}

static struct zcl_result add_device_grant(struct os_sandbox_path_rule *rules,
    size_t *count, struct os_sandbox_path_rule rule)
{
    int fd = os_sandbox_open_grant(rule.path);
    /* Linux also supports /dev/ptmx as a symlink to the devpts multiplexer.
     * Open only the fixed devpts path, with the usual no-symlink resolution. */
    if (fd < 0 && errno == ELOOP && strcmp(rule.path, "/dev/ptmx") == 0)
        fd = os_sandbox_open_grant("/dev/pts/ptmx");
    if (fd < 0 && errno == ENOENT) return ZCL_OK;
    if (fd < 0)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "open proof device %s: %s",
                       rule.path, strerror(errno));
    if (*count == MAX_PROOF_GRANTS) {
        (void)close(fd);
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "no room for proof devices");
    }
    rule.has_fd = true;
    rule.fd = fd;
    rules[(*count)++] = rule;
    return ZCL_OK;
}

static bool valid_pty_grant(const struct os_sandbox_path_rule *rule)
{
    struct stat st;
    if (fstat(rule->fd, &st) != 0) return false;
    if (strcmp(rule->path, "/dev/ptmx") == 0)
        return S_ISCHR(st.st_mode) && major(st.st_rdev) == 5 && minor(st.st_rdev) == 2;
    struct statfs fs;
    return S_ISDIR(st.st_mode) && fstatfs(rule->fd, &fs) == 0 &&
           fs.f_type == DEVPTS_SUPER_MAGIC;
}

static struct zcl_result add_device_grants(struct os_sandbox_path_rule *rules,
    size_t *count, size_t *pty_start)
{
    for (size_t i = 0; i < sizeof(proof_devices) / sizeof(proof_devices[0]); ++i) {
        size_t before = *count;
        struct zcl_result result = add_device_grant(rules, count, (struct os_sandbox_path_rule){
            .path = proof_devices[i].path, .allow_read = true,
            .allow_write = proof_devices[i].writable,
        });
        if (!result.ok) return result;
        struct stat st;
        if (*count != before && (fstat(rules[before].fd, &st) != 0 ||
                                 !valid_proof_device(&rules[before], &st)))
            return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid proof device %s",
                           proof_devices[i].path);
    }
    *pty_start = *count;
    const char *const pty_paths[] = { "/dev/ptmx", "/dev/pts" };
    for (size_t i = 0; i < sizeof(pty_paths) / sizeof(pty_paths[0]); ++i) {
        size_t before = *count;
        struct zcl_result result = add_device_grant(rules, count, (struct os_sandbox_path_rule){
            .path = pty_paths[i], .allow_read = true, .allow_write = true,
        });
        if (!result.ok) return result;
        if (*count != before && !valid_pty_grant(&rules[before]))
            return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid proof PTY %s", pty_paths[i]);
    }
    return ZCL_OK;
}

#if defined(ZCL_PROOF_HAVE_LANDLOCK)
static int add_pty_limit_rule(int fd, const struct os_sandbox_path_rule *rule)
{
    struct stat st;
    if (fstat(rule->fd, &st) != 0) return -1;
    struct landlock_path_beneath_attr grant = { .parent_fd = rule->fd };
    if (S_ISDIR(st.st_mode)) {
        if (rule->allow_read)
            grant.allowed_access |= LANDLOCK_ACCESS_FS_READ_DIR;
        if (rule->allow_create)
            grant.allowed_access |= LANDLOCK_ACCESS_FS_REFER;
    }
    if (rule->allow_write)
        grant.allowed_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (!grant.allowed_access) return 0;
    return (int)syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &grant, 0);
}

/* The platform facade bundles directory reads and truncation with file
 * access. Intersect those two rights with the pre-PTY grants. Every
 * Landlock layer implicitly denies REFER, so mirror the facade's REFER
 * grants on the proof's create-enabled directories. The facade supplies
 * IOCTL_DEV from ABI 5 for the terminal ioctls on both ends. */
static struct zcl_result limit_pty_rights(const struct os_sandbox_path_rule *rules,
                                          size_t pty_start)
{
    const struct landlock_ruleset_attr attr = {
        .handled_access_fs = LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_TRUNCATE |
                             LANDLOCK_ACCESS_FS_REFER,
    };
    int fd = (int)syscall(SYS_landlock_create_ruleset, &attr,
                         sizeof(attr.handled_access_fs), 0);
    if (fd < 0)
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_SYSCALL, "create proof PTY ruleset: %s",
                       strerror(errno));
    int rc = 0;
    for (size_t i = 0; i < pty_start && rc == 0; ++i)
        rc = add_pty_limit_rule(fd, &rules[i]);
    if (rc == 0) rc = (int)syscall(SYS_landlock_restrict_self, fd, 0);
    int error = errno;
    (void)close(fd);
    if (rc != 0)
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_SYSCALL, "limit proof PTY rights: %s",
                       strerror(error));
    return ZCL_OK;
}
#endif
#endif

static bool valid_path(const char *path)
{
    if (!path || path[0] != '/') return false;
    if (path[1] == '\0') return true;
    for (const char *part = path + 1;;) {
        size_t len = strcspn(part, "/");
        if (len == 0 || (len == 1 && part[0] == '.') ||
            (len == 2 && part[0] == '.' && part[1] == '.'))
            return false;
        if (part[len] == '\0') return true;
        part += len + 1;
    }
}

static bool contains_path(const char *root, const char *path)
{
    if (strcmp(root, "/") == 0) return true;
    size_t len = strlen(root);
    return strncmp(root, path, len) == 0 && (path[len] == '/' || path[len] == '\0');
}

static struct zcl_result validate_policy(
    const struct zcl_dev_proof_rootless_policy *policy, size_t rw_count)
{
    if (!valid_path(policy->scratch_rw_dir) || strcmp(policy->scratch_rw_dir, "/") == 0)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid proof scratch directory");
    const char *extra = policy->extra_rw_dir;
    if (extra && (!valid_path(extra) || strcmp(extra, "/") == 0))
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid extra proof scratch directory");
    if (policy->additional_rw_count && !policy->additional_rw_dirs)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "missing additional proof scratch directories");
    if (rw_count > MAX_PROOF_GRANTS)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "too many proof write grants");
    for (size_t i = 0; i < policy->additional_rw_count; ++i) {
        const char *path = policy->additional_rw_dirs[i];
        if (!valid_path(path) || strcmp(path, "/") == 0)
            return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid additional proof scratch directory");
    }
    if (policy->ro_count > MAX_PROOF_GRANTS - rw_count)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "too many proof directory grants");
    if (policy->ro_count && !policy->ro_dirs)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "read-only directory list is NULL");
    return ZCL_OK;
}

static bool paths_overlap(const char *a, const char *b)
{
    return contains_path(a, b) || contains_path(b, a);
}

static struct zcl_result add_read_grants(
    struct os_sandbox_path_rule *rules, size_t rw_count,
    const struct zcl_dev_proof_rootless_policy *policy)
{
    if (policy->ro_data_count > policy->ro_count)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid proof data grant count");
    for (size_t i = 0; i < policy->ro_count; ++i) {
        const char *path = policy->ro_dirs[i];
        if (!valid_path(path))
            return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG,
                           "invalid read-only proof directory at index %zu", i);
        for (size_t j = 0; j < rw_count; ++j) {
            if (paths_overlap(path, rules[j].path))
                return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG,
                               "read-only proof directory %zu overlaps scratch", i);
        }
        rules[rw_count + i] = (struct os_sandbox_path_rule){
            .path = path, .allow_read = true,
            .allow_execute = policy->allow_exec && i < policy->ro_count - policy->ro_data_count,
        };
    }
    return ZCL_OK;
}

static struct zcl_result prepare_grant(struct os_sandbox_path_rule *rule, size_t index,
                                       bool data)
{
    struct stat st;
#if defined(__linux__)
    int fd = os_sandbox_open_grant(rule->path);
    if (fd < 0)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "open proof grant %zu: %s",
                       index, strerror(errno));
    rule->has_fd = true;
    rule->fd = fd;
    int rc = fstat(fd, &st);
#else
    /* Seatbelt matches paths. Require the caller's canonical spelling and
     * trusted ancestors that stay stable for the lifetime of the sandbox. */
    char resolved[PATH_MAX];
    if (!realpath(rule->path, resolved))
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "resolve proof grant %zu: %s",
                       index, strerror(errno));
    if (strcmp(rule->path, resolved) != 0)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG,
                       "proof grant %zu must be a canonical, symlink-free path", index);
    int rc = stat(resolved, &st);
#endif
    if (rc != 0)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "stat proof grant %zu: %s",
                       index, strerror(errno));
    if (!S_ISDIR(st.st_mode) && !(data && S_ISREG(st.st_mode))
#if defined(__linux__)
        && !valid_proof_device(rule, &st)
#endif
        )
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG,
                       "proof grant %zu has an unsupported file type", index);
    return ZCL_OK;
}

static struct zcl_result restrict_child(const struct os_sandbox_path_rule *rules,
                                        size_t count, bool allow_exec, size_t pty_start)
{
#if defined(__linux__)
    if (!os_sandbox_no_new_privs())
        return ZCL_ERR(OS_SANDBOX_ERR_NO_NEW_PRIVS,
                       "cannot set no_new_privs and disable dumpability");
#if defined(ZCL_PROOF_HAVE_LANDLOCK)
    if (pty_start < count) {
        struct zcl_result limit = limit_pty_rights(rules, pty_start);
        if (!limit.ok) return limit;
    }
#else
    if (pty_start < count)
        return ZCL_ERR(OS_SANDBOX_ERR_LANDLOCK_UNAVAILABLE, "Landlock headers unavailable");
#endif
    struct zcl_result result = os_sandbox_landlock_restrict(rules, count);
    if (!result.ok) return result;
    /* The Landlock facade implies EXECUTE from READ when every rule's
     * execute bit is clear. Deny both exec entry points in that mode. */
    if (!allow_exec) {
        static const int denied[] = { SYS_execve, SYS_execveat };
        return os_sandbox_seccomp_deny(denied, sizeof(denied) / sizeof(denied[0]), false);
    }
    return ZCL_OK;
#else
    (void)allow_exec;
    (void)pty_start;
    return os_sandbox_package_restrict(rules, count);
#endif
}

static struct zcl_result apply_grants(struct os_sandbox_path_rule *rules,
                                      size_t count, bool allow_exec,
                                      size_t data_start, size_t data_end)
{
    struct zcl_result result = ZCL_OK;
    for (size_t i = 0; i < count; ++i) {
        result = prepare_grant(&rules[i], i, i >= data_start && i < data_end);
        if (!result.ok) break;
    }
    size_t pty_start = count;
#if defined(__linux__)
    if (result.ok && allow_exec) result = add_device_grants(rules, &count, &pty_start);
#endif
    if (result.ok) result = restrict_child(rules, count, allow_exec, pty_start);
    for (size_t i = 0; i < count; ++i)
        if (rules[i].has_fd) (void)close(rules[i].fd);
    return result;
}

static struct zcl_result add_worktree_grant(struct os_sandbox_path_rule *rules,
                                           size_t rw_count, size_t *count,
                                           const struct zcl_dev_proof_rootless_policy *policy)
{
    const char *tree = policy->worktree_ro_dir;
    if (!tree) return ZCL_OK;
    if (*count == MAX_PROOF_GRANTS || !valid_path(tree) || !strcmp(tree, "/"))
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "invalid proof worktree read grant");
    for (size_t i = 0; i < rw_count; ++i)
        if (contains_path(rules[i].path, tree))
            return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "proof worktree is writable");
    rules[(*count)++] = (struct os_sandbox_path_rule){
        .path = tree, .allow_read = true, .allow_execute = policy->allow_exec,
    };
    return ZCL_OK;
}

static struct zcl_result confine(const struct zcl_dev_proof_rootless_policy *policy)
{
    if (!policy)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "proof confinement policy is NULL");
    if (policy->additional_rw_count > MAX_PROOF_GRANTS - 2u)
        return ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "too many proof write grants");
    size_t base_count = policy->extra_rw_dir ? 2u : 1u;
    size_t rw_count = base_count + policy->additional_rw_count;
    struct zcl_result result = validate_policy(policy, rw_count);
    if (!result.ok) return result;
    struct os_sandbox_path_rule rules[MAX_PROOF_GRANTS] = {0};
    for (size_t i = 0; i < rw_count; ++i) {
        rules[i] = (struct os_sandbox_path_rule){
            .path = i == 0 ? policy->scratch_rw_dir :
                (i == 1 && base_count == 2 ? policy->extra_rw_dir :
                 policy->additional_rw_dirs[i - base_count]),
            .allow_read = true, .allow_write = true, .allow_create = true,
            .allow_execute = policy->allow_exec,
        };
    }
    result = add_read_grants(rules, rw_count, policy);
    if (!result.ok) return result;
    size_t count = rw_count + policy->ro_count;
    result = add_worktree_grant(rules, rw_count, &count, policy);
    if (!result.ok) return result;
    if (zcl_dev_proof_rootless_backend() == ZCL_DEV_PROOF_ROOTLESS_NONE)
        return ZCL_ERR(OS_SANDBOX_ERR_CONFINEMENT_UNAVAILABLE,
                       "proof confinement requires Landlock ABI >= 3 or Seatbelt");
    size_t data_end = rw_count + policy->ro_count;
    return apply_grants(rules, count, policy->allow_exec,
                        data_end - policy->ro_data_count, data_end);
}
#endif

bool zcl_dev_proof_rootless_available(void)
{
#if defined(__linux__) || defined(__APPLE__)
    if (zcl_dev_proof_rootless_backend() == ZCL_DEV_PROOF_ROOTLESS_NONE) return false;
    pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) {
        struct os_sandbox_path_rule probe = { .path = "/", .allow_read = true };
        _exit(apply_grants(&probe, 1, false, 0, 0).ok ? 0 : 1);
    }
    int status;
    pid_t reaped;
    do {
        reaped = waitpid(child, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    return reaped == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
#else
    return false;
#endif
}

bool zcl_dev_proof_rootless_confine_child(
    const struct zcl_dev_proof_rootless_policy *policy, char *why, size_t why_cap)
{
#if defined(__linux__) || defined(__APPLE__)
    struct zcl_result result = confine(policy);
    /* Local and system configuration remain visible. User configuration
     * can be outside the sandbox and Git treats EACCES as fatal. A caller
     * that pre-installed /dev/null in environ before the fork has already
     * isolated it: getenv is a lock-free read, so the child skips the
     * post-fork setenv that could deadlock; standalone callers keep the
     * fallback setenv. */
    const char *git_cfg = getenv("GIT_CONFIG_GLOBAL");
    if (result.ok && policy->isolate_git_config &&
        (!git_cfg || strcmp(git_cfg, "/dev/null") != 0) &&
        setenv("GIT_CONFIG_GLOBAL", "/dev/null", 1) != 0)
        result = ZCL_ERR(OS_SANDBOX_ERR_INVALID_ARG, "cannot isolate proof Git configuration");
#else
    (void)policy;
    struct zcl_result result = ZCL_ERR(OS_SANDBOX_ERR_CONFINEMENT_UNAVAILABLE,
                                       "proof confinement is unavailable on this OS");
#endif
    if (why && why_cap)
        (void)snprintf(why, why_cap, "%s", result.ok ? "" : result.message);
    return result.ok;
}
