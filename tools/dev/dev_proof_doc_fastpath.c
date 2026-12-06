/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Fail-closed Git and impact-plan admission for docs and assets. */
#define _POSIX_C_SOURCE 200809L
#include "dev_proof_doc_fastpath.h"

#include "devloop.h"

#include "base/safe_alloc.h"
#include "platform/os_proc.h"
#include "platform/private_directory.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

#define DDF_DIFF_CAP (1024u * 1024u)
#define DDF_GREP_CAP 8192u
#define DDF_PATH_CAP 4096u
#define DDF_TIMEOUT_MS 30000

static bool ddf_refuse(char *reason, size_t cap, const char *why)
{
    if (reason && cap) (void)snprintf(reason, cap, "%s", why);
    return false;
}

static bool ddf_oid(const char *oid)
{
    if (!oid) return false;
    size_t len = strlen(oid);
    if (len != 40 && len != 64) return false;
    for (size_t i = 0; i < len; ++i)
        if (!((oid[i] >= '0' && oid[i] <= '9') ||
              (oid[i] >= 'a' && oid[i] <= 'f'))) return false;
    return true;
}

#if !defined(_WIN32)
struct ddf_diff {
    unsigned char *bytes;
    size_t len;
    const char *paths[64];
    size_t count;
    bool structural;
};

static bool ddf_refuse_path(char *reason, size_t cap, const char *why,
                            const char *path)
{
    if (reason && cap) (void)snprintf(reason, cap, "%s:%s", why, path);
    return false;
}

static bool ddf_suffix(const char *path, const char *suffix)
{
    size_t path_len = strlen(path), suffix_len = strlen(suffix);
    return path_len >= suffix_len &&
           memcmp(path + path_len - suffix_len, suffix, suffix_len) == 0;
}

static bool ddf_path_char_ok(unsigned char c)
{
    return c >= 0x20 && c <= 0x7e && c != '\\' && c != ':';
}

static bool ddf_component_ok(const char *part, size_t len)
{
    if (!len || part[0] == '_') return false;
    if (len == 1) return part[0] != '.';
    if (len == 2 && part[0] == '.' && part[1] == '.') return false;
    for (size_t i = 0; i < len; ++i)
        if (!ddf_path_char_ok((unsigned char)part[i])) return false;
    return true;
}

static bool ddf_path_shape_ok(const char *path)
{
    if (!path[0] || path[0] == '/' || strlen(path) >= DDF_PATH_CAP)
        return false;
    for (const char *part = path;;) {
        const char *slash = strchr(part, '/');
        size_t len = slash ? (size_t)(slash - part) : strlen(part);
        if (!ddf_component_ok(part, len)) return false;
        if (!slash) return true;
        part = slash + 1;
    }
}

static bool ddf_hard_path_denied(const char *path)
{
    static const char *const prefixes[] = {
        ".github/workflows/", "core/", "vendor/", "tools/", "tests/",
        "engine/", "contexts/", "cognition/", "platform/", "apps/",
    };
    if (!strcmp(path, "docs/work/cards.jsonl")) return true;
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i)
        if (!strncmp(path, prefixes[i], strlen(prefixes[i]))) return true;
    const char *leaf = strrchr(path, '/');
    leaf = leaf ? leaf + 1 : path;
    return !strncmp(leaf, "Makefile", 8);
}

static bool ddf_extension_denied(const char *path)
{
    static const char *const denied[] = {
        ".c", ".h", ".inc", ".def", ".S", ".s", ".chtml", ".ccss",
        ".css", ".sh", ".ps1", ".mk", ".json", ".jsonl", ".tsv",
        ".csv", ".yml", ".yaml", ".service", ".timer",
    };
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); ++i)
        if (ddf_suffix(path, denied[i])) return true;
    return false;
}

static bool ddf_extension_allowed(const char *path)
{
    static const char *const allowed[] = {
        ".md", ".txt", ".png", ".jpg", ".jpeg", ".webp", ".svg",
        ".gif", ".ico",
    };
    for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]); ++i)
        if (ddf_suffix(path, allowed[i])) return true;
    return false;
}

static const char *ddf_path_refusal(const char *path)
{
    if (!ddf_path_shape_ok(path)) return "path_shape_refused";
    if (ddf_hard_path_denied(path) || ddf_extension_denied(path))
        return "path_hard_denied";
    if (strcmp(path, "README.md") && strncmp(path, "docs/", 5) &&
        strncmp(path, ".github/", 8)) return "path_prefix_refused";
    if (!ddf_extension_allowed(path)) return "path_extension_refused";
    return NULL;
}

static bool ddf_token(const char **cursor, size_t *left, char delimiter,
                      const char **token, size_t *token_len)
{
    const char *end = memchr(*cursor, delimiter, *left);
    if (!end) return false;
    *token = *cursor;
    *token_len = (size_t)(end - *cursor);
    *left -= *token_len + 1;
    *cursor = end + 1;
    return true;
}

static int ddf_mode(const char *token, size_t len, bool old)
{
    if (len != (old ? 7u : 6u)) return -1;
    if (!memcmp(token + (old ? 1 : 0), "100644", 6)) return 1;
    if (!memcmp(token + (old ? 1 : 0), "000000", 6)) return 2;
    return 0;
}

static bool ddf_hex_oid(const char *token, size_t len, bool *zero)
{
    if (len != 40 && len != 64) return false;
    *zero = true;
    for (size_t i = 0; i < len; ++i) {
        bool digit = token[i] >= '0' && token[i] <= '9';
        bool lower = token[i] >= 'a' && token[i] <= 'f';
        if (!digit && !lower) return false;
        if (token[i] != '0') *zero = false;
    }
    return true;
}

static bool ddf_transition_ok(char status, int old_mode, int new_mode,
                              bool old_zero, bool new_zero)
{
    switch (status) {
    case 'A':
        return old_mode == 2 && new_mode == 1 && old_zero && !new_zero;
    case 'D':
        return old_mode == 1 && new_mode == 2 && !old_zero && new_zero;
    case 'M':
        return old_mode == 1 && new_mode == 1 && !old_zero && !new_zero;
    default:
        return false;
    }
}

enum ddf_record_result {
    DDF_RECORD_OK,
    DDF_RECORD_MALFORMED,
    DDF_RECORD_MODE_REFUSED,
};

static enum ddf_record_result ddf_record(
    const char *bytes, size_t len, size_t *consumed, const char **path,
    bool *structural)
{
    static const char delimiters[] = {' ', ' ', ' ', ' ', 0, 0};
    const char *fields[6] = {0};
    size_t lengths[6] = {0}, left = len;
    const char *cursor = bytes;
    for (size_t i = 0; i < 6; ++i)
        if (!ddf_token(&cursor, &left, delimiters[i], &fields[i], &lengths[i]))
            return DDF_RECORD_MALFORMED;
    if (lengths[0] < 1 || fields[0][0] != ':') return DDF_RECORD_MALFORMED;
    int old_mode = ddf_mode(fields[0], lengths[0], true);
    int new_mode = ddf_mode(fields[1], lengths[1], false);
    if (old_mode <= 0 || new_mode <= 0) return DDF_RECORD_MODE_REFUSED;
    bool old_zero = false, new_zero = false;
    if (!ddf_hex_oid(fields[2], lengths[2], &old_zero) ||
        !ddf_hex_oid(fields[3], lengths[3], &new_zero))
        return DDF_RECORD_MALFORMED;
    if (lengths[4] != 1 ||
        !ddf_transition_ok(fields[4][0], old_mode, new_mode,
                           old_zero, new_zero)) return DDF_RECORD_MODE_REFUSED;
    if (!lengths[5] || lengths[5] >= DDF_PATH_CAP)
        return DDF_RECORD_MALFORMED;
    *structural |= fields[4][0] != 'M';
    *path = fields[5];
    *consumed = len - left;
    return DDF_RECORD_OK;
}

static bool ddf_capture_diff(const char *root, const char *base,
                             const char *local, struct ddf_diff *diff,
                             char *reason, size_t cap)
{
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "git",
        "--no-replace-objects", "--no-pager", "-c", "protocol.allow=never",
        "-C", root, "diff-tree", "--root", "--no-commit-id", "--no-renames",
        "--no-ext-diff", "--full-index", "-r", "-z", base, local, NULL,
    };
    diff->bytes = zcl_malloc(DDF_DIFF_CAP, "doc-fastpath-diff");
    if (!diff->bytes) return ddf_refuse(reason, cap, "diff_allocation_failed");
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, diff->bytes, DDF_DIFF_CAP, DDF_TIMEOUT_MS, &observed);
    if (!result.ok) return ddf_refuse(reason, cap, "diff_query_failed");
    diff->len = observed.output_len;
    return true;
}

static bool ddf_parse_diff(struct ddf_diff *diff, char *reason, size_t cap)
{
    size_t offset = 0;
    while (offset < diff->len) {
        if (diff->count == 64)
            return ddf_refuse(reason, cap, "diff_entry_count_refused");
        size_t consumed = 0;
        const char *path = NULL;
        enum ddf_record_result parsed = ddf_record(
            (const char *)diff->bytes + offset, diff->len - offset,
            &consumed, &path, &diff->structural);
        if (parsed == DDF_RECORD_MALFORMED)
            return ddf_refuse(reason, cap, "diff_record_malformed");
        if (parsed == DDF_RECORD_MODE_REFUSED)
            return ddf_refuse(reason, cap, "diff_mode_or_status_refused");
        const char *refusal = ddf_path_refusal(path);
        if (refusal) return ddf_refuse_path(reason, cap, refusal, path);
        diff->paths[diff->count++] = path;
        offset += consumed;
    }
    if (!diff->count) return ddf_refuse(reason, cap, "diff_entry_count_refused");
    return true;
}

static bool ddf_reference_clear(const char *root, const char *local,
                                const char *path, bool *clear)
{
    const char *leaf = strrchr(path, '/');
    leaf = leaf ? leaf + 1 : path;
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "git",
        "--no-replace-objects", "--no-pager", "-c", "protocol.allow=never",
        "-C", root, "grep", "-l", "-a", "-F", "-e", path, "-e", leaf,
        local, "--", "*.c", "*.h", "*.inc", "*.def", "*.S", "*.chtml",
        "*.ccss", "Makefile*", "*.mk", "tests/", NULL,
    };
    unsigned char listing[DDF_GREP_CAP];
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, listing, sizeof(listing), DDF_TIMEOUT_MS, &observed);
    if (result.ok) {
        *clear = false;
        return observed.output_len != 0;
    }
    if (observed.exit_observed && observed.eof && !observed.overflow &&
        !observed.timed_out && observed.exit_code == 1 &&
        observed.output_len == 0) {
        *clear = true;
        return true;
    }
    return false;
}

static bool ddf_references_clear(const char *root, const char *local,
                                 const struct ddf_diff *diff,
                                 char *reason, size_t cap)
{
    for (size_t i = 0; i < diff->count; ++i) {
        bool clear = false;
        if (!ddf_reference_clear(root, local, diff->paths[i], &clear))
            return ddf_refuse(reason, cap, "reference_query_failed");
        if (!clear)
            return ddf_refuse_path(reason, cap, "code_reference", diff->paths[i]);
    }
    return true;
}

#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
static bool ddf_preplan(const char *root, const struct ddf_diff *diff);

static bool ddf_base_is_ancestor(const char *root, const char *base,
                                 const char *local)
{
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_ALLOW_PROTOCOL=", "git", "--no-replace-objects", "-C", root,
        "merge-base", "--is-ancestor", base, local, NULL,
    };
    unsigned char output[64];
    struct zcl_spawn_binary_observation observed = {0};
    return zcl_spawn_capture_binary(argv, output, sizeof(output), DDF_TIMEOUT_MS,
                                    &observed).ok && observed.output_len == 0;
}
#endif
#endif

static bool ddf_pair_admit(const char *repo_root, const char *base_oid,
    const char *local_oid, bool plan_required, char *reason_out, size_t reason_cap)
{
    if (reason_out && reason_cap) reason_out[0] = 0;
    if (!repo_root || !repo_root[0] || !ddf_oid(base_oid) || !ddf_oid(local_oid))
        return ddf_refuse(reason_out, reason_cap, "invalid_argument");
#if defined(_WIN32)
    (void)plan_required;
    return ddf_refuse(reason_out, reason_cap, "unsupported_win32");
#else
    struct ddf_diff diff = {0};
    bool ok = ddf_capture_diff(repo_root, base_oid, local_oid, &diff,
                               reason_out, reason_cap) &&
              ddf_parse_diff(&diff, reason_out, reason_cap) &&
              ddf_references_clear(repo_root, local_oid, &diff,
                                   reason_out, reason_cap);
#if defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING)
    if (ok && plan_required) ok = ddf_preplan(repo_root, &diff);
#else
    if (plan_required) ok = false;
#endif
    free(diff.bytes);
    if (ok && reason_out && reason_cap) reason_out[0] = 0;
    return ok;
#endif
}

bool zcl_dev_proof_doc_fastpath_diff_admit(
    const char *repo_root, const char *base_oid, const char *local_oid,
    char *reason_out, size_t reason_cap)
{
    return ddf_pair_admit(repo_root, base_oid, local_oid, false,
                          reason_out, reason_cap);
}

bool zcl_dev_proof_doc_fastpath_plan_admit(
    bool docs_only, bool closure_universal, bool consensus_risk,
    bool sealed_core, size_t tests_selected)
{
    return docs_only && !closure_universal && !consensus_risk &&
           !sealed_core && tests_selected == 0;
}

bool zcl_dev_proof_doc_fastpath_base_matches(bool diff_admitted,
    const char *base_source, const char *producer_source)
{
    return diff_admitted && ddf_oid(base_source) && strlen(base_source) == 64 &&
           strspn(base_source, "0") != 64 &&
           producer_source && !strcmp(base_source, producer_source);
}

#if !defined(_WIN32) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
static bool ddf_preplan(const char *root, const struct ddf_diff *diff)
{
    /* The full planner widens additions and removals. */
    if (diff->structural) return false;
    struct zcl_devloop_plan *plan = zcl_calloc(1, sizeof(*plan), "docs proof plan");
    if (!plan) return false;
    bool admitted = zcl_devloop_plan_files(diff->paths, diff->count, plan) &&
        zcl_devloop_plan_add_closure(root, diff->paths, diff->count, plan) &&
        zcl_devloop_plan_proof_admissible(plan, NULL) &&
        zcl_dev_proof_doc_fastpath_plan_admit(
            plan->docs_only, plan->closure_universal, plan->consensus_risk,
            plan->sealed_core, plan->path_groups_len + plan->closure_groups_len);
    free(plan);
    return admitted;
}
#endif

bool zcl_dev_proof_doc_fastpath_preplan(
    const char *root, const char *base, const char *local)
{
#if !defined(_WIN32) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
    return ddf_pair_admit(root, base, local, true, NULL, 0) &&
           ddf_base_is_ancestor(root, base, local);
#else
    (void)root; (void)base; (void)local;
    return false;
#endif
}

bool zcl_dev_proof_doc_fastpath_base_observe(const char *root,
    const char *scratch_parent, const char *base,
    zcl_dev_proof_doc_base_observe_fn observe, void *ctx, char source_id[65])
{
    source_id[0] = 0;
#if defined(_WIN32)
    (void)root; (void)scratch_parent; (void)base; (void)observe; (void)ctx;
    return false;
#else
    char folder[PATH_MAX];
    unsigned char output[DDF_GREP_CAP];
    struct zcl_spawn_binary_observation observed = {0};
    int n = snprintf(folder, sizeof(folder), "%s/base.XXXXXX", scratch_parent);
    if (!ddf_oid(base) || n < 0 || (size_t)n >= sizeof(folder) ||
        !mkdtemp(folder))
        return false;
    const char *add[] = {"/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_ALLOW_PROTOCOL=", "git", "--no-replace-objects",
        "-C", root, "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
        "worktree", "add", "--detach", folder, base, NULL};
    bool added = zcl_spawn_capture_binary(add, output, sizeof(output),
                                          DDF_TIMEOUT_MS, &observed).ok;
    bool captured = added && observe(ctx, folder, base, source_id);
    const char *remove[] = {"/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "git", "-C", root, "worktree", "remove", "--force", folder, NULL};
    bool cleaned = zcl_spawn_capture_binary(remove, output, sizeof(output),
                                            DDF_TIMEOUT_MS, &observed).ok;
    if (captured && cleaned) return true;
    if (!cleaned) (void)platform_private_directory_remove_empty(folder);
    source_id[0] = 0;
    return false;
#endif
}

bool zcl_dev_proof_doc_fastpath_cookbook(const char *generation,
                                       bool (*copy_image)(int input, int output))
{
#if defined(_WIN32)
    (void)generation; (void)copy_image;
    return false;
#else
    char target[PATH_MAX], temporary[PATH_MAX];
    int n = snprintf(target, sizeof(target), "%s/build/bin/z23-dev", generation);
    if (n < 0 || (size_t)n >= sizeof(target) ||
        os_proc_self_exe_identity() != OS_PROC_IMAGE_IDENTITY_RUNNING_IMAGE)
        return false;
    n = snprintf(temporary, sizeof(temporary), "%s.tmp.XXXXXX", target);
    if (n < 0 || (size_t)n >= sizeof(temporary)) return false;
    FILE *image = os_proc_open_self_exe();
    if (!image) return false;
    int output = mkstemp(temporary);
    bool ok = output >= 0 && copy_image(fileno(image), output);
    if (fclose(image) != 0) ok = false;
    if (output < 0) return false;
    if (fchmod(output, 0700) != 0) ok = false;
    if (close(output) != 0) ok = false;
    if (ok && rename(temporary, target) == 0) return true;
    (void)unlink(temporary);
    return false;
#endif
}

const char *zcl_dev_proof_doc_fastpath_lint_target(bool diff_admitted,
    bool docs_only, bool closure_universal, bool consensus_risk,
    bool sealed_core, size_t tests_selected)
{
    return diff_admitted && zcl_dev_proof_doc_fastpath_plan_admit(
        docs_only, closure_universal, consensus_risk, sealed_core, tests_selected)
        ? ZCL_DEV_PROOF_DOC_LINT : "lint";
}

bool zcl_dev_proof_private_dir(const char *path)
{
    uintptr_t handle;
    if (!platform_private_directory_open_validated_traverse(path, &handle))
        return false;
    platform_private_directory_close(handle);
    return true;
}

static bool ddf_lint_diagnostics(const char *logs, char *env, size_t env_cap)
{
    char path[PATH_MAX];
    if (!logs || !*logs || !env || !env_cap) return false;
    int n = snprintf(path, sizeof(path), "%s/lint-timing", logs);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    n = snprintf(env, env_cap, "ZCL_LINT_TIMING_DIR=%s", path);
    return n >= 0 && (size_t)n < env_cap && zcl_dev_proof_private_dir(logs) &&
           platform_private_directory_ensure(path) && zcl_dev_proof_private_dir(path);
}

bool zcl_dev_proof_lint_argv_prepare(const char *logs, const char *jobs,
    char *timing_env, size_t timing_env_cap, const char **argv, size_t argv_cap,
    const char *target)
{
    if (!jobs || !*jobs || !argv || argv_cap < PROOF_LINT_ARGV_CAP ||
        !target || !ddf_lint_diagnostics(logs, timing_env, timing_env_cap))
        return false;
    size_t n = 0;
    argv[n++] = "env";
    /* The private generation starts with an empty per-TU cache. */
    if (strcmp(target, ZCL_DEV_PROOF_DOC_LINT) != 0)
        argv[n++] = "ZCL_LINT_TU_CACHE=0";
    argv[n++] = timing_env;
    argv[n++] = "make";
    argv[n++] = "--no-print-directory";
    argv[n++] = jobs;
    argv[n++] = target;
    argv[n] = NULL;
    return true;
}
