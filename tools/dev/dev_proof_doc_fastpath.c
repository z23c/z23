/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Fail-closed Git and impact-plan admission for docs and assets. */
#define _POSIX_C_SOURCE 200809L
#include "dev_proof_doc_fastpath.h"

#include "devloop.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "json/json.h"
#include "platform/os_proc.h"
#include "platform/private_directory.h"
#include "sha3/sha3.h"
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
#define CFP_DIFF_MAX_ENTRIES 512u
#define CFP_GREP_CAP (64u * 1024u)
#define CFP_LSTREE_CAP (512u * 1024u)
#define CFP_MANIFEST_CAP (64u * 1024u)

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

static bool ddf_capture_diff_raw(const char *root, const char *base,
                                 const char *local, unsigned char **bytes_out,
                                 size_t *len_out, char *reason, size_t cap)
{
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "git",
        "--no-replace-objects", "--no-pager", "-c", "protocol.allow=never",
        "-C", root, "diff-tree", "--root", "--no-commit-id", "--no-renames",
        "--no-ext-diff", "--full-index", "-r", "-z", base, local, NULL,
    };
    unsigned char *bytes = zcl_malloc(DDF_DIFF_CAP, "doc-fastpath-diff");
    if (!bytes) return ddf_refuse(reason, cap, "diff_allocation_failed");
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, bytes, DDF_DIFF_CAP, DDF_TIMEOUT_MS, &observed);
    if (!result.ok) {
        free(bytes);
        return ddf_refuse(reason, cap, "diff_query_failed");
    }
    *bytes_out = bytes;
    *len_out = observed.output_len;
    return true;
}

static bool ddf_capture_diff(const char *root, const char *base,
                             const char *local, struct ddf_diff *diff,
                             char *reason, size_t cap)
{
    return ddf_capture_diff_raw(root, base, local, &diff->bytes, &diff->len,
                                reason, cap);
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
    if (!jobs || !*jobs || !argv || argv_cap < 8 ||
        !target || (!strcmp(target, "lint-land") && argv_cap < PROOF_LINT_ARGV_CAP) ||
        !ddf_lint_diagnostics(logs, timing_env, timing_env_cap))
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
    if (!strcmp(target, "lint-land")) argv[n++] = "ZCL_PROOF_FULL_LINT=1";
    argv[n++] = target;
    argv[n] = NULL;
    return true;
}

static const uint8_t k_cfp_zero32[32] = {0};

static bool cfp_diff_args_ok(const char *repo_root, const char *base_oid,
                             const char *local_oid,
                             const struct zcl_commons_fastpath_report *report)
{
    return repo_root && repo_root[0] && ddf_oid(base_oid) &&
           ddf_oid(local_oid) && report != NULL;
}

#if !defined(_WIN32)
static bool cfp_pkg_name_ok(const char *name, size_t len)
{
    if (!len || len >= ZCL_COMMONS_FASTPATH_NAME_MAX) return false;
    if (name[0] < 'a' || name[0] > 'z') return false;
    for (size_t i = 1; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) return false;
    }
    return true;
}

static bool cfp_stem_char_ok(unsigned char c, bool first)
{
    bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9');
    return alnum || (!first && (c == '_' || c == '-'));
}

static bool cfp_basename_ok(const char *name, bool allow_c)
{
    size_t len = strlen(name);
    if (len < 3) return false;
    bool is_h = ddf_suffix(name, ".h");
    bool is_c = allow_c && ddf_suffix(name, ".c");
    if (!is_h && !is_c) return false;
    for (size_t i = 0; i < len - 2; ++i)
        if (!cfp_stem_char_ok((unsigned char)name[i], i == 0)) return false;
    return true;
}

static bool cfp_top_file_ok(const char *rel)
{
    return strcmp(rel, "zcode-package.json") == 0 ||
           strcmp(rel, "README.md") == 0 ||
           strcmp(rel, "LICENSE") == 0 ||
           strcmp(rel, "LICENSE.txt") == 0;
}

static bool cfp_relpath_ok(const char *pkg, size_t pkg_len,
                           const char *rel, bool allow_app)
{
    if (cfp_top_file_ok(rel)) return true;
    if (strncmp(rel, "src/", 4) == 0) return cfp_basename_ok(rel + 4, true);
    if (strncmp(rel, "tests/", 6) == 0) return cfp_basename_ok(rel + 6, true);
    if (allow_app && strncmp(rel, "app/", 4) == 0)
        return cfp_basename_ok(rel + 4, true);
    if (strncmp(rel, "include/", 8) == 0) {
        const char *rest = rel + 8;
        if (strncmp(rest, pkg, pkg_len) == 0 && rest[pkg_len] == '/')
            return cfp_basename_ok(rest + pkg_len + 1, false);
    }
    return false;
}

static bool cfp_extract_pkg(const char *path,
                            char pkg_out[ZCL_COMMONS_FASTPATH_NAME_MAX])
{
    static const char prefix[] = "contexts/commons/packages/";
    const size_t prefix_len = sizeof(prefix) - 1;
    if (!ddf_path_shape_ok(path) || strncmp(path, prefix, prefix_len) != 0)
        return false;
    const char *after = path + prefix_len;
    const char *slash = strchr(after, '/');
    if (!slash) return false;
    size_t pkg_len = (size_t)(slash - after);
    if (!cfp_pkg_name_ok(after, pkg_len) ||
        !cfp_relpath_ok(after, pkg_len, slash + 1, false))
        return false;
    memcpy(pkg_out, after, pkg_len);
    pkg_out[pkg_len] = '\0';
    return true;
}

static bool cfp_insert_pkg(struct zcl_commons_fastpath_report *report,
                           const char *name)
{
    size_t pos = 0;
    while (pos < report->pkg_count) {
        int cmp = strcmp(report->pkgs[pos].name, name);
        if (cmp == 0) return true;
        if (cmp > 0) break;
        ++pos;
    }
    if (report->pkg_count >= ZCL_COMMONS_FASTPATH_MAX_PKGS) return false;
    if (pos < report->pkg_count) {
        memmove(&report->pkgs[pos + 1], &report->pkgs[pos],
                (report->pkg_count - pos) * sizeof(report->pkgs[0]));
    }
    memset(&report->pkgs[pos], 0, sizeof(report->pkgs[pos]));
    size_t name_len = strlen(name);
    memcpy(report->pkgs[pos].name, name, name_len + 1);
    report->pkg_count++;
    return true;
}

static bool cfp_parse_diff(const unsigned char *bytes, size_t len,
                           struct zcl_commons_fastpath_report *report,
                           char *reason, size_t cap)
{
    size_t offset = 0, entries = 0;
    bool structural = false;
    while (offset < len) {
        if (entries == CFP_DIFF_MAX_ENTRIES)
            return ddf_refuse(reason, cap, "diff_entry_count_refused");
        size_t consumed = 0;
        const char *path = NULL;
        enum ddf_record_result parsed = ddf_record(
            (const char *)bytes + offset, len - offset,
            &consumed, &path, &structural);
        if (parsed == DDF_RECORD_MALFORMED)
            return ddf_refuse(reason, cap, "diff_record_malformed");
        if (parsed == DDF_RECORD_MODE_REFUSED)
            return ddf_refuse(reason, cap, "diff_mode_or_status_refused");
        char pkg[ZCL_COMMONS_FASTPATH_NAME_MAX];
        if (!cfp_extract_pkg(path, pkg))
            return ddf_refuse_path(reason, cap, "commons_path_refused", path);
        if (!cfp_insert_pkg(report, pkg))
            return ddf_refuse(reason, cap, "commons_pkg_count_refused");
        ++entries;
        offset += consumed;
    }
    if (!entries) return ddf_refuse(reason, cap, "diff_entry_count_refused");
    return true;
}

static bool cfp_grep_no_matches(const struct zcl_spawn_binary_observation *obs)
{
    return obs->exit_observed && obs->eof && !obs->overflow &&
           !obs->timed_out && obs->exit_code == 1 && obs->output_len == 0;
}

static bool cfp_grep_output_scan(const unsigned char *buf, size_t len,
                                 const char *local, const char *pkg,
                                 bool *has_external)
{
    *has_external = false;
    if (!len || buf[len - 1] != '\0') return false;
    char self_prefix[128];
    int n = snprintf(self_prefix, sizeof(self_prefix),
                     "contexts/commons/packages/%s/", pkg);
    if (n <= 0 || (size_t)n >= sizeof(self_prefix)) return false;
    size_t self_len = (size_t)n;
    size_t local_len = strlen(local);
    for (size_t offset = 0; offset < len;) {
        const char *rec = (const char *)buf + offset;
        size_t rec_len = strlen(rec);
        if (rec_len <= local_len + 1 || memcmp(rec, local, local_len) != 0 ||
            rec[local_len] != ':')
            return false;
        const char *path = rec + local_len + 1;
        if (strncmp(path, self_prefix, self_len) != 0) {
            *has_external = true;
            return true;
        }
        offset += rec_len + 1;
    }
    return true;
}

static bool cfp_check_pkg_consumers(const char *root, const char *local,
                                    const char *pkg, bool *has_external)
{
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "git",
        "--no-replace-objects", "--no-pager", "-c", "protocol.allow=never",
        "-C", root, "grep", "-l", "-z", "-a", "-w", "-F", "-e", pkg,
        local, "--", ".", ":(exclude)contexts/commons/corpus", NULL,
    };
    unsigned char *buf = zcl_malloc(CFP_GREP_CAP, "commons-fastpath-grep");
    if (!buf) return false;
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, buf, CFP_GREP_CAP, DDF_TIMEOUT_MS, &observed);
    bool ok = false;
    if (result.ok) {
        ok = cfp_grep_output_scan(buf, observed.output_len, local, pkg,
                                  has_external);
    } else if (cfp_grep_no_matches(&observed)) {
        *has_external = false;
        ok = true;
    }
    free(buf);
    return ok;
}

static void cfp_hash_tree_entry(struct sha3_256_ctx *ctx,
                                const char *path, size_t path_len,
                                const char *oid, size_t oid_len)
{
    uint8_t le[4];
    zcl_write_u32_le(le, (uint32_t)path_len);
    sha3_256_write(ctx, le, sizeof(le));
    sha3_256_write(ctx, (const unsigned char *)path, path_len);
    zcl_write_u32_le(le, (uint32_t)oid_len);
    sha3_256_write(ctx, le, sizeof(le));
    sha3_256_write(ctx, (const unsigned char *)oid, oid_len);
}

static bool cfp_lstree_tokens(const char **cursor, size_t *left,
                              const char *fields[4], size_t lengths[4])
{
    static const char delimiters[4] = {' ', ' ', '\t', '\0'};
    for (size_t i = 0; i < 4; ++i)
        if (!ddf_token(cursor, left, delimiters[i], &fields[i], &lengths[i]))
            return false;
    return true;
}

static bool cfp_lstree_blob_ok(const char *const f[4], const size_t l[4])
{
    if (l[0] != 6 || memcmp(f[0], "100644", 6) != 0) return false;
    if (l[1] != 4 || memcmp(f[1], "blob", 4) != 0) return false;
    bool zero = false;
    return ddf_hex_oid(f[2], l[2], &zero) && !zero;
}

static bool cfp_lstree_path_ok(const char *path, size_t path_len,
                               const char *pkg_name, size_t pkg_len,
                               const char *pkg_prefix, size_t prefix_len)
{
    if (path_len <= prefix_len || path_len >= DDF_PATH_CAP) return false;
    if (memcmp(path, pkg_prefix, prefix_len) != 0 || !ddf_path_shape_ok(path))
        return false;
    return cfp_relpath_ok(pkg_name, pkg_len, path + prefix_len, true);
}

static bool cfp_parse_lstree_entry(
    const char **cursor, size_t *left, const char *pkg_name, size_t pkg_len,
    const char *pkg_prefix, size_t prefix_len,
    const char **path_out, size_t *path_len_out,
    const char **oid_out, size_t *oid_len_out)
{
    const char *f[4] = {0};
    size_t l[4] = {0};
    if (!cfp_lstree_tokens(cursor, left, f, l) || !cfp_lstree_blob_ok(f, l))
        return false;
    if (!cfp_lstree_path_ok(f[3], l[3], pkg_name, pkg_len,
                            pkg_prefix, prefix_len))
        return false;
    *path_out = f[3];
    *path_len_out = l[3];
    *oid_out = f[2];
    *oid_len_out = l[2];
    return true;
}

static bool cfp_capture_pkg_tree(const char *root, const char *local,
                                 const char *tree_spec,
                                 unsigned char **bytes_out, size_t *len_out)
{
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "git",
        "--no-replace-objects", "--no-pager", "-c", "protocol.allow=never",
        "-C", root, "ls-tree", "-r", "-z", local, "--", tree_spec, NULL,
    };
    unsigned char *buf = zcl_malloc(CFP_LSTREE_CAP, "commons-fastpath-lstree");
    if (!buf) return false;
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, buf, CFP_LSTREE_CAP, DDF_TIMEOUT_MS, &observed);
    if (!result.ok) {
        free(buf);
        return false;
    }
    *bytes_out = buf;
    *len_out = observed.output_len;
    return true;
}

static bool cfp_hash_pkg_tree_bytes(const unsigned char *buf, size_t len,
                                    const char *pkg_name,
                                    const char *pkg_prefix, size_t prefix_len,
                                    struct zcl_commons_fastpath_pkg *pkg,
                                    char *reason, size_t cap)
{
    static const char domain[] = "z23.commons.pkg.tree.v1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
    const char *cursor = (const char *)buf;
    size_t left = len, pkg_len = strlen(pkg_name);
    uint32_t count = 0;
    bool has_manifest = false;
    while (left > 0) {
        const char *path = NULL, *oid = NULL;
        size_t path_len = 0, oid_len = 0;
        if (!cfp_parse_lstree_entry(&cursor, &left, pkg_name, pkg_len,
                                    pkg_prefix, prefix_len,
                                    &path, &path_len, &oid, &oid_len) ||
            count == UINT32_MAX)
            return ddf_refuse_path(reason, cap, "commons_tree_entry_refused",
                                   pkg_name);
        if (strcmp(path + prefix_len, "zcode-package.json") == 0)
            has_manifest = true;
        cfp_hash_tree_entry(&ctx, path, path_len, oid, oid_len);
        ++count;
    }
    if (!count)
        return ddf_refuse_path(reason, cap, "commons_pkg_empty", pkg_name);
    if (!has_manifest)
        return ddf_refuse_path(reason, cap, "commons_pkg_missing_manifest",
                               pkg_name);
    pkg->file_count = count;
    sha3_256_finalize(&ctx, pkg->content_root);
    return true;
}

static bool cfp_hash_pkg_tree(const char *root, const char *local,
                              struct zcl_commons_fastpath_pkg *pkg,
                              char *reason, size_t cap)
{
    char tree_spec[128], pkg_prefix[128];
    int n1 = snprintf(tree_spec, sizeof(tree_spec),
                      "contexts/commons/packages/%s", pkg->name);
    int n2 = snprintf(pkg_prefix, sizeof(pkg_prefix),
                      "contexts/commons/packages/%s/", pkg->name);
    if (n1 <= 0 || (size_t)n1 >= sizeof(tree_spec) ||
        n2 <= 0 || (size_t)n2 >= sizeof(pkg_prefix))
        return ddf_refuse(reason, cap, "tree_query_failed");
    unsigned char *buf = NULL;
    size_t len = 0;
    if (!cfp_capture_pkg_tree(root, local, tree_spec, &buf, &len))
        return ddf_refuse(reason, cap, "tree_query_failed");
    bool ok = cfp_hash_pkg_tree_bytes(buf, len, pkg->name, pkg_prefix,
                                      (size_t)n2, pkg, reason, cap);
    free(buf);
    return ok;
}

enum cfp_manifest_status {
    CFP_MANIFEST_OK,
    CFP_MANIFEST_INVALID,
    CFP_MANIFEST_HAS_DEPS,
};

static enum cfp_manifest_status cfp_manifest_check_json(const char *raw,
                                                        size_t len)
{
    struct json_value doc = {0};
    if (!json_read(&doc, raw, len) || doc.type != JSON_OBJ) {
        json_free(&doc);
        return CFP_MANIFEST_INVALID;
    }
    enum cfp_manifest_status status = CFP_MANIFEST_OK;
    for (size_t i = 0; i < doc.num_children; ++i) {
        if (!doc.keys || !doc.keys[i]) {
            status = CFP_MANIFEST_INVALID;
            break;
        }
        if (strcmp(doc.keys[i], "dependencies") != 0) continue;
        const struct json_value *v = &doc.children[i];
        bool empty = (v->type == JSON_ARR || v->type == JSON_OBJ) &&
                     v->num_children == 0;
        if (!empty) {
            status = CFP_MANIFEST_HAS_DEPS;
            break;
        }
    }
    json_free(&doc);
    return status;
}

static bool cfp_check_pkg_manifest(const char *root, const char *local,
                                   const char *pkg_name,
                                   char *reason, size_t cap)
{
    char obj_spec[256];
    int n = snprintf(obj_spec, sizeof(obj_spec),
                     "%s:contexts/commons/packages/%s/zcode-package.json",
                     local, pkg_name);
    if (n <= 0 || (size_t)n >= sizeof(obj_spec))
        return ddf_refuse_path(reason, cap, "commons_pkg_missing_manifest",
                               pkg_name);
    const char *argv[] = {
        "/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=", "git",
        "--no-replace-objects", "--no-pager", "-c", "protocol.allow=never",
        "-C", root, "show", obj_spec, NULL,
    };
    unsigned char *buf = zcl_malloc(CFP_MANIFEST_CAP, "commons-fastpath-manifest");
    if (!buf) return ddf_refuse(reason, cap, "manifest_allocation_failed");
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, buf, CFP_MANIFEST_CAP, DDF_TIMEOUT_MS, &observed);
    if (!result.ok || observed.output_len == 0) {
        free(buf);
        return ddf_refuse_path(reason, cap, "commons_pkg_missing_manifest",
                               pkg_name);
    }
    enum cfp_manifest_status st = cfp_manifest_check_json(
        (const char *)buf, observed.output_len);
    free(buf);
    if (st == CFP_MANIFEST_HAS_DEPS)
        return ddf_refuse_path(reason, cap, "commons_pkg_has_deps", pkg_name);
    if (st != CFP_MANIFEST_OK)
        return ddf_refuse_path(reason, cap, "commons_pkg_invalid_manifest",
                               pkg_name);
    return true;
}

static void cfp_compute_cone_root(struct zcl_commons_fastpath_report *report)
{
    static const char domain[] = "z23.commons.fastpath.cone.v1";
    struct sha3_256_ctx ctx;
    uint8_t le[4];
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
    zcl_write_u32_le(le, (uint32_t)report->pkg_count);
    sha3_256_write(&ctx, le, sizeof(le));
    for (size_t i = 0; i < report->pkg_count; ++i) {
        size_t name_len = strlen(report->pkgs[i].name);
        zcl_write_u32_le(le, (uint32_t)name_len);
        sha3_256_write(&ctx, le, sizeof(le));
        sha3_256_write(&ctx, (const unsigned char *)report->pkgs[i].name,
                       name_len);
        sha3_256_write(&ctx, report->pkgs[i].content_root,
                       sizeof(report->pkgs[i].content_root));
        zcl_write_u32_le(le, report->pkgs[i].file_count);
        sha3_256_write(&ctx, le, sizeof(le));
    }
    sha3_256_finalize(&ctx, report->cone_root);
}

static bool cfp_verify_packages(const char *root, const char *local,
                                struct zcl_commons_fastpath_report *report,
                                char *reason, size_t cap)
{
    for (size_t i = 0; i < report->pkg_count; ++i) {
        bool has_external = false;
        if (!cfp_check_pkg_consumers(root, local, report->pkgs[i].name,
                                     &has_external))
            return ddf_refuse(reason, cap, "consumer_query_failed");
        if (has_external) {
            report->has_external_consumers = true;
            memset(report->cone_root, 0, sizeof(report->cone_root));
            return ddf_refuse_path(reason, cap, "external_consumer",
                                   report->pkgs[i].name);
        }
        if (!cfp_hash_pkg_tree(root, local, &report->pkgs[i], reason, cap) ||
            !cfp_check_pkg_manifest(root, local, report->pkgs[i].name,
                                    reason, cap))
            return false;
    }
    cfp_compute_cone_root(report);
    return true;
}
#endif

bool zcl_dev_proof_commons_fastpath_diff_admit(
    const char *repo_root, const char *base_oid, const char *local_oid,
    struct zcl_commons_fastpath_report *report_out,
    char *reason_out, size_t reason_cap)
{
    if (report_out) memset(report_out, 0, sizeof(*report_out));
    if (reason_out && reason_cap) reason_out[0] = '\0';
    if (!cfp_diff_args_ok(repo_root, base_oid, local_oid, report_out))
        return ddf_refuse(reason_out, reason_cap, "invalid_argument");
#if defined(_WIN32)
    return ddf_refuse(reason_out, reason_cap, "unsupported_win32");
#else
    unsigned char *bytes = NULL;
    size_t len = 0;
    bool ok = ddf_capture_diff_raw(repo_root, base_oid, local_oid,
                                   &bytes, &len, reason_out, reason_cap) &&
              cfp_parse_diff(bytes, len, report_out, reason_out, reason_cap);
    free(bytes);
    if (ok) {
        ok = cfp_verify_packages(repo_root, local_oid, report_out,
                                 reason_out, reason_cap);
    }
    if (ok && reason_out && reason_cap) reason_out[0] = '\0';
    return ok;
#endif
}

bool zcl_dev_proof_commons_fastpath_plan_admit(
    const struct zcl_commons_fastpath_report *report,
    bool closure_universal, bool consensus_risk, bool sealed_core)
{
    if (!report || !report->pkg_count ||
        report->pkg_count > ZCL_COMMONS_FASTPATH_MAX_PKGS)
        return false;
    if (report->has_external_consumers || closure_universal ||
        consensus_risk || sealed_core)
        return false;
    return memcmp(report->cone_root, k_cfp_zero32, 32) != 0;
}

bool zcl_dev_proof_commons_fastpath_key(
    const struct zcl_commons_fastpath_report *report,
    const uint8_t build_system_id[32], const uint8_t policy_root[32],
    uint8_t out_key[32])
{
    if (!zcl_dev_proof_commons_fastpath_plan_admit(report, false, false, false))
        return false;
    if (!build_system_id || !policy_root || !out_key) return false;
    if (memcmp(build_system_id, k_cfp_zero32, 32) == 0 ||
        memcmp(policy_root, k_cfp_zero32, 32) == 0)
        return false;
    static const char domain[] = "z23.commons.fastpath.key.v1";
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)domain, sizeof(domain));
    sha3_256_write(&ctx, report->cone_root, sizeof(report->cone_root));
    sha3_256_write(&ctx, build_system_id, 32);
    sha3_256_write(&ctx, policy_root, 32);
    sha3_256_finalize(&ctx, out_key);
    return true;
}
