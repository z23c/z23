/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed volunteer run with one local preflight repair turn. */
#include "command/native_contrib_runner_priv.h"
#include "command/native_contrib_probe.h"
#include "command/native_dev_intake_contrib.h"

#include <stdio.h>
#include <string.h>

static int hex40(const char *s)
{
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 40; i++) {
        char c = s[i];
        int digit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!digit) return 0;
    }
    return s[40] == '\0';
}

static int known_driver(const char *id)
{
    size_t i;
    size_t n;
    if (!id) return 0;
    n = zcl_contrib_driver_count();
    for (i = 0; i < n; i++) {
        const char *k = zcl_contrib_driver_id_at(i);
        if (k && strcmp(k, id) == 0) return 1;
    }
    return 0;
}

static int clamp_attempts(int n)
{
    if (n <= 0) return 2;
    if (n > 2) return 2;
    return n;
}

static int timeout_of(int ms)
{
    if (ms <= 0) return 300000;
    return ms;
}

static enum zcl_contrib_run_status mark_ok(struct zcl_contrib_run_result *out)
{
    out->status = ZCL_CONTRIB_RUN_OK;
    out->error_code[0] = '\0';
    out->error_detail[0] = '\0';
    return ZCL_CONTRIB_RUN_OK;
}

static enum zcl_contrib_run_status prepare_policy(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out)
{
    char reason[64];
    if (!req->policy || !req->job || !req->maintainer_pubkey)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "bad_args",
                            "missing request field");
    if (!req->repo_root || !req->repo_root[0])
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "empty_repo",
                            "repo_root is empty");
    if (!zcl_contrib_policy_matches_job(req->policy, req->maintainer_pubkey,
                                       req->job, reason, sizeof reason))
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_POLICY_REFUSED,
                            reason[0] ? reason : "policy", "policy refused");
    if (zcl_cr_is_datadir(req->repo_root))
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_POLICY_REFUSED,
                            "canonical_datadir",
                            "repo_root looks like a datadir");
    return ZCL_CONTRIB_RUN_OK;
}

static enum zcl_contrib_run_status prepare_bins(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out,
    char *driver, size_t dcap, struct zcl_cr_paths *paths)
{
    char resolved[ZCL_CR_PATH];
    int rc;
    if (!req->driver_id || !known_driver(req->driver_id))
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "driver_id",
                            "driver id is not allowlisted");
    if (!req->driver_bin || !req->driver_bin[0])
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "driver_bin",
                            "driver_bin is empty");
    if (req->model_opt && req->model_opt[0] == '-')
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "model_opt",
                            "model must not be a flag");
    if (!hex40(req->job->base_commit))
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "base_commit",
                            "base commit is not 40 hex");
    rc = zcl_contrib_probe_resolve(req->driver_id, req->driver_bin, NULL,
                                  resolved, sizeof resolved);
    if (rc != ZCL_CONTRIB_RESOLVE_OK)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "driver_bin",
                            "driver binary rejected");
    if (strlen(resolved) + 1 > dcap)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "driver_bin",
                            "driver path too long");
    memcpy(driver, resolved, strlen(resolved) + 1);
    if (zcl_cr_resolve_git(paths->git, sizeof paths->git) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_WORKTREE_FAILED, "git_missing",
                            "git binary rejected");
    return ZCL_CONTRIB_RUN_OK;
}

static enum zcl_contrib_run_status open_tree(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out,
    struct zcl_cr_paths *paths)
{
    if (zcl_cr_scratch_open(paths, req->scratch_parent) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_WORKTREE_FAILED, "scratch",
                            "could not create scratch");
    if (zcl_cr_worktree_add(paths, req->repo_root, req->job->base_commit) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_WORKTREE_FAILED, "worktree_add",
                            "git worktree add failed");
    return ZCL_CONTRIB_RUN_OK;
}

static enum zcl_contrib_run_status scope_fail(struct zcl_contrib_run_result *out,
                                             const char *bad)
{
    const char *code = "OUT_OF_SCOPE_PATH";
    memset(&out->diff_report, 0, sizeof out->diff_report);
    if (!bad || !bad[0]) code = "BAD_PORCELAIN";
    else if (zcl_dev_intake_contrib_restricted(bad))
        code = "RESTRICTED_PATH_FORBIDDEN";
    snprintf(out->diff_report.refusal_code, sizeof out->diff_report.refusal_code,
             "%s", code);
    if (bad)
        snprintf(out->diff_report.offending_path,
                 sizeof out->diff_report.offending_path, "%s", bad);
    return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED, code,
                        bad && bad[0] ? bad : "porcelain");
}

static enum zcl_contrib_run_status publish_bundle(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out,
    const struct zcl_cr_paths *paths)
{
    size_t n = 0;
    if (zcl_cr_make_bundle(paths, req->job) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_BUNDLE_FAILED, "bundle_create",
                            "git bundle failed");
    if (zcl_cr_sha3_file(paths->bundle, ZCL_CR_BUNDLE_MAX, &n,
                         out->bundle_sha256) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_BUNDLE_FAILED, "bundle_hash",
                            "bundle hash or size rejected");
    if (n == 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_BUNDLE_FAILED, "bundle_size",
                            "bundle was empty");
    if (zcl_cr_publish_0600(paths->bundle, req->bundle_out_path) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_BUNDLE_FAILED, "bundle_publish",
                            "atomic publish failed");
    out->bundle_bytes = n;
    return mark_ok(out);
}

static enum zcl_contrib_run_status too_big(struct zcl_contrib_run_result *out)
{
    memset(&out->diff_report, 0, sizeof out->diff_report);
    snprintf(out->diff_report.refusal_code, sizeof out->diff_report.refusal_code,
             "DIFF_TOO_LARGE");
    return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED, "DIFF_TOO_LARGE",
                        "diff exceeds 256 KiB");
}

static enum zcl_contrib_run_status shield(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out,
    const struct zcl_cr_paths *paths)
{
    struct zcl_contrib_capture cap;
    char bad[ZCL_CONTRIB_PATH_MAX + 1];
    const unsigned char *diff = NULL;
    size_t n = 0;
    int rc;
    bad[0] = '\0';
    if (zcl_cr_status(paths, &cap) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED,
                            "status_failed", "git status failed");
    if (!zcl_contrib_runner_check_untracked(cap.out_buf, cap.out_len, req->job,
                                           bad, sizeof bad))
        return scope_fail(out, bad);
    if (zcl_cr_diff_file(paths) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED, "diff_failed",
                            "git diff failed");
    rc = zcl_cr_load_diff(paths->diff, &diff, &n);
    if (rc == -2) return too_big(out);
    if (rc != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED, "diff_read",
                            "could not read diff");
    if (!zcl_contrib_driver_run_preflight((const char *)diff, n, req->job,
                                         &out->diff_report))
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED,
                            out->diff_report.refusal_code,
                            out->diff_report.offending_path);
    if (zcl_cr_sha3_hex(diff, n, out->diff_sha256) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED, "hash",
                            "diff hash failed");
    out->diff_bytes = n;
    if (req->bundle_out_path && req->bundle_out_path[0])
        return publish_bundle(req, out, paths);
    return mark_ok(out);
}

static const char *driver_note(const struct zcl_contrib_capture *cap)
{
    if (!cap) return "driver exited non-zero";
    if (cap->err_len > 0 && cap->err_buf[0] != '\0') return cap->err_buf;
    if (cap->out_len > 0 && cap->out_buf[0] != '\0') return cap->out_buf;
    return "driver exited non-zero";
}

static enum zcl_contrib_run_status one_attempt(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out,
    const struct zcl_cr_paths *paths, const char *driver, int timeout, int ntry)
{
    char brief[12288];
    struct zcl_contrib_driver_env env;
    char *av[12];
    struct zcl_contrib_capture cap;
    const zcl_contrib_diff_report *prev = NULL;
    int n;
    out->attempts_used = ntry;
    if (ntry > 1) prev = &out->diff_report;
    if (!zcl_contrib_runner_format_brief(req->job, prev, ntry, brief, sizeof brief))
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "brief_overflow",
                            "brief did not fit");
    if (zcl_cr_write_0600(paths->brief, brief, strlen(brief)) != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_WORKTREE_FAILED, "brief_write",
                            "could not write brief");
    if (zcl_contrib_driver_build_envp(req->driver_id, paths->tmp, &env) < 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_DRIVER_FAILED, "env",
                            "could not build env");
    n = zcl_contrib_driver_build_argv(req->driver_id, driver, paths->wt,
                                     paths->brief, req->model_opt, av, 12);
    if (n < 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_DRIVER_FAILED, "argv",
                            "could not build argv");
    if (zcl_contrib_driver_exec_bounded(driver, av, env.envp, timeout, &cap) != 0 ||
        !cap.spawned)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_DRIVER_FAILED, "spawn",
                            "driver did not start");
    out->driver_exit_code = cap.exit_code;
    out->driver_timed_out = cap.timed_out;
    if (cap.timed_out)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_DRIVER_FAILED, "timeout",
                            "driver timed out");
    if (cap.exit_code != 0)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_DRIVER_FAILED, "driver_exit",
                            driver_note(&cap));
    return shield(req, out, paths);
}

static void finish(struct zcl_cr_paths *paths, const char *repo)
{
    zcl_cr_worktree_remove(paths, repo);
    zcl_cr_scratch_drop(paths, repo);
    zcl_cr_worktree_prune(paths, repo);
}

static int repair_ok(int attempt, int attempts, int64_t ttl)
{
    if (attempt >= attempts) return 0;
    return ttl >= 120;
}

enum zcl_contrib_run_status zcl_contrib_runner_execute(
    const struct zcl_contrib_run_request *req, struct zcl_contrib_run_result *out)
{
    struct zcl_cr_paths paths;
    char driver[ZCL_CR_PATH];
    enum zcl_contrib_run_status st;
    int attempts;
    int timeout;
    int i;
    memset(&paths, 0, sizeof paths);
    if (!out) return ZCL_CONTRIB_RUN_INVALID_INPUT;
    memset(out, 0, sizeof *out);
    if (!req)
        return zcl_cr_stamp(out, ZCL_CONTRIB_RUN_INVALID_INPUT, "bad_args",
                            "missing request");
    st = prepare_policy(req, out);
    if (st != ZCL_CONTRIB_RUN_OK) return st;
    st = prepare_bins(req, out, driver, sizeof driver, &paths);
    if (st != ZCL_CONTRIB_RUN_OK) return st;
    st = open_tree(req, out, &paths);
    if (st != ZCL_CONTRIB_RUN_OK) {
        finish(&paths, req->repo_root);
        return st;
    }
    attempts = clamp_attempts(req->max_local_attempts);
    timeout = timeout_of(req->timeout_ms);
    st = ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED;
    for (i = 1; i <= attempts; i++) {
        st = one_attempt(req, out, &paths, driver, timeout, i);
        if (st != ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED) break;
        if (!repair_ok(i, attempts, req->remaining_ttl_s)) break;
    }
    if (st == ZCL_CONTRIB_RUN_OK && out->attempts_used > 1)
        out->preflight_repaired = true;
    finish(&paths, req->repo_root);
    return out->status;
}
