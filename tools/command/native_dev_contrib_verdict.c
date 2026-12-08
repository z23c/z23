/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Fail-closed qualify-to-verdict decision, JSONL publish, and git trailers. */
#define _GNU_SOURCE
#include "command/native_dev_contrib_verdict.h"
#include "base/hex.h"
#include "json/json.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <unistd.h>
#endif
static const char k_card[] = "abcdefghijklmnopqrstuvwxyz0123456789-";
static const char k_token[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
static const char *const k_hard[] = {
    "SYMLINK_FORBIDDEN", "SUBMODULE_FORBIDDEN", "EXECUTABLE_MODE_FORBIDDEN",
    "BINARY_PATCH_FORBIDDEN", "PATH_TRAVERSAL_FORBIDDEN",
    "RESTRICTED_PATH_FORBIDDEN"
};
static const char *const k_repair[] = {
    "EMPTY_DIFF", "DIFF_TOO_LARGE", "OUT_OF_SCOPE_PATH", "NON_ASCII_ADDED_LINE",
    "PYTHON_FORBIDDEN", "TAUTOLOGICAL_ASSERT_FORBIDDEN"
};
static bool cv_fail(char *err, size_t cap, const char *why) {
    size_t n;
    if (!err || cap == 0) return false;
    n = strlen(why);
    if (n >= cap) n = cap - 1;
    memcpy(err, why, n);
    err[n] = '\0';
    return false;
}
static size_t cv_nlen(const char *s, size_t cap) {
    size_t i = 0;
    if (!s) return 0;
    while (i < cap && s[i] != '\0') i++;
    return i;
}
static bool cv_put(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!dst || cap == 0 || !src) return false;
    n = cv_nlen(src, cap);
    if (n >= cap) return false;
    memcpy(dst, src, n + 1);
    return true;
}
static bool cv_span(const char *s, size_t min_n, size_t max_n, const char *alpha) {
    size_t n, i;
    if (!s) return false;
    n = cv_nlen(s, max_n + 1);
    if (n < min_n || n > max_n) return false;
    for (i = 0; i < n; i++) if (!strchr(alpha, s[i])) return false;
    return true;
}
static bool cv_hex_field(const char *s, size_t hex_chars) {
    uint8_t raw[32];
    if (!s || hex_chars == 0 || hex_chars > 64 || (hex_chars & 1u) != 0)
        return false;
    if (cv_nlen(s, hex_chars + 1) != hex_chars) return false;
    return zcl_hex_decode_lower(s, raw, hex_chars / 2);
}
static bool cv_listed(const char *code, const char *const *list, size_t n) {
    size_t i;
    if (!code || code[0] == '\0') return false;
    for (i = 0; i < n; i++) if (strcmp(code, list[i]) == 0) return true;
    return false;
}
/* 0 empty, 1 hard security, 2 repairable diff, 3 unknown. */
static int cv_refusal_kind(const char *code) {
    char tmp[64];
    size_t n;
    if (!code) return 0;
    n = cv_nlen(code, sizeof tmp);
    if (n == 0) return 0;
    if (n >= sizeof tmp) return 3;
    memcpy(tmp, code, n);
    tmp[n] = '\0';
    if (cv_listed(tmp, k_hard, sizeof k_hard / sizeof k_hard[0])) return 1;
    if (cv_listed(tmp, k_repair, sizeof k_repair / sizeof k_repair[0])) return 2;
    return 3;
}
static const char *cv_gate_reason(const struct zcl_dev_contrib_qual_outcome *in) {
    if (in->build_rc != 0) return "BUILD_FAILED";
    if (in->test_rc != 0) return "TEST_FAILED";
    if (in->lint_fast_rc != 0) return "LINT_FAILED";
    if (in->win32_rc != 0) return "WIN32_FAILED";
    if (in->review_verdict == ZCL_CONTRIB_REVIEW_REJECT) return "REVIEW_REJECTED";
    if (in->review_verdict == ZCL_CONTRIB_REVIEW_SKIPPED) return "REVIEW_REQUIRED";
    return NULL;
}
static enum zcl_contrib_status cv_retry(int attempt, int max_attempts) {
    if (attempt < max_attempts) return ZCL_CONTRIB_STATUS_NEEDS_REPAIR;
    return ZCL_CONTRIB_STATUS_REJECTED;
}
static bool cv_land_ok(const struct zcl_dev_contrib_qual_report *diff,
                       const struct zcl_dev_contrib_qual_outcome *in,
                       char *err, size_t err_cap) {
    if (!diff->ok) return cv_fail(err, err_cap, "diff_not_ok");
    if (in->review_verdict != ZCL_CONTRIB_REVIEW_APPROVE)
        return cv_fail(err, err_cap, "review_not_approve");
    if (!cv_hex_field(in->landed_commit, 40)) return cv_fail(err, err_cap, "bad_landed_commit");
    if (in->land_seq <= 0) return cv_fail(err, err_cap, "bad_land_seq");
    if (diff->assertions_added > (size_t)INT64_MAX) return cv_fail(err, err_cap, "bad_assertions");
    return true;
}
static bool cv_args(const struct zcl_contrib_job *job,
                    const struct zcl_dev_contrib_qual_report *diff,
                    const struct zcl_dev_contrib_qual_outcome *in,
                    struct zcl_contrib_verdict *out, char *reason,
                    size_t reason_cap, char *err, size_t err_cap) {
    if (!job || !diff || !in || !out || !reason)
        return cv_fail(err, err_cap, "bad_args");
    if (reason_cap < 32u) return cv_fail(err, err_cap, "bad_reason_cap");
    reason[0] = '\0';
    return true;
}
static bool cv_scores(const struct zcl_dev_contrib_qual_outcome *in,
                      char *err, size_t cap) {
    if (in->qual_elapsed_s < 0 || in->turnaround_s < 0) return cv_fail(err, cap, "bad_elapsed");
    if (in->defects_resolved < 0 || in->commons_repros < 0) return cv_fail(err, cap, "bad_scores");
    if (in->review_verdict < ZCL_CONTRIB_REVIEW_APPROVE ||
        in->review_verdict >= ZCL_CONTRIB_REVIEW_COUNT)
        return cv_fail(err, cap, "bad_review");
    return true;
}
static bool cv_ids(const struct zcl_contrib_job *job,
                   const struct zcl_dev_contrib_qual_outcome *in,
                   char *err, size_t err_cap) {
    if (!cv_span(job->card_id, 3, 64, k_card)) return cv_fail(err, err_cap, "bad_card_id");
    if (job->max_attempts < 1 || job->max_attempts > 3)
        return cv_fail(err, err_cap, "bad_max_attempts");
    if (in->attempt < 1 || in->attempt > 5) return cv_fail(err, err_cap, "bad_attempt");
    if (!cv_hex_field(in->claimant_pubkey, 64)) return cv_fail(err, err_cap, "bad_claimant");
    if (!cv_hex_field(in->submission_sha256, 64))
        return cv_fail(err, err_cap, "bad_submission");
    if (!cv_span(in->reviewer_model, 1, 64, k_token))
        return cv_fail(err, err_cap, "bad_reviewer");
    return cv_scores(in, err, err_cap);
}
static bool cv_choose(const struct zcl_contrib_job *job,
                      const struct zcl_dev_contrib_qual_report *diff,
                      const struct zcl_dev_contrib_qual_outcome *in,
                      enum zcl_contrib_status *status, const char **reason,
                      char *err, size_t err_cap) {
    int kind = cv_refusal_kind(diff->refusal_code);
    const char *gate;
    if (kind == 1) {
        *status = ZCL_CONTRIB_STATUS_REJECTED; *reason = diff->refusal_code; return true;
    }
    if (kind == 3 || (kind == 0 && !diff->ok))
        return cv_fail(err, err_cap, "bad_refusal");
    if (kind == 2) {
        *status = cv_retry(in->attempt, job->max_attempts); *reason = diff->refusal_code;
        return true;
    }
    gate = cv_gate_reason(in);
    if (gate) {
        *status = cv_retry(in->attempt, job->max_attempts); *reason = gate; return true;
    }
    if (!cv_land_ok(diff, in, err, err_cap)) return false;
    *status = ZCL_CONTRIB_STATUS_LANDED;
    *reason = "LANDED";
    return true;
}
static bool cv_copy(struct zcl_contrib_verdict *out, const struct zcl_contrib_job *job,
                    const struct zcl_dev_contrib_qual_outcome *in) {
    if (!cv_put(out->card_id, sizeof out->card_id, job->card_id)) return false;
    if (!cv_put(out->claimant_pubkey, sizeof out->claimant_pubkey, in->claimant_pubkey))
        return false;
    if (!cv_put(out->submission_sha256, sizeof out->submission_sha256,
                in->submission_sha256))
        return false;
    if (!cv_put(out->reviewer_model, sizeof out->reviewer_model, in->reviewer_model))
        return false;
    out->attempt = in->attempt; out->build_rc = in->build_rc; out->test_rc = in->test_rc;
    out->lint_fast_rc = in->lint_fast_rc; out->win32_rc = in->win32_rc;
    out->qual_elapsed_s = in->qual_elapsed_s; out->review_verdict = in->review_verdict;
    out->turnaround_s = in->turnaround_s; out->warnings_delta = in->warnings_delta;
    return true;
}
static bool cv_apply(struct zcl_contrib_verdict *out,
                     const struct zcl_dev_contrib_qual_report *diff,
                     const struct zcl_dev_contrib_qual_outcome *in,
                     enum zcl_contrib_status status) {
    out->status = status;
    if (status != ZCL_CONTRIB_STATUS_LANDED) return true;
    if (!cv_put(out->landed_commit, sizeof out->landed_commit, in->landed_commit))
        return false;
    out->land_seq = in->land_seq; out->assertions_added = (int64_t)diff->assertions_added;
    out->defects_resolved = in->defects_resolved; out->commons_repros = in->commons_repros;
    return true;
}
static bool cv_round(const struct zcl_contrib_verdict *out, char *err, size_t err_cap) {
    struct json_value doc;
    struct zcl_contrib_verdict back;
    char why[64];
    int bad;
    json_init(&doc);
    why[0] = '\0';
    bad = !zcl_contrib_verdict_to_json(out, &doc) ||
          !zcl_contrib_verdict_parse(&doc, &back, why, sizeof why) ||
          memcmp(out, &back, sizeof *out) != 0;
    json_free(&doc);
    if (!bad) return true;
    if (why[0] == '\0') return cv_fail(err, err_cap, "verdict_round");
    return cv_fail(err, err_cap, why);
}
bool zcl_dev_contrib_build_verdict(
    const struct zcl_contrib_job *job,
    const struct zcl_dev_contrib_qual_report *diff_report,
    const struct zcl_dev_contrib_qual_outcome *in,
    struct zcl_contrib_verdict *out, char *reason_code, size_t reason_cap,
    char *err, size_t err_cap) {
    enum zcl_contrib_status status = ZCL_CONTRIB_STATUS_REJECTED;
    const char *why = NULL;
    if (!cv_args(job, diff_report, in, out, reason_code, reason_cap, err, err_cap))
        return false;
    memset(out, 0, sizeof *out);
    if (!cv_ids(job, in, err, err_cap)) return false;
    if (!cv_choose(job, diff_report, in, &status, &why, err, err_cap)) return false;
    if (!cv_copy(out, job, in) || !cv_apply(out, diff_report, in, status) ||
        !cv_put(reason_code, reason_cap, why)) {
        memset(out, 0, sizeof *out); reason_code[0] = '\0';
        return cv_fail(err, err_cap, "verdict_fill");
    }
    if (!cv_round(out, err, err_cap)) {
        memset(out, 0, sizeof *out); reason_code[0] = '\0'; return false;
    }
    if (err && err_cap) err[0] = '\0';
    return true;
}
static const char *cv_outcome(enum zcl_contrib_status status) {
    if (status == ZCL_CONTRIB_STATUS_LANDED) return "landed";
    if (status == ZCL_CONTRIB_STATUS_REJECTED) return "rejected";
    if (status == ZCL_CONTRIB_STATUS_NEEDS_REPAIR) return "needs_changes";
    return NULL;
}
static bool cv_reason_ok(const char *code) {
    static const char ok[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    size_t n, i;
    if (!code) return false;
    n = cv_nlen(code, 65);
    if (n < 1 || n > 64) return false;
    for (i = 0; i < n; i++) if (!strchr(ok, code[i])) return false;
    return true;
}
static bool cv_line_clean(const char *s, size_t n) {
    size_t i;
    if (!s) return false;
    for (i = 0; i < n; i++)
        if (s[i] == '\n' || s[i] == '\r' || s[i] == '\0') return false;
    if (s[n] != '\0') return false;
    return true;
}
static bool cv_extras(struct json_value *doc, int64_t decided_at, const char *reason,
                      const char *key, const char *outcome) {
    if (!json_push_kv_int(doc, "decided_at_unix", decided_at)) return false;
    if (!json_push_kv_str(doc, "reason_code", reason)) return false;
    if (!json_push_kv_str(doc, "contributor_key", key)) return false;
    return json_push_kv_str(doc, "outcome", outcome);
}
static bool cv_json_line(const struct zcl_contrib_verdict *verdict, int64_t decided_at,
                         const char *reason, char *buf, size_t cap,
                         char *err, size_t err_cap) {
    struct json_value doc;
    const char *outcome;
    size_t n;
    json_init(&doc);
    if (!verdict || !buf) { json_free(&doc); return cv_fail(err, err_cap, "bad_args"); }
    outcome = cv_outcome(verdict->status);
    if (!outcome || decided_at < 0 || !cv_reason_ok(reason)) {
        json_free(&doc); return cv_fail(err, err_cap, "bad_jsonl_meta");
    }
    if (!zcl_contrib_verdict_to_json(verdict, &doc) ||
        !cv_extras(&doc, decided_at, reason, verdict->claimant_pubkey, outcome)) {
        json_free(&doc); return cv_fail(err, err_cap, "verdict_emit");
    }
    n = json_write(&doc, buf, cap);
    json_free(&doc);
    if (n == 0 || n >= cap || n + 1 >= cap)
        return cv_fail(err, err_cap, "jsonl_size");
    if (!cv_line_clean(buf, n)) return cv_fail(err, err_cap, "jsonl_bytes");
    buf[n] = '\n';
    buf[n + 1] = '\0';
    return true;
}
static int cv_write(int fd, const char *buf, size_t n) {
#if defined(_WIN32)
    unsigned chunk = n > 0x7fffffffu ? 0x7fffffffu : (unsigned)n;
    return _write(fd, buf, chunk);
#else
    if (n > (size_t)INT_MAX) return -1;
    return (int)write(fd, buf, n);
#endif
}
static bool cv_write_all(int fd, const char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        int w = cv_write(fd, buf + off, n - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return false;
        off += (size_t)w;
    }
    return true;
}
static bool cv_sync(int fd) {
    int rc;
    do {
#if defined(_WIN32)
        rc = _commit(fd);
#else
        rc = fsync(fd);
#endif
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
}
#if defined(_WIN32)
static bool cv_blocked(const char *path) {
    DWORD a = GetFileAttributesA(path);
    if (a == INVALID_FILE_ATTRIBUTES) return false;
    if ((a & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return true;
    if ((a & FILE_ATTRIBUTE_DIRECTORY) != 0) return true;
    return false;
}
static int cv_open_append(const char *path, char *err, size_t err_cap) {
    struct stat st;
    int fd;
    if (cv_blocked(path)) return cv_fail(err, err_cap, "not_regular"), -1;
    fd = open(path, O_CREAT | O_APPEND | O_WRONLY | _O_BINARY, 0600);
    if (fd < 0) return cv_fail(err, err_cap, "open_failed"), -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd); return cv_fail(err, err_cap, "not_regular"), -1;
    }
    return fd;
}
#else
static int cv_open_append(const char *path, char *err, size_t err_cap) {
    struct stat st;
    int fd;
    if (lstat(path, &st) == 0 && !S_ISREG(st.st_mode))
        return cv_fail(err, err_cap, "not_regular"), -1;
    fd = open(path, O_CREAT | O_APPEND | O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) return cv_fail(err, err_cap, "open_failed"), -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd); return cv_fail(err, err_cap, "not_regular"), -1;
    }
    if (fchmod(fd, 0600) != 0) {
        close(fd); return cv_fail(err, err_cap, "mode_failed"), -1;
    }
    return fd;
}
#endif
static bool cv_store(const char *path, const char *line, char *err, size_t err_cap) {
    int fd = cv_open_append(path, err, err_cap);
    bool ok;
    if (fd < 0) return false;
    ok = cv_write_all(fd, line, strlen(line)) && cv_sync(fd);
    if (close(fd) != 0) ok = false;
    if (!ok) return cv_fail(err, err_cap, "write_failed");
    if (err && err_cap) err[0] = '\0';
    return true;
}
bool zcl_dev_contrib_append_verdict_jsonl(
    const char *verdicts_path, const struct zcl_contrib_verdict *verdict,
    int64_t decided_at_unix, const char *reason_code, char *err, size_t err_cap) {
    char line[4096];
    if (!verdicts_path || verdicts_path[0] == '\0' || !verdict)
        return cv_fail(err, err_cap, "bad_args");
    if (!cv_json_line(verdict, decided_at_unix, reason_code, line, sizeof line,
                      err, err_cap))
        return false;
    return cv_store(verdicts_path, line, err, err_cap);
}
bool zcl_dev_contrib_append_raw_jsonl(const char *path, const char *line,
                                      char *err, size_t err_cap) {
    size_t n, i;
    if (!path || path[0] == '\0' || !line) return cv_fail(err, err_cap, "bad_args");
    n = strlen(line);
    if (n < 2 || n >= 8192 || line[n - 1] != '\n')
        return cv_fail(err, err_cap, "jsonl_bytes");
    for (i = 0; i + 1 < n; i++)
        if (line[i] == '\n' || line[i] == '\r' || line[i] == '\0')
            return cv_fail(err, err_cap, "jsonl_bytes");
    return cv_store(path, line, err, err_cap);
}
static size_t cv_sanitize(const char *src, char *dst, size_t cap) {
    size_t n = 0, i;
    if (!src || cap == 0) return 0;
    for (i = 0; src[i] != '\0' && n + 1 < cap; i++)
        if (strchr(k_token, src[i])) dst[n++] = src[i];
    dst[n] = '\0';
    return n;
}
static bool cv_key16(const struct zcl_contrib_verdict *v, char *out, size_t cap) {
    if (!cv_hex_field(v->claimant_pubkey, 64) || cap < 17) return false;
    memcpy(out, v->claimant_pubkey, 16);
    out[16] = '\0';
    return true;
}
static bool cv_trailer_body(const struct zcl_contrib_verdict *v, char *out,
                            size_t cap, size_t *used) {
    char key[17];
    int n;
    if (!cv_key16(v, key, sizeof key)) return false;
    if (!cv_span(v->card_id, 3, 64, k_card)) return false;
    if (!cv_hex_field(v->submission_sha256, 64)) return false;
    n = snprintf(out, cap, "Z23-Contrib-Key: %s\nZ23-Card: %s\n"
                 "Z23-Submission-Sha256: %s\n", key, v->card_id, v->submission_sha256);
    if (n < 0 || (size_t)n >= cap) return false;
    *used = (size_t)n;
    return true;
}
static bool cv_trailer_reviewer(const char *who, char *out, size_t cap, size_t used) {
    char clean[ZCL_CONTRIB_ID_MAX + 1];
    int n;
    size_t room;
    if (cv_sanitize(who, clean, sizeof clean) == 0) return true;
    if (used >= cap) return false;
    room = cap - used;
    n = snprintf(out + used, room, "Z23-Reviewer: %s\n", clean);
    if (n < 0 || (size_t)n >= room) return false;
    return true;
}
static const char *cv_reviewer_src(const struct zcl_contrib_verdict *v,
                                   const char *trailer) {
    if (trailer && trailer[0] != '\0') return trailer;
    return v->reviewer_model;
}
bool zcl_dev_contrib_format_commit_trailers(
    const struct zcl_contrib_verdict *verdict, const char *reviewer_trailer,
    char *out, size_t cap) {
    size_t used = 0;
    if (!verdict || !out || cap == 0) return false;
    out[0] = '\0';
    if (verdict->status != ZCL_CONTRIB_STATUS_LANDED) return false;
    if (!cv_trailer_body(verdict, out, cap, &used) ||
        !cv_trailer_reviewer(cv_reviewer_src(verdict, reviewer_trailer), out, cap, used)) {
        out[0] = '\0'; return false;
    }
    return true;
}
