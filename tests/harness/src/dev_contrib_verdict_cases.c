/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: qualify-to-verdict, JSONL publish, and trailer cases. */
#include "test/test_core.h"
#include "command/native_dev_contrib_verdict.h"
#include "json/json.h"
#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char k_pub[] =
    "0123456789abcdef" "0000000000000000" "0000000000000000" "0000000000000000";
static const char k_sha[] =
    "fedcba9876543210" "aaaaaaaaaaaaaaaa" "aaaaaaaaaaaaaaaa" "aaaaaaaaaaaaaaaa";
static const char k_commit[] = "aaaaaaaaaaaaaaaaaaaa" "aaaaaaaaaaaaaaaaaaaa";
static const char k_trail[] =
    "Z23-Contrib-Key: 0123456789abcdef\n"
    "Z23-Card: slice-3b\n"
    "Z23-Submission-Sha256: "
    "fedcba9876543210aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
    "Z23-Reviewer: grok-4.7\n";
static_assert(sizeof k_pub == 65, "pubkey hex");
static_assert(sizeof k_sha == 65, "submission hex");
static_assert(sizeof k_commit == 41, "commit hex");

static void vc_fill_job(struct zcl_contrib_job *job, int max_attempts) {
    memset(job, 0, sizeof *job);
    memcpy(job->card_id, "slice-3b", 9);
    job->max_attempts = max_attempts;
}

static void vc_fill_in(struct zcl_dev_contrib_qual_outcome *in) {
    memset(in, 0, sizeof *in);
    memcpy(in->claimant_pubkey, k_pub, sizeof k_pub);
    memcpy(in->submission_sha256, k_sha, sizeof k_sha);
    memcpy(in->landed_commit, k_commit, sizeof k_commit);
    memcpy(in->reviewer_model, "grok-4.7", 9);
    in->attempt = 1;
    in->review_verdict = ZCL_CONTRIB_REVIEW_APPROVE;
    in->land_seq = 7;
    in->qual_elapsed_s = 3;
    in->turnaround_s = 9;
    in->defects_resolved = 2;
    in->commons_repros = 1;
    in->warnings_delta = -3;
}

static int vc_roundtrip(const struct zcl_contrib_verdict *o) {
    struct json_value doc;
    struct zcl_contrib_verdict back;
    char err[64];
    int bad;
    json_init(&doc);
    bad = !zcl_contrib_verdict_to_json(o, &doc) ||
          !zcl_contrib_verdict_parse(&doc, &back, err, sizeof err) ||
          memcmp(o, &back, sizeof *o) != 0;
    json_free(&doc);
    if (bad) printf("roundtrip %s\n", err);
    return bad ? 1 : 0;
}

static int vc_build_kind(struct zcl_contrib_verdict *out, int kind) {
    struct zcl_contrib_job job;
    struct zcl_dev_contrib_qual_report diff;
    struct zcl_dev_contrib_qual_outcome in;
    char reason[64], err[96];
    vc_fill_job(&job, 3);
    vc_fill_in(&in);
    memset(&diff, 0, sizeof diff);
    if (kind == 0) { diff.ok = true; diff.assertions_added = 4; }
    else if (kind == 1) memcpy(diff.refusal_code, "SYMLINK_FORBIDDEN", 18);
    else memcpy(diff.refusal_code, "OUT_OF_SCOPE_PATH", 18);
    if (!zcl_dev_contrib_build_verdict(&job, &diff, &in, out, reason, sizeof reason,
                                       err, sizeof err)) {
        printf("build kind %d: %s\n", kind, err);
        return 1;
    }
    if (kind == 0 && strcmp(reason, "LANDED") != 0) return 1;
    return 0;
}

static int vc_landed(void) {
    struct zcl_contrib_verdict out;
    if (vc_build_kind(&out, 0)) return 1;
    if (out.status != ZCL_CONTRIB_STATUS_LANDED) return 1;
    if (strcmp(out.landed_commit, k_commit) != 0 || out.land_seq != 7) return 1;
    if (out.assertions_added != 4 || out.defects_resolved != 2) return 1;
    if (out.commons_repros != 1 || out.warnings_delta != -3) return 1;
    if (out.turnaround_s != 9 || out.qual_elapsed_s != 3) return 1;
    return vc_roundtrip(&out);
}

struct vc_row {
    const char *code;
    int build_rc, test_rc, lint_rc, win_rc, review, attempt, max_attempts, want;
    const char *reason;
};

static int vc_one(const struct vc_row *row) {
    struct zcl_contrib_job job;
    struct zcl_dev_contrib_qual_report diff;
    struct zcl_dev_contrib_qual_outcome in;
    struct zcl_contrib_verdict out;
    char reason[64], err[96];
    vc_fill_job(&job, row->max_attempts);
    vc_fill_in(&in);
    memset(&diff, 0, sizeof diff);
    diff.assertions_added = 9;
    in.attempt = row->attempt;
    in.build_rc = row->build_rc;
    in.test_rc = row->test_rc;
    in.lint_fast_rc = row->lint_rc;
    in.win32_rc = row->win_rc;
    in.review_verdict = (enum zcl_contrib_review)row->review;
    in.defects_resolved = 5;
    in.commons_repros = 6;
    if (row->code) {
        size_t n = strlen(row->code);
        if (n >= sizeof diff.refusal_code) return 1;
        memcpy(diff.refusal_code, row->code, n + 1);
    } else diff.ok = true;
    if (!zcl_dev_contrib_build_verdict(&job, &diff, &in, &out, reason, sizeof reason,
                                       err, sizeof err)) {
        printf("row build %s\n", err);
        return 1;
    }
    if ((int)out.status != row->want || strcmp(reason, row->reason) != 0) {
        printf("want %d %s got %d %s\n", row->want, row->reason, (int)out.status, reason);
        return 1;
    }
    if (out.land_seq != 0 || out.landed_commit[0] != '\0') return 1;
    if (out.assertions_added || out.defects_resolved || out.commons_repros) return 1;
    if (out.warnings_delta != -3 || out.turnaround_s != 9) return 1;
    return vc_roundtrip(&out);
}

static const struct vc_row k_rows[] = {
    {"RESTRICTED_PATH_FORBIDDEN", 0, 0, 0, 0, 0, 1, 3, 1, "RESTRICTED_PATH_FORBIDDEN"},
    {"SYMLINK_FORBIDDEN", 0, 0, 0, 0, 0, 1, 3, 1, "SYMLINK_FORBIDDEN"},
    {"OUT_OF_SCOPE_PATH", 0, 0, 0, 0, 0, 1, 3, 0, "OUT_OF_SCOPE_PATH"},
    {"OUT_OF_SCOPE_PATH", 0, 0, 0, 0, 0, 3, 3, 1, "OUT_OF_SCOPE_PATH"},
    {NULL, 0, 1, 0, 0, 0, 1, 3, 0, "TEST_FAILED"},
    {NULL, 0, 1, 0, 0, 0, 3, 3, 1, "TEST_FAILED"},
    {NULL, 0, 0, 0, 0, 1, 1, 3, 0, "REVIEW_REJECTED"},
    {NULL, 0, 0, 0, 0, 1, 3, 3, 1, "REVIEW_REJECTED"},
    {NULL, 1, 0, 0, 0, 0, 1, 3, 0, "BUILD_FAILED"},
    {NULL, 0, 0, 1, 0, 0, 1, 3, 0, "LINT_FAILED"},
    {NULL, 0, 0, 0, 1, 0, 1, 3, 0, "WIN32_FAILED"},
    {NULL, 0, 0, 0, 0, 2, 1, 3, 0, "REVIEW_REQUIRED"},
};

static int vc_rows(void) {
    size_t i;
    for (i = 0; i < sizeof k_rows / sizeof k_rows[0]; i++)
        if (vc_one(&k_rows[i])) return 1;
    return 0;
}

static int vc_bad_land(const char *commit, int64_t seq) {
    struct zcl_contrib_job job;
    struct zcl_dev_contrib_qual_report diff;
    struct zcl_dev_contrib_qual_outcome in;
    struct zcl_contrib_verdict out;
    char reason[64], err[96];
    size_t n;
    vc_fill_job(&job, 3);
    vc_fill_in(&in);
    memset(&diff, 0, sizeof diff);
    diff.ok = true;
    diff.assertions_added = 4;
    memset(in.landed_commit, 0, sizeof in.landed_commit);
    if (commit && commit[0]) {
        n = strlen(commit);
        if (n >= sizeof in.landed_commit) n = sizeof in.landed_commit - 1;
        memcpy(in.landed_commit, commit, n);
    }
    in.land_seq = seq;
    if (zcl_dev_contrib_build_verdict(&job, &diff, &in, &out, reason, sizeof reason,
                                      err, sizeof err))
        return 1;
    if (err[0] == '\0') return 1;
    return 0;
}

static int vc_bad_lands(void) {
    char upper[41];
    memset(upper, 'A', 40);
    upper[40] = '\0';
    if (vc_bad_land("", 7) || vc_bad_land(upper, 7) || vc_bad_land("abcd", 7)) return 1;
    if (vc_bad_land(k_commit, 0) || vc_bad_land(k_commit, -1)) return 1;
    return 0;
}

static int vc_trailers(void) {
    struct zcl_contrib_verdict v;
    char out[512];
    if (vc_build_kind(&v, 0)) return 1;
    if (!zcl_dev_contrib_format_commit_trailers(&v, "grok-4.7", out, sizeof out)) return 1;
    if (strcmp(out, k_trail) != 0) { printf("trail [%s]\n", out); return 1; }
    if (!zcl_dev_contrib_format_commit_trailers(&v, NULL, out, sizeof out)) return 1;
    if (strcmp(out, k_trail) != 0) return 1;
    v.status = ZCL_CONTRIB_STATUS_REJECTED;
    if (zcl_dev_contrib_format_commit_trailers(&v, "grok-4.7", out, sizeof out)) return 1;
    if (out[0] != '\0') return 1;
    v.status = ZCL_CONTRIB_STATUS_NEEDS_REPAIR;
    if (zcl_dev_contrib_format_commit_trailers(&v, "grok-4.7", out, sizeof out)) return 1;
    return 0;
}

#if !defined(_WIN32)
static const char *const k_keys[] = {
    "card_id", "claimant_pubkey", "submission_sha256", "attempt", "status",
    "build_rc", "test_rc", "lint_fast_rc", "win32_rc", "qual_elapsed_s",
    "review_verdict", "reviewer_model", "landed_commit", "land_seq",
    "turnaround_s", "assertions_added", "defects_resolved", "commons_repros",
    "warnings_delta"
};

static bool json_parse(struct json_value *v, const char *raw, size_t len) {
    return json_read(v, raw, len);
}

static int vc_project(const struct json_value *src, struct json_value *dst) {
    size_t i;
    json_set_object(dst);
    for (i = 0; i < sizeof k_keys / sizeof k_keys[0]; i++) {
        struct json_value child;
        const struct json_value *got;
        json_init(&child);
        got = json_get(src, k_keys[i]);
        if (!got || !json_copy_checked(&child, got) ||
            !json_push_kv(dst, k_keys[i], &child)) {
            json_free(&child);
            return 1;
        }
        json_free(&child);
    }
    return 0;
}

static int vc_extra(const struct json_value *doc, const char *outcome, int64_t when,
                    const char *reason, const char *key) {
    const char *s = json_get_str(json_get(doc, "outcome"));
    if (!s || strcmp(s, outcome) != 0) return 1;
    if (json_get_int(json_get(doc, "decided_at_unix")) != when) return 1;
    s = json_get_str(json_get(doc, "reason_code"));
    if (!s || strcmp(s, reason) != 0) return 1;
    s = json_get_str(json_get(doc, "contributor_key"));
    if (!s || strcmp(s, key) != 0) return 1;
    return 0;
}

static int vc_line_ok(const char *line, size_t n, const char *outcome, int64_t when,
                      const char *reason, const char *key) {
    struct json_value doc;
    struct json_value slim;
    struct zcl_contrib_verdict back;
    char err[64];
    int bad;
    json_init(&doc);
    json_init(&slim);
    bad = !json_parse(&doc, line, n) || vc_extra(&doc, outcome, when, reason, key) ||
          vc_project(&doc, &slim) ||
          !zcl_contrib_verdict_parse(&slim, &back, err, sizeof err);
    json_free(&doc);
    json_free(&slim);
    if (bad) printf("jsonl line %s\n", err);
    return bad ? 1 : 0;
}

static int vc_mkdir_tmp(char *dir, size_t cap) {
    char cwd[512];
    int n;
    if (!getcwd(cwd, sizeof cwd)) return 1;
    n = snprintf(dir, cap, "%s/test-tmp", cwd);
    if (n < 0 || n >= (int)cap) return 1;
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) return 1;
    n = snprintf(dir, cap, "%s/test-tmp/cv-XXXXXX", cwd);
    if (n < 0 || n >= (int)cap || !mkdtemp(dir)) return 1;
    return 0;
}

static int vc_read(const char *path, char *buf, size_t cap, size_t *n) {
    struct stat st;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    size_t used = 0;
    if (fd < 0) return 1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return 1; }
    while (used + 1 < cap) {
        ssize_t r = read(fd, buf + used, cap - 1 - used);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        used += (size_t)r;
    }
    close(fd);
    buf[used] = '\0';
    *n = used;
    return used + 1 >= cap ? 1 : 0;
}

static int vc_nth(const char *buf, size_t n, int index, const char **start, size_t *len) {
    size_t i = 0;
    int seen = 0;
    while (i < n) {
        size_t b = i;
        while (i < n && buf[i] != '\n') i++;
        if (seen == index) { *start = buf + b; *len = i - b; return 0; }
        seen++;
        if (i < n && buf[i] == '\n') i++;
    }
    return 1;
}

static int vc_mode(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 1;
    if ((st.st_mode & 0777) != 0600) return 1;
    return 0;
}

static int vc_append3(const char *path, const struct zcl_contrib_verdict *a,
                      const struct zcl_contrib_verdict *b,
                      const struct zcl_contrib_verdict *c) {
    char err[96];
    if (!zcl_dev_contrib_append_verdict_jsonl(path, a, 1700000001, "LANDED", err, sizeof err))
        return 1;
    if (!zcl_dev_contrib_append_verdict_jsonl(path, b, 1700000002, "SYMLINK_FORBIDDEN",
                                              err, sizeof err))
        return 1;
    if (!zcl_dev_contrib_append_verdict_jsonl(path, c, 1700000003, "OUT_OF_SCOPE_PATH",
                                              err, sizeof err))
        return 1;
    return 0;
}

static int vc_three(const char *buf, size_t n, const char *key) {
    const char *line;
    size_t len;
    if (vc_nth(buf, n, 0, &line, &len) ||
        vc_line_ok(line, len, "landed", 1700000001, "LANDED", key))
        return 1;
    if (vc_nth(buf, n, 1, &line, &len) ||
        vc_line_ok(line, len, "rejected", 1700000002, "SYMLINK_FORBIDDEN", key))
        return 1;
    if (vc_nth(buf, n, 2, &line, &len) ||
        vc_line_ok(line, len, "needs_changes", 1700000003, "OUT_OF_SCOPE_PATH", key))
        return 1;
    return 0;
}

static int vc_symlink_refused(const char *dir, const char *path,
                              const struct zcl_contrib_verdict *a) {
    char linkp[640], err[96];
    struct stat before, after;
    int n = snprintf(linkp, sizeof linkp, "%s/alias", dir);
    if (n < 0 || n >= (int)sizeof linkp) return 1;
    if (lstat(path, &before) != 0 || symlink(path, linkp) != 0) return 1;
    if (zcl_dev_contrib_append_verdict_jsonl(linkp, a, 1700000001, "LANDED", err, sizeof err)) {
        unlink(linkp);
        return 1;
    }
    if (lstat(path, &after) != 0 || after.st_size != before.st_size) {
        unlink(linkp);
        return 1;
    }
    unlink(linkp);
    return 0;
}

static int vc_jsonl(void) {
    char dir[512], path[640], buf[16384];
    size_t n = 0;
    struct zcl_contrib_verdict a, b, c;
    int nw, rc = 1;
    path[0] = '\0';
    if (vc_mkdir_tmp(dir, sizeof dir)) return 1;
    nw = snprintf(path, sizeof path, "%s/verdicts.jsonl", dir);
    if (nw < 0 || nw >= (int)sizeof path) goto done;
    if (vc_build_kind(&a, 0) || vc_build_kind(&b, 1) || vc_build_kind(&c, 2)) goto done;
    if (vc_append3(path, &a, &b, &c) || vc_mode(path)) goto done;
    if (vc_read(path, buf, sizeof buf, &n) || vc_three(buf, n, a.claimant_pubkey)) goto done;
    if (vc_symlink_refused(dir, path, &a)) goto done;
    rc = 0;
done:
    if (path[0]) unlink(path);
    rmdir(dir);
    return rc;
}
#else
static int vc_jsonl(void) { return 0; }
#endif

static int vc_case_landed(void) {
    int failures = 0;
    TEST_CASE("verdict landed round trip") { ASSERT(vc_landed() == 0); } TEST_END
    return failures;
}
static int vc_case_rows(void) {
    int failures = 0;
    TEST_CASE("verdict hard and repairable") { ASSERT(vc_rows() == 0); } TEST_END
    return failures;
}
static int vc_case_shape(void) {
    int failures = 0;
    TEST_CASE("verdict land shape fails closed") { ASSERT(vc_bad_lands() == 0); } TEST_END
    return failures;
}
static int vc_case_jsonl(void) {
    int failures = 0;
    TEST_CASE("verdict jsonl append") { ASSERT(vc_jsonl() == 0); } TEST_END
    return failures;
}
static int vc_case_trailers(void) {
    int failures = 0;
    TEST_CASE("verdict commit trailers") { ASSERT(vc_trailers() == 0); } TEST_END
    return failures;
}

int dev_contrib_verdict_cases(void) {
    int failures = 0;
    failures += vc_case_landed();
    failures += vc_case_rows();
    failures += vc_case_shape();
    failures += vc_case_jsonl();
    failures += vc_case_trailers();
    return failures;
}
