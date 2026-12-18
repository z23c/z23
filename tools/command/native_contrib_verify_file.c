/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: read a verdicts JSONL file and summarize git verification. */
#include "command/native_contrib_verify.h"
#include "json/json.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>

enum { CV_SEEN_MAX = 64, CV_LINE_MAX = 4096, CV_FILE_MAX = 262144 };

struct cv_seen {
    char commit[CV_SEEN_MAX][41];
    size_t n;
};

struct cv_acc {
    char line[CV_LINE_MAX];
    size_t n;
    int overflow;
};

static int cv_seen_has(const struct cv_seen *s, const char *commit)
{
    size_t i;
    for (i = 0; i < s->n; i++) {
        if (strcmp(s->commit[i], commit) == 0) return 1;
    }
    return 0;
}

static bool cv_seen_add(struct cv_seen *s, const char *commit)
{
    if (s->n >= CV_SEEN_MAX) return false;
    if (strlen(commit) != 40) return false;
    memcpy(s->commit[s->n], commit, 41);
    s->n++;
    return true;
}

static int cv_trailer_bad(enum zcl_contrib_verify_code code)
{
    if (code == ZCL_CVER_MISSING_TRAILERS) return 1;
    if (code == ZCL_CVER_KEY_MISMATCH) return 1;
    if (code == ZCL_CVER_CARD_MISMATCH) return 1;
    if (code == ZCL_CVER_SUBMISSION_MISMATCH) return 1;
    return 0;
}

static void cv_tally(struct zcl_contrib_verify_summary *o, enum zcl_contrib_verify_code code)
{
    if (code == ZCL_CVER_OK) {
        o->verified_ok++;
        return;
    }
    if (code == ZCL_CVER_NOT_ANCESTOR) {
        o->not_ancestor++;
        return;
    }
    if (cv_trailer_bad(code)) {
        o->trailer_mismatch++;
        return;
    }
    o->parse_errors++;
}

static bool cv_parse_line(const char *line, size_t n, struct zcl_contrib_verdict *out)
{
    struct json_value doc;
    char err[64];
    bool ok;
    json_init(&doc);
    ok = json_read(&doc, line, n) &&
         zcl_contrib_verdict_parse(&doc, out, err, sizeof err);
    json_free(&doc);
    return ok;
}

static void cv_count_line(const char *repo, const char *ref, const char *line, size_t n,
                          struct cv_seen *seen, struct zcl_contrib_verify_summary *o)
{
    struct zcl_contrib_verdict v;
    if (n > 0 && line[n - 1] == '\r') n--;
    if (n == 0) return;
    o->total_lines++;
    if (!cv_parse_line(line, n, &v)) {
        o->parse_errors++;
        return;
    }
    if (v.status != ZCL_CONTRIB_STATUS_LANDED) return;
    if (cv_seen_has(seen, v.landed_commit)) {
        o->duplicate_commits++;
        return;
    }
    if (!cv_seen_add(seen, v.landed_commit)) {
        o->parse_errors++;
        return;
    }
    o->landed_checked++;
    cv_tally(o, zcl_contrib_verify_verdict_commit(repo, ref, &v));
}

static void cv_emit(struct cv_acc *a, const char *repo, const char *ref,
                    struct cv_seen *seen, struct zcl_contrib_verify_summary *o)
{
    if (a->overflow) {
        o->total_lines++;
        o->parse_errors++;
        return;
    }
    cv_count_line(repo, ref, a->line, a->n, seen, o);
}

static void cv_feed(struct cv_acc *a, const char *buf, size_t n, const char *repo,
                    const char *ref, struct cv_seen *seen,
                    struct zcl_contrib_verify_summary *o)
{
    size_t i;
    for (i = 0; i < n; i++) {
        char c = buf[i];
        if (c == '\n') {
            cv_emit(a, repo, ref, seen, o);
            a->n = 0;
            a->overflow = 0;
            continue;
        }
        if (a->overflow) continue;
        if (a->n + 2 >= sizeof a->line) {
            a->overflow = 1;
            continue;
        }
        a->line[a->n++] = c;
    }
}

static bool cv_read(struct platform_private_file *file, uint64_t size, const char *repo,
                    const char *ref, struct cv_seen *seen,
                    struct zcl_contrib_verify_summary *o)
{
    char buf[2048];
    struct cv_acc acc;
    uint64_t off = 0;
    memset(&acc, 0, sizeof acc);
    if (size > CV_FILE_MAX) return false;
    while (off < size) {
        size_t want = sizeof buf;
        uint64_t left = size - off;
        if ((uint64_t)want > left) want = (size_t)left;
        if (!platform_private_file_read_at(file, buf, want, off)) return false;
        if (memchr(buf, '\0', want)) return false;
        cv_feed(&acc, buf, want, repo, ref, seen, o);
        off += want;
    }
    if (acc.n != 0 || acc.overflow) cv_emit(&acc, repo, ref, seen, o);
    return true;
}

bool zcl_contrib_verify_verdicts_file(const char *repo_root, const char *target_ref,
                                     const char *verdicts_path,
                                     struct zcl_contrib_verify_summary *out)
{
    struct platform_private_file file;
    struct zcl_contrib_verify_summary sum;
    struct cv_seen seen;
    uint64_t size = 0;
    bool ok;
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!repo_root || repo_root[0] == '\0') return false;
    if (!verdicts_path || verdicts_path[0] == '\0') return false;
    memset(&sum, 0, sizeof sum);
    memset(&seen, 0, sizeof seen);
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(verdicts_path, &file)) return false;
    ok = platform_private_file_size(&file, &size) &&
         cv_read(&file, size, repo_root, target_ref, &seen, &sum);
    platform_private_file_close(&file);
    if (!ok) return false;
    sum.all_landed_verified = sum.parse_errors == 0 && sum.not_ancestor == 0 &&
                              sum.trailer_mismatch == 0;
    *out = sum;
    return true;
}

bool zcl_contrib_verify_summary_to_json(const struct zcl_contrib_verify_summary *s,
                                       char *out, size_t cap)
{
    int n;
    const char *flag;
    if (!s || !out || cap < 2) return false;
    flag = s->all_landed_verified ? "true" : "false";
    out[0] = '\0';
    n = snprintf(out, cap,
                 "{\"schema\":\"zcl.contrib_verify.v1\","
                 "\"total_lines\":%llu,\"landed_checked\":%llu,"
                 "\"verified_ok\":%llu,\"not_ancestor\":%llu,"
                 "\"trailer_mismatch\":%llu,\"duplicate_commits\":%llu,"
                 "\"parse_errors\":%llu,\"all_landed_verified\":%s}",
                 (unsigned long long)s->total_lines,
                 (unsigned long long)s->landed_checked,
                 (unsigned long long)s->verified_ok,
                 (unsigned long long)s->not_ancestor,
                 (unsigned long long)s->trailer_mismatch,
                 (unsigned long long)s->duplicate_commits,
                 (unsigned long long)s->parse_errors, flag);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = '\0';
        return false;
    }
    return true;
}
