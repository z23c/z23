/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove git-ancestor and commit-trailer verdict checks. */
#include "test/test_core.h"
#include "command/native_contrib_verify.h"
#include "command/native_contrib_probe.h"
#include "command/native_contrib_spawn.h"
#include "command/native_dev_contrib_verdict.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <unistd.h>
#endif

static const char k_pub[] =
    "0123456789abcdef" "0123456789abcdef" "0123456789abcdef" "0123456789abcdef";
static const char k_sha[] =
    "fedcba9876543210" "fedcba9876543210" "fedcba9876543210" "fedcba9876543210";
static const char k_commit[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static_assert(sizeof k_pub == 65, "pubkey");
static_assert(sizeof k_sha == 65, "submission");
static_assert(sizeof k_commit == 41, "commit");

static void gv_base(struct zcl_contrib_verdict *v, const char *commit)
{
    memset(v, 0, sizeof *v);
    memcpy(v->card_id, "slice-4b", 9);
    memcpy(v->claimant_pubkey, k_pub, sizeof k_pub);
    memcpy(v->submission_sha256, k_sha, sizeof k_sha);
    memcpy(v->reviewer_model, "grok-4.7", 9);
    if (commit) memcpy(v->landed_commit, commit, 41);
    v->attempt = 1;
    v->status = ZCL_CONTRIB_STATUS_LANDED;
    v->review_verdict = ZCL_CONTRIB_REVIEW_APPROVE;
    v->qual_elapsed_s = 1;
    v->land_seq = 1;
    v->turnaround_s = 1;
    v->assertions_added = 1;
}

static int gv_msg(char *dst, size_t cap, const char *body)
{
    int n = snprintf(dst, cap, "land slice\n\n%s", body);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static int gv_parser_ok(void)
{
    char key[17], card[65], sub[65], msg[512], dup[512];
    if (gv_msg(msg, sizeof msg,
               "Z23-Contrib-Key: 0123456789abcdef\n"
               "Z23-Card: slice-4b\n"
               "Z23-Submission-Sha256: fedcba9876543210fedcba9876543210"
               "fedcba9876543210fedcba9876543210\n"
               "Z23-Reviewer: grok-4.7\n"))
        return 1;
    if (!zcl_contrib_parse_commit_trailers(msg, key, card, sub)) return 2;
    if (strcmp(key, "0123456789abcdef") != 0 || strcmp(card, "slice-4b") != 0) return 3;
    if (strcmp(sub, k_sha) != 0) return 4;
    if (gv_msg(msg, sizeof msg, "Z23-Contrib-Key: 0123456789abcdef\nZ23-Card: slice-4b\n"))
        return 5;
    if (!zcl_contrib_parse_commit_trailers(msg, key, card, sub) || sub[0] != '\0') return 6;
    if (gv_msg(dup, sizeof dup,
               "Z23-Contrib-Key: 0123456789abcdef\n"
               "Z23-Contrib-Key: 0123456789abcdef\n"
               "Z23-Card: slice-4b\n"))
        return 7;
    if (!zcl_contrib_parse_commit_trailers(dup, key, card, sub)) return 8;
    return 0;
}

static int gv_parser_bad(void)
{
    char key[17], card[65], sub[65], msg[512];
    if (gv_msg(msg, sizeof msg,
               "Z23-Contrib-Key: 0123456789abcdef\n"
               "Z23-Contrib-Key: ffffffffffffffff\n"
               "Z23-Card: slice-4b\n"))
        return 9;
    if (zcl_contrib_parse_commit_trailers(msg, key, card, sub)) return 10;
    if (gv_msg(msg, sizeof msg, "Z23-Contrib-Key: 0123456789ABCDEF\nZ23-Card: slice-4b\n"))
        return 11;
    if (zcl_contrib_parse_commit_trailers(msg, key, card, sub)) return 12;
    if (gv_msg(msg, sizeof msg, "Z23-Card: slice-4b\n")) return 13;
    if (zcl_contrib_parse_commit_trailers(msg, key, card, sub)) return 14;
    if (zcl_contrib_parse_commit_trailers(NULL, key, card, sub)) return 15;
    return 0;
}

static int gv_case_parser(void)
{
    int failures = 0;
    int rc;
    TEST_CASE("commit trailer parser rejects conflicts") {
        rc = gv_parser_ok();
        if (!rc) rc = gv_parser_bad();
        if (rc) printf("parser rc %d\n", rc);
        ASSERT_EQ(rc, 0);
    } TEST_END
    return failures;
}

static int gv_case_json(void)
{
    int failures = 0;
    struct zcl_contrib_verify_summary s;
    char buf[512];
    TEST_CASE("verify summary json") {
        memset(&s, 0, sizeof s);
        s.total_lines = 4;
        s.landed_checked = 1;
        s.verified_ok = 1;
        s.duplicate_commits = 1;
        s.all_landed_verified = true;
        ASSERT(zcl_contrib_verify_summary_to_json(&s, buf, sizeof buf));
        ASSERT(strstr(buf, "\"schema\":\"zcl.contrib_verify.v1\""));
        ASSERT(strstr(buf, "\"total_lines\":4"));
        ASSERT(strstr(buf, "\"verified_ok\":1"));
        ASSERT(strstr(buf, "\"duplicate_commits\":1"));
        ASSERT(strstr(buf, "\"all_landed_verified\":true"));
        s.all_landed_verified = false;
        s.parse_errors = 2;
        ASSERT(zcl_contrib_verify_summary_to_json(&s, buf, sizeof buf));
        ASSERT(strstr(buf, "\"parse_errors\":2"));
        ASSERT(strstr(buf, "\"all_landed_verified\":false"));
        ASSERT(!zcl_contrib_verify_summary_to_json(&s, buf, 8));
        ASSERT(!zcl_contrib_verify_summary_to_json(NULL, buf, sizeof buf));
    } TEST_END
    return failures;
}

static int gv_case_closed(void)
{
    int failures = 0;
    char dir[512], bad[640];
    struct zcl_contrib_verdict v;
    enum zcl_contrib_verify_code code;
    TEST_CASE("verify refuses unlanded, bad commit, and ref injection") {
        gv_base(&v, k_commit);
        v.status = ZCL_CONTRIB_STATUS_NEEDS_REPAIR;
        v.landed_commit[0] = '\0';
        code = zcl_contrib_verify_verdict_commit(NULL, NULL, &v);
        ASSERT_EQ(code, ZCL_CVER_NOT_LANDED);
        gv_base(&v, "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz");
        code = zcl_contrib_verify_verdict_commit(NULL, "HEAD", &v);
        ASSERT_EQ(code, ZCL_CVER_INVALID_COMMIT);
        gv_base(&v, k_commit);
        v.claimant_pubkey[0] = 'Z';
        code = zcl_contrib_verify_verdict_commit(NULL, "HEAD", &v);
        ASSERT_EQ(code, ZCL_CVER_KEY_MISMATCH);
        ASSERT(test_mkdtemp(dir, sizeof dir, "cver") != NULL);
        gv_base(&v, k_commit);
        code = zcl_contrib_verify_verdict_commit(dir, "--exec=id", &v);
        ASSERT_EQ(code, ZCL_CVER_GIT_ERROR);
        code = zcl_contrib_verify_verdict_commit(dir, "HEAD@{0}", &v);
        ASSERT_EQ(code, ZCL_CVER_GIT_ERROR);
        code = zcl_contrib_verify_verdict_commit(dir, "refs/../main", &v);
        ASSERT_EQ(code, ZCL_CVER_GIT_ERROR);
        ASSERT(snprintf(bad, sizeof bad, "%s/../nope", dir) > 0);
        code = zcl_contrib_verify_verdict_commit(bad, "HEAD", &v);
        ASSERT_EQ(code, ZCL_CVER_GIT_ERROR);
        code = zcl_contrib_verify_verdict_commit(dir, "-HEAD", &v);
        ASSERT_EQ(code, ZCL_CVER_GIT_ERROR);
    } TEST_END
    return failures;
}

#if !defined(_WIN32)
static int gv_exec(const char *git, char *const argv[], struct zcl_contrib_capture *cap)
{
    char path[1200];
    char *env[6];
    const char *base = getenv("PATH");
    if (!base || !base[0]) base = "/usr/bin:/bin";
    snprintf(path, sizeof path, "PATH=%s", base);
    env[0] = path;
    env[1] = "GIT_CONFIG_NOSYSTEM=1";
    env[2] = "GIT_CONFIG_GLOBAL=/dev/null";
    env[3] = "LC_ALL=C";
    env[4] = "GIT_TERMINAL_PROMPT=0";
    env[5] = NULL;
    if (zcl_contrib_spawn_capture(git, argv, env, 20000, cap) != 0) return 1;
    if (!cap->spawned || cap->timed_out || cap->exit_code != 0) return 1;
    return 0;
}

static int gv_run(const char *git, char *const argv[])
{
    struct zcl_contrib_capture cap;
    if (gv_exec(git, argv, &cap)) {
        printf("git rc=%d err=%s out=%s\n", cap.exit_code, cap.err_buf, cap.out_buf);
        return 1;
    }
    return 0;
}

static int gv_init(const char *git, const char *repo)
{
    char *argv[] = { (char *)git, "-c", "init.defaultBranch=main", "init", "-q",
                     "-b", "main", (char *)repo, NULL };
    return gv_run(git, argv);
}

static int gv_commit(const char *git, const char *repo, const char *msg)
{
    char *argv[] = {
        (char *)git, "-C", (char *)repo, "-c", "user.name=Fixture", "-c",
        "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
        "commit", "--allow-empty", "-q", "-m", (char *)msg, NULL
    };
    return gv_run(git, argv);
}

static int gv_co(const char *git, const char *repo, const char *a, const char *b)
{
    char *argv[] = { (char *)git, "-C", (char *)repo, "checkout", "-q",
                     (char *)a, (char *)b, NULL };
    return gv_run(git, argv);
}

static int gv_hex40(const char *s, char out[41])
{
    size_t i;
    if (!s) return 1;
    for (i = 0; i < 40; i++) {
        char c = s[i];
        int hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex) return 1;
        out[i] = c;
    }
    out[40] = '\0';
    return 0;
}

static int gv_rev(const char *git, const char *repo, char out[41])
{
    char *argv[] = { (char *)git, "-C", (char *)repo, "rev-parse", "HEAD", NULL };
    struct zcl_contrib_capture cap;
    if (gv_exec(git, argv, &cap)) return 1;
    return gv_hex40(cap.out_buf, out);
}

static int gv_write(const char *path, const char *bytes, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return 1;
    if (fwrite(bytes, 1, n, f) != n) {
        fclose(f);
        return 1;
    }
    if (fclose(f) != 0) return 1;
    return 0;
}

static int gv_line(FILE *f, const struct zcl_contrib_verdict *v)
{
    struct json_value doc;
    char buf[2048];
    size_t n;
    json_init(&doc);
    if (!zcl_contrib_verdict_to_json(v, &doc)) {
        json_free(&doc);
        return 1;
    }
    n = json_write(&doc, buf, sizeof buf);
    json_free(&doc);
    if (n == 0 || n >= sizeof buf) return 1;
    if (fwrite(buf, 1, n, f) != n) return 1;
    if (fwrite("\n", 1, 1, f) != 1) return 1;
    return 0;
}

static void gv_flip(char *c)
{
    if (*c == '0') *c = '1';
    else *c = '0';
}

static int gv_git_land(const char *git, const char *dir,
                       struct zcl_contrib_verdict *v, char hash_a[41])
{
    char trail[512], msg[640];
    struct zcl_contrib_verdict forged;
    enum zcl_contrib_verify_code code;
    if (gv_init(git, dir)) return 3;
    gv_base(v, k_commit);
    if (!zcl_dev_contrib_format_commit_trailers(v, "grok-4.7", trail, sizeof trail))
        return 4;
    if (gv_msg(msg, sizeof msg, trail) || gv_commit(git, dir, msg)) return 5;
    if (gv_rev(git, dir, hash_a)) return 6;
    memcpy(v->landed_commit, hash_a, 41);
    code = zcl_contrib_verify_verdict_commit(dir, NULL, v);
    if (code != ZCL_CVER_OK) return 10 + (int)code;
    code = zcl_contrib_verify_verdict_commit(dir, "HEAD", v);
    if (code != ZCL_CVER_OK) return 20;
    forged = *v;
    gv_flip(&forged.claimant_pubkey[0]);
    if (zcl_contrib_verify_verdict_commit(dir, "HEAD", &forged) != ZCL_CVER_KEY_MISMATCH)
        return 21;
    forged = *v;
    memcpy(forged.card_id, "forged-card", 12);
    if (zcl_contrib_verify_verdict_commit(dir, "HEAD", &forged) != ZCL_CVER_CARD_MISMATCH)
        return 22;
    forged = *v;
    gv_flip(&forged.submission_sha256[63]);
    if (zcl_contrib_verify_verdict_commit(dir, "HEAD", &forged) != ZCL_CVER_SUBMISSION_MISMATCH)
        return 23;
    return 0;
}

static int gv_git_side(const char *git, const char *dir, const struct zcl_contrib_verdict *v)
{
    struct zcl_contrib_verdict forged;
    char hash_b[41], hash_c[41];
    if (gv_commit(git, dir,
                  "land slice\n\nZ23-Contrib-Key: 0123456789abcdef\nZ23-Card: slice-4b\n"))
        return 24;
    if (gv_rev(git, dir, hash_b)) return 25;
    forged = *v;
    memcpy(forged.landed_commit, hash_b, 41);
    if (zcl_contrib_verify_verdict_commit(dir, "HEAD", &forged) != ZCL_CVER_OK) return 26;
    if (gv_co(git, dir, "-b", "side")) return 27;
    if (gv_commit(git, dir, "side\n")) return 28;
    if (gv_rev(git, dir, hash_c)) return 29;
    if (gv_co(git, dir, "main", NULL)) return 30;
    forged = *v;
    memcpy(forged.landed_commit, hash_c, 41);
    if (zcl_contrib_verify_verdict_commit(dir, "HEAD", &forged) != ZCL_CVER_NOT_ANCESTOR)
        return 31;
    if (zcl_contrib_verify_verdict_commit(dir, "main", v) != ZCL_CVER_OK) return 32;
    if (gv_commit(git, dir, "no trailers\n")) return 33;
    if (gv_rev(git, dir, hash_b)) return 34;
    forged = *v;
    memcpy(forged.landed_commit, hash_b, 41);
    if (zcl_contrib_verify_verdict_commit(dir, "HEAD", &forged) != ZCL_CVER_MISSING_TRAILERS)
        return 35;
    return 0;
}

static int gv_git_write(const char *path, const struct zcl_contrib_verdict *v)
{
    struct zcl_contrib_verdict repair;
    FILE *f = fopen(path, "wb");
    if (!f) return 37;
    repair = *v;
    repair.status = ZCL_CONTRIB_STATUS_NEEDS_REPAIR;
    repair.landed_commit[0] = '\0';
    repair.build_rc = 1;
    repair.review_verdict = ZCL_CONTRIB_REVIEW_REJECT;
    if (gv_line(f, v) || gv_line(f, v) || gv_line(f, &repair)) {
        fclose(f);
        return 38;
    }
    if (fwrite("not-json\n", 1, 9, f) != 9) {
        fclose(f);
        return 39;
    }
    if (fclose(f) != 0) return 40;
    return 0;
}

static int gv_git_counts(const char *dir, const char *path,
                         struct zcl_contrib_verify_summary *sum)
{
    if (!zcl_contrib_verify_verdicts_file(dir, "HEAD", path, sum)) return 41;
    if (sum->total_lines != 4 || sum->landed_checked != 1 || sum->verified_ok != 1)
        return 42;
    if (sum->duplicate_commits != 1 || sum->parse_errors != 1) return 43;
    if (sum->not_ancestor != 0 || sum->trailer_mismatch != 0) return 44;
    if (sum->all_landed_verified) return 45;
    return 0;
}

static int gv_git_unsafe(const char *dir, const char *path,
                         const struct zcl_contrib_verdict *v,
                         struct zcl_contrib_verify_summary *sum)
{
    char linkp[640], nul[640];
    const char raw[] = { '{', '\0', '}', '\n' };
    if (snprintf(linkp, sizeof linkp, "%s/alias.jsonl", dir) < 0) return 46;
    if (symlink(path, linkp) != 0) return 47;
    if (zcl_contrib_verify_verdicts_file(dir, "HEAD", linkp, sum)) return 48;
    if (snprintf(nul, sizeof nul, "%s/nul.jsonl", dir) < 0) return 49;
    if (gv_write(nul, raw, sizeof raw)) return 50;
    if (zcl_contrib_verify_verdicts_file(dir, "HEAD", nul, sum)) return 51;
    if (zcl_contrib_verify_verdict_commit(dir, "--exec=id", v) != ZCL_CVER_GIT_ERROR)
        return 52;
    return 0;
}

static int gv_git(void)
{
    char git[512], dir[512], path[640], hash_a[41];
    struct zcl_contrib_verdict v;
    struct zcl_contrib_verify_summary sum;
    int rc;
    if (zcl_contrib_probe_resolve("git", NULL, NULL, git, sizeof git) !=
        ZCL_CONTRIB_RESOLVE_OK)
        return 1;
    if (!test_mkdtemp(dir, sizeof dir, "cvergit")) return 2;
    rc = gv_git_land(git, dir, &v, hash_a);
    if (rc) return rc;
    rc = gv_git_side(git, dir, &v);
    if (rc) return rc;
    if (snprintf(path, sizeof path, "%s/verdicts.jsonl", dir) < 0) return 36;
    rc = gv_git_write(path, &v);
    if (rc) return rc;
    memset(&sum, 0, sizeof sum);
    rc = gv_git_counts(dir, path, &sum);
    if (rc) return rc;
    return gv_git_unsafe(dir, path, &v, &sum);
}
#endif

static int gv_case_git(void)
{
    int failures = 0;
    TEST_CASE("git ancestor and trailer verdicts") {
#if !defined(_WIN32)
        int rc = gv_git();
        if (rc) printf("git verify rc %d\n", rc);
        ASSERT_EQ(rc, 0);
#else
        ASSERT(1);
#endif
    } TEST_END
    return failures;
}

int contrib_verify_cases(void)
{
    int failures = 0;
    failures += gv_case_parser();
    failures += gv_case_json();
    failures += gv_case_closed();
    failures += gv_case_git();
    return failures;
}
