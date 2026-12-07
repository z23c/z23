/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: brief text, porcelain scope, and invalid runner input. */
#include "command/native_contrib_runner.h"
#include "test/test_core.h"

static void own_job(struct zcl_contrib_job *j, const char *a, const char *b)
{
    memset(j, 0, sizeof *j);
    snprintf(j->card_id, sizeof j->card_id, "card-slice-6b");
    j->area = ZCL_CONTRIB_AREA_CLI_UX;
    snprintf(j->base_commit, sizeof j->base_commit,
             "0123456789abcdef0123456789abcdef01234567");
    snprintf(j->test_group, sizeof j->test_group, "runner_case");
    snprintf(j->summary, sizeof j->summary, "slice 6b owned edit");
    snprintf(j->owned_paths[0], sizeof j->owned_paths[0], "%s", a);
    j->owned_path_count = 1;
    if (b && b[0]) {
        snprintf(j->owned_paths[1], sizeof j->owned_paths[1], "%s", b);
        j->owned_path_count = 2;
    }
    snprintf(j->focus_ranges[0], sizeof j->focus_ranges[0], "%s:1-3", a);
    j->focus_count = 1;
}

static size_t zcat(char *d, size_t cap, size_t off, const char *s)
{
    size_t n = strlen(s);
    if (off + n + 1 > cap) return (size_t)-1;
    memcpy(d + off, s, n + 1);
    return off + n + 1;
}

static int has_all(const char *text, const char *const *keys, int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (!strstr(text, keys[i])) return 0;
    return 1;
}

static int brief_closed(struct zcl_contrib_job *job, char *brief, size_t cap)
{
    char tiny[8];
    memset(tiny, 'Z', sizeof tiny);
    if (zcl_contrib_runner_format_brief(job, NULL, 1, tiny, sizeof tiny))
        return 0;
    if (tiny[0] != '\0') return 0;
    if (zcl_contrib_runner_format_brief(job, NULL, 1, NULL, 8)) return 0;
    if (zcl_contrib_runner_format_brief(job, NULL, 0, brief, cap)) return 0;
    job->summary[0] = (char)0x80;
    job->summary[1] = '\0';
    if (zcl_contrib_runner_format_brief(job, NULL, 1, brief, cap)) return 0;
    return brief[0] == '\0';
}

static int t_brief(void)
{
    struct zcl_contrib_job job;
    zcl_contrib_diff_report prev;
    char brief[8192];
    static const char *const head[] = {
        "card_id: card-slice-6b", "area: cli-ux",
        "base_commit: 0123456789abcdef0123456789abcdef01234567",
        "test_group: runner_case", "summary: slice 6b owned edit",
        "- src/a.c\n", "- src/a.c:1-3\n", "Pure C23 only.", "NO Python.",
        "No <stdckdint.h>.", "Edit ONLY owned_paths[].",
        "No tautological assertions."
    };
    static const char *const repair[] = {
        "## Local Preflight Repair (Attempt 2)",
        "refusal_code: TAUTOLOGICAL_ASSERT_FORBIDDEN",
        "offending_path: tests/pad.c", "offending_line: 17"
    };
    int failures = 0;
    own_job(&job, "src/a.c", NULL);
    TEST_CASE("attempt 1 brief and attempt 2 repair text") {
        ASSERT(zcl_contrib_runner_format_brief(&job, NULL, 1, brief,
                                               sizeof brief));
        ASSERT(has_all(brief, head, (int)(sizeof head / sizeof head[0])));
        ASSERT(strstr(brief, "Local Preflight Repair") == NULL);
        memset(&prev, 0, sizeof prev);
        prev.ok = true;
        snprintf(prev.refusal_code, sizeof prev.refusal_code, "IGNORED");
        ASSERT(zcl_contrib_runner_format_brief(&job, &prev, 2, brief,
                                               sizeof brief));
        ASSERT(strstr(brief, "Local Preflight Repair") == NULL);
        memset(&prev, 0, sizeof prev);
        snprintf(prev.refusal_code, sizeof prev.refusal_code,
                 "TAUTOLOGICAL_ASSERT_FORBIDDEN");
        snprintf(prev.offending_path, sizeof prev.offending_path, "tests/pad.c");
        prev.offending_line = 17;
        ASSERT(zcl_contrib_runner_format_brief(&job, &prev, 2, brief,
                                               sizeof brief));
        ASSERT(has_all(brief, repair, (int)(sizeof repair / sizeof repair[0])));
        ASSERT(brief_closed(&job, brief, sizeof brief));
    } TEST_END
    return failures;
}

static int admit(const struct zcl_contrib_job *job, const char *rec)
{
    char buf[256];
    char bad[ZCL_CONTRIB_PATH_MAX + 1];
    size_t n = zcat(buf, sizeof buf, 0, rec);
    if (n == (size_t)-1) return 0;
    bad[0] = 'x';
    if (!zcl_contrib_runner_check_untracked(buf, n, job, bad, sizeof bad))
        return 0;
    return bad[0] == '\0';
}

static int admit_pair(const struct zcl_contrib_job *job, const char *a,
                     const char *b)
{
    char buf[256];
    char bad[ZCL_CONTRIB_PATH_MAX + 1];
    size_t n = zcat(buf, sizeof buf, 0, a);
    if (n == (size_t)-1) return 0;
    n = zcat(buf, sizeof buf, n, b);
    if (n == (size_t)-1) return 0;
    if (!zcl_contrib_runner_check_untracked(buf, n, job, bad, sizeof bad))
        return 0;
    return bad[0] == '\0';
}

static int reject(const struct zcl_contrib_job *job, const char *a,
                  const char *b, const char *want)
{
    char buf[256];
    char bad[ZCL_CONTRIB_PATH_MAX + 1];
    size_t n = zcat(buf, sizeof buf, 0, a);
    if (n == (size_t)-1) return 0;
    if (b) n = zcat(buf, sizeof buf, n, b);
    if (n == (size_t)-1) return 0;
    if (zcl_contrib_runner_check_untracked(buf, n, job, bad, sizeof bad))
        return 0;
    return strcmp(bad, want) == 0;
}

static int t_scope(void)
{
    struct zcl_contrib_job job;
    char buf[32];
    char bad[8];
    int failures = 0;
    TEST_CASE("porcelain admits owned paths and rejects the rest") {
        own_job(&job, "src/a.c", "src/b.c");
        ASSERT(admit(&job, " M src/a.c"));
        ASSERT(admit(&job, "?? src/b.c"));
        ASSERT(admit_pair(&job, "R  src/b.c", "src/a.c"));
        ASSERT(zcl_contrib_runner_check_untracked("", 0, &job, bad, sizeof bad));
        ASSERT(reject(&job, "?? src/nope.c", NULL, "src/nope.c"));
        ASSERT(reject(&job, "?? Makefile", NULL, "Makefile"));
        ASSERT(reject(&job, "?? core/seal.c", NULL, "core/seal.c"));
        ASSERT(reject(&job, "R  Makefile", "src/a.c", "Makefile"));
        ASSERT(reject(&job, "R  src/a.c", "core/seal.c", "core/seal.c"));
        memcpy(buf, " M src/a.c", 10);
        ASSERT(!zcl_contrib_runner_check_untracked(buf, 10, &job, bad,
                                                   sizeof bad));
        ASSERT(!zcl_contrib_runner_check_untracked(NULL, 1, &job, bad,
                                                   sizeof bad));
        ASSERT(!zcl_contrib_runner_check_untracked(buf, 0, NULL, bad,
                                                   sizeof bad));
    } TEST_END
    return failures;
}

static int t_invalid(void)
{
    struct zcl_contrib_run_request req;
    struct zcl_contrib_run_result out;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_job job;
    int failures = 0;
    TEST_CASE("execute rejects a missing request and an empty repo") {
        ASSERT(zcl_contrib_runner_execute(NULL, NULL) ==
               ZCL_CONTRIB_RUN_INVALID_INPUT);
        ASSERT(zcl_contrib_runner_execute(NULL, &out) ==
               ZCL_CONTRIB_RUN_INVALID_INPUT);
        ASSERT_STR_EQ(out.error_code, "bad_args");
        memset(&req, 0, sizeof req);
        memset(&pol, 0, sizeof pol);
        memset(&job, 0, sizeof job);
        req.policy = &pol;
        req.job = &job;
        req.maintainer_pubkey = "aa";
        req.repo_root = "";
        ASSERT(zcl_contrib_runner_execute(&req, &out) ==
               ZCL_CONTRIB_RUN_INVALID_INPUT);
        ASSERT_STR_EQ(out.error_code, "empty_repo");
        req.repo_root = NULL;
        ASSERT(zcl_contrib_runner_execute(&req, &out) ==
               ZCL_CONTRIB_RUN_INVALID_INPUT);
        ASSERT_STR_EQ(out.error_code, "empty_repo");
    } TEST_END
    return failures;
}

int contrib_runner_cases(void)
{
    extern int contrib_runner_e2e_cases(void);
    return t_brief() + t_scope() + t_invalid() + contrib_runner_e2e_cases();
}
