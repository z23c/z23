/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: policy refusal, happy bundle, and one local repair turn. */
#include "contrib_runner_e2e.h"
#include "test/test_core.h"

#if !defined(_WIN32)

static const char k_happy[] =
    "#!/bin/sh\n"
    "cwd=\n"
    "while [ $# -gt 0 ]; do\n"
    "  if [ \"$1\" = \"--cwd\" ]; then cwd=$2; shift 2; else shift; fi\n"
    "done\n"
    "printf 'int owned_ok(void) { return 2; }\\n' > \"$cwd/src/owned.c\"\n";

static const char k_base[] = "int owned_ok(void) { return 1; }\n";
static const char k_pad[] = "int pad_ok(void) { return 1; }\n";

static int t_policy(void)
{
    struct cr_fix f;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_job job;
    struct zcl_contrib_run_request req;
    struct zcl_contrib_run_result out;
    char pub[65];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("unpinned maintainer creates no worktree") {
        ASSERT(cr_open(&f, "cr_pol") == 0);
        ASSERT(cr_init(&f, "src/owned.c", k_base) == 0);
        cr_fill_pol(&pol, "src/**");
        cr_fill_job(&job, f.sha, "src/owned.c", "src/owned.c:1-3");
        cr_hex_fill(pub, 64, 'b');
        cr_fill_req(&req, &f, &pol, &job, pub, "");
        ASSERT(zcl_contrib_runner_execute(&req, &out) ==
               ZCL_CONTRIB_RUN_POLICY_REFUSED);
        ASSERT_STR_EQ(out.error_code, "unpinned_maintainer");
        ASSERT(out.attempts_used == 0);
        ASSERT(cr_tree_ok(&f));
    } TEST_END
    cr_drop(&f);
    return failures;
}

static int t_happy(void)
{
    struct cr_fix f;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_job job;
    struct zcl_contrib_run_request req;
    struct zcl_contrib_run_result out;
    char pub[65];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("owned edit exports a 0600 bundle and drops the worktree") {
        ASSERT(cr_open(&f, "cr_ok") == 0);
        ASSERT(cr_init(&f, "src/owned.c", k_base) == 0);
        ASSERT(cr_join(f.driver, sizeof f.driver, f.root, "grok") == 0);
        ASSERT(cr_write_exec(f.driver, k_happy) == 0);
        cr_fill_pol(&pol, "src/**");
        cr_fill_job(&job, f.sha, "src/owned.c", "src/owned.c:1-3");
        cr_hex_fill(pub, 64, 'a');
        cr_fill_req(&req, &f, &pol, &job, pub, f.bundle);
        ASSERT(zcl_contrib_runner_execute(&req, &out) == ZCL_CONTRIB_RUN_OK);
        ASSERT(cr_happy_ok(&out, &f));
    } TEST_END
    cr_drop(&f);
    return failures;
}

static int t_repair(void)
{
    struct cr_fix f;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_job job;
    struct zcl_contrib_run_request req;
    struct zcl_contrib_run_result out;
    char pub[65];
    char proof[PATH_MAX];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("one local repair turn fixes a tautological edit") {
        ASSERT(cr_open(&f, "cr_fix") == 0);
        ASSERT(cr_init(&f, "tests/pad.c", k_pad) == 0);
        ASSERT(cr_join(proof, sizeof proof, f.root, "proof.md") == 0);
        ASSERT(cr_join(f.driver, sizeof f.driver, f.root, "grok") == 0);
        ASSERT(cr_write_repair(f.driver, proof) == 0);
        cr_fill_pol(&pol, "tests/**");
        cr_fill_job(&job, f.sha, "tests/pad.c", "tests/pad.c:1-4");
        cr_hex_fill(pub, 64, 'a');
        cr_fill_req(&req, &f, &pol, &job, pub, f.bundle);
        ASSERT(zcl_contrib_runner_execute(&req, &out) == ZCL_CONTRIB_RUN_OK);
        ASSERT(cr_repair_ok(&out, &f, proof));
    } TEST_END
    cr_drop(&f);
    return failures;
}

#endif

int contrib_runner_e2e_cases(void)
{
#if !defined(_WIN32)
    return t_policy() + t_happy() + t_repair();
#else
    return 0;
#endif
}
