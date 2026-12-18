/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land acceptance tests: precheck rigs, gate sets, history shipping and early step cases.
 * Part of the test_dev_land group; shared fixtures live in
 * test/test_dev_land_common.h. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_dev_land_common.h"
#include "command/native_dev_land_internal.h"
#include "platform/state_root.h"
#include "platform/logical_cpu.h"

#if !defined(_WIN32)
#include <paths.h>
#include <poll.h>

bool dlx_stack_precheck_fixture(int shape, char *wt, size_t wt_cap,
                                char main[64], char tip[64], char cut[64]);
int dlx_stack_history_fixture(int shape, bool queued, char *wt, size_t wt_cap,
                              char main[64], char tip[64], char cut[64]);
bool dlx_stack_pc_equal_fixture(char *wt, size_t wt_cap, char main[64],
                                char tip[64], char cut[64]);
bool dlx_stack_pc_window_fixture(char *wt, size_t wt_cap, char main[64],
                                 char tip[64], char cut[64]);

static bool dlx_stack_pc_remote(struct dlx_rig *rig, const char *main)
{
    char parent[512];
    test_make_tmpdir(parent, sizeof(parent), "dev_land_stack", "precheck_remote");
    if (snprintf(rig->bare, sizeof(rig->bare), "%s/origin.git", parent) >=
        (int)sizeof(rig->bare))
        return false;
    const char *clone[] = { "clone", "--bare", "--shared", "--quiet",
                            rig->clone, rig->bare, NULL };
    const char *update[] = { "update-ref", "refs/heads/main", main, NULL };
    const char *get[] = { "remote", "get-url", "origin", NULL };
    const char *add[] = { "remote", "add", "origin", rig->bare, NULL };
    const char *set[] = { "remote", "set-url", "origin", rig->bare, NULL };
    const char *fetch[] = { "fetch", "--quiet", "origin", NULL };
    const char *checkout[] = { "checkout", "--quiet", "--detach", main, NULL };
    if (dlx_git(NULL, clone) != 0 || dlx_git(rig->bare, update) != 0) return false;
    const char *const *remote = dlx_git(rig->clone, get) == 0 ? set : add;
    return dlx_git(rig->clone, remote) == 0 && dlx_git(rig->clone, fetch) == 0 &&
        dlx_git(rig->clone, checkout) == 0 &&
        dlx_write_dep(rig->clone, "flight.txt", "flight\n") &&
        dlx_commit_tree(rig->clone, "flight", rig->tip);
}

static bool dlx_stack_pc_submit(struct dlx_rig *rig, const char *tip,
                                int64_t seq, int shape)
{
    struct dlx_call call;
    dlx_submit(&call, rig, tip);
    (void)json_push_kv_str(&call.input, "precheck", "skip");
    bool ok = dlx_run(&call) && dlx_ok(&call) && dlx_int(&call, "seq") == seq;
    if (!ok) fprintf(stderr, "stack precheck shape=%d submit=%lld code=%s detail=%s\n",
                     shape, (long long)seq, dlx_err_code(&call), dlx_err_evidence(&call));
    dlx_end(&call);
    return ok;
}

static bool dlx_stack_pc_count(int shape)
{
    char land[1200], path[1400], wanted[80];
    dlx_landdir(land, sizeof(land));
    if (snprintf(path, sizeof(path), "%s/logs/precheck.log", land) >= (int)sizeof(path))
        return false;
    (void)snprintf(wanted, sizeof(wanted), "clean: replayed_commits=%d", shape == 2 ? 2 : 1);
    return dlx_qp_file_has(path, wanted);
}

static bool dlx_stack_pc_status(const char *tip)
{
    struct dlx_call call;
    if (!dlx_status_json(&call)) return false;
    const struct json_value *rows = dlx_arr(&call, "queued");
    bool found = false;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const char *got = dlx_jstr(row, "tip");
        const char *base = dlx_jstr(row, "stack_base");
        if (got && !strcmp(got, tip) && base && strlen(base) == 40 &&
            json_get_int(json_get(row, "stack_cuts")) == 1) found = true;
    }
    dlx_end(&call);
    return found;
}

static bool dlx_stack_pc_step(int shape, const char *tip)
{
    struct dlx_call call;
    char detail[512];
    dlx_begin(&call, "step");
    bool stepped = dlx_run(&call) && dlx_ok(&call);
    if (!stepped) fprintf(stderr, "stack precheck shape=%d step code=%s detail=%s\n",
                          shape, dlx_err_code(&call), dlx_err_evidence(&call));
    int64_t conflicts = dlx_int(&call, "queued_conflicts");
    if (conflicts != 0)
        fprintf(stderr, "stack precheck shape=%d conflicts=%lld\n", shape, (long long)conflicts);
    dlx_end(&call);
    if (dlx_qp_outcome(tip, "conflict", detail, sizeof(detail)))
        fprintf(stderr, "stack precheck shape=%d detail=%s\n", shape, detail);
    return stepped && conflicts == 0 && dlx_stack_pc_count(shape) &&
           dlx_stack_pc_status(tip);
}

static bool dlx_stack_pc_check(struct dlx_rig *rig, const char *main,
                               const char *tip, const char *cut, int shape)
{
    char row[512];
    if (!dlx_stack_pc_remote(rig, main)) return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    bool ok = dlx_stack_pc_submit(rig, rig->tip, 1, shape) &&
              dlx_stack_pc_submit(rig, tip, 2, shape);
    (void)snprintf(row, sizeof(row),
        "{\"seq\":99,\"ts\":\"2026-01-01T00:00:00Z\",\"state\":\"landed\","
        "\"tip\":\"%s\",\"attempt\":1,\"dimension\":\"\",\"detail\":\"\",\"note\":\"\"}\n", cut);
    return ok && dlx_pc_outcomes(row) && dlx_stack_pc_step(shape, tip);
}

static bool dlx_stack_pc_run(int shape)
{
    struct dlx_rig rig = {0};
    char main[64], tip[64], cut[64];
    dlx_isolate(shape == 0 ? "stack_pc_after" :
                shape == 1 ? "stack_pc_linear" : "stack_pc_before");
    bool ok = dlx_stack_precheck_fixture(shape, rig.clone, sizeof(rig.clone),
                                         main, tip, cut) &&
              dlx_stack_pc_check(&rig, main, tip, cut, shape);
    dlx_restore();
    return ok;
}

static int dlx_stack_pc_case(int shape)
{
    int failures = 0;
    TEST("land: queued precheck excludes a landed stack parent") {
        ASSERT(dlx_stack_pc_run(shape));
        PASS();
    }
_test_next:;
    return failures;
}

static int dlx_stack_pc_history(int shape)
{
    int failures = 0;
    struct dlx_rig rig = {0};
    char main[64], tip[64], cut[64];
    dlx_isolate(shape ? "stack_pc_history_second" : "stack_pc_history_first");
    int setup = dlx_stack_history_fixture(shape, true, rig.clone, sizeof(rig.clone),
                                          main, tip, cut);
    if (setup == 0) {
        printf("SKIP stack precheck history %d: required Git objects unavailable\n", shape);
        dlx_restore();
        return 0;
    }
    TEST("land: real queued landed stack parent prechecks cleanly") {
        ASSERT_EQ(setup, 1);
        ASSERT(dlx_stack_pc_check(&rig, main, tip, cut, shape + 3));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static bool dlx_stack_pc_count_value(const char *tip, char out[64])
{
    char land[1200], path[1400], text[65536], *save = NULL;
    size_t len = 0;
    dlx_landdir(land, sizeof(land));
    if (snprintf(path, sizeof(path), "%s/logs/precheck.log", land) >= (int)sizeof(path) ||
        !dlx_slurp(path, text, sizeof(text) - 1, &len)) return false;
    text[len] = '\0';
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        const char *count = strstr(line, "clean: replayed_commits=");
        if (!count || !strstr(line, tip)) continue;
        count += strlen("clean: replayed_commits=");
        char *end = NULL;
        long n = strtol(count, &end, 10);
        if (end == count || *end || n < 0) return false;
        return snprintf(out, 64, "%ld", n) < 64;
    }
    return false;
}

static bool dlx_stack_pc_equal_one(bool with_cut, char count[64])
{
    struct dlx_rig rig = {0};
    struct dlx_call call;
    char main[64], tip[64], cut[64], row[512];
    dlx_isolate(with_cut ? "stack_pc_equal_cut" : "stack_pc_equal_plain");
    bool ok = dlx_stack_pc_equal_fixture(rig.clone, sizeof(rig.clone), main, tip, cut) &&
              dlx_stack_pc_remote(&rig, main);
    if (!ok) { dlx_restore(); return false; }
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    ok = dlx_stack_pc_submit(&rig, rig.tip, 1, 6) &&
         dlx_stack_pc_submit(&rig, tip, 2, 6);
    (void)snprintf(row, sizeof(row),
        "{\"seq\":99,\"ts\":\"2026-01-01T00:00:00Z\",\"state\":\"landed\","
        "\"tip\":\"%s\",\"attempt\":1,\"dimension\":\"\",\"detail\":\"\",\"note\":\"\"}\n", cut);
    ok = ok && dlx_pc_outcomes(with_cut ? row : "");
    dlx_begin(&call, "step");
    bool stepped = dlx_run(&call) && dlx_ok(&call) &&
        dlx_int(&call, "queued_prechecked") == 1 && dlx_int(&call, "queued_conflicts") == 0;
    dlx_end(&call);
    ok = ok && stepped && dlx_stack_pc_count_value(tip, count);
    dlx_restore();
    return ok;
}

static int dlx_stack_pc_equal_case(void)
{
    int failures = 0;
    char with_count[64], without_count[64];
    TEST("land: patch-equivalent parent has equal queued replay counts") {
        ASSERT(dlx_stack_pc_equal_one(true, with_count));
        ASSERT(dlx_stack_pc_equal_one(false, without_count));
        ASSERT_STR_EQ(with_count, "1");
        ASSERT_STR_EQ(without_count, "1");
        ASSERT_STR_EQ(with_count, without_count);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int dlx_stack_pc_window_case(void)
{
    int failures = 0;
    struct dlx_rig rig = {0};
    char main[64], tip[64], cut[64], count[64];
    dlx_isolate("stack_pc_window");
    TEST("land: queued precheck preserves the main window") {
        ASSERT(dlx_stack_pc_window_fixture(rig.clone, sizeof(rig.clone), main, tip, cut));
        ASSERT(dlx_stack_pc_check(&rig, main, tip, cut, 7));
        ASSERT(dlx_stack_pc_count_value(tip, count));
        ASSERT_STR_EQ(count, "1");
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* The same P -> Q -> O shape as dlx_stack_two_cuts, built on its shared P fixture. */
static bool dlx_stack_pc_two_fixture(struct dlx_rig *rig, char main[64],
                                     char tip[64], char first[64], char second[64])
{
    char ignored[64];
    if (!dlx_stack_precheck_fixture(1, rig->clone, sizeof(rig->clone), main, tip, first) ||
        !dlx_write_dep(rig->clone, ".git/info/exclude", "land-fixture/\n"))
        return false;
    const char *checkout_first[] = { "checkout", "--quiet", "--detach", first, NULL };
    const char *checkout_main[] = { "checkout", "--quiet", "--detach", main, NULL };
    return dlx_git(rig->clone, checkout_first) == 0 &&
        dlx_write_dep(rig->clone, "q.c", "landed q\n") &&
        dlx_commit_tree(rig->clone, "landed q", second) &&
        dlx_write_dep(rig->clone, "k.c", "own k\n") &&
        dlx_commit_tree(rig->clone, "lane k", tip) &&
        dlx_git(rig->clone, checkout_main) == 0 &&
        dlx_write_dep(rig->clone, "q.c", "landed q\n") &&
        dlx_commit_tree(rig->clone, "landed q form", ignored) &&
        snprintf(main, 64, "%s", ignored) < 64;
}

static bool dlx_stack_pc_two_seed(const char *first, const char *second)
{
    char rows[1024];
    (void)snprintf(rows, sizeof(rows),
        "{\"seq\":98,\"ts\":\"2026-01-01T00:00:00Z\",\"state\":\"landed\","
        "\"tip\":\"%s\",\"attempt\":1,\"dimension\":\"\",\"detail\":\"\",\"note\":\"\"}\n"
        "{\"seq\":99,\"ts\":\"2026-01-01T00:00:00Z\",\"state\":\"landed\","
        "\"tip\":\"%s\",\"attempt\":1,\"dimension\":\"\",\"detail\":\"\",\"note\":\"\"}\n",
        first, second);
    return dlx_pc_outcomes(rows);
}

static bool dlx_stack_pc_two_status(const char *tip, char base[80])
{
    struct dlx_call call;
    if (!dlx_status_json(&call)) return false;
    const struct json_value *rows = dlx_arr(&call, "queued");
    bool found = false;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const char *got = dlx_jstr(row, "tip"), *candidate = dlx_jstr(row, "stack_base");
        if (got && !strcmp(got, tip) && candidate && strlen(candidate) == 40 &&
            json_get_int(json_get(row, "stack_cuts")) == 2) {
            (void)snprintf(base, 80, "%s", candidate);
            found = true;
        }
    }
    dlx_end(&call);
    return found;
}

static bool dlx_stack_pc_two_content(const struct dlx_rig *rig, const char *base)
{
    char spec[96], content[128];
    if (snprintf(spec, sizeof(spec), "%s:q.c", base) >= (int)sizeof(spec))
        return false;
    const char *show[] = { "show", spec, NULL };
    return dlx_git_out(rig->clone, show, content, sizeof(content)) == 0 &&
           strcmp(content, "landed q") == 0;
}

static int dlx_stack_pc_two_cuts(void)
{
    int failures = 0;
    struct dlx_rig rig = {0};
    struct dlx_call call;
    char main[64], tip[64], first[64], second[64], base[80];
    dlx_isolate("stack_pc_two_cuts");
    TEST("land: queued precheck folds both landed stack cuts") {
        ASSERT(dlx_stack_pc_two_fixture(&rig, main, tip, first, second));
        ASSERT(dlx_stack_pc_remote(&rig, main));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        ASSERT(dlx_stack_pc_submit(&rig, rig.tip, 1, 5));
        ASSERT(dlx_stack_pc_submit(&rig, tip, 2, 5));
        ASSERT(dlx_stack_pc_two_seed(first, second));
        dlx_begin(&call, "step");
        ASSERT(dlx_run(&call) && dlx_ok(&call));
        ASSERT_EQ(dlx_int(&call, "queued_prechecked"), 1);
        ASSERT_EQ(dlx_int(&call, "queued_conflicts"), 0);
        dlx_end(&call);
        ASSERT(dlx_stack_pc_count(1));
        ASSERT(dlx_stack_pc_two_status(tip, base));
        ASSERT(dlx_stack_pc_two_content(&rig, base));
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static bool dlx_stack_pc_overlap(struct dlx_rig *rig, char tip[64], int shape)
{
    const char *checkout[] = { "checkout", "--quiet", "--detach", tip, NULL };
    const char *body = shape == 2 ? "inc1\nmine\ninc_new\ninc3x\ninc4\n" :
                                    "inc1\nmine\ninc_new\ninc3\ninc4\n";
    return dlx_git(rig->clone, checkout) == 0 &&
        dlx_write_dep(rig->clone, "f.c", body) &&
        dlx_commit_tree(rig->clone, "real overlap", tip);
}

static bool dlx_stack_pc_seed(int mode, const char *cut)
{
    char row[512];
    const char *state = mode == 0 ? "failed" : mode == 1 ? "conflict" : "landed";
    (void)snprintf(row, sizeof(row),
        "{\"seq\":99,\"ts\":\"2026-01-01T00:00:00Z\",\"state\":\"%s\","
        "\"tip\":\"%s\",\"attempt\":1,\"dimension\":\"\",\"detail\":\"\",\"note\":\"\"}\n",
        state, cut);
    return dlx_pc_outcomes(row);
}

static bool dlx_stack_pc_conflict(int mode, int shape)
{
    struct dlx_rig rig = {0};
    struct dlx_call call;
    char main[64], tip[64], cut[64], detail[1024];
    dlx_isolate("stack_pc_control");
    bool ok = dlx_stack_precheck_fixture(shape, rig.clone, sizeof(rig.clone),
                                         main, tip, cut);
    if (mode == 3) ok = ok && dlx_stack_pc_overlap(&rig, tip, shape);
    ok = ok && dlx_stack_pc_remote(&rig, main);
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    ok = ok && dlx_stack_pc_submit(&rig, rig.tip, 1, shape) &&
         dlx_stack_pc_submit(&rig, tip, 2, shape);
    ok = ok && dlx_stack_pc_seed(mode, cut);
    dlx_begin(&call, "step");
    bool stepped = dlx_run(&call) && dlx_ok(&call) &&
                   dlx_int(&call, "queued_conflicts") == 1;
    if (!stepped) fprintf(stderr, "stack control step mode=%d code=%s state=%s conflicts=%lld\n",
                          mode, dlx_err_code(&call), dlx_str(&call, "state"),
                          (long long)dlx_int(&call, "queued_conflicts"));
    dlx_end(&call);
    ok = ok && stepped;
    ok = ok && dlx_qp_outcome(tip, "conflict", detail, sizeof(detail)) &&
         strstr(detail, "f.c") != NULL;
    if (!ok) fprintf(stderr, "stack precheck control mode=%d shape=%d stepped=%d\n",
                     mode, shape, stepped);
    dlx_restore();
    return ok;
}

static int dlx_stack_pc_control_case(int mode, int shape)
{
    int failures = 0;
    TEST("land: queued real overlap and declined cuts keep the conflict") {
        ASSERT(dlx_stack_pc_conflict(mode, shape));
        PASS();
    }
_test_next:;
    return failures;
}

static int dlx_stack_pc_git(void *ctx, const char *const *args, char *out, size_t cap)
{
    return dl_git(ctx, args, out, cap, DL_GIT_TIMEOUT_MS);
}

static int dlx_stack_pc_malformed(void)
{
    int failures = 0;
    struct dlx_rig rig = {0};
    char main[64], tip[64], cut[64], mb[80], base[80], land[800], why[256] = "";
    size_t count = 0;
    dlx_isolate("stack_pc_bad_ledger");
    TEST("land: malformed stack history declines through the shared selector") {
        ASSERT(dlx_stack_precheck_fixture(1, rig.clone, sizeof(rig.clone), main, tip, cut));
        (void)snprintf(land, sizeof(land), "%s/land-fixture", rig.clone);
        ASSERT(dlx_write_dep(land, "outcomes.jsonl", "{broken\n"));
        const char *merge_base[] = { "merge-base", main, tip, NULL };
        ASSERT(dlx_git_out(rig.clone, merge_base, mb, sizeof(mb)) == 0);
        struct dl_stack_writer writer = { dlx_stack_pc_git, rig.clone, false, true, NULL };
        ASSERT_EQ(dl_stack_origin(dlx_stack_pc_git, rig.clone, land, mb, tip,
                                  &writer, base, &count, why, sizeof(why)), -1);
        ASSERT(!base[0] && count == 0);
        ASSERT_STR_EQ(why, "stack cut scan unavailable");
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

/* The actual checker stays a real child; only unrelated core gates use the
 * existing fixture's checker. The canonical table is copied unchanged. */
static bool dlx_pc_select_purpose(void)
{
    char row[1024];
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1,
               "check-file-purpose failed");
    return dlx_pc_outcomes(row);
}

static bool dlx_pc_purpose_refusal(const struct dlx_call *c)
{
    return strcmp(dlx_err_code(c), "PRECHECK_FAILED") == 0 &&
        strcmp(dlx_str(c, "gate"), "check-file-purpose") == 0;
}

static bool dlx_pc_build_sentinel(const struct dlx_rig *rig)
{
    char path[1400];
    (void)snprintf(path, sizeof(path), "%s/Makefile", rig->clone);
    return dlx_write(path, "%:\n\t@touch build/unexpected-build\n");
}

static bool dlx_pc_no_build(const struct dlx_rig *rig)
{
    char path[1400];
    (void)snprintf(path, sizeof(path), "%s/build/unexpected-build", rig->clone);
    return !dlx_file_exists(path);
}

static bool dlx_pc_mode_setup(struct dlx_rig *rig)
{
    char cwd[4096], source[8192], target[1400];
    if (!getcwd(cwd, sizeof(cwd)) ||
        !dlx_pc_rig(rig, "precheck_canonical", true,
                    "check-core-seal\ncheck-file-purpose\n"))
        return false;
    if (!dlx_pc_select_purpose())
        return false;
    (void)snprintf(source, sizeof(source), "%s/build/bin/z23-lint", cwd);
    (void)snprintf(target, sizeof(target), "%s/build/bin/real-lint", rig->clone);
    return symlink(source, target) == 0 &&
        dlx_write_dep(rig->clone, "tools/probe.c", "int probe;\n");
}

static bool dlx_pc_repaired_control(const struct dlx_rig *rig)
{
    struct dlx_call c;
    if (!dlx_write_dep(rig->clone, "tools/probe.c",
                       "/* purpose: Isolated precheck fixture. */\nint probe;\n"))
        return false;
    dlx_pc_submit(&c, rig, NULL, NULL);
    bool ok = dlx_run(&c) && dlx_ok(&c) && dlx_queue_has_one() &&
        dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-file-purpose") &&
        strcmp(getenv("ZCL_LINT_MODE"), "WARN") == 0 && dlx_pc_no_build(rig);
    dlx_end(&c);
    return ok;
}

static bool dlx_pc_canonical_mode_inner(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400], out[4096];
    if (!dlx_pc_mode_setup(&rig))
        return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig.clone);
    if (!dlx_write(path, "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "if [ \"$1\" = run ]; then exec ./build/bin/real-lint \"$@\"; fi\n"
        "if [ \"$1\" = check-file-purpose ]; then\n"
        "  exec ./build/bin/real-lint \"$@\"\nfi\n"
        "exit 0\n"))
        return false;
    if (!dlx_pc_build_sentinel(&rig))
        return false;
    setenv("ZCL_FILE_PURPOSE_ROOT", rig.clone, 1);
    setenv("ZCL_LINT_MODE", "WARN", 1);
    const char *raw[] = {"sh", "-c", "cd \"$1\" && exec build/bin/z23-lint check-file-purpose",
                         "sh", rig.clone, NULL};
    bool ok = zcl_spawn_capture(raw, out, sizeof(out), 30000) == 0;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && !dlx_ok(&c) && dlx_queue_empty() && dlx_pc_purpose_refusal(&c) && ok;
    dlx_end(&c);
    ok = dlx_pc_repaired_control(&rig) && ok;
    unsetenv("ZCL_FILE_PURPOSE_ROOT");
    unsetenv("ZCL_LINT_MODE");
    dlx_restore();
    return ok;
}

static void dlx_pc_restore_env(const char *name, char *saved)
{
    if (saved)
        (void)setenv(name, saved, 1);
    else
        (void)unsetenv(name);
    free(saved);
}

static bool dlx_pc_canonical_mode(void)
{
    const char *root = getenv("ZCL_FILE_PURPOSE_ROOT");
    const char *mode = getenv("ZCL_LINT_MODE");
    char *saved_root = root ? strdup(root) : NULL;
    char *saved_mode = mode ? strdup(mode) : NULL;
    bool saved = (!root || saved_root) && (!mode || saved_mode);
    bool ok = saved && dlx_pc_canonical_mode_inner();
    if (saved) {
        dlx_pc_restore_env("ZCL_FILE_PURPOSE_ROOT", saved_root);
        dlx_pc_restore_env("ZCL_LINT_MODE", saved_mode);
    } else {
        free(saved_root);
        free(saved_mode);
    }
    return ok;
}

static bool dlx_pc_diagnostic_path(const struct json_value *facts,
                                   char *path, size_t cap)
{
    char root[4096];
    const char *ref = json_get_str(json_get(facts, "ref"));
    const char *prefix = "development_state:";
    return ref && !strncmp(ref, prefix, strlen(prefix)) &&
        !strncmp(ref + strlen(prefix), "land/logs/precheck-", 19) &&
        platform_state_root_existing(root, sizeof(root)) &&
        snprintf(path, cap, "%s/%s", root, ref + strlen(prefix)) < (int)cap;
}

static bool dlx_pc_metadata_facts(const struct dlx_call *c, const char *body)
{
    const struct json_value *facts = json_get(&c->reply.data, "failure_facts");
    char diagnostic[4096];
    if (!json_get_bool(json_get(facts, "retained")) ||
        !dlx_pc_diagnostic_path(facts, diagnostic, sizeof(diagnostic)) ||
        !dlx_file_exists(diagnostic)) return false;
    if (!body || strcmp(body, "printf 'if\\n'\n")) return true;
    FILE *f = fopen(diagnostic, "rb");
    char text[512] = {0};
    size_t n = f ? fread(text, 1, sizeof(text) - 1, f) : 0;
    if (f) fclose(f);
    return n > 0 && strstr(text, "Syntax error") != NULL;
}

static bool dlx_pc_bad_metadata_one(const char *body)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400];
    if (!dlx_pc_rig(&rig, "precheck_metadata", true, "check-file-purpose\n"))
        return false;
    if (!dlx_pc_select_purpose())
        return false;
    (void)snprintf(path, sizeof(path), "%s/tools/lint", rig.clone);
    if (!dlx_mkdir_p(path))
        return false;
    (void)snprintf(path, sizeof(path), "%s/build/print-command", rig.clone);
    if (!dlx_pc_build_sentinel(&rig))
        return false;
    if (body && !dlx_write(path, body))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = dlx_run(&c) && !dlx_ok(&c) && dlx_queue_empty() &&
        !dlx_pc_ran(&rig, "check-file-purpose") && dlx_pc_no_build(&rig) &&
        strcmp(dlx_err_code(&c), "PRECHECK_UNAVAILABLE") == 0;
    ok = ok && dlx_pc_metadata_facts(&c, body);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_bad_metadata(void)
{
    return dlx_pc_bad_metadata_one(NULL) &&
        dlx_pc_bad_metadata_one("exit 1\n") &&
        dlx_pc_bad_metadata_one("exit 0\n") &&
        dlx_pc_bad_metadata_one("printf 'if\\n'\n") &&
        dlx_pc_bad_metadata_one("printf 'echo ok\\necho hidden\\n'\n") &&
        dlx_pc_bad_metadata_one(
            "printf '%05000d' 0\n");
}

static bool dlx_pc_deadline_one(bool reader_only)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400];
    if (!dlx_pc_rig(&rig, "precheck_deadline", true, "check-file-purpose\n"))
        return false;
    if (!dlx_pc_select_purpose())
        return false;
    (void)snprintf(path, sizeof(path), "%s/tools/lint", rig.clone);
    if (!dlx_mkdir_p(path))
        return false;
    (void)snprintf(path, sizeof(path), "%s/build/print-command", rig.clone);
    const char *body = reader_only
        ? "touch build/deadline-reader-started\nsleep 6\nprintf 'touch build/deadline-completed\\n'\n"
        : "touch build/deadline-reader-started\nsleep 2\nprintf 'touch build/deadline-command-started; sleep 4; touch build/deadline-completed\\n'\n";
    if (!dlx_write(path, body))
        return false;
    zcl_dev_land_precheck_test_budget(5000);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    zcl_dev_land_precheck_test_budget(0);
    bool ok = ran && !dlx_ok(&c) && dlx_queue_empty() &&
        strcmp(c.reply.error.code, "PRECHECK_TIMEOUT") == 0;
    (void)snprintf(path, sizeof(path), "%s/build/deadline-reader-started", rig.clone);
    ok = dlx_file_exists(path) && ok;
    if (!reader_only) {
        (void)snprintf(path, sizeof(path), "%s/build/deadline-command-started", rig.clone);
        ok = dlx_file_exists(path) && ok;
    }
    (void)snprintf(path, sizeof(path), "%s/build/deadline-completed", rig.clone);
    ok = !dlx_file_exists(path) && ok;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_deadline_between_phases(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400];
    if (!dlx_pc_rig(&rig, "precheck_phase_deadline", true, "check-file-purpose\n") ||
        !dlx_pc_select_purpose()) return false;
    (void)snprintf(path, sizeof(path), "%s/build/print-command", rig.clone);
    if (!dlx_write(path, "printf 'echo valid\\n'\n")) return false;
    zcl_dev_land_precheck_test_budget(500);
    zcl_dev_land_precheck_test_clock(200);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    zcl_dev_land_precheck_test_clock(0);
    zcl_dev_land_precheck_test_budget(0);
    const struct json_value *facts = json_get(&c.reply.data, "failure_facts");
    const char *output = json_get_str(json_get(facts, "output_ascii_escaped"));
    bool ok = ran && !dlx_ok(&c) && dlx_queue_empty() && output && !output[0] &&
        !strcmp(c.reply.error.code, "PRECHECK_TIMEOUT") &&
        json_get_int(json_get(facts, "observed")) == 0;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_timeout_output_matches(const char *output, int mode)
{
    if (mode == 0) return strstr(output, "stdout marker") &&
        strstr(output, "stderr marker") && strstr(output, "\\xff");
    if (mode == 1) return strlen(output) == 2047;
    return output[0] == '\0';
}

static bool dlx_pc_timeout_facts(const struct json_value *doc, int mode)
{
    const struct json_value *error = json_get(doc, "error");
    const struct json_value *facts = json_get(error, "facts");
    const char *gate = json_get_str(json_get(facts, "gate"));
    const char *output = json_get_str(json_get(facts, "output_ascii_escaped"));
    const char *error_code = json_get_str(json_get(error, "code"));
    bool ok = error_code && !strcmp(error_code, "PRECHECK_TIMEOUT") && gate &&
        !strcmp(gate, "check-core-seal") && output && strlen(output) < 2048 &&
        json_get_bool(json_get(facts, "partial")) &&
        json_get_bool(json_get(facts, "output_may_be_truncated")) &&
        !json_get_bool(json_get(error, "mutated"));
    return ok && dlx_pc_timeout_output_matches(output, mode);
}

static bool dlx_pc_timeout_wire(const struct dlx_call *call, int mode)
{
    const struct zcl_command_spec *leaf = zcl_command_registry_find(
        zcl_command_catalog(), "dev.land.submit", NULL);
    if (!leaf) return false;
    struct zcl_command_spec spec = *leaf;
    spec.handler = dlx_captured_handler;
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool input_ok = json_push_kv(&input, "tip", json_get(&call->input, "tip")) &&
        json_push_kv(&input, "worktree", json_get(&call->input, "worktree"));
    if (!input_ok) { json_free(&input); return false; }
    char wire[8192];
    enum zcl_command_exit code;
    g_dlx_captured_reply = &call->reply;
    size_t len = zcl_command_registry_execute_json(zcl_command_catalog(),
        &spec, NULL, &input, false, DLX_PATH, NULL, 0, 0, NULL,
        wire, sizeof(wire), &code);
    g_dlx_captured_reply = NULL;
    json_free(&input);
    struct json_value doc;
    json_init(&doc);
    bool ok = len && json_read(&doc, wire, len);
    ok = ok && code != ZCL_COMMAND_EXIT_OK && dlx_pc_timeout_facts(&doc, mode);
    if (!ok) fprintf(stderr, "timeout wire mode=%d code=%d len=%zu wire=%.*s\n",
                     mode, code, len, (int)len, wire);
    json_free(&doc);
    return ok;
}

static bool dlx_pc_timeout_output(int mode)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400];
    if (!dlx_pc_rig(&rig, "precheck_output", true, "check-core-seal\n"))
        return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig.clone);
    const char *emit = mode == 0 ? "printf 'stdout marker\\n'; printf 'stderr marker\\n\\377' >&2\n" :
        mode == 1 ? "printf '%03000d' 0\n" :
        mode == 2 ? "" : "printf '\\000hidden'\n";
    char script[1024];
    (void)snprintf(script, sizeof(script), "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "%s sleep 3; touch build/timeout-child-completed\n", emit);
    if (!dlx_write(path, script) || chmod(path, 0755) != 0) return false;
    zcl_dev_land_precheck_test_budget(500);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    zcl_dev_land_precheck_test_budget(0);
    bool ok = ran && !dlx_ok(&c) && dlx_queue_empty() &&
        dlx_pc_timeout_wire(&c, mode);
    if (!ok) fprintf(stderr, "timeout fixture mode=%d ran=%d status=%d error=%s evidence=%s\n",
                     mode, ran, c.reply.status, c.reply.error.code, c.reply.error.evidence);
    (void)snprintf(path, sizeof(path), "%s/build/timeout-child-completed", rig.clone);
    ok = ok && !dlx_file_exists(path);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_retained_counts(const struct json_value *facts, bool large)
{
    return json_get_int(json_get(facts, "observed")) == (large ? 132022 : 1022) &&
        json_get_int(json_get(facts, "bytes")) == (large ? 131071 : 1022) &&
        json_get_bool(json_get(facts, "truncated")) == large &&
        json_get_bool(json_get(facts, "stream_complete")) &&
        json_get_bool(json_get(facts, "capture_complete")) == !large;
}

static bool dlx_pc_fact_type(const struct json_value *facts, const char *name,
                             enum json_type type)
{
    const struct json_value *value = json_get(facts, name);
    return value && value->type == type;
}

static bool dlx_pc_max_timeout_types(const struct json_value *facts)
{
    return dlx_pc_fact_type(facts, "observed", JSON_INT) &&
        dlx_pc_fact_type(facts, "stderr", JSON_INT) &&
        dlx_pc_fact_type(facts, "bytes", JSON_INT) &&
        dlx_pc_fact_type(facts, "retained", JSON_BOOL) &&
        dlx_pc_fact_type(facts, "truncated", JSON_BOOL) &&
        dlx_pc_fact_type(facts, "partial", JSON_BOOL) &&
        dlx_pc_fact_type(facts, "output_may_be_truncated", JSON_BOOL);
}

static bool dlx_pc_max_timeout_facts(const struct json_value *facts)
{
    const char *ref = json_get_str(json_get(facts, "ref"));
    return dlx_pc_max_timeout_types(facts) && ref && !strcmp(ref, "development_state:land/logs/precheck-"
                          "0123456789abcdef0123456789abcdef.log") &&
        json_get_bool(json_get(facts, "retained")) &&
        json_get_int(json_get(facts, "observed")) == INT64_MAX &&
        json_get_int(json_get(facts, "stderr")) == INT64_MAX &&
        json_get_int(json_get(facts, "bytes")) == 131071 &&
        json_get_bool(json_get(facts, "truncated")) &&
        json_get_bool(json_get(facts, "partial")) &&
        json_get_bool(json_get(facts, "output_may_be_truncated"));
}

static bool dlx_pc_max_timeout_content(const char *wire, size_t n,
                                       const char *gate, const char *output)
{
    struct json_value doc;
    json_init(&doc);
    bool ok = json_read(&doc, wire, n);
    const struct json_value *error = json_get(&doc, "error");
    const struct json_value *facts = json_get(error, "facts");
    const char *code = json_get_str(json_get(error, "code"));
    const char *got_gate = json_get_str(json_get(facts, "gate"));
    const char *got_output = json_get_str(json_get(facts, "output_ascii_escaped"));
    ok = ok && code && !strcmp(code, "PRECHECK_TIMEOUT") && got_gate &&
        !strcmp(got_gate, gate) && got_output && !strcmp(got_output, output) &&
        dlx_pc_max_timeout_facts(facts);
    json_free(&doc);
    return ok;
}

static bool dlx_pc_max_timeout_wire(void)
{
    const struct zcl_command_spec *leaf = zcl_command_registry_find(
        zcl_command_catalog(), "dev.land.submit", NULL);
    if (!leaf) return false;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.land.v1");
    char gate[64], output[2048], wire[8192];
    memset(gate, 'g', 63); gate[63] = '\0';
    memset(output, 'x', 1918); output[1918] = '\0';
    zcl_command_reply_fail(&reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        "PRECHECK_TIMEOUT", "precheck", false, false, "timeout: 720s", gate);
    reply.error.human_action_required = true;
    (void)snprintf(reply.error.next_action, sizeof(reply.error.next_action), "inspect facts");
    struct json_value facts;
    json_init(&facts); json_set_object(&facts);
    bool ok = json_push_kv_str(&facts, "gate", gate) &&
        json_push_kv_bool(&facts, "retained", true) &&
        json_push_kv_int(&facts, "observed", INT64_MAX) &&
        json_push_kv_int(&facts, "stderr", INT64_MAX) &&
        json_push_kv_int(&facts, "bytes", 131071) &&
        json_push_kv_bool(&facts, "truncated", true) &&
        json_push_kv_str(&facts, "ref", "development_state:land/logs/precheck-"
                         "0123456789abcdef0123456789abcdef.log") &&
        json_push_kv_str(&facts, "output_ascii_escaped", output) &&
        json_push_kv_bool(&facts, "partial", true) &&
        json_push_kv_bool(&facts, "output_may_be_truncated", true) &&
        json_push_kv(&reply.data, "failure_facts", &facts);
    size_t n = ok ? zcl_command_registry_test_reply_wire(zcl_command_catalog(),
                          leaf, &reply, wire, sizeof(wire)) : 0;
    fprintf(stderr, "synthetic max timeout wire=%zu facts=%zu\n", n, json_write(&facts, NULL, 0));
    ok = n > 0 && n <= ZCL_COMMAND_ERROR_BUDGET &&
         dlx_pc_max_timeout_content(wire, n, gate, output);
    json_free(&facts);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool dlx_pc_retained_file(const struct json_value *facts, bool large)
{
    char path[4096];
    if (!json_get_bool(json_get(facts, "retained")) ||
        !dlx_pc_diagnostic_path(facts, path, sizeof(path))) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    char buf[2048];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    bool ok = strstr(buf, "late decisive failure") != NULL &&
        dlx_pc_retained_counts(facts, large);
    struct stat st;
    ok = fstat(fileno(f), &st) == 0 && (st.st_mode & 0777) == 0600 &&
        st.st_size == (large ? 131071 : 1022) && ok;
    fclose(f);
    return ok;
}

static bool dlx_pc_retention_wire(const struct dlx_call *call, bool large)
{
    const struct zcl_command_spec *leaf = zcl_command_registry_find(
        zcl_command_catalog(), "dev.land.submit", NULL);
    if (!leaf) return false;
    struct zcl_command_spec spec = *leaf;
    spec.handler = dlx_captured_handler;
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool input_ok = json_push_kv(&input, "tip", json_get(&call->input, "tip")) &&
        json_push_kv(&input, "worktree", json_get(&call->input, "worktree"));
    if (!input_ok) { json_free(&input); return false; }
    char wire[8192];
    enum zcl_command_exit code;
    g_dlx_captured_reply = &call->reply;
    size_t n = zcl_command_registry_execute_json(zcl_command_catalog(),
        &spec, NULL, &input, false, DLX_PATH, NULL, 0, 0, NULL,
        wire, sizeof(wire), &code);
    g_dlx_captured_reply = NULL;
    json_free(&input);
    struct json_value doc;
    json_init(&doc);
    bool ok = n && json_read(&doc, wire, n) && code != ZCL_COMMAND_EXIT_OK;
    const struct json_value *error = json_get(&doc, "error");
    const char *error_code = json_get_str(json_get(error, "code"));
    ok = ok && error_code && !strcmp(error_code, "PRECHECK_FAILED") &&
        !json_get_bool(json_get(error, "mutated")) &&
        dlx_pc_retained_file(json_get(error, "facts"), large);
    json_free(&doc);
    return ok;
}

static const struct json_value *dlx_pc_success_capture(const struct dlx_call *c)
{
    const struct json_value *list = dlx_arr(c, "precheck_timings");
    for (size_t i = 0; i < json_size(list); i++) {
        const struct json_value *row = json_at(list, i);
        const char *gate = json_get_str(json_get(row, "gate"));
        if (gate && !strcmp(gate, "check-windows-cross-syntax"))
            return json_get(row, "capture");
    }
    return NULL;
}

static const char dlx_pc_success_text[] = "tu-cache: 9 hit, 2 miss, 1 stored\n";

static bool dlx_pc_success_capture_file(const struct json_value *facts, bool large)
{
    char path[4096], bytes[128];
    if (!dlx_pc_diagnostic_path(facts, path, sizeof(path))) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(bytes, 1, sizeof(bytes) - 1, f);
    bytes[n] = 0;
    struct stat st;
    bool text_ok = large ? n >= sizeof(dlx_pc_success_text) - 1 &&
        memcmp(bytes, dlx_pc_success_text, sizeof(dlx_pc_success_text) - 1) == 0 :
        n == sizeof(dlx_pc_success_text) - 1 &&
        memcmp(bytes, dlx_pc_success_text, sizeof(dlx_pc_success_text)) == 0;
    bool ok = fstat(fileno(f), &st) == 0 && (st.st_mode & 0777) == 0600 &&
        !ferror(f) && text_ok && st.st_size == (large ? 131071 : (off_t)n);
    fclose(f);
    return ok;
}

static bool dlx_pc_success_setup(struct dlx_rig *rig, bool large, bool unavailable)
{
    char path[1400], rows[512], root[512];
    if (!dlx_pc_rig(rig, "precheck_success_capture", true,
                    "check-windows-cross-syntax\n")) return false;
    dlx_pc_row(rows, sizeof(rows), 1, "failed", "lint", 1,
               "check-windows-cross-syntax failed");
    if (!dlx_pc_outcomes(rows) || !dlx_write_dep(rig->clone, "build/gen/guest_kernel_data.c", "fixture\n")) return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig->clone);
    if (!dlx_write(path, large ?
        "#!/bin/sh\nif [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\nprintf 'tu-cache: 9 hit, 2 miss, 1 stored\\n'; printf '%0132000d' 0\n" :
        "#!/bin/sh\nif [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\nprintf 'tu-cache: 9 hit, 2 miss, 1 stored\\n'\n") || chmod(path, 0755) != 0) return false;
    if (!unavailable) return true;
    if (!platform_state_root(root, sizeof(root))) return false;
    (void)snprintf(path, sizeof(path), "%s/land/logs", root);
    return dlx_write(path, "not a directory");
}

static bool dlx_pc_success_sizes_ok(const struct json_value *facts, bool large, bool unavailable)
{
    int64_t observed = (int64_t)(sizeof(dlx_pc_success_text) - 1) + (large ? 132000 : 0);
    int64_t stored = unavailable ? 0 : large ? 131071 : observed;
    return dlx_pc_fact_type(facts, "observed", JSON_INT) &&
        dlx_pc_fact_type(facts, "stderr", JSON_INT) &&
        dlx_pc_fact_type(facts, "bytes", JSON_INT) &&
        dlx_pc_fact_type(facts, "retained", JSON_BOOL) &&
        dlx_pc_fact_type(facts, "truncated", JSON_BOOL) &&
        dlx_pc_fact_type(facts, "stream_complete", JSON_BOOL) &&
        dlx_pc_fact_type(facts, "capture_complete", JSON_BOOL) &&
        json_get_int(json_get(facts, "observed")) == observed &&
        json_get_int(json_get(facts, "stderr")) == 0 &&
        json_get_int(json_get(facts, "bytes")) == stored &&
        json_get_bool(json_get(facts, "stream_complete"));
}

static bool dlx_pc_success_facts_ok(const struct json_value *facts, bool large, bool unavailable)
{
    return facts && facts->type == JSON_OBJ &&
        dlx_pc_success_sizes_ok(facts, large, unavailable) &&
        json_get_bool(json_get(facts, "retained")) == !unavailable &&
        json_get_bool(json_get(facts, "truncated")) == large &&
        json_get_bool(json_get(facts, "capture_complete")) == !large &&
        (unavailable ? !json_get(facts, "ref") : dlx_pc_success_capture_file(facts, large));
}

static bool dlx_pc_success_capture_case(bool large, bool unavailable)
{
    struct dlx_rig rig;
    struct dlx_call c;
    if (!dlx_pc_success_setup(&rig, large, unavailable)) {
        fprintf(stderr, "success capture: setup failed large=%d unavailable=%d\n", large, unavailable);
        dlx_restore(); return false;
    }
    bool ran;
    if (unavailable) {
        char note[32] = "";
        dlx_begin(&c, NULL);
        ran = zcl_dev_land_precheck("dev.land.send", rig.clone, NULL, NULL,
                                    rig.tip, false, note, sizeof(note), &c.reply);
    } else {
        dlx_pc_submit(&c, &rig, NULL, NULL);
        ran = dlx_run(&c);
    }
    const struct json_value *facts = large ? json_get(&c.reply.data, "failure_facts") :
        dlx_pc_success_capture(&c);
    bool verdict = ran && (large ? !dlx_ok(&c) && dlx_queue_empty() &&
        !strcmp(dlx_err_code(&c), "PRECHECK_UNAVAILABLE") &&
        !dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-windows-cross-syntax") :
        dlx_ok(&c));
    bool facts_ok = dlx_pc_success_facts_ok(facts, large, unavailable);
    if (!verdict || !facts_ok)
        fprintf(stderr, "success capture: verdict=%d facts_ok=%d present=%d large=%d unavailable=%d\n",
                verdict, facts_ok, facts != NULL, large, unavailable);
    dlx_end(&c);
    dlx_restore();
    return verdict && facts_ok;
}

static bool dlx_pc_success_not_recorded(bool fail)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char rows[512];
    if (!dlx_pc_rig(&rig, "precheck_success_negative", true,
                    "check-windows-cross-syntax\n")) return false;
    dlx_pc_row(rows, sizeof(rows), 1, "failed", "lint", 1,
               "check-windows-cross-syntax failed");
    bool setup = dlx_pc_outcomes(rows);
    if (fail) setup = setup && dlx_write_dep(rig.clone, "build/gen/guest_kernel_data.c", "fixture\n") &&
        dlx_pc_file(&rig, "precheck-fail", "check-windows-cross-syntax");
    if (!setup) { dlx_restore(); return false; }
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ran = dlx_run(&c);
    bool ok = ran && (fail ? !dlx_ok(&c) : dlx_ok(&c)) &&
        !dlx_pc_success_capture(&c);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_compiler_evidence(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400], rows[512];
    if (!dlx_pc_rig(&rig, "compiler_evidence", true, "check-windows-cross-syntax\n")) return false;
    dlx_pc_row(rows, sizeof(rows), 1, "failed", "lint", 1,
               "check-windows-cross-syntax failed");
    if (!dlx_pc_outcomes(rows) || !dlx_write_dep(rig.clone, "build/gen/guest_kernel_data.c", "fixture\n")) return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig.clone);
    if (!dlx_write(path, "#!/bin/sh\nif [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "printf 'selftest: expected permission denied\\nselftest.c:1:2: error: expected\\n'\n"
        "printf 'check-windows-cross-syntax: FAIL — 1 file(s) failed mingw -fsyntax-only (not baselined, not a skippable missing header):\\n'\n"
        "printf '  tools/command/example.c\\n    tools/command/example.c:44:8: error: missing_symbol undeclared\\n'\nexit 1\n") || chmod(path, 0755) != 0) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = dlx_run(&c) && !dlx_ok(&c) && dlx_queue_empty() &&
        strcmp(dlx_err_code(&c), "PRECHECK_FAILED") == 0 &&
        strstr(dlx_err_evidence(&c), "tools/command/example.c:44:8: error: missing_symbol undeclared") &&
        !strstr(dlx_err_evidence(&c), "selftest.c");
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_retained_failure(bool large)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400], script[1024];
    if (!dlx_pc_rig(&rig, "precheck_retention", true, "check-core-seal\n")) return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig.clone);
    (void)snprintf(script, sizeof(script), "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "printf '%%01000d' 0; printf 'late decisive failure\\n' >&2; %s exit 1\n",
        large ? "printf '%0131000d' 0;" : "");
    if (!dlx_write(path, script) || chmod(path, 0755) != 0) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = dlx_run(&c) && !dlx_ok(&c) && dlx_queue_empty() &&
        strcmp(dlx_err_code(&c), "PRECHECK_FAILED") == 0 &&
        !strstr(c.reply.error.evidence, "late decisive failure") &&
        dlx_pc_retained_file(json_get(&c.reply.data, "failure_facts"), large) &&
        dlx_pc_retention_wire(&c, large);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_retention_unavailable(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400], note[32] = "";
    if (!dlx_pc_rig(&rig, "precheck_no_retention", true, "check-core-seal\n") ||
        !dlx_pc_file(&rig, "precheck-fail", "check-core-seal")) return false;
    (void)snprintf(path, sizeof(path), "%s/missing/land", rig.clone);
    dlx_begin(&c, NULL);
    bool refused = !zcl_dev_land_precheck("dev.land.send", rig.clone, path,
        NULL, rig.tip, false, note, sizeof(note), &c.reply);
    const struct json_value *facts = json_get(&c.reply.data, "failure_facts");
    bool ok = refused && !strcmp(c.reply.error.code, "PRECHECK_FAILED") &&
        !json_get_bool(json_get(facts, "retained")) &&
        !json_get(facts, "ref") && !dlx_file_exists(path);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_order_log(const struct dlx_rig *rig, const char *detail,
                             bool fail_shell, bool expect_shell, bool expect_standalone)
{
    char path[1400], log[2048] = "";
    size_t n = 0;
    (void)snprintf(path, sizeof(path), "%s/build/precheck-ran", rig->clone);
    bool ok = dlx_slurp(path, log, sizeof(log) - 1, &n);
    log[n] = '\0';
    const char *shell = strstr(log, "check-shell-host-assumptions\n");
    const char *standalone = strstr(log, "check-standalone-tools-link\n");
    ok = ok && (!!shell == expect_shell) && (!!standalone == expect_standalone) &&
        (!shell || !standalone || shell < standalone);
    if (!ok)
        printf("precheck order: detail=%s fail_shell=%d expected_shell=%d expected_standalone=%d ran=%s\n",
               detail, fail_shell, expect_shell, expect_standalone, log);
    return ok;
}

static bool dlx_pc_standalone_make(const struct dlx_rig *rig)
{
    return dlx_write_dep(rig->clone, "Makefile",
        ".PHONY: check-standalone-tools-link\n"
        "check-standalone-tools-link: build/bin/gate_receipt\n"
        "\t@printf 'selftest\\n' >> build/standalone-order\n"
        "\t@./build/bin/z23-lint check-standalone-tools-link --selftest\n"
        "\t@printf 'gate\\n' >> build/standalone-order\n"
        "\t@./build/bin/z23-lint check-standalone-tools-link\n"
        "build/bin/gate_receipt:\n"
        "\t@printf 'prepare\\n' >> build/standalone-order\n"
        "\t@test ! -e build/receipt-build-fail\n"
        "\t@touch build/bin/gate_receipt\n");
}

static bool dlx_pc_standalone_verdict(const struct dlx_call *c, int mode)
{
    if (mode == 0 || mode == 3) return dlx_ok(c) && dlx_queue_has_one();
    return !dlx_ok(c) && dlx_queue_empty() &&
        !strcmp(dlx_err_code(c), "PRECHECK_FAILED") &&
        !strcmp(dlx_str(c, "gate"), "check-standalone-tools-link") &&
        (mode != 1 || !strcmp(dlx_str(c, "make_stopped_at"), "build/bin/gate_receipt"));
}

static bool dlx_pc_standalone_log(const struct dlx_rig *rig, int mode)
{
    char path[1400], log[256] = "";
    (void)snprintf(path, sizeof(path), "%s/build/standalone-order", rig->clone);
    size_t n = 0;
    bool logged = dlx_slurp(path, log, sizeof(log) - 1, &n);
    log[n] = '\0';
    static const char *const want[] = {
        "prepare\nselftest\ngate\n", "prepare\n", "prepare\nselftest\n", ""
    };
    bool ok = logged == (mode != 3) && !strcmp(log, want[mode]);
    if (!ok) fprintf(stderr, "standalone precheck mode=%d order=%s\n", mode, log);
    return ok;
}

static bool dlx_pc_standalone_case(int mode)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char row[1024];
    if (!dlx_pc_rig(&rig, "precheck_standalone", true,
                    "check-standalone-tools-link\n") ||
        !dlx_pc_standalone_make(&rig)) return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1,
        mode == 3 ? "check-unknown-example" : "check-standalone-tools-link");
    bool ok = dlx_pc_outcomes(row);
    if (mode == 1) ok = ok && dlx_pc_file(&rig, "receipt-build-fail", "fail");
    if (mode == 2) ok = ok && dlx_pc_file(&rig, "precheck-fail", "check-standalone-tools-link");
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool run = dlx_run(&c);
    ok = ok && run && dlx_pc_standalone_verdict(&c, mode) &&
        dlx_pc_standalone_log(&rig, mode);
    if (!ok) fprintf(stderr, "standalone precheck mode=%d code=%s\n", mode, dlx_err_code(&c));
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_order_case(const char *detail, bool fail_shell,
                              bool expect_shell, bool expect_standalone)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char row[1024];
    if (!dlx_pc_rig(&rig, "precheck_shell_order", true,
                    "check-shell-host-assumptions\ncheck-standalone-tools-link\n") ||
        !dlx_pc_standalone_make(&rig))
        return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1, detail);
    bool ok = dlx_pc_outcomes(row) && (!fail_shell ||
        dlx_pc_file(&rig, "precheck-fail", "check-shell-host-assumptions"));
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && (fail_shell ? !dlx_ok(&c) : dlx_ok(&c)) && ok;
    if (fail_shell) ok = ok && !strcmp(dlx_str(&c, "gate"), "check-shell-host-assumptions") && dlx_queue_empty();
    else ok = ok && dlx_queue_has_one();
    if (strstr(detail, "check-unknown-example"))
        ok = ok && dlx_pc_has(dlx_arr(&c, "precheck_skipped"), "check-unknown-example");
    ok = dlx_pc_order_log(&rig, detail, fail_shell, expect_shell, expect_standalone) && ok;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_purpose_order_log(const struct dlx_rig *rig, const char *detail, bool fail)
{
    char path[1400], log[2048] = "";
    size_t n = 0;
    (void)snprintf(path, sizeof(path), "%s/build/precheck-ran", rig->clone);
    bool ok = dlx_slurp(path, log, sizeof(log) - 1, &n);
    log[n] = '\0';
    const char *purpose = strstr(log, "check-file-purpose\n");
    const char *windows = strstr(log, "check-windows-cross-syntax\n");
    bool expect_purpose = strstr(detail, "check-file-purpose") != NULL;
    bool expect_windows = strstr(detail, "check-windows-cross-syntax") != NULL && !fail;
    ok = ok && (!!purpose == expect_purpose) && (!!windows == expect_windows) &&
         (!purpose || !windows || purpose < windows);
    if (!ok) printf("purpose precheck order: %s fail=%d ran=%s\n", detail, fail, log);
    return ok;
}

static bool dlx_pc_purpose_order(const char *detail, bool fail)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char row[1024];
    const char *known = "check-windows-cross-syntax\ncheck-file-purpose\n";
    if (!dlx_pc_rig(&rig, "precheck_purpose_order", true, known)) return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1, detail);
    bool ok = dlx_pc_outcomes(row) &&
        dlx_write_dep(rig.clone, "build/gen/guest_kernel_data.c", "x") &&
        dlx_pc_file(&rig, "print-command", "printf '%s\\n' 'echo check-file-purpose >> build/precheck-ran; test ! -f build/purpose-fail'\n") &&
        (!fail || dlx_pc_file(&rig, "purpose-fail", "x"));
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && ok;
    if (fail) ok = ok && !dlx_ok(&c) && dlx_pc_purpose_refusal(&c) && dlx_queue_empty();
    else ok = ok && dlx_ok(&c) && dlx_queue_has_one();
    ok = dlx_pc_purpose_order_log(&rig, detail, fail) && ok;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_heavy_setup(struct dlx_rig *rig, const char *metadata, bool fail_light)
{
    char row[1024], path[1400];
    if (!dlx_pc_rig(rig, "precheck_heavy", true,
            "check-core-seal\ncheck-no-new-bash\ncheck-windows-cross-syntax\ncheck-light-fixture\n")) return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1,
               "check-windows-cross-syntax check-light-fixture check-core-seal");
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig->clone);
    return dlx_pc_outcomes(row) &&
        dlx_write_dep(rig->clone, "build/gen/guest_kernel_data.c", "x") &&
        dlx_pc_file(rig, "heavy-metadata", metadata) &&
        dlx_write(path, "#!/bin/sh\n"
            "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
            "if [ \"$1\" = --list-heavy ]; then cat build/heavy-metadata; exit 0; fi\n"
            "echo \"$1\" >> build/precheck-ran\n"
            "[ ! -f build/precheck-fail ] || [ \"$1\" != \"$(cat build/precheck-fail)\" ]\n") &&
        chmod(path, 0755) == 0 &&
        (!fail_light || dlx_pc_file(rig, "precheck-fail", "check-light-fixture"));
}

static bool dlx_pc_heavy_success(const struct dlx_call *c, bool defer)
{
    return dlx_ok(c) &&
        dlx_pc_has(dlx_arr(c, "precheck_ran"), "check-core-seal") &&
        dlx_pc_has(dlx_arr(c, "precheck_ran"), "check-light-fixture") &&
        (dlx_pc_has(dlx_arr(c, "precheck_deferred"), "check-windows-cross-syntax") == defer) &&
        (dlx_pc_has(dlx_arr(c, "precheck_ran"), "check-windows-cross-syntax") != defer) &&
        (!defer || strstr(dlx_str(c, "precheck_deferred_reason"), "full proof") != NULL);
}

static bool dlx_pc_heavy_case(const char *metadata, bool defer, bool fail_light,
                              bool fail_report)
{
    struct dlx_rig rig;
    struct dlx_call c;
    if (!dlx_pc_heavy_setup(&rig, metadata, fail_light)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    if (fail_report) zcl_land_precheck_test_fail_deferred(true);
    bool ok = dlx_run(&c);
    if (fail_report) {
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        zcl_land_precheck_test_fail_deferred(false);
        ok = ok && consumed && !dlx_ok(&c) && dlx_queue_empty() &&
            !strcmp(dlx_err_code(&c), "PRECHECK_UNAVAILABLE");
    } else if (fail_light) ok = ok && !dlx_ok(&c) && !strcmp(dlx_str(&c, "gate"), "check-light-fixture");
    else ok = ok && dlx_pc_heavy_success(&c, defer);
    dlx_end(&c); dlx_restore(); return ok;
}

static bool dlx_pc_bash_order_log(const struct dlx_rig *rig, const char *detail, bool fail)
{
    char path[1400], log[2048] = "";
    size_t n = 0;
    (void)snprintf(path, sizeof(path), "%s/build/precheck-ran", rig->clone);
    bool ok = dlx_slurp(path, log, sizeof(log) - 1, &n);
    log[n] = '\0';
    const char *bash = strstr(log, "check-no-new-bash\n");
    const char *slow[] = {"check-windows-cross-syntax", "check-zcc-cache"};
    /* The submit precheck always runs the shell budget gate now. */
    ok = ok && bash != NULL;
    for (size_t i = 0; i < sizeof(slow) / sizeof(slow[0]); i++) {
        const char *p = strstr(log, slow[i]);
        bool selected = strstr(detail, slow[i]) != NULL;
        ok = ok && (!!p == (selected && !fail)) && (!p || !bash || bash < p);
    }
    if (!ok) printf("bash precheck order: %s fail=%d ran=%s\n", detail, fail, log);
    return ok;
}

static bool dlx_pc_bash_order(const char *detail, bool fail)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char row[1024];
    const char *known = "check-windows-cross-syntax\ncheck-zcc-cache\n"
        "check-no-new-bash\n";
    if (!dlx_pc_rig(&rig, "precheck_bash_order", true, known)) return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1, detail);
    bool ok = dlx_pc_outcomes(row) &&
        dlx_write_dep(rig.clone, "build/gen/guest_kernel_data.c", "x") &&
        (!fail || dlx_pc_file(&rig, "precheck-fail", "check-no-new-bash"));
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && ok;
    if (fail) ok = ok && !dlx_ok(&c) && !strcmp(dlx_str(&c, "gate"), "check-no-new-bash") && dlx_queue_empty();
    else ok = ok && dlx_ok(&c) && dlx_queue_has_one();
    ok = dlx_pc_bash_order_log(&rig, detail, fail) && ok;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_unproven_after_info(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    const char *gate = "check-capability-closure";
    const char *script = "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "if [ \"$1\" = check-capability-closure ]; then\n"
        "  echo 'check_capability_closure: 1 foreign object(s)'\n"
        "  echo '  not graded; first object follows'\n"
        "  echo '    tools/UNPROVEN_probe.o'\n"
        "  echo 'check_capability_closure: UNPROVEN - 5 module_capabilities.def'\n"
        "  exit 2\n"
        "fi\nexit 0\n";
    char row[1024];
    if (!dlx_pc_rig(&rig, "precheck_unproven_info", true,
                    "check-capability-closure\n")) return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1, gate);
    bool ok = dlx_pc_outcomes(row) && dlx_pc_file(&rig, "bin/z23-lint", script);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && dlx_ok(&c) && dlx_queue_has_one() && ok &&
        dlx_pc_has(dlx_arr(&c, "precheck_skipped"), gate) &&
        !dlx_pc_has(dlx_arr(&c, "precheck_ran"), gate) &&
        strstr(dlx_str(&c, "precheck_unproven"),
               "check_capability_closure: UNPROVEN - 5 module_capabilities.def") != NULL;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_unproven_truncated_refused(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    const char *gate = "check-capability-closure";
    const char *script = "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "if [ \"$1\" = check-capability-closure ]; then printf '%0132000d' 0; exit 2; fi\n"
        "exit 0\n";
    if (!dlx_pc_rig(&rig, "precheck_unproven_truncated", true,
                    "check-capability-closure\n")) return false;
    bool setup = dlx_pc_file(&rig, "bin/z23-lint", script);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = setup && dlx_run(&c) && !dlx_ok(&c) && dlx_queue_empty() &&
        !strcmp(dlx_err_code(&c), "PRECHECK_UNAVAILABLE") &&
        !strcmp(dlx_str(&c, "gate"), gate) &&
        json_get_bool(json_get(json_get(&c.reply.data, "failure_facts"), "truncated")) &&
        !dlx_pc_has(dlx_arr(&c, "precheck_skipped"), gate);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_inventory_order_log(const struct dlx_rig *rig, bool selected)
{
    char path[1400], log[2048] = "";
    size_t n = 0;
    (void)snprintf(path, sizeof(path), "%s/build/precheck-ran", rig->clone);
    if (!dlx_slurp(path, log, sizeof(log) - 1, &n)) return false;
    log[n] = 0;
    const char *inv = strstr(log, "check-capability-inventory-generated\n");
    const char *kpi = strstr(log, "check-kpi-floor\n");
    return kpi && (!!inv == selected) && (!inv || inv < kpi);
}


static bool dlx_pc_inventory_before_kpi(bool selected)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char row[1024];
    const char *inventory = "check-capability-inventory-generated";
    const char *script = "#!/bin/sh\n"
        "if [ \"$1\" = --list ]; then cat build/precheck-known; exit 0; fi\n"
        "echo \"$1\" >> build/precheck-ran\n"
        "if [ \"$1\" = check-capability-inventory-generated ]; then echo fail > build/inventory; fi\n"
        "if [ \"$1\" = check-kpi-floor ]; then test \"$(cat build/inventory)\" = pass; exit $?; fi\n"
        "exit 0\n";
    if (!dlx_pc_rig(&rig, "precheck_inventory_order", true,
                    "check-kpi-floor\ncheck-capability-inventory-generated\n")) return false;
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1,
               selected ? inventory : "check-unrelated");
    bool ok = dlx_pc_outcomes(row) && dlx_pc_file(&rig, "inventory", "pass\n") &&
        dlx_pc_file(&rig, "bin/z23-lint", script);
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && ok;
    ok = ok && (selected ? (!dlx_ok(&c) && !strcmp(dlx_str(&c, "gate"), "check-kpi-floor") && dlx_queue_empty())
                         : (dlx_ok(&c) && dlx_queue_has_one()));
    ok = dlx_pc_inventory_order_log(&rig, selected) && ok;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_timing_entry(const struct json_value *row,
                                const struct json_value *ran,
                                const struct json_value *skipped)
{
    const struct json_value *gate = row ? json_get(row, "gate") : NULL;
    const struct json_value *elapsed = row ? json_get(row, "elapsed_ms") : NULL;
    if (!row || row->type != JSON_OBJ || !gate || gate->type != JSON_STR ||
        !ran || ran->type != JSON_STR || !elapsed) return false;
    const char *name = json_get_str(gate);
    return name && !strcmp(name, json_get_str(ran)) && !dlx_pc_has(skipped, name) &&
        (elapsed->type == JSON_NULL || (elapsed->type == JSON_INT && json_get_int(elapsed) >= 0));
}
static bool dlx_pc_timing_has_integer(const struct json_value *timings)
{
    for (size_t i = 0; i < json_size(timings); ++i) {
        const struct json_value *elapsed = json_get(json_at(timings, i), "elapsed_ms");
        if (elapsed && elapsed->type == JSON_INT) return true;
    }
    return false;
}
static bool dlx_pc_timings_match(const struct dlx_call *c)
{
    const struct json_value *ran = dlx_arr(c, "precheck_ran");
    const struct json_value *skipped = dlx_arr(c, "precheck_skipped");
    const struct json_value *timings = dlx_arr(c, "precheck_timings");
    if (!ran || ran->type != JSON_ARR || !skipped || skipped->type != JSON_ARR ||
        !timings || timings->type != JSON_ARR || json_size(ran) < 2 ||
        json_size(timings) != json_size(ran)) {
        printf("precheck timings: ran=%zu skipped=%zu timings=%zu present=%d\n",
               ran ? json_size(ran) : 0u, skipped ? json_size(skipped) : 0u,
               timings ? json_size(timings) : 0u, timings != NULL);
        return false;
    }
    for (size_t i = 0; i < json_size(ran); ++i) {
        if (!dlx_pc_timing_entry(json_at(timings, i), json_at(ran, i), skipped)) {
            printf("precheck timing invalid or out of order at index %zu\n", i);
            return false;
        }
    }
    if (!dlx_pc_timing_has_integer(timings)) {
        printf("precheck timings: real-clock fixture produced no numeric duration\n");
        return false;
    }
    return true;
}
static bool dlx_pc_unknown_gate_skipped(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char rows[1024], one[512];
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_unknown", true,
                    "check-file-size-ceiling\ncheck-core-seal\n"
                    "check-learned-one\n"))
        return false;
    rows[0] = '\0';
    dlx_pc_row(one, sizeof(one), 1, "failed", "lint", 1,
               "check-learned-one and check-gone-gate failed");
    (void)strcat(rows, one);
    if (!dlx_pc_outcomes(rows))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && dlx_ok(&c) &&
         dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-learned-one") &&
         dlx_pc_has(dlx_arr(&c, "precheck_skipped"), "check-gone-gate") &&
         dlx_pc_has(dlx_arr(&c, "precheck_skipped"),
                    "check-arm-symbol-single") &&
         !dlx_pc_has(dlx_arr(&c, "precheck_ran"), "check-gone-gate");
    bool timing_ok = dlx_pc_timings_match(&c);
    ok = timing_ok && ok;
    dlx_end(&c);
    ok = ok && dlx_pc_ran(&rig, "check-learned-one") &&
         !dlx_pc_ran(&rig, "check-gone-gate");
    dlx_restore();
    return ok;
}

static bool dlx_pc_missing_lint_refused(bool bad_list)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_nolint", bad_list, ""))
        return false;
    if (bad_list && !dlx_pc_file(&rig, "bin/z23-lint", "#!/bin/sh\nexit 1\n"))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && !dlx_ok(&c) &&
         strcmp(dlx_err_code(&c), "PRECHECK_UNAVAILABLE") == 0 &&
         strstr(c.reply.error.message,
                "make check-capability-inventory-generated") != NULL;
    dlx_end(&c);
    ok = ok && dlx_queue_empty();
    dlx_restore();
    return ok;
}

static const char *const DLX_PC_ALL_GATES =
    "check-file-size-ceiling\ncheck-cyclomatic-complexity\n"
    "check-core-seal\ncheck-arm-symbol-single\n";

static bool dlx_pc_registered_gate_names_accepted(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    if (!dlx_pc_rig(&rig, "precheck_registered_names", true,
                    "check-file-size-ceiling\ncheck-cyclomatic-complexity\n"
                    "check-core-seal\ncheck-arm-symbol-single\n"
                    "riscv64-universal\ncapability-closure-data\n"))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = dlx_run(&c) && dlx_ok(&c) && dlx_queue_has_one();
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_list_capture_refused(int mode)
{
    static const char *const body[] = {
        "printf '%040000d' 0\n",
        "printf 'not-a-gate\\n'\n",
        "cat build/precheck-known; printf 'warning\\n' >&2\n",
        "printf 'check-core-seal\\n\\000hidden\\n'\n",
        ":\n",
        "printf 'check-core-seal;id\\n'\n",
        "printf 'check-core seal\\n'\n",
        "printf '../check-core-seal\\n'\n",
        "printf 'Check-core-seal\\n'\n",
        "printf -- '-check-core-seal\\n'\n"
    };
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400], script[1024];
    if (!dlx_pc_rig(&rig, "precheck_list_capture", true, DLX_PC_ALL_GATES))
        return false;
    (void)snprintf(path, sizeof(path), "%s/build/bin/z23-lint", rig.clone);
    (void)snprintf(script, sizeof(script), "#!/bin/sh\nif [ \"$1\" = --list ]; then %s exit 0; fi\nexit 0\n", body[mode]);
    bool setup = dlx_write(path, script) && chmod(path, 0755) == 0;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    bool ok = setup && dlx_run(&c) && !dlx_ok(&c) && dlx_queue_empty() &&
        !strcmp(dlx_err_code(&c), "PRECHECK_UNAVAILABLE") &&
        !strcmp(dlx_str(&c, "gate"), "--list") &&
        json_get(&c.reply.data, "failure_facts") != NULL;
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static void dlx_pc_input_mode(struct dlx_call *c, int mode)
{
    if (mode == 0) (void)json_push_kv_int(&c->input, "precheck", 1);
    if (mode == 1) {
        struct json_value null_value;
        json_init(&null_value);
        (void)json_push_kv(&c->input, "precheck", &null_value);
    }
    if (mode == 2) (void)json_push_kv_bool(&c->input, "precheck", true);
    if (mode == 3 || mode == 8)
        (void)json_push_kv_str(&c->input, "precheck", mode == 3 ? "run" : "bogus");
    if ((mode >= 4 && mode <= 7) || mode == 11)
        (void)json_push_kv_str(&c->input, "precheck", mode == 11 ? "skip" : "run");
    if (mode == 9) (void)json_push_kv_str(&c->input, "precheck", "run");
    if (mode == 10) (void)json_push_kv_str(&c->input, "precheck", "skip");
}

static void dlx_pc_input_budget(struct dlx_call *c, int mode)
{
    if (mode == 3) (void)json_push_kv_int(&c->input, "precheck_budget_ms", INT64_MIN);
    if (mode == 4) (void)json_push_kv_int(&c->input, "precheck_budget_ms", 180000);
    if (mode == 5 || mode == 11) (void)json_push_kv_int(&c->input, "precheck_budget_ms", 720000);
    if (mode == 6) (void)json_push_kv_int(&c->input, "precheck_budget_ms", 179999);
    if (mode == 7) (void)json_push_kv_int(&c->input, "precheck_budget_ms", 720001);
}

static bool dlx_pc_input_shape(int mode)
{
    struct dlx_call c;
    dlx_begin(&c, NULL);
    dlx_pc_input_mode(&c, mode);
    dlx_pc_input_budget(&c, mode);
    bool expect = mode == 4 || mode == 5 || mode == 9 || mode == 10;
    bool valid = zcl_dev_land_precheck_input_valid(&c.input, false, &c.reply);
    bool ok = valid == expect && (expect || !strcmp(dlx_err_code(&c), "BAD_INPUT"));
    dlx_end(&c);
    return ok;
}

static bool dlx_pc_clock_refused(int64_t step, int64_t budget)
{
    struct dlx_rig rig;
    struct dlx_call c;
    if (!dlx_pc_rig(&rig, "precheck_invalid_clock", true, DLX_PC_ALL_GATES))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    zcl_dev_land_precheck_test_budget(budget);
    zcl_dev_land_precheck_test_clock(step);
    bool ran = dlx_run(&c);
    zcl_dev_land_precheck_test_clock(0);
    zcl_dev_land_precheck_test_budget(0);
    bool ok = ran && !dlx_ok(&c) && dlx_queue_empty() &&
        !strcmp(dlx_err_code(&c), "PRECHECK_TIMEOUT");
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_clock_fault_latched(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    if (!dlx_pc_heavy_setup(&rig, "z23-lint-heavy-v1\ncheck-windows-cross-syntax\n", false))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    zcl_dev_land_precheck_test_clock(INT64_MIN);
    bool ran = dlx_run(&c);
    zcl_dev_land_precheck_test_clock(0);
    bool ok = ran && !dlx_ok(&c) && dlx_queue_empty() &&
        !strcmp(dlx_err_code(&c), "PRECHECK_TIMEOUT") &&
        !dlx_pc_ran(&rig, "check-core-seal");
    dlx_end(&c);
    dlx_restore();
    return ok;
}

/* The gates lint the worktree, so a tip that is not its HEAD is refused. */
static bool dlx_pc_tip_not_head_refused(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char parent[64];
    const char *rev[] = { "rev-parse", "HEAD~1", NULL };
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_tip", true, "check-core-seal\n") ||
        dlx_git_out(rig.clone, rev, parent, sizeof(parent)) != 0)
        return false;
    parent[strcspn(parent, "\n")] = '\0';
    dlx_begin(&c, NULL);
    (void)json_push_kv_str(&c.input, "action", "submit");
    (void)json_push_kv_str(&c.input, "tip", parent);
    (void)json_push_kv_str(&c.input, "worktree", rig.clone);
    ok = dlx_run(&c) && !dlx_ok(&c) &&
         strcmp(dlx_err_code(&c), "PRECHECK_TIP_NOT_HEAD") == 0;
    dlx_end(&c);
    ok = ok && dlx_queue_empty() && !dlx_pc_ran(&rig, "check-core-seal");
    dlx_restore();
    return ok;
}

void zcl_native_dev_land_test_qualify_head(bool on);

static bool dlx_pc_no_queue(void);

/* --qualify (stood in for by the test seam, which qualifies HEAD) does not
 * re-run the gates, yet still validates the mode and marks a skip. */
static bool dlx_pc_qualify_modes(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_qualify", true, DLX_PC_ALL_GATES) ||
        !dlx_pc_file(&rig, "precheck-fail", "check-core-seal"))
        return false;
    zcl_native_dev_land_test_qualify_head(true);
    for (int pass = 0; pass < 2; pass++) {
        dlx_begin(&c, NULL);
        (void)json_push_kv_str(&c.input, "action", "submit");
        (void)json_push_kv_str(&c.input, "worktree", rig.clone);
        (void)json_push_kv_bool(&c.input, "qualify", true);
        (void)json_push_kv_str(&c.input, "precheck", pass ? "skip" : "bogus");
        (void)json_push_kv_str(&c.input, "note", "q");
        if (pass == 0) {
            ok = dlx_run(&c) && strcmp(dlx_err_code(&c), "BAD_INPUT") == 0;
            dlx_end(&c);
            ok = ok && dlx_pc_no_queue();
        } else {
            ok = ok && dlx_run(&c) && dlx_ok(&c);
            dlx_end(&c);
        }
        if (!ok)
            break;
    }
    zcl_native_dev_land_test_qualify_head(false);
    ok = ok && dlx_pc_queued_note("q [precheck skipped]") &&
         !dlx_pc_ran(&rig, "check-core-seal");
    dlx_restore();
    return ok;
}

/* The receive entry queues without running a gate that would fail. */
static bool dlx_pc_received_skips_gates(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_received", true, DLX_PC_ALL_GATES) ||
        !dlx_pc_file(&rig, "precheck-fail", "check-core-seal"))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "r");
    zcl_native_dev_land_submit_received(&c.request, NULL, &c.reply);
    ok = dlx_ok(&c);
    dlx_end(&c);
    ok = ok && dlx_queue_has_one() && dlx_pc_queued_note("r") &&
         !dlx_pc_ran(&rig, "check-core-seal");
    dlx_restore();
    return ok;
}

/* Re-submitting an already queued tip after the worktree moved on attaches
 * to its live row; the precheck neither runs nor refuses. */
static bool dlx_pc_retry_attaches(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char newer[64];
    bool ok;
    if (!dlx_pc_rig(&rig, "precheck_retry", true, DLX_PC_ALL_GATES))
        return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    ok = ok && dlx_commit(rig.clone, "moved.txt", "moved\n", newer) &&
         strcmp(newer, rig.tip) != 0;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    ok = ok && dlx_run(&c) && dlx_ok(&c) && dlx_int(&c, "seq") == 1;
    dlx_end(&c);
    ok = ok && dlx_queue_has_one();
    dlx_restore();
    return ok;
}

static int dlx_case_history_precheck(void)
{
    int failures = 0;
    TEST("land: retained depfile failure runs the exact lane script once") {
        ASSERT(dlx_pc_depfile_case(0)); PASS();
    }
    TEST("land: learned depfile script nonzero refuses before queueing") {
        ASSERT(dlx_pc_depfile_case(1)); ASSERT(dlx_pc_depfile_case(2)); PASS();
    }
    TEST("land: learned depfile missing prerequisites remain unproven") {
        ASSERT(dlx_pc_depfile_case(3)); ASSERT(dlx_pc_depfile_case(7)); PASS();
    }
    TEST("land: noncanonical depfile launchers remain unproven") {
        bool launcher = dlx_pc_depfile_case(8);
        bool directory = dlx_pc_depfile_case(9);
        ASSERT(launcher); ASSERT(directory); PASS();
    }
    TEST("land: absent or similarly named history never executes depfile probe") {
        ASSERT(dlx_pc_depfile_case(4)); ASSERT(dlx_pc_depfile_case(5)); PASS();
    }
    TEST("land: learned depfile timeout refuses and kills the script") {
        ASSERT(dlx_pc_depfile_case(6)); PASS();
    }
    TEST("land: retained failed train learns ship despite later landing and absent native gate") {
        ASSERT(dlx_pc_history_ship_pass());
        PASS();
    }
    TEST("land: executed ship failure refuses without queuing") {
        ASSERT(dlx_pc_history_ship_refusal("1", true));
        PASS();
    }
    TEST("land: executed ship exit 2 is a failure, not an unproven native gate") {
        ASSERT(dlx_pc_history_ship_refusal("2", true));
        PASS();
    }
    TEST("land: missing ship prerequisite is explicitly unproven without execution") {
        ASSERT(dlx_pc_history_ship_refusal("0", false));
        PASS();
    }
    TEST("land: uncertain, interrupted and no-verdict history preserves outcome learning") {
        ASSERT(dlx_pc_history_ignored("history_old", 8, "child_proof_failed_exit_2", false));
        ASSERT(dlx_pc_history_ignored("history_future", -1, "child_proof_failed_exit_2", false));
        ASSERT(dlx_pc_history_ignored("history_interrupted", 1, "proof_interrupted_child_proof_failed_exit_2", false));
        ASSERT(dlx_pc_history_ignored("history_no_verdict", 1, "proof_producer_source_mismatch", false));
        ASSERT(dlx_pc_history_ignored("history_nonlint", 1,
            "child_proof_failed_exit_2\ntest: FAIL check-ship-remote-transaction", false));
        PASS();
    }
    TEST("land: unsafe history discards any partial learned gates but preserves outcomes") {
        ASSERT(dlx_pc_history_ignored("history_unsafe", 1, "child_proof_failed_exit_2", true));
        PASS();
    }
    TEST("land: history allocation failure remains unproven and preserves outcome gates") {
        ASSERT(dlx_pc_history_allocation_unproven());
        PASS();
    }
    TEST("land: busy legacy observation preserves outcome gates and explicitly reports unproven") {
        ASSERT(dlx_pc_observation_busy());
        PASS();
    }
    TEST("land: aged observation proves failure old without refreshing it or treating recent observation as event time") {
        ASSERT(dlx_pc_observation_aged());
        PASS();
    }
_test_next:;
    zcl_dev_land_precheck_test_now(0);
    return failures;
}

static bool dlx_pc_no_queue(void)
{
    char dir[1100]; dlx_landdir(dir, sizeof(dir));
    if (access(dir, F_OK) != 0) return errno == ENOENT;
    return dlx_queue_empty();
}
static bool dlx_pc_explicit_budget(int mode)
{
    struct dlx_rig rig; struct dlx_call c;
    if (!dlx_pc_rig(&rig, "precheck_explicit_budget", true, DLX_PC_ALL_GATES)) return false;
    dlx_pc_submit(&c, &rig, mode == 3 ? "skip" : NULL, NULL);
    if (mode == 1) (void)json_push_kv_int(&c.input, "precheck_budget_ms", 0);
    else if (mode == 2) (void)json_push_kv_str(&c.input, "precheck_budget_ms", "180000");
    else if (mode == 4) (void)json_push_kv_int(&c.input, "precheck_budget_ms", 720001);
    else (void)json_push_kv_int(&c.input, "precheck_budget_ms", 360000);
    if (mode == 5) (void)json_push_kv_bool(&c.input, "qualify", true);
    bool ran = true;
    if (mode == 6) zcl_native_dev_land_submit_received(&c.request, NULL, &c.reply);
    else ran = dlx_run(&c);
    bool ok = ran && (mode == 0 ? dlx_ok(&c) :
        (!dlx_ok(&c) && !strcmp(dlx_err_code(&c), "BAD_INPUT")));
    dlx_end(&c);
    ok = ok && (mode == 0 ? dlx_queue_has_one() : dlx_pc_no_queue());
    dlx_restore(); return ok;
}
static bool dlx_pc_synthetic_budget(int64_t floor_ms, bool expect_success)
{
    struct dlx_rig rig; struct dlx_call c;
    const char *known = "check-cyclomatic-complexity\ncheck-core-seal\n"
        "check-arm-symbol-single\ncheck-kpi-floor\ncheck-describe-budget\ncheck-hardening-ratchet\n";
    if (!dlx_pc_rig(&rig, "precheck_clock_budget", true, known)) return false;
    dlx_pc_submit(&c, &rig, NULL, NULL);
    if (floor_ms) (void)json_push_kv_int(&c.input, "precheck_budget_ms", floor_ms);
    zcl_dev_land_precheck_test_budget(180000);
    zcl_dev_land_precheck_test_clock(60000);
    bool ran = dlx_run(&c);
    zcl_dev_land_precheck_test_clock(0);
    zcl_dev_land_precheck_test_budget(0);
    bool ok = ran && (expect_success ? dlx_ok(&c) :
        (!dlx_ok(&c) && !strcmp(dlx_err_code(&c), "PRECHECK_TIMEOUT")));
    ok = ok && dlx_pc_ran(&rig, "check-cyclomatic-complexity");
    if (!floor_ms) ok = ok && !dlx_pc_ran(&rig, "check-core-seal");
    else if (!expect_success) ok = ok && dlx_pc_ran(&rig, "check-kpi-floor") &&
        !dlx_pc_ran(&rig, "check-describe-budget");
    else ok = ok && dlx_pc_ran(&rig, "check-hardening-ratchet");
    dlx_end(&c);
    ok = ok && (expect_success ? dlx_queue_has_one() : dlx_pc_no_queue());
    dlx_restore(); return ok;
}
static int dlx_pc_mode_cases(void)
{
    int failures = 0;
    TEST("land: explicit precheck floor is bounded and cannot bypass checking") {
        ASSERT(zcl_land_precheck_budget_floor(180000, 0) == 180000);
        ASSERT(zcl_land_precheck_budget_floor(270000, 180000) == 270000);
        ASSERT(zcl_land_precheck_budget_floor(180000, 360000) == 360000);
        for (int mode = 0; mode <= 6; ++mode) ASSERT(dlx_pc_explicit_budget(mode));
        PASS();
    }
    TEST("land: explicit floor extends one shared gate deadline") {
        ASSERT(dlx_pc_synthetic_budget(0, false));
        ASSERT(dlx_pc_synthetic_budget(360000, false));
        ASSERT(dlx_pc_synthetic_budget(720000, true));
        PASS();
    }
    TEST("land: canonical reader and execution share the remaining deadline") {
        ASSERT(dlx_pc_deadline_one(true));
        ASSERT(dlx_pc_deadline_one(false));
        ASSERT(dlx_pc_deadline_between_phases());
        PASS();
    }
    TEST("land: malformed precheck options and exact budget bounds validate early") {
        for (int mode = 0; mode <= 11; ++mode) ASSERT(dlx_pc_input_shape(mode));
        PASS();
    }
    TEST("land: backward or overflowing deadline clocks fail closed") {
        ASSERT(dlx_pc_clock_refused(-60000, 180000));
        ASSERT(dlx_pc_clock_refused(INT64_MAX, 180000));
        ASSERT(dlx_pc_clock_refused(1, INT64_MAX));
        ASSERT(dlx_pc_clock_fault_latched());
        PASS();
    }
    TEST("land: lint discovery accepts the registered unprefixed gate names") {
        ASSERT(dlx_pc_registered_gate_names_accepted());
        PASS();
    }
    TEST("land: malformed or truncated lint discovery refuses before gates") {
        for (int mode = 0; mode < 10; ++mode) ASSERT(dlx_pc_list_capture_refused(mode));
        PASS();
    }
    TEST("land: the precheck budget scales with host oversubscription, floored and capped") {
        const int64_t base = ZCL_LAND_PRECHECK_BUDGET_MS;
        ASSERT(zcl_land_precheck_budget_ms(32, 1000) == base);  /* idle */
        ASSERT(zcl_land_precheck_budget_ms(32, 3200) == base);  /* exactly full */
        ASSERT(zcl_land_precheck_budget_ms(32, 4800) == base * 3 / 2);
        ASSERT(zcl_land_precheck_budget_ms(32, 6400) == base * 2);
        ASSERT(zcl_land_precheck_budget_ms(32, 1000000) ==
               base * ZCL_LAND_PRECHECK_BUDGET_MAX_SCALE);
        ASSERT(zcl_land_precheck_budget_ms(32, INT64_MAX) ==
               base * ZCL_LAND_PRECHECK_BUDGET_MAX_SCALE);
        /* Large valid inputs keep their ratio: no clamp of one side alone. */
        ASSERT(zcl_land_precheck_budget_ms(100000000, 100000000000) ==
               base * ZCL_LAND_PRECHECK_BUDGET_MAX_SCALE);
        ASSERT(zcl_land_precheck_budget_ms(INT32_MAX, (int64_t)INT32_MAX * 150) ==
               base * 3 / 2);
        ASSERT(zcl_land_precheck_budget_ms(-1, 4800) == base); /* unknown cpus */
        ASSERT(zcl_land_precheck_budget_ms(0, 4800) == base);
        ASSERT(zcl_land_precheck_budget_ms(32, -1) == base);   /* unknown load */
        PASS();
    }
    TEST("land: canonical file-purpose rejects WARN false success and accepts repair") {
        ASSERT(dlx_pc_canonical_mode());
        PASS();
    }
    TEST("land: missing or malformed canonical metadata refuses without queueing") {
        ASSERT(dlx_pc_bad_metadata());
        PASS();
    }
_test_next:;
    return failures;
}

/* The cheap candidate-content ratchets are in the core gate set, so a lane
 * that already knows it is red is refused at submit, and the refusal body
 * names the gate and what to do. */
static bool dlx_pc_ratchet_refused(const char *gate, const char *want_hint)
{
    static const char *const known =
        "check-file-size-ceiling\ncheck-cyclomatic-complexity\n"
        "check-core-seal\ncheck-arm-symbol-single\ncheck-kpi-floor\n"
        "check-describe-budget\ncheck-hardening-ratchet\n";
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_rig(&rig, gate, true, known) ||
        !dlx_pc_file(&rig, "precheck-fail", gate))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "r");
    ok = dlx_run(&c) && !dlx_ok(&c) &&
         strcmp(dlx_err_code(&c), "PRECHECK_FAILED") == 0 &&
         strstr(c.reply.error.message, gate) != NULL &&
         strstr(c.reply.error.message, want_hint) != NULL &&
         strcmp(dlx_str(&c, "gate"), gate) == 0 &&
         strstr(dlx_str(&c, "hint"), want_hint) != NULL;
    dlx_end(&c);
    ok = ok && dlx_queue_empty();
    dlx_restore();
    return ok;
}

/* check-file-size-ceiling is not a z23-lint gate: it runs the lane's
 * build/bin/file_size_policy. `script` is that binary (NULL: missing). */
#define DLX_PC_SIZE_GATE "check-file-size-ceiling"

static bool dlx_pc_size_rig(struct dlx_rig *rig, const char *tag,
                            const char *script)
{
    char path[1400];
    if (!dlx_pc_rig(rig, tag, true, "check-core-seal\n"))
        return false;
    if (!script)
        return true;
    (void)snprintf(path, sizeof(path), "%s/build/bin/file_size_policy",
                   rig->clone);
    return dlx_pc_file(rig, "size-marker", "x") && dlx_write(path, script) &&
           chmod(path, 0755) == 0;
}

/* The binary is missing: the gate is unproven and submit still queues. */
static bool dlx_pc_size_missing(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_size_rig(&rig, "size_missing", NULL))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "s");
    ok = dlx_run(&c) && dlx_ok(&c) &&
         dlx_pc_has(dlx_arr(&c, "precheck_skipped"), DLX_PC_SIZE_GATE) &&
         strstr(dlx_str(&c, "precheck_unproven"),
                "build/bin/file_size_policy") != NULL;
    dlx_end(&c);
    ok = ok && dlx_queue_has_one();
    dlx_restore();
    return ok;
}

/* The binary reports a violation: refused, naming the gate and what to do. */
static bool dlx_pc_size_red(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_size_rig(&rig, "size_fail",
                         "#!/bin/sh\necho 'widget.c is now 1501 lines'\nexit 1\n"))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "s");
    ok = dlx_run(&c) && !dlx_ok(&c) &&
         strcmp(dlx_err_code(&c), "PRECHECK_FAILED") == 0 &&
         strcmp(dlx_str(&c, "gate"), DLX_PC_SIZE_GATE) == 0 &&
         strstr(c.reply.error.message, "split it along a seam") != NULL &&
         strstr(c.reply.error.evidence, "1501 lines") != NULL;
    dlx_end(&c);
    ok = ok && dlx_queue_empty();
    dlx_restore();
    return ok;
}

/* The binary is clean: it ran in the lane, and the submit queues. */
static bool dlx_pc_size_clean(void)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_size_rig(&rig, "size_clean",
                         "#!/bin/sh\necho check-file-size-ceiling >> build/precheck-ran\n"
                         "exit 0\n"))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "s");
    ok = dlx_run(&c) && dlx_ok(&c) &&
         dlx_pc_has(dlx_arr(&c, "precheck_ran"), DLX_PC_SIZE_GATE) &&
         dlx_pc_ran(&rig, DLX_PC_SIZE_GATE);
    dlx_end(&c);
    ok = ok && dlx_queue_has_one();
    dlx_restore();
    return ok;
}

/* The strict target must run with or without a prior test-fast build. */
static bool dlx_pc_strict_rig(struct dlx_rig *rig, int mode)
{
    static const char *const tag[] = {"strict_cold_clean", "strict_clean", "strict_red",
                                      "strict_notarget", "strict_advisory", "strict_cold_red"};
    static const char *const rule[] = {
        "proof-compile-changed:\n\t@echo proof-compile-changed: OK\n",
        "proof-compile-changed:\n\t@echo proof-compile-changed: OK\n",
        ("proof-compile-changed:\n\t@echo \"tests/harness/src/t.c:7:5: error: ignoring "
         "return value of fread [-Werror=unused-result]\"; exit 1\n"),
        "other-target:\n\t@echo older lane Makefile\n",
        "proof-compile-changed:\n\t@printf \"%02000d\\n\" 0; echo \"changed capability: WARNING engine/example.c uses CAP_FS_READ via fopen\"\n",
        ("proof-compile-changed:\n\t@echo \"tests/harness/src/t.c:7:5: error: suspicious "
         "concatenation of string literals [-Werror,-Wstring-concatenation]\"; exit 1\n")};
    char path[1400];
    if (!dlx_pc_rig(rig, tag[mode], true, "check-core-seal\n"))
        return false;
    (void)snprintf(path, sizeof(path), "%s/Makefile", rig->clone);
    if (!dlx_write(path, rule[mode])) return false;
    if (mode != 0 && mode != 5)
        return dlx_write_dep(rig->clone, "build/test-obj/epochs/.keep", "x");
    (void)snprintf(path, sizeof(path), "%s/build/test-obj/epochs", rig->clone);
    return access(path, F_OK) != 0 && errno == ENOENT;
}

static bool dlx_pc_strict_refused(const struct dlx_call *c, int mode)
{
    return !dlx_ok(c) && strcmp(dlx_err_code(c), "PRECHECK_FAILED") == 0 &&
           strcmp(dlx_str(c, "gate"), "proof-compile-changed") == 0 &&
           strstr(c->reply.error.evidence, mode == 5 ? "-Werror,-Wstring-concatenation" :
                                                       "-Werror=unused-result") != NULL &&
           strstr(dlx_str(c, "hint"), "make proof-compile-changed") != NULL;
}

static bool dlx_pc_strict_success(const struct dlx_call *c, int mode)
{
    return dlx_ok(c) && dlx_pc_has(dlx_arr(c, "precheck_ran"), "proof-compile-changed") &&
        (mode != 4 || (strstr(dlx_str(c, "precheck_advisory"),
         "engine/example.c uses CAP_FS_READ via fopen") != NULL &&
         strlen(dlx_str(c, "precheck_advisory")) < 512));
}

static bool dlx_pc_strict_case(int mode)
{
    struct dlx_rig rig;
    struct dlx_call c;
    bool ok;
    if (!dlx_pc_strict_rig(&rig, mode))
        return false;
    dlx_pc_submit(&c, &rig, NULL, "s");
    ok = dlx_run(&c);
    bool refused = mode == 2 || mode == 5;
    if (refused)
        ok = ok && dlx_pc_strict_refused(&c, mode);
    else if (mode == 3)
        ok = ok && dlx_ok(&c) &&
             dlx_pc_has(dlx_arr(&c, "precheck_skipped"), "proof-compile-changed") &&
             strstr(dlx_str(&c, "precheck_unproven"), "make proof-compile-changed") != NULL;
    else
        ok = ok && dlx_pc_strict_success(&c, mode);
    dlx_end(&c);
    ok = ok && (refused ? dlx_queue_empty() : dlx_queue_has_one());
    dlx_restore();
    return ok;
}

static int dlx_pc_ratchet_cases(void)
{
    int failures = 0;
    TEST("land: submit refuses a red kpi floor, describe budget or hardening ratchet") {
        ASSERT(dlx_pc_ratchet_refused("check-kpi-floor", "never lower the floor"));
        ASSERT(dlx_pc_ratchet_refused("check-describe-budget",
                                      "never raise the budget"));
        ASSERT(dlx_pc_ratchet_refused("check-hardening-ratchet",
                                      "never raise the baseline"));
        PASS();
    }
    TEST("land: submit compiles changed sources under the proof profile and refuses its diagnostic") {
        ASSERT(dlx_pc_strict_case(0)); /* cold clean target runs and queues */
        ASSERT(dlx_pc_strict_case(1));
        ASSERT(dlx_pc_strict_case(2));
        ASSERT(dlx_pc_strict_case(3)); /* epochs present, target missing: unproven */
        ASSERT(dlx_pc_strict_case(4)); /* advisory is visible, submission stays allowed */
        ASSERT(dlx_pc_strict_case(5)); /* cold compiler diagnostic refuses before queueing */
        PASS();
    }
    TEST("land: submit runs the file-size binary, and continues when it is missing") {
        ASSERT(dlx_pc_size_missing());
        ASSERT(dlx_pc_size_red());
        ASSERT(dlx_pc_size_clean());
        PASS();
    }
_test_next:;
    return failures;
}

static bool dlx_pc_need_verdict(const struct dlx_call *c,
                                const struct dlx_rig *rig, const char *gate,
                                const char *want, bool present)
{
    if (present)
        return !dlx_ok(c) && dlx_queue_empty() &&
               strcmp(dlx_err_code(c), "PRECHECK_FAILED") == 0;
    return dlx_ok(c) && dlx_queue_has_one() &&
           dlx_pc_has(dlx_arr(c, "precheck_skipped"), gate) &&
           strstr(dlx_str(c, "precheck_unproven"), want) != NULL &&
           !dlx_pc_ran(rig, gate);
}

/* A gate whose lane file is absent would fail falsely: with `want` absent it
 * is unproven and submit queues; with the file present it runs and its red
 * still refuses. `gate` is marked failing in the fake lint either way. */
static bool dlx_pc_need_case(const char *tag, const char *gate, const char *want,
                             bool present)
{
    struct dlx_rig rig;
    struct dlx_call c;
    char path[1400], known[128], row[1024], detail[128];
    (void)snprintf(known, sizeof(known), "%s\n", gate);
    (void)snprintf(detail, sizeof(detail), "%s failed", gate);
    dlx_pc_row(row, sizeof(row), 1, "failed", "lint", 1, detail);
    if (!dlx_pc_rig(&rig, tag, true, known) || !dlx_pc_outcomes(row) ||
        !dlx_pc_file(&rig, "precheck-fail", gate))
        return false;
    if (present) {
        if (!dlx_write_dep(rig.clone, want, "x"))
            return false;
        (void)snprintf(path, sizeof(path), "%s/%s", rig.clone, want);
        if (chmod(path, 0755) != 0)
            return false;
    }
    dlx_pc_submit(&c, &rig, NULL, "n");
    bool ok = dlx_run(&c) && dlx_pc_need_verdict(&c, &rig, gate, want, present);
    dlx_end(&c);
    dlx_restore();
    return ok;
}

static bool dlx_pc_outside_worktree_submit(const char *root)
{
    char home[PLATFORM_TEMP_PATH_MAX + sizeof("/home")];
    snprintf(home, sizeof(home), "%s/home", root);
    if (!dlx_mkdir_p(home) || setenv("HOME", home, 1) != 0 ||
        setenv("ZCL_TEST_TMPROOT", root, 1) != 0 || chdir("/") != 0)
        return false;
    struct dlx_rig rig;
    struct dlx_call c;
    dlx_isolate("outside_worktree_submit");
    if (!dlx_rig_make(&rig, "outside_worktree_rig"))
        return false;
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    dlx_submit(&c, &rig, rig.tip);
    (void)json_push_kv_str(&c.input, "precheck", "skip");
    bool ok = dlx_run(&c) && !strcmp(dlx_err_code(&c), "WORKTREE_UNAVAILABLE") &&
              strstr(dlx_err_evidence(&c), "landing_source_worktree_outside_receiver_scope:") &&
              strstr(c.reply.error.message, "~/.z23/lanes/<name>") &&
              dlx_pc_no_queue();
    if (!ok)
        fprintf(stderr, "outside worktree submit: code=%s queued=%d\n",
                dlx_err_code(&c), dlx_queue_has_one());
    dlx_end(&c);
    return ok;
}

static bool dlx_pc_outside_worktree_refused(void)
{
    char root[PLATFORM_TEMP_PATH_MAX];
    if (!platform_temp_directory_create_under(_PATH_TMP, "z23-land-submit-", root, sizeof(root)))
        return false;
    pid_t child = fork();
    if (child == 0)
        _exit(dlx_pc_outside_worktree_submit(root) ? 0 : 1);
    int status = 0;
    pid_t waited = child > 0 ? waitpid(child, &status, 0) : -1;
    int cleanup = test_rm_rf_recursive(root);
    return child > 0 && waited == child && cleanup == 0 &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int dlx_case_precheck(void)
{
    int failures = dlx_case_history_precheck() + dlx_pc_mode_cases() +
                   dlx_pc_ratchet_cases();
    failures += dlx_stack_pc_case(0);
    failures += dlx_stack_pc_case(1);
    failures += dlx_stack_pc_case(2);
    failures += dlx_stack_pc_history(0);
    failures += dlx_stack_pc_history(1);
    failures += dlx_stack_pc_equal_case();
    failures += dlx_stack_pc_window_case();
    failures += dlx_stack_pc_two_cuts();
    for (int mode = 0; mode < 2; mode++)
        failures += dlx_stack_pc_control_case(mode, 1);
    for (int shape = 0; shape < 3; shape++)
        failures += dlx_stack_pc_control_case(3, shape);
    failures += dlx_stack_pc_malformed();
    TEST("land: passing Windows precheck retains bounded private evidence best-effort") {
        ASSERT(dlx_pc_success_capture_case(false, false));
        ASSERT(dlx_pc_success_capture_case(true, false));
        ASSERT(dlx_pc_success_capture_case(false, true));
        ASSERT(dlx_pc_success_not_recorded(false));
        ASSERT(dlx_pc_success_not_recorded(true));
        PASS();
    }
    TEST("land: a gate whose lane prerequisite is absent is unproven, not refused") {
        ASSERT(dlx_pc_need_case("need_cookbook_absent", "check-cookbook",
                                "build/bin/z23-dev", false));
        ASSERT(dlx_pc_need_case("need_cookbook_present", "check-cookbook",
                                "build/bin/z23-dev", true));
        ASSERT(dlx_pc_need_case("need_wcs_absent", "check-windows-cross-syntax",
                                "build/gen/guest_kernel_data.c", false));
        ASSERT(dlx_pc_need_case("need_wcs_present", "check-windows-cross-syntax",
                                "build/gen/guest_kernel_data.c", true));
        PASS();
    }
    TEST("land: doc claims require the bounded package oracle runner") {
        ASSERT(dlx_pc_need_case("need_claims_absent", "check-doc-claims",
                                "build/bin/z23_bounded_run", false));
        ASSERT(dlx_pc_need_case("need_claims_present", "check-doc-claims",
                                "build/bin/z23_bounded_run", true));
        PASS();
    }
    TEST("land: package anatomy requires its bounded KAT runner") {
        ASSERT(dlx_pc_need_case("need_anatomy_absent", "check-package-anatomy",
                                "build/bin/z23_bounded_run", false));
        ASSERT(dlx_pc_need_case("need_anatomy_present", "check-package-anatomy",
                                "build/bin/z23_bounded_run", true));
        PASS();
    }
    TEST("land: submit refuses a lane whose precheck gate fails and queues nothing") {
        ASSERT(dlx_pc_failing_gate_refused());
        PASS();
    }
    TEST("land: submit refuses a system-temp worktree outside HOME before enqueue") {
        ASSERT(dlx_pc_outside_worktree_refused());
        PASS();
    }
    TEST("land: timeout exposes bounded partial gate output on the wire") {
        ASSERT(dlx_pc_max_timeout_wire());
        ASSERT(dlx_pc_timeout_output(0));
        ASSERT(dlx_pc_timeout_output(1));
        ASSERT(dlx_pc_timeout_output(2));
        ASSERT(dlx_pc_timeout_output(3));
        PASS();
    }
    TEST("land: compiler failure evidence selects the actual diagnostic") {
        ASSERT(dlx_pc_compiler_evidence());
        PASS();
    }
    TEST("land: failed gate retains its captured prefix and identifies truncation") {
        ASSERT(dlx_pc_retained_failure(false));
        ASSERT(dlx_pc_retained_failure(true));
        ASSERT(dlx_pc_retention_unavailable());
        PASS();
    }
    TEST("land: precheck skips a gate that cannot decide (exit 2) and queues") {
        ASSERT(dlx_pc_unproven_gate_skipped());
        ASSERT(dlx_pc_unproven_after_info());
        PASS();
    }
    TEST("land: truncated exit-2 output refuses instead of becoming unproven") {
        ASSERT(dlx_pc_unproven_truncated_refused());
        PASS();
    }
    TEST("land: submit queues a lane whose precheck gates are clean") {
        ASSERT(dlx_pc_clean_lane_queued());
        PASS();
    }
    TEST("land: precheck=skip queues with the note marker and refuses overflow") {
        ASSERT(dlx_pc_skip_marks_note());
        PASS();
    }
    TEST("land: the precheck gate set learns check-* names from failed lint rows") {
        ASSERT(dlx_pc_gate_set_learns());
        PASS();
    }
    TEST("land: learned file-purpose runs before the Windows sweep") {
        ASSERT(dlx_pc_purpose_order("check-windows-cross-syntax check-file-purpose", true));
        ASSERT(dlx_pc_purpose_order("check-windows-cross-syntax check-file-purpose", false));
        ASSERT(dlx_pc_purpose_order("check-file-purpose check-windows-cross-syntax", false));
        ASSERT(dlx_pc_purpose_order("check-file-purpose", false));
        ASSERT(dlx_pc_purpose_order("check-windows-cross-syntax", false));
        PASS();
    }
    TEST("land: selected shell budget precedes expensive gates") {
        ASSERT(dlx_pc_bash_order("check-windows-cross-syntax check-zcc-cache check-no-new-bash", true));
        ASSERT(dlx_pc_bash_order("check-windows-cross-syntax check-zcc-cache check-no-new-bash", false));
        ASSERT(dlx_pc_bash_order("check-zcc-cache check-no-new-bash", false));
        ASSERT(dlx_pc_bash_order("check-no-new-bash", false));
        ASSERT(dlx_pc_bash_order("check-windows-cross-syntax", false));
        PASS();
    }
    TEST("land: classified learned heavy gates defer while core and light gates run") {
        ASSERT(dlx_pc_heavy_case("z23-lint-heavy-v1\ncheck-core-seal\ncheck-windows-cross-syntax\n", true, false, false));
        ASSERT(dlx_pc_heavy_case("z23-lint-heavy-v1\ncheck-windows-cross-syntax\n", true, true, false));
        ASSERT(dlx_pc_heavy_case("z23-lint-heavy-v1\ncheck-windows-cross-syntax\n", true, false, true));
        ASSERT(dlx_pc_heavy_case("", false, false, false));
        ASSERT(dlx_pc_heavy_case("z23-lint-heavy-v1\ncheck-windows-cross-syntax\nunknown!\n", false, false, false));
        ASSERT(dlx_pc_heavy_case("z23-lint-heavy-v1\ncheck-not-in-list\n", false, false, false));
        PASS();
    }
    TEST("land: selected inventory refresh precedes the KPI floor") {
        ASSERT(dlx_pc_inventory_before_kpi(true));
        ASSERT(dlx_pc_inventory_before_kpi(false));
        PASS();
    }
    TEST("land: a learned shell failure precedes standalone tool builds") {
        ASSERT(dlx_pc_order_case("check-standalone-tools-link check-shell-host-assumptions", true, true, false));
        ASSERT(dlx_pc_order_case("check-shell-host-assumptions check-standalone-tools-link", true, true, false));
        ASSERT(dlx_pc_order_case("check-standalone-tools-link check-shell-host-assumptions", false, true, true));
        ASSERT(dlx_pc_order_case("check-shell-host-assumptions", false, true, false));
        ASSERT(dlx_pc_order_case("check-standalone-tools-link check-unknown-example", false, false, true));
        PASS();
    }
    TEST("land: selected standalone gate prepares its cold receipt before both gate passes") {
        ASSERT(dlx_pc_standalone_case(0));
        ASSERT(dlx_pc_standalone_case(1));
        ASSERT(dlx_pc_standalone_case(2));
        ASSERT(dlx_pc_standalone_case(3));
        PASS();
    }
    TEST("land: precheck skips and reports a gate the lane lint does not know") {
        ASSERT(dlx_pc_unknown_gate_skipped());
        PASS();
    }
    TEST("land: precheck without a lane z23-lint refuses with the prime hint") {
        ASSERT(dlx_pc_missing_lint_refused(false));
        ASSERT(dlx_pc_missing_lint_refused(true));
        PASS();
    }
    TEST("land: precheck refuses a tip that is not the worktree HEAD") {
        ASSERT(dlx_pc_tip_not_head_refused());
        PASS();
    }
    TEST("land: qualify validates the precheck mode and marks a skip") {
        ASSERT(dlx_pc_qualify_modes());
        PASS();
    }
    TEST("land: the receive entry queues without running a failing gate") {
        ASSERT(dlx_pc_received_skips_gates());
        PASS();
    }
    TEST("land: a retry of a queued tip attaches though the worktree moved on") {
        ASSERT(dlx_pc_retry_attaches());
        PASS();
    }
_test_next:;
    zcl_dev_land_precheck_test_now(0);
    zcl_dev_land_precheck_test_force(false);
    return failures;
}

int dlx_case_empty_step(void)
{
    int failures = 0;
    TEST("land: a step over an empty queue is a no-op that leaves the queue empty") {
        struct dlx_call c;
        dlx_isolate("empty");
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "empty") == 0);
        dlx_end(&c);
        ASSERT(dlx_queue_empty());
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_step_lock(void)
{
    int failures = 0;
    TEST("land: a step finds its own lock already held and says STEP_BUSY, "
        "retryable, touching nothing; released, it proceeds") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200];
        char qpath[1400];
        char before[4096], after[4096];
        size_t before_len = 0, after_len = 0;
        int lockfd;

        dlx_isolate("stepbusy");
        ASSERT(dlx_rig_make(&rig, "stepbusy_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);

        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", landdir);
        ASSERT(dlx_slurp(qpath, before, sizeof(before), &before_len));

        /* Take the same step.lock dev.land's own dl_step_lock() takes,
         * through the identical open+flock(LOCK_EX|LOCK_NB) discipline. */
        lockfd = dlx_step_lock_take(landdir);
        ASSERT(lockfd >= 0);

        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        ASSERT(strcmp(dlx_err_code(&c), "STEP_BUSY") == 0);
        ASSERT(c.reply.error.retryable);
        ASSERT(!c.reply.error.mutated);
        ASSERT(strstr(dlx_err_evidence(&c), "queue=") != NULL);
        {
#if defined(__linux__)
            char want[48];
            (void)snprintf(want, sizeof(want), "holder_pid=%d ",
                           (int)getpid());
            ASSERT(strstr(dlx_err_evidence(&c), want) != NULL);
#else
            /* The holder is read from /proc/locks, which only Linux has. */
            ASSERT(strstr(dlx_err_evidence(&c), "holder_pid=unknown") != NULL);
#endif
        }
        ASSERT(strstr(dlx_err_evidence(&c), landdir) != NULL);
        dlx_end(&c);

        /* Untouched: the queued row is still queued, never rebased. */
        ASSERT(dlx_slurp(qpath, after, sizeof(after), &after_len));
        ASSERT_EQ((long long)before_len, (long long)after_len);
        ASSERT(memcmp(before, after, before_len) == 0);

        /* Released, a step proceeds exactly as it would have. */
        dlx_step_lock_release(lockfd);
#if defined(__linux__)
        {
            char path[1400], want[48];
            ASSERT(snprintf(path, sizeof(path), "%s/step.lock", landdir) > 0);
            lockfd = open(path, O_RDWR | O_CLOEXEC);
            ASSERT(lockfd >= 0 && flock(lockfd, LOCK_SH | LOCK_NB) == 0);
            dlx_begin(&c, "step");
            ASSERT(dlx_run(&c)); ASSERT(!dlx_ok(&c));
            ASSERT(strcmp(dlx_err_code(&c), "STEP_BUSY") == 0);
            ASSERT(c.reply.error.retryable && !c.reply.error.mutated);
            (void)snprintf(want, sizeof(want), "holder_pid=%d ", (int)getpid());
            ASSERT(strstr(dlx_err_evidence(&c), want) != NULL);
            dlx_end(&c);
            ASSERT(dlx_slurp(qpath, after, sizeof(after), &after_len));
            ASSERT_EQ((long long)before_len, (long long)after_len);
            ASSERT(memcmp(before, after, before_len) == 0);
            dlx_begin_status(&c); ASSERT(dlx_run(&c) && dlx_ok(&c));
            const struct json_value *steer = json_get(&c.reply.data, "steer");
            ASSERT(steer && strcmp(dlx_jstr(steer, "owner"), "pid:unknown") == 0);
            dlx_end(&c);
            dlx_step_lock_release(lockfd);
        }
#endif
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);

        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_starts_proof(void)
{
    int failures = 0;
    TEST("land: the step that asks for a proof returns before it finishes") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], logpath[1400];
        dlx_isolate("start");
        ASSERT(dlx_rig_make(&rig, "start_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        /* Asked for, not answered: the request is in flight and the verb
         * came back. A step that waited would still be inside the proof. */
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        ASSERT(strcmp(dlx_str(&c, "phase"), "prove") == 0);
        dlx_end(&c);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(json_get(&c.reply.data, "in_flight") != NULL);
        ASSERT_EQ((long long)dlx_arr(&c, "queued")->num_children, 0);
        dlx_end(&c);
        /* A second step while the proof is still pending changes nothing
         * and still returns. */
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "proving") == 0);
        dlx_end(&c);
        /* The private landing worktree was created once and reused. */
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(logpath, sizeof(logpath), "%s/wt/.git", landdir);
        ASSERT(dlx_file_exists(logpath));
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_absent_watcher(void)
{
    int failures = 0;
    TEST("land: an absent resident watcher is named, twice, not hidden") {
        struct dlx_rig rig;
        struct dlx_call c;
        dlx_isolate("watcher_absent");
        ASSERT(dlx_rig_make(&rig, "watcher_absent_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "watcher_absent", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        ASSERT(strcmp(dlx_str(&c, "detail"),
                      "resident_proof_watcher_absent") == 0);
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "proving") == 0);
        ASSERT(strcmp(dlx_str(&c, "detail"),
                      "resident_proof_watcher_absent") == 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_unarmed_proof(void)
{
    int failures = 0;
    TEST("land: an unarmed proof has an exact worker-stealable step") {
        struct dlx_rig rig;
        struct dlx_call c;
        dlx_isolate("manual_proof");
        ASSERT(dlx_rig_make(&rig, "manual_proof_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "manual", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "phase"), "prove") == 0);
        ASSERT(strstr(dlx_str(&c, "detail"), "dev proof step") != NULL);
        ASSERT(strstr(dlx_str(&c, "detail"), rig.tip) != NULL);
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "proving") == 0);
        ASSERT(strstr(dlx_str(&c, "detail"), "dev proof step") != NULL);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_stub_detail(void)
{
    int failures = 0;
    TEST("land: an unrelated stub value still reports its own detail") {
        struct dlx_rig rig;
        struct dlx_call c;
        dlx_isolate("stub_running");
        ASSERT(dlx_rig_make(&rig, "stub_running_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "detail"), "proof stub: running") == 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_lands_proof(void)
{
    int failures = 0;
    TEST("land: a passing proof fast-forwards the real origin and lands") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], after[64], local[64];
        const struct json_value *outcomes;
        dlx_isolate("land");
        ASSERT(dlx_rig_make(&rig, "land_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        /* The proof answers between steps, exactly as the real one does. */
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        (void)snprintf(local, sizeof(local), "%s", dlx_str(&c, "tip_pushed"));
        ASSERT(strlen(local) == 40);
        dlx_end(&c);
        /* The bare origin moved, and to exactly the commit that was proved. */
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, before) != 0);
        ASSERT(strcmp(after, local) == 0);
        /* The outcome is durable and the queue is empty again. */
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_EQ((long long)dlx_arr(&c, "queued")->num_children, 0);
        ASSERT(json_get(&c.reply.data, "in_flight") == NULL);
        outcomes = dlx_arr(&c, "outcomes");
        ASSERT(outcomes != NULL);
        ASSERT_EQ((long long)outcomes->num_children, 1);
        ASSERT(json_get_str(json_get(&outcomes->children[0], "state")) &&
               strcmp(json_get_str(json_get(&outcomes->children[0],
                                            "state")), "landed") == 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_hook_refusal(void)
{
    int failures = 0;
    TEST("land: pushes through the pre-push hook — a refusing hook wins") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], after[64], hooks_dir[1024];
        bool done = false;
        int i;
        dlx_isolate("hookguard");
        ASSERT(dlx_rig_make(&rig, "hookguard_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        /* Arm a REAL pre-push hook in the landing worktree that always
         * refuses. dev.land no longer pushes with --no-verify (the fleet
         * rule this whole change exists to satisfy), so if that hook is
         * genuinely consulted the land can never succeed no matter how
         * many times the (stubbed) proof passes — proving the removal is
         * real and not merely cosmetic. */
        ASSERT(dlx_hooks_dir(hooks_dir, sizeof(hooks_dir), "hookguard_hooks",
                             1));
        setenv("ZCL_LAND_HOOKS_STUB_DIR", hooks_dir, 1);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        for (i = 0; i < 16 && !done; i++) {
            dlx_begin(&c, "step");
            ASSERT(dlx_run(&c));
            ASSERT(dlx_ok(&c));
            if (strcmp(dlx_str(&c, "state"), "failed") == 0) {
                ASSERT(strcmp(dlx_str(&c, "dimension"), "push") == 0);
                done = true;
            }
            dlx_end(&c);
        }
        ASSERT(done);
        /* The refusing hook actually stopped it: the bare origin never
         * moved. */
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, before) == 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_proof_failure(void)
{
    int failures = 0;
    TEST("land: a failing proof records the dimension and a log path") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], after[64], logpath[4200];
        const struct json_value *outcomes;
        dlx_isolate("fail");
        ASSERT(dlx_rig_make(&rig, "fail_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        const struct json_value *inflight = json_get(&c.reply.data, "in_flight");
        ASSERT(inflight != NULL);
        /* The published outcome must not mistake a passing gate's name
         * for the proof failure, even when it precedes the failure log. */
        char landdir[1200];
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(logpath, sizeof(logpath), "%s/logs/land-1-a1.log", landdir);
        ASSERT(dlx_write(logpath, "  PASS check-pipefail-status-pipe 5977 ms\n"));
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "failed") == 0);
        ASSERT(strcmp(dlx_str(&c, "dimension"), "lint") == 0);
        ASSERT_STR_EQ(dlx_str(&c, "detail"), "proof stub: fail");
        (void)snprintf(logpath, sizeof(logpath), "%s", dlx_str(&c,
                                                               "log_path"));
        ASSERT(logpath[0] != '\0');
        ASSERT(dlx_file_exists(logpath));
        dlx_end(&c);
        /* A red proof pushes nothing. */
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, before) == 0);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        outcomes = dlx_arr(&c, "outcomes");
        ASSERT(outcomes != NULL);
        ASSERT_EQ((long long)outcomes->num_children, 1);
        ASSERT(json_get_str(json_get(&outcomes->children[0], "state")) &&
               strcmp(json_get_str(json_get(&outcomes->children[0],
                                            "state")), "failed") == 0);
        ASSERT(json_get_str(json_get(&outcomes->children[0], "log_path")) &&
               json_get_str(json_get(&outcomes->children[0],
                                     "log_path"))[0] != '\0');
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_timing_detail(void)
{
    int failures = 0;
    TEST("land: a lint timing-table row never becomes a proof failure detail") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], after[64], logpath[4200];
        dlx_isolate("timingrow");
        ASSERT(dlx_rig_make(&rig, "timingrow_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        /* Plant the lint slowest-gates summary row in the attempt log: it
         * names gates with no PASS prefix, so a gate with "fail" in its
         * name matches the triage needles. The recorded outcome must
         * still name the proof's own typed failure, never that timing
         * row. */
        char landdir[1200];
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(logpath, sizeof(logpath), "%s/logs/land-1-a1.log", landdir);
        ASSERT(dlx_write(logpath,
                         "  slowest gates:\n    5977 ms  check-pipefail-status-pipe\n"));
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "failed") == 0);
        ASSERT(strcmp(dlx_str(&c, "dimension"), "lint") == 0);
        ASSERT_STR_EQ(dlx_str(&c, "detail"), "proof stub: fail");
        dlx_end(&c);
        /* A red proof pushes nothing. */
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, before) == 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_moved_base(void)
{
    int failures = 0;
    TEST("land: a base that moved while proving re-rebases, never lands") {
        struct dlx_rig rig;
        struct dlx_call c;
        char stranger[64], main_now[64];
        const char *push[] = { "push", "--quiet", "origin", "HEAD:main",
                               NULL };
        const char *fetch[] = { "fetch", "--quiet", "origin", NULL };
        const char *branch[] = { "checkout", "--quiet", "-B", "side",
                                 "origin/main", NULL };
        const char *back[] = { "checkout", "--quiet", "-B", "main", NULL };
        char side[600];
        dlx_isolate("moved");
        ASSERT(dlx_rig_make(&rig, "moved_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        /* A STRANGER lands on main while this request is proving. */
        (void)snprintf(side, sizeof(side), "%s", rig.clone);
        ASSERT(dlx_git(side, branch) == 0);
        ASSERT(dlx_commit(side, "stranger.txt", "elsewhere\n", stranger));
        ASSERT(dlx_git(side, push) == 0);
        ASSERT(dlx_git(side, back) == 0);
        ASSERT(dlx_git(side, fetch) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        /* The receipt is about a base nobody is on. It rebases instead. */
        ASSERT(strcmp(dlx_str(&c, "state"), "rebased") == 0);
        ASSERT_EQ(dlx_int(&c, "attempt"), 2);
        dlx_end(&c);
        /* main is still the stranger's commit: nothing was landed on a
         * stale receipt. */
        ASSERT(dlx_origin_main(&rig, main_now));
        ASSERT(strcmp(main_now, stranger) == 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

#if !defined(_WIN32)
extern int zcl_dev_land_lint_row_test(long long, const char *const [], const char *, char *, size_t);
extern bool zcl_dev_land_lint_stale_test(long long);
extern size_t zcl_devloop_process_session_members(int64_t, int);
extern void zcl_dev_land_lint_finished_barrier(int, int);
extern void zcl_dev_land_lint_helper_for_test(const char *);

static bool dlx_lint_read_fifo(const char *path, pid_t worker, char *out, size_t cap)
{
    if (cap < 2) return false;
    int fd = open(path, O_RDWR | O_NONBLOCK); if (fd < 0) return false;
    struct pollfd p = {.fd = fd, .events = POLLIN}; bool ok = false;
    for (;;) {
        int rc = poll(&p, 1, 100);
        if (rc < 0 && errno != EINTR) break;
        if (rc > 0 && (p.revents & POLLIN)) {
            ssize_t n = read(fd, out, cap - 1u);
            if (n > 0) { out[n] = '\0'; ok = true; }
            break;
        }
        siginfo_t info = {0};
        int status;
        do { status = waitid(P_PID, (id_t)worker, &info, WEXITED | WNOHANG | WNOWAIT); }
        while (status != 0 && errno == EINTR);
        if (status != 0 || info.si_pid) break;
    }
    close(fd); return ok;
}

static bool dlx_lint_rig_setup(struct dlx_rig *rig, const char *tag, const char *rig_tag)
{
    struct dlx_call c; dlx_isolate(tag);
    if (!dlx_rig_make(rig, rig_tag)) return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1); setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    dlx_submit(&c, rig, rig->tip); bool ok = dlx_run(&c) && dlx_ok(&c); dlx_end(&c);
    return ok;
}

static bool dlx_lint_cancel_row(bool ready)
{
    struct dlx_call c; dlx_begin(&c, "cancel"); (void)json_push_kv_int(&c.input, "seq", 1);
    bool ok = ready && dlx_run(&c) && dlx_ok(&c); dlx_end(&c); return ok;
}

static bool dlx_lint_worker_ok(pid_t worker)
{
    int st = 0; pid_t done;
    do { done = waitpid(worker, &st, 0); } while (done < 0 && errno == EINTR);
    return done == worker && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static long dlx_lint_marker_pid(const char *marker, bool ready)
{
    long leader = 0; FILE *f = ready ? fopen(marker, "r") : NULL;
    if (f) { if (fscanf(f, "%ld", &leader) != 1) leader = 0; fclose(f); }
    return leader;
}

static bool dlx_lint_wait_byte(int fd)
{
    char byte; ssize_t n;
    do { n = read(fd, &byte, 1); } while (n < 0 && errno == EINTR);
    return n == 1;
}

static bool dlx_lint_queue_write(const char *qpath, const char *text)
{
    char lockpath[1400];
    (void)snprintf(lockpath, sizeof(lockpath), "%s/z23/dev/land/queue.lock", g_dlx_state);
    int fd = open(lockpath, O_RDWR);
    if (fd < 0) return false;
    bool ok = flock(fd, LOCK_EX) == 0 && dlx_write(qpath, text);
    (void)flock(fd, LOCK_UN); close(fd); return ok;
}

static bool dlx_one_cancel_outcome(void)
{
    char land[1200], path[1400], line[16384]; int total = 0, cancelled = 0;
    dlx_landdir(land, sizeof(land)); (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
    FILE *f = fopen(path, "r"); if (!f) return false;
    bool valid = true;
    while (fgets(line, sizeof(line), f)) {
        struct json_value v; json_init(&v);
        if (!json_read(&v, line, strlen(line)) || v.type != JSON_OBJ) { json_free(&v); valid = false; break; }
        const struct json_value *seq = json_get(&v, "seq"), *state = json_get(&v, "state");
        if (seq && seq->type == JSON_INT && json_get_int(seq) == 1) {
            ++total; if (state && state->type == JSON_STR && !strcmp(json_get_str(state), "cancelled")) ++cancelled;
        }
        json_free(&v);
    }
    if (ferror(f)) valid = false;
    fclose(f); return valid && total == 1 && cancelled == 1;
}

static bool dlx_lint_jobs_fixture(char *helper, size_t helper_cap,
                                  char *observed, size_t observed_cap)
{
    char makefile[1200];
    if (snprintf(helper, helper_cap, "%s/jobs-helper", g_dlx_state) >= (int)helper_cap ||
        snprintf(observed, observed_cap, "%s/jobs-observed", g_dlx_state) >= (int)observed_cap ||
        snprintf(makefile, sizeof(makefile), "%s/jobs.mk", g_dlx_state) >= (int)sizeof(makefile))
        return false;
    const char *script = "#!/bin/sh\nd=${0%/*}\nexec make ${2:+\"$2\"} -C \"$1\" -f \"$d/jobs.mk\" lint-land\n";
    const char *mk = ".PHONY: lint-land prerequisite\nlint-land: prerequisite\nprerequisite:\n"
                     "\t@printf '%s\\n' '$(filter -j%,$(MAKEFLAGS))' > '$(dir $(lastword $(MAKEFILE_LIST)))jobs-observed'\n";
    return dlx_write(helper, script) && chmod(helper, 0700) == 0 && dlx_write(makefile, mk);
}

static bool dlx_lint_jobs_result(bool valid, bool bounded, bool row_ok,
                                 bool exists, const char *text,
                                 size_t n, const char *expected)
{
    if (!valid) return !bounded && row_ok && !exists;
    if (!bounded || !row_ok || !exists || n == 0) return false;
    return n == strlen(expected) + 1u && text[n - 1] == '\n' &&
           strncmp(text, expected, n - 1u) == 0;
}

static bool dlx_lint_jobs_environment(const char *cap, const char *flags)
{
    if (setenv("ZCL_BUILD_MAX_JOBS", cap, 1) != 0) return false;
    if ((flags ? setenv("MAKEFLAGS", flags, 1) : unsetenv("MAKEFLAGS")) != 0) return false;
    return unsetenv("MFLAGS") == 0 && unsetenv("MAKEOVERRIDES") == 0 &&
           unsetenv("GNUMAKEFLAGS") == 0;
}

static bool dlx_lint_jobs_row(const struct dlx_call *c, bool valid)
{
    if (!dlx_ok(c)) return false;
    if (strcmp(dlx_str(c, "state"), valid ? "started" : "failed")) return false;
    if (valid) return true;
    return !strcmp(dlx_str(c, "dimension"), "preparation_config") &&
           strstr(dlx_str(c, "detail"), "ZCL_BUILD_MAX_JOBS") != NULL;
}

static bool dlx_lint_jobs_setup(struct dlx_rig *rig, const char *tag,
                                char helper[1200], char observed[1200],
                                char origin[64])
{
    return dlx_lint_jobs_environment("2", NULL) &&
           dlx_lint_rig_setup(rig, tag, tag) &&
           dlx_lint_jobs_fixture(helper, 1200, observed, 1200) &&
           dlx_origin_main(rig, origin);
}

static bool dlx_lint_jobs_one(const char *tag, const char *cap, const char *flags,
                              bool valid)
{
    struct dlx_rig rig; struct dlx_call c;
    char helper[1200] = {0}, path[1200] = {0}, expected[16] = {0}, text[128] = {0};
    size_t n = 0;
    char origin_before[64] = {0}, origin_after[64] = {0};
    char row_state[64] = {0}, dimension[64] = {0}, detail[256] = {0};
    bool ready = dlx_lint_jobs_setup(&rig, tag, helper, path, origin_before);
    if (ready) ready = dlx_lint_jobs_environment(cap, flags);
    bool bounded = ready && platform_build_jobs_arg(expected);
    zcl_dev_land_lint_helper_for_test(ready ? helper : NULL);
    dlx_begin(&c, "step");
    bool called = ready && dlx_run(&c);
    bool passed = dlx_ok(&c);
    bool row_ok = called && dlx_lint_jobs_row(&c, valid);
    (void)snprintf(row_state, sizeof(row_state), "%s", dlx_str(&c, "state"));
    (void)snprintf(dimension, sizeof(dimension), "%s", dlx_str(&c, "dimension"));
    (void)snprintf(detail, sizeof(detail), "%s", dlx_str(&c, "detail"));
    dlx_end(&c);
    bool exists = ready && dlx_slurp(path, text, sizeof(text) - 1u, &n);
    text[n] = '\0';
    bool unchanged = ready && dlx_origin_main(&rig, origin_after) &&
                     !strcmp(origin_before, origin_after);
    bool ok = called && unchanged && dlx_lint_jobs_result(valid, bounded, row_ok, exists, text, n, expected);
    if (!ok) fprintf(stderr, "land lint jobs tag=%s cap=%s ready=%d bounded=%d called=%d passed=%d row=%s dimension=%s detail=%s observed=%s expected=%s\n",
                     tag, cap, ready, bounded, called, passed, row_state, dimension, detail,
                     exists ? text : "(absent)", expected);
    zcl_dev_land_lint_helper_for_test(NULL);
    dlx_restore();
    return ok;
}

static int dlx_lint_jobs_isolated(void)
{
    int failures = 0;
    TEST("land: lint Make uses admitted jobs and refuses invalid caps") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            bool ok = true;
            ok &= dlx_lint_jobs_one("jobs_unset", "2", NULL, true);
            ok &= dlx_lint_jobs_one("jobs_high", "2", "-j64", true);
            ok &= dlx_lint_jobs_one("jobs_unlimited", "2", "-j", true);
            ok &= dlx_lint_jobs_one("jobs_empty", "", NULL, false);
            ok &= dlx_lint_jobs_one("jobs_zero", "0", NULL, false);
            ok &= dlx_lint_jobs_one("jobs_bad", "bad", NULL, false);
            ok &= dlx_lint_jobs_one("jobs_overflow", "4294967296", NULL, false);
            _exit(ok ? 0 : 1);
        }
        ASSERT(dlx_lint_worker_ok(child));
        PASS();
    }
_test_next:;
    return failures;
}

static int dlx_cancel_active_lint(void)
{
    int failures = 0;
    TEST("land: cancel stops owned active preparation and preserves its log") {
        struct dlx_rig rig; struct dlx_call c;
        char marker[1200], log[1200], text[512]; size_t len = 0;
        ASSERT(dlx_lint_rig_setup(&rig, "cancel_active_lint", "cancel_active_rig"));
        ASSERT(zcl_dev_land_lint_stale_test(1));
        (void)snprintf(marker, sizeof(marker), "%s/child-ready", g_dlx_state);
        (void)snprintf(log, sizeof(log), "%s/lint.log", g_dlx_state);
        ASSERT(mkfifo(marker, 0600) == 0);
        pid_t worker = fork(); ASSERT(worker >= 0);
        if (worker == 0) {
            char dimension[64];
            const char *argv[] = {"/bin/sh", "-c", "sleep 4 & echo $$ > \"$1\"; echo child-started; wait", "sh", marker, NULL};
            int rc = zcl_dev_land_lint_row_test(1, argv, log, dimension, sizeof(dimension));
            _exit(rc != 0 && !strcmp(dimension, "preparation_cancelled") ? 0 : 1);
        }
        char announced[64]; bool ready = dlx_lint_read_fifo(marker, worker, announced, sizeof(announced));
        long leader = ready ? strtol(announced, NULL, 10) : 0;
        bool cancelled = dlx_lint_cancel_row(ready), worker_ok = dlx_lint_worker_ok(worker);
        bool clean = leader > 1 && zcl_devloop_process_session_members(leader, 0) == 0;
        bool logged = dlx_slurp(log, text, sizeof(text), &len);
        if (logged) { text[len] = '\0'; logged = strstr(text, "child-started") != NULL; }
        ASSERT(cancelled && worker_ok && clean && logged);
        dlx_begin(&c, "step"); ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(!strcmp(dlx_str(&c, "state"), "empty")); dlx_end(&c);
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static int dlx_cancel_lint_completion(void)
{
    int failures = 0;
    TEST("land: cancellation at lint completion prevents acceptance") {
        struct dlx_rig rig; struct dlx_call c; char log[1200], marker[1200];
        int ready[2], resume[2];
        ASSERT(dlx_lint_rig_setup(&rig, "cancel_lint_completion", "cancel_completion_rig"));
        ASSERT(pipe(ready) == 0 && pipe(resume) == 0);
        (void)snprintf(log, sizeof(log), "%s/lint-complete.log", g_dlx_state);
        (void)snprintf(marker, sizeof(marker), "%s/completion-leader", g_dlx_state);
        pid_t worker = fork(); ASSERT(worker >= 0);
        if (worker == 0) {
            close(ready[0]); close(resume[1]); char dimension[64];
            const char *argv[] = {"/bin/sh", "-c", "sleep 4 & echo $$ > \"$1\"; echo complete", "sh", marker, NULL};
            zcl_dev_land_lint_finished_barrier(ready[1], resume[0]);
            int rc = zcl_dev_land_lint_row_test(1, argv, log, dimension, sizeof(dimension));
            _exit(rc != 0 && !strcmp(dimension, "preparation_cancelled") ? 0 : 1);
        }
        close(ready[1]); close(resume[0]);
        bool reached = dlx_lint_wait_byte(ready[0]);
        long leader = dlx_lint_marker_pid(marker, reached);
        bool cancelled = dlx_lint_cancel_row(reached);
        bool released = !reached || write(resume[1], "x", 1) == 1;
        close(ready[0]); close(resume[1]);
        bool worker_ok = dlx_lint_worker_ok(worker);
        ASSERT(cancelled && released && worker_ok &&
               leader > 1 && zcl_devloop_process_session_members(leader, 0) == 0);
        dlx_begin(&c, "step"); ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(!strcmp(dlx_str(&c, "state"), "empty")); dlx_end(&c);
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static int dlx_lint_queue_error(void)
{
    int failures = 0;
    TEST("land: unreadable preparation queue stops child without a cancellation outcome") {
        struct dlx_rig rig; struct dlx_call c;
        char marker[1200], log[1200], qpath[1400], saved[16384]; size_t len = 0;
        ASSERT(dlx_lint_rig_setup(&rig, "lint_queue_error", "lint_error_rig"));
        (void)snprintf(qpath, sizeof(qpath), "%s/z23/dev/land/queue.jsonl", g_dlx_state);
        ASSERT(dlx_slurp(qpath, saved, sizeof(saved), &len)); saved[len] = '\0';
        (void)snprintf(marker, sizeof(marker), "%s/error-ready", g_dlx_state);
        (void)snprintf(log, sizeof(log), "%s/error-lint.log", g_dlx_state);
        ASSERT(mkfifo(marker, 0600) == 0);
        pid_t worker = fork(); ASSERT(worker >= 0);
        if (worker == 0) {
            char dimension[64];
            const char *argv[] = {"/bin/sh", "-c", "echo ready > \"$1\"; echo child-started; sleep 4", "sh", marker, NULL};
            int rc = zcl_dev_land_lint_row_test(1, argv, log, dimension, sizeof(dimension));
            _exit(rc != 0 && !strcmp(dimension, "preparation_observation") ? 0 : 1);
        }
        char announced[64]; bool ready = dlx_lint_read_fifo(marker, worker, announced, sizeof(announced));
        bool corrupted = ready && dlx_lint_queue_write(qpath, "invalid queue record\n");
        bool worker_ok = dlx_lint_worker_ok(worker);
        bool restored = dlx_lint_queue_write(qpath, saved);
        ASSERT(corrupted && restored && worker_ok);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c) && dlx_ok(&c) && dlx_arr(&c, "queued")->num_children == 1); dlx_end(&c);
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static bool dlx_lint_refuses_autoreap(int mode, const char *marker, const char *log)
{
    pid_t worker = fork(); if (worker < 0) return false;
    if (worker == 0) {
        struct sigaction action = {0}; action.sa_handler = mode == 0 ? SIG_IGN : SIG_DFL;
        if (mode != 0) action.sa_flags = SA_NOCLDWAIT;
        if (sigaction(SIGCHLD, &action, NULL) != 0) _exit(2);
        char dimension[64];
        const char *argv[] = {"/bin/sh", "-c", "echo unsafe > \"$1\"", "sh", marker, NULL};
        int rc = zcl_dev_land_lint_row_test(1, argv, log, dimension, sizeof(dimension));
        _exit(rc != 0 && !strcmp(dimension, "preparation_observation") ? 0 : 1);
    }
    int st = 0; while (waitpid(worker, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) && WEXITSTATUS(st) == 0 && !dlx_file_exists(marker);
}

static int dlx_lint_autoreap(void)
{
    int failures = 0;
    TEST("land: auto-reaping SIGCHLD dispositions refuse before spawning lint") {
        struct dlx_rig rig; struct dlx_call c; char marker[1200], log[1200];
        dlx_isolate("lint_autoreap"); ASSERT(dlx_rig_make(&rig, "lint_autoreap_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1); setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip); ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        (void)snprintf(marker, sizeof(marker), "%s/autoreap-started", g_dlx_state);
        (void)snprintf(log, sizeof(log), "%s/autoreap.log", g_dlx_state);
        ASSERT(dlx_lint_refuses_autoreap(0, marker, log));
        ASSERT(dlx_lint_refuses_autoreap(1, marker, log));
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static int dlx_cancel_step_progress(void)
{
    int failures = 0;
    TEST("land: cancelling active lint releases step for the next row") {
        struct dlx_rig rig; struct dlx_call c;
        char next[64], helper[1200], marker[1200], body[1500], original[64], after[64];
        ASSERT(dlx_lint_rig_setup(&rig, "cancel_step_lint", "cancel_step_rig"));
        ASSERT(dlx_origin_main(&rig, original));
        ASSERT(dlx_qp_branch(&rig, "cancel-next", "next.txt", "next\n", NULL, NULL, next));
        ASSERT(dlx_qp_submit(&rig, next, 2));
        (void)snprintf(helper, sizeof(helper), "%s/lint-helper", g_dlx_state);
        (void)snprintf(marker, sizeof(marker), "%s/step-ready", g_dlx_state);
        (void)snprintf(body, sizeof(body), "#!/bin/sh\necho ready > '%s'\necho step-child-started\nsleep 4\n", marker);
        ASSERT(dlx_write(helper, body) && chmod(helper, 0700) == 0);
        ASSERT(mkfifo(marker, 0600) == 0);
        zcl_dev_land_lint_helper_for_test(helper);
        pid_t worker = fork(); ASSERT(worker >= 0);
        if (worker == 0) {
            struct dlx_call child; dlx_begin(&child, "step");
            bool ok = dlx_run(&child) && !dlx_ok(&child) && !strcmp(dlx_err_code(&child), "PREPARATION_CANCELLED");
            dlx_end(&child); _exit(ok ? 0 : 1);
        }
        char announced[64]; bool ready = dlx_lint_read_fifo(marker, worker, announced, sizeof(announced));
        bool cancelled = dlx_lint_cancel_row(ready), worker_ok = dlx_lint_worker_ok(worker);
        zcl_dev_land_lint_helper_for_test(NULL);
        ASSERT(cancelled && worker_ok);
        ASSERT(dlx_one_cancel_outcome());
        ASSERT(dlx_origin_main(&rig, after) && !strcmp(after, original));
        dlx_begin(&c, "step"); ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT(!strcmp(dlx_str(&c, "state"), "started") && dlx_int(&c, "seq") == 2); dlx_end(&c);
        dlx_restore(); PASS();
    }
_test_next:;
    zcl_dev_land_lint_helper_for_test(NULL); dlx_restore(); return failures;
}
#endif

static int64_t dlx_lifecycle_claim(const char *cwd, bool release);

int dlx_case_cancel_request(void)
{
    int failures = 0;
    TEST("land: cancel drops one request by sequence number") {
        struct dlx_rig rig;
        struct dlx_call c;
        dlx_isolate("cancel");
        ASSERT(dl_lifecycle_codec_for_test());
        ASSERT(dlx_rig_make(&rig, "cancel_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        int64_t claimed = dlx_lifecycle_claim(rig.clone, false);
        ASSERT(claimed > 0);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        const struct json_value *life = json_get(&c.reply.data, "lifecycle");
        int64_t submitted = json_get_int(json_get(life, "first_submitted_unix_us"));
        ASSERT(submitted >= claimed);
        ASSERT_EQ(dlx_lifecycle_claim(rig.clone, true), claimed);
        dlx_end(&c);
        /* A sequence number nobody submitted is refused, not invented. */
        dlx_begin(&c, "cancel");
        (void)json_push_kv_int(&c.input, "seq", 99);
        ASSERT(dlx_run(&c));
        ASSERT(!dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "cancel");
        (void)json_push_kv_int(&c.input, "seq", 1);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "cancelled") == 0);
        dlx_end(&c);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_EQ((long long)dlx_arr(&c, "queued")->num_children, 0);
        dlx_end(&c);
        /* A cancelled request is a step's no-op, not a landing. */
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "empty") == 0);
        dlx_end(&c);
        /* A replacement after release must link by task, even with a new tip. */
        char replacement[64];
        ASSERT(dlx_commit(rig.clone, "replacement.txt", "replacement\n", replacement));
        ASSERT_EQ(dlx_lifecycle_claim(rig.clone, false), claimed);
        dlx_submit(&c, &rig, replacement);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        life = json_get(&c.reply.data, "lifecycle");
        ASSERT_EQ(json_get_int(json_get(life, "claim_started_unix_us")), claimed);
        ASSERT_EQ(json_get_int(json_get(life, "first_submitted_unix_us")), submitted);
        ASSERT_STR_EQ(json_get_str(json_get(life, "previous_attempt_id")), "1.1");
        ASSERT_EQ(json_get_int(json_get(life, "retry_count")), 1);
        const struct json_value *prior = json_at(json_get(life, "attempts"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(prior, "attempt_id")), "1.1");
        ASSERT(json_get_int(json_get(prior, "attempt_finished_unix_us")) >= submitted);
        ASSERT_STR_EQ(json_get_str(json_get(prior, "retry_reason")), "resubmitted");
        ASSERT_STR_EQ(json_get_str(json_get(life, "candidate_id")), replacement);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
#if !defined(_WIN32)
    failures += dlx_lint_jobs_isolated();
    failures += dlx_cancel_active_lint();
    failures += dlx_cancel_lint_completion();
    failures += dlx_lint_queue_error();
    failures += dlx_lint_autoreap();
    failures += dlx_cancel_step_progress();
#endif
    dlx_restore();
    return failures;
}

static size_t dlx_case_trim_row(char *line)
{
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        line[--len] = '\0';
    return len;
}

int dlx_case_concurrent_submit(void)
{
    int failures = 0;
    TEST("land: two concurrent exact submitters attach one complete row") {
        struct dlx_rig rig;
        char landdir[1200], qf[1400], line[8192];
        pid_t a, b;
        int sa = 0, sb = 0, nlines = 0;
        FILE *f;
        dlx_isolate("fork");
        ASSERT(dlx_rig_make(&rig, "fork_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        a = fork();
        ASSERT(a >= 0);
        if (a == 0) {
            struct dlx_call c;
            dlx_submit(&c, &rig, rig.tip);
            (void)dlx_run(&c);
            _exit(dlx_ok(&c) ? 0 : 1);
        }
        b = fork();
        ASSERT(b >= 0);
        if (b == 0) {
            struct dlx_call c;
            dlx_submit(&c, &rig, rig.tip);
            (void)json_push_kv_str(&c.input, "note", "second");
            (void)dlx_run(&c);
            _exit(dlx_ok(&c) ? 0 : 1);
        }
        while (waitpid(a, &sa, 0) < 0)
            ;
        while (waitpid(b, &sb, 0) < 0)
            ;
        ASSERT(WIFEXITED(sa) && WEXITSTATUS(sa) == 0);
        ASSERT(WIFEXITED(sb) && WEXITSTATUS(sb) == 0);
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(qf, sizeof(qf), "%s/queue.jsonl", landdir);
        f = fopen(qf, "r");
        ASSERT(f != NULL);
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                struct json_value v;
                size_t len = dlx_case_trim_row(line);
                if (len == 0)
                    continue;
                nlines++;
                json_init(&v);
                ASSERT(json_read(&v, line, len) && v.type == JSON_OBJ);
                json_free(&v);
            }
            (void)fclose(f);
        }
        ASSERT_EQ((long long)nlines, 1);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_dense_detail(void)
{
    int failures = 0;
    TEST("land: a control-byte-dense detail persists instead of "
        "un-committing the row") {
        struct dlx_rig rig;
        struct dlx_call c;
        char stub[300], detail[300];
        size_t i;
        dlx_isolate("ctrlbytes");
        ASSERT(dlx_rig_make(&rig, "ctrlbytes_rig"));
        /* Dense control bytes, no NUL: dl_escape() would need to expand
         * every one of these into a 6-byte "\u00XX" sequence. Before
         * e_detail was sized for detail's true worst case, a value this
         * dense made dl_encode_row refuse and the "started" commit never
         * reached queue.jsonl at all — the reply would still have to
         * report something, but the row would never be durably marked
         * in flight. */
        for (i = 0; i < sizeof(stub) - 1; i++)
            stub[i] = (char)(1 + (i % 30)); /* 0x01..0x1e, never '\0' */
        stub[sizeof(stub) - 1] = '\0';
        setenv("ZCL_LAND_PROOF_STUB", stub, 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        /* Committed for real, not silently dropped: the reply is the
         * normal "started" with no persist failure. */
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        ASSERT(dlx_str(&c, "persist")[0] == '\0');
        (void)snprintf(detail, sizeof(detail), "%s", dlx_str(&c, "detail"));
        dlx_end(&c);
        /* A second step reads the row back from queue.jsonl: the round
         * trip through dl_encode_row/dl_escape and back through
         * dl_parse_row survived. */
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(json_get(&c.reply.data, "in_flight") != NULL);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_missing_hook(void)
{
    int failures = 0;
    TEST("land: a hooksPath naming no real pre-push cannot skip admission") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], mid[64], after[64], landdir[1200], wt[1400];
        char badhooks[1200], second[64];
        const char *cfg[4];
        dlx_isolate("hookslie");
        ASSERT(dlx_rig_make(&rig, "hookslie_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        /* Land a first row all the way through: this creates the landing
         * worktree and arms it with the (test-only) good hook stub, and
         * frees dl_step's picker — it always prefers an inflight row, so
         * the second row below is only ever picked once nothing is
         * inflight any more. */
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, mid));
        ASSERT(strcmp(mid, before) != 0);
        /* Corrupt the landing worktree's own hooksPath to a directory
         * that carries no real, executable pre-push. Before this fix,
         * dl_wt_hooks_ready() treated any NONEMPTY core.hooksPath as
         * proof enough and never looked at the file it named. */
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(wt, sizeof(wt), "%s/wt", landdir);
        test_make_tmpdir(badhooks, sizeof(badhooks), "dev_land_badhooks",
                         "hookslie_bad");
        cfg[0] = "config"; cfg[1] = "--worktree"; cfg[2] = "core.hooksPath";
        cfg[3] = badhooks;
        {
            const char *args[] = { cfg[0], cfg[1], cfg[2], cfg[3], NULL };
            ASSERT(dlx_git(wt, args) == 0);
        }
        /* A second, independent tip. No test hook stub this time: a real
         * worktree with no Makefile to run `make install-hooks` in must
         * refuse the request rather than accept the broken config as
         * already armed and push straight through it. */
        ASSERT(dlx_commit(rig.clone, "second.txt", "two\n", second));
        unsetenv("ZCL_LAND_HOOKS_STUB_DIR");
        dlx_submit(&c, &rig, second);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "failed") == 0);
        ASSERT(strcmp(dlx_str(&c, "dimension"), "worktree") == 0);
        dlx_end(&c);
        /* No second push happened: the broken hook config never got a
         * chance to wave one through. */
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, mid) == 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_cancel_race(void)
{
    int failures = 0;
    TEST("land: a cancel that beats a landing records exactly one outcome") {
        struct dlx_rig rig;
        struct dlx_call c, cancelc;
        char landdir[1200], opath[1400], line[8192];
        pid_t child;
        int st = 0;
        long long ntotal = 0, nlanded = 0, ncancelled = 0;
        FILE *f;
        dlx_isolate("racecancel");
        ASSERT(dlx_rig_make(&rig, "racecancel_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        /* ZCL_LAND_TEST_PICK_DELAY_MS makes the race deterministic: the
         * child pauses right after dl_step() picks this row (under the
         * slot lock only) and before it drives the pushing/committing
         * work below — exactly the published race window ("step loads
         * rows under only the slot lock, cancel deletes under the row
         * lock"). The parent's cancel (one flock and one small rewrite)
         * easily finishes inside that window. Whichever side had won
         * without the delay, exactly one outcome for this seq may ever
         * land in outcomes.jsonl — a cancelled row must never ALSO get a
         * second, later outcome appended on top of cancel's own. */
        setenv("ZCL_LAND_TEST_PICK_DELAY_MS", "200", 1);
        child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            struct dlx_call cc;
            dlx_begin(&cc, "step");
            (void)dlx_run(&cc);
            _exit(0);
        }
        /* Give the child time to run its own picker (dl_step reads the
         * queue under only the slot lock) before this cancel takes the
         * row lock and deletes — the published race window. Without this
         * the fork/schedule overhead alone lets cancel finish before the
         * child is even scheduled, which would race nothing. 30ms is
         * comfortably inside the child's own 200ms post-pick delay
         * (ZCL_LAND_TEST_PICK_DELAY_MS) below. */
        {
            struct timespec ts = { 0, 30 * 1000 * 1000L };
            (void)nanosleep(&ts, NULL);
        }
        dlx_begin(&cancelc, "cancel");
        (void)json_push_kv_int(&cancelc.input, "seq", 1);
        ASSERT(dlx_run(&cancelc));
        ASSERT(dlx_ok(&cancelc));
        ASSERT(strcmp(dlx_str(&cancelc, "state"), "cancelled") == 0);
        dlx_end(&cancelc);
        while (waitpid(child, &st, 0) < 0)
            ;
        ASSERT(WIFEXITED(st));
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir);
        f = fopen(opath, "r");
        if (f) {
            while (fgets(line, sizeof(line), f)) {
                struct json_value v;
                size_t len = dlx_case_trim_row(line);
                const struct json_value *seqv, *statev;
                if (len == 0)
                    continue;
                json_init(&v);
                ASSERT(json_read(&v, line, len) && v.type == JSON_OBJ);
                seqv = json_get(&v, "seq");
                statev = json_get(&v, "state");
                if (seqv && seqv->type == JSON_INT && json_get_int(seqv) == 1) {
                    ntotal++;
                    if (statev && statev->type == JSON_STR) {
                        if (strcmp(json_get_str(statev), "landed") == 0)
                            nlanded++;
                        if (strcmp(json_get_str(statev), "cancelled") == 0)
                            ncancelled++;
                    }
                }
                json_free(&v);
            }
            (void)fclose(f);
        }
        /* Cancel won (guaranteed by the delay): exactly its own outcome,
         * never a second "landed" row appended after the fact. */
        ASSERT_EQ(ncancelled, 1);
        ASSERT_EQ(nlanded, 0);
        ASSERT_EQ(ntotal, 1);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int64_t dlx_lifecycle_claim(const char *cwd, bool release)
{
    struct json_value input = {0};
    struct zcl_command_reply reply;
    const char body[] = "{\"files\":[\"following.txt\"]}";
    const char story[] = "{\"title\":\"aged-task\",\"lifecycle\":{\"context_bytes\":123,"
                         "\"input_tokens\":0,\"output_tokens\":-1}}";
    if (!json_read(&input, body, sizeof(body)-1)) return 0;
    (void)json_push_kv_str(&input, "story", story);
    (void)json_push_kv_str(&input, "cwd", cwd);
    (void)json_push_kv_bool(&input, "release", release);
    struct zcl_command_request request = {.input = &input};
    request.spec = zcl_command_registry_find(zcl_command_catalog(), "dev.agent.claim", NULL);
    zcl_command_reply_init(&reply, "zcl.agent_claim.v1");
    zcl_native_handle_dev_agent_claim(&request, &reply);
    const struct json_value *life = json_get(&reply.data, "lifecycle");
    int64_t start = reply.status == ZCL_COMMAND_STATUS_PASSED
        ? json_get_int(json_get(life, "claim_started_unix_us")) : 0;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return start;
}

int dlx_case_aged_successor(void)
{
    int failures = 0;
    TEST("land: moving main keeps the aged successor ahead of newer work") {
        struct dlx_rig rig;
        struct dlx_call c;
        const char *push[] = { "push", "--quiet", "origin", "HEAD:main",
                               NULL };
        const char *fetch[] = { "fetch", "--quiet", "origin", NULL };
        const char *branch[] = { "checkout", "--quiet", "-B", "side",
                                 "origin/main", NULL };
        const char *back[] = { "checkout", "--quiet", "-B", "main", NULL };
        char side[600], stranger[64], following[64], original_ts[64];
        bool done = false;
        int i;
        dlx_isolate("moveforever");
        ASSERT(dlx_rig_make(&rig, "moveforever_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        int64_t claimed = dlx_lifecycle_claim(rig.clone, false);
        ASSERT(claimed > 0);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        const struct json_value *life = json_get(&c.reply.data, "lifecycle");
        int64_t submitted = json_get_int(json_get(life, "first_submitted_unix_us"));
        ASSERT(submitted >= claimed);
        ASSERT_EQ(dlx_lifecycle_claim(rig.clone, true), claimed);
        dlx_end(&c);
        ASSERT(dlx_commit(rig.clone, "following.txt", "following\n",
                          following));
        dlx_submit(&c, &rig, following);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 2);
        dlx_end(&c);
        ASSERT(dlx_priority_snapshot(&c, original_ts));
        (void)snprintf(side, sizeof(side), "%s", rig.clone);
        /* Every cycle: rebase onto the current tip and ask for the proof
         * ("started"), then a stranger lands on main again before the
         * next step reads the answer, so the receipt is always about a
         * base nobody is on. Before DL_ATTEMPT_MAX capped this specific
         * retry, one drive session could run forever. The bounded session
         * stops, while the original tip retains its claim priority under
         * the new sequence. */
        for (i = 0; i < 8 && !done; i++) {
            char tag[32];
            dlx_begin(&c, "step");
            ASSERT(dlx_run(&c));
            ASSERT(dlx_ok(&c));
            ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
            dlx_end(&c);
            (void)snprintf(tag, sizeof(tag), "s%d.txt", i);
            ASSERT(dlx_git(side, branch) == 0);
            ASSERT(dlx_commit(side, tag, "elsewhere\n", stranger));
            ASSERT(dlx_git(side, push) == 0);
            ASSERT(dlx_git(side, back) == 0);
            ASSERT(dlx_git(side, fetch) == 0);
            dlx_begin(&c, "step");
            ASSERT(dlx_run(&c));
            ASSERT(dlx_ok(&c));
            if (strcmp(dlx_str(&c, "state"), "queued") == 0) {
                ASSERT_EQ(dlx_int(&c, "predecessor_seq"), 1);
                ASSERT_EQ(dlx_int(&c, "seq"), 3);
                ASSERT(strcmp(dlx_str(&c, "tip"), rig.tip) == 0);
                done = true;
            } else {
                ASSERT(strcmp(dlx_str(&c, "state"), "rebased") == 0);
            }
            dlx_end(&c);
        }
        ASSERT(done);
        ASSERT(dlx_priority_successor_status(&c, original_ts));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 3);
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        dlx_end(&c);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        const struct json_value *outcome = json_at(dlx_arr(&c, "outcomes"), 0);
        life = json_get(outcome, "lifecycle");
        ASSERT_STR_EQ(json_get_str(json_get(life, "task_id")), "aged-task");
        ASSERT_EQ(json_get_int(json_get(life, "context_bytes")), 123);
        ASSERT(json_get(life, "input_tokens") && !json_get(life, "output_tokens"));
        ASSERT_EQ(json_get_int(json_get(life, "claim_started_unix_us")), claimed);
        ASSERT_EQ(json_get_int(json_get(life, "first_submitted_unix_us")), submitted);
        ASSERT_STR_EQ(json_get_str(json_get(life, "attempt_id")), "3.1");
        const struct json_value *past = json_get(life, "attempts");
        ASSERT(past && past->num_children > 0);
        ASSERT_EQ(json_get_int(json_get(life, "first_started_unix_us")),
                  json_get_int(json_get(json_at(past, 0), "attempt_started_unix_us")));
        const struct json_value *prior = json_at(past, past->num_children-1);
        ASSERT_STR_EQ(json_get_str(json_get(life, "previous_attempt_id")),
                      json_get_str(json_get(prior, "attempt_id")));
        ASSERT_STR_EQ(json_get_str(json_get(prior, "retry_reason")), "base_moved");
        ASSERT(!json_get(prior, "failure_dimension"));
        ASSERT(json_get_int(json_get(life, "attempt_finished_unix_us")) >= submitted);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_option_path(void)
{
    int failures = 0;
    TEST("land: a worktree that looks like a git option is refused at "
        "parse, never reaches git") {
        struct dlx_rig rig;
        struct dlx_call c;
        char before[64], mid[64], after[64], landdir[1200], qpath[1400];
        char line[8192], second[64];
        FILE *f;
        dlx_isolate("wtinj");
        ASSERT(dlx_rig_make(&rig, "wtinj_rig"));
        ASSERT(dlx_origin_main(&rig, before));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        /* Land a first row all the way through: this creates the landing
         * worktree, so the crafted row below hits the SAME "fetch the tip
         * from row->worktree" fallback a normal cross-worktree row would
         * (dl_wt_ensure short-circuits on an already-ready d->wt without
         * ever touching row->worktree again), rather than failing earlier
         * for an unrelated reason. */
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, mid));
        ASSERT(strcmp(mid, before) != 0);
        /* A hand-written row — the shape a foreign write to queue.jsonl
         * can take, never anything dl_submit itself produces — names a git
         * OPTION instead of a path, and a tip nothing here has ever seen.
         * Before the fix this string reached dl_already_landed()'s and
         * dl_rebase()'s fetch calls as a bare positional argument. */
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", landdir);
        (void)snprintf(
            line, sizeof(line),
            "{\"seq\":99,\"ts\":\"2026-01-01T00:00:00Z\","
            "\"tip\":\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\","
            "\"worktree\":\"--upload-pack=/bin/false\",\"note\":\"\","
            "\"state\":\"queued\",\"phase\":\"\",\"attempt\":1,"
            "\"started\":0,\"base\":\"\",\"local\":\"\","
            "\"tip_pushed\":\"\",\"dimension\":\"\",\"log_path\":\"\","
            "\"detail\":\"\"}\n");
        f = fopen(qpath, "a");
        ASSERT(f != NULL);
        if (f) {
            size_t len = strlen(line);
            ASSERT(fwrite(line, 1, len, f) == len);
            ASSERT(fclose(f) == 0);
        }
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_READ_FAILED");
        ASSERT_STR_EQ(dlx_err_evidence(&c), "malformed_queue_record_1");
        dlx_end(&c);
        /* Explicit fixture repair is required; a step never erases the
         * foreign row just because its path was unsafe. */
        ASSERT(dlx_write(qpath, ""));
        /* A normal, valid absolute worktree still lands: the parser
         * refuses only the shape it must, not every row that follows it. */
        ASSERT(dlx_commit(rig.clone, "second.txt", "two\n", second));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        dlx_submit(&c, &rig, second);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, mid) != 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int dlx_case_dependency_links(void)
{
    int failures = 0;
    TEST("land: a dependency link whose only extra name sits in the "
        "leaf's own generation pool is repaired, not refused") {
        struct dlx_rig rig;
        struct dlx_call c;
        char wt[1200], check[1400], gendir[1400], genfile[1400];
        char second[64], exclude[1400];
        struct stat before_st, after_st, gen_st;
        dlx_isolate("gendeplink");
        ASSERT(dlx_rig_make(&rig, "gendeplink_rig"));
        ASSERT(dlx_commit(rig.clone, "Makefile",
            "build/hotswap/zcl_rollback_fixture_%.so:\n"
            "\tmkdir -p build/hotswap\n"
            "\techo fixture > $@\n", rig.tip));
        ASSERT(dlx_write_dep(rig.clone, "vendor/lib/libfoo.a", "fake\n"));
        ASSERT(dlx_write_dep(rig.clone, "vendor/include/foo.h", "fake\n"));
        ASSERT(dlx_write_dep(rig.clone, "vendor/sqlite3.c", "sqlite\n"));
        ASSERT(dlx_write_dep(rig.clone, "vendor/tor/.provenance", "stamp\n"));
        ASSERT(dlx_write_dep(rig.clone, "vendor/tor/Makefile", "CC=gcc\n"));
        ASSERT(dlx_write_dep(rig.clone, "vendor/tor/libtor.a", "fake\n"));
        ASSERT(dlx_write_dep(
            rig.clone,
            "vendor/tor/src/ext/ed25519/donna/libed25519_donna.a",
            "fake\n"));
        ASSERT(dlx_write_dep(
            rig.clone, "vendor/tor/src/ext/ed25519/ref10/libed25519_ref10.a",
            "fake\n"));
        ASSERT(dlx_write_dep(
            rig.clone, "vendor/tor/src/ext/keccak-tiny/libkeccak-tiny.a",
            "fake\n"));
        ASSERT(dlx_plant_hook_bin(rig.clone));
        setenv("ZCL_LAND_DEPS_TEST_FORCE", "1", 1);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        dlx_end(&c);
        /* The landing worktree now owns its own independent copy of
         * vendor/lib/libfoo.a. Simulate the legacy state item A's fix
         * leaves behind: an older binary once linked a proof generation's
         * materialised copy straight from this exact file, so the two
         * still share an inode -- but the OTHER name lives under this
         * leaf's own disk generation pool (<land>/.z23p/<tag>/...), never
         * under a foreign path, so it is this code's own link to explain
         * and repair rather than a stranger's alias to refuse over. */
        dlx_landdir(wt, sizeof(wt));
        (void)snprintf(check, sizeof(check), "%s/wt/vendor/lib/libfoo.a", wt);
        ASSERT(stat(check, &before_st) == 0 && before_st.st_nlink == 1);
        (void)snprintf(gendir, sizeof(gendir),
                       "%s/.z23p/0123456789abcdef0123456789abcdef/vendor/lib",
                       wt);
        ASSERT(dlx_mkdir_p(gendir));
        (void)snprintf(genfile, sizeof(genfile), "%s/libfoo.a", gendir);
        ASSERT(link(check, genfile) == 0);
        ASSERT(stat(check, &before_st) == 0 && before_st.st_nlink == 2);
        /* dlx_commit() runs `git add -A`; without excluding vendor/ and
         * build/ here the untracked dependency fixtures would be staged
         * and committed, and the landing worktree's later checkout of
         * that commit would overwrite `check` with a fresh blob before
         * this repair ever runs -- silently discarding the very hardlink
         * this test exists to exercise. */
        (void)snprintf(exclude, sizeof(exclude), "%s/.git/info/exclude",
                       rig.clone);
        ASSERT(dlx_write(exclude, "vendor/\nbuild/\n"));
        ASSERT(dlx_commit(rig.clone, "second.txt", "two\n", second));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        dlx_submit(&c, &rig, second);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        /* Repaired, not refused: the attempt proceeds past worktree_deps. */
        ASSERT(strcmp(dlx_str(&c, "state"), "started") == 0);
        dlx_end(&c);
        ASSERT(stat(check, &after_st) == 0 && S_ISREG(after_st.st_mode));
        ASSERT(after_st.st_nlink == 1);
        ASSERT(before_st.st_dev != after_st.st_dev ||
              before_st.st_ino != after_st.st_ino);
        /* The generation pool's own copy is untouched: same inode as
         * before, now missing only the landing worktree's name. */
        ASSERT(stat(genfile, &gen_st) == 0 && S_ISREG(gen_st.st_mode));
        ASSERT(gen_st.st_nlink == 1);
        ASSERT(gen_st.st_dev == before_st.st_dev &&
              gen_st.st_ino == before_st.st_ino);
        PASS();
    }
_test_next:;
    unsetenv("ZCL_LAND_DEPS_TEST_FORCE");
    dlx_restore();
    return failures;
}

#endif /* !defined(_WIN32) */
