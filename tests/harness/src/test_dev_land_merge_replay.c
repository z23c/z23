/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.land acceptance tests: integrated merge, preparation, restart, terminal replay and objectives.
 * Part of the test_dev_land group; shared fixtures live in
 * test/test_dev_land_common.h. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_dev_land_common.h"
#include <sys/stat.h>
#include "command/native_dev_land_internal.h"
#include "zutf8/zutf8.h"
#include "util/spawn.h"

#if !defined(_WIN32)

extern int zcl_dev_land_equal_tree_parse_test(char *, size_t, char *, size_t);
static int dlx_equal_tree_parser(void)
{
    int failures = 0;
    TEST("land: equivalent-base parser validates the entire bounded stream") {
        const char *a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const char *b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        char tree[80], stream[35000]; size_t used = 0;
        (void)snprintf(tree, sizeof(tree), "%s\n", a);
        (void)snprintf(stream, sizeof(stream), "%s %s\nmalformed\n", b, a);
        ASSERT_EQ(zcl_dev_land_equal_tree_parse_test(tree, sizeof(tree), stream, sizeof(stream)), -1);
        (void)snprintf(tree, sizeof(tree), "%s\n", a);
        (void)snprintf(stream, sizeof(stream), "%s %s", b, a);
        ASSERT_EQ(zcl_dev_land_equal_tree_parse_test(tree, sizeof(tree), stream, sizeof(stream)), -1);
        (void)snprintf(tree, sizeof(tree), "%s\n", a);
        (void)snprintf(stream, sizeof(stream), "%s %s\n", b, a);
        ASSERT_EQ(zcl_dev_land_equal_tree_parse_test(tree, sizeof(tree), stream, strlen(stream) + 1), -1);
        (void)snprintf(tree, sizeof(tree), "%s\n", a);
        (void)snprintf(stream, sizeof(stream), "%s %s\n", b, a);
        ASSERT_EQ(zcl_dev_land_equal_tree_parse_test(tree, sizeof(tree), stream, sizeof(stream)), 1);
        (void)snprintf(tree, sizeof(tree), "%s\n", a); stream[0] = '\0';
        ASSERT_EQ(zcl_dev_land_equal_tree_parse_test(tree, sizeof(tree), stream, sizeof(stream)), 0);
        (void)snprintf(tree, sizeof(tree), "%s\n", a);
        for (size_t i = 0; i < 256; ++i)
            used += (size_t)snprintf(stream + used, sizeof(stream) - used, "%s %s\n", a, b);
        ASSERT_EQ(zcl_dev_land_equal_tree_parse_test(tree, sizeof(tree), stream, sizeof(stream)), 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int dlx_equal_tree_ancestry(void)
{
    int failures = 0;
    TEST("land: equivalent first-parent base preserves candidate changes") {
        struct dlx_rig rig; struct dlx_call c;
        char tree[80], base[80], tip[80], seedbase[80], oldcut[80], out[256], refspec[160], landwt[1300];
        const char *tree_args[] = {"rev-parse", "HEAD^{tree}", NULL};
        const char *seed_args[] = {"rev-parse", "origin/main", NULL};
        const char *commit_args[] = {"-c", "user.name=land", "-c", "user.email=land@z23.invalid",
            "commit-tree", tree, "-p", "origin/main", "-m", "equivalent base", NULL};
        const char *push[] = {"push", "--quiet", "origin", refspec, NULL};
        const char *branch[] = {"checkout", "-b", "equal-side", NULL};
        const char *add[] = {"add", "later.txt", "change.txt", NULL};
        const char *commit[] = {"-c", "user.name=land", "-c", "user.email=land@z23.invalid",
            "commit", "--quiet", "-m", "candidate change", NULL};
        const char *side[] = {"checkout", "-b", "other-side", "main", NULL};
        const char *side_add[] = {"add", "side.txt", NULL};
        const char *back[] = {"checkout", "equal-side", NULL};
        const char *merge[] = {"-c", "user.name=land", "-c", "user.email=land@z23.invalid",
            "merge", "--quiet", "--no-ff", "-m", "candidate merge", "other-side", NULL};
        const char *head[] = {"rev-parse", "HEAD", NULL};
        const char *old_commit[] = {"-c", "user.name=land", "-c", "user.email=land@z23.invalid",
            "commit-tree", tree, "-p", seedbase, "-m", "old replay", NULL};
        const char *old_merge[] = {"merge-tree", "--write-tree", base, oldcut, NULL};
        const char *parent[] = {"show", "-s", "--format=%P", "HEAD", NULL};
        const char *base_content[] = {"show", "HEAD:seed.txt", NULL};
        const char *changed_content[] = {"show", "HEAD:change.txt", NULL};
        const char *new_content[] = {"show", "HEAD:later.txt", NULL};
        dlx_isolate("equal_tree_ancestry");
        ASSERT(dlx_rig_make(&rig, "equal_tree_rig"));
        ASSERT(dlx_git_out(rig.clone, seed_args, seedbase, sizeof(seedbase)) == 0);
        ASSERT(dlx_git_out(rig.clone, tree_args, tree, sizeof(tree)) == 0);
        ASSERT(dlx_git_out(rig.clone, commit_args, base, sizeof(base)) == 0);
        (void)snprintf(refspec, sizeof(refspec), "%s:refs/heads/main", base);
        ASSERT(dlx_git(rig.clone, push) == 0);
        ASSERT(dlx_git(rig.clone, branch) == 0);
        ASSERT(dlx_write_dep(rig.clone, "later.txt", "candidate\n"));
        ASSERT(dlx_write_dep(rig.clone, "change.txt", "candidate-overlap\n"));
        ASSERT(dlx_git(rig.clone, add) == 0 && dlx_git(rig.clone, commit) == 0);
        ASSERT(dlx_git(rig.clone, side) == 0);
        ASSERT(dlx_write_dep(rig.clone, "side.txt", "side\n"));
        ASSERT(dlx_git(rig.clone, side_add) == 0 && dlx_git(rig.clone, commit) == 0);
        ASSERT(dlx_git(rig.clone, back) == 0 && dlx_git(rig.clone, merge) == 0);
        ASSERT(dlx_git_out(rig.clone, head, tip, sizeof(tip)) == 0);
        ASSERT(dlx_git_out(rig.clone, tree_args, tree, sizeof(tree)) == 0);
        ASSERT(dlx_git_out(rig.clone, old_commit, oldcut, sizeof(oldcut)) == 0);
        ASSERT_EQ(dlx_git(rig.clone, old_merge), 1);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, tip); ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step"); ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started"); dlx_end(&c);
        dlx_land_wt(landwt, sizeof(landwt));
        ASSERT(dlx_git_out(landwt, parent, out, sizeof(out)) == 0); ASSERT_STR_EQ(out, base);
        ASSERT(dlx_git_out(landwt, base_content, out, sizeof(out)) == 0); ASSERT_STR_EQ(out, "seed");
        ASSERT(dlx_git_out(landwt, changed_content, out, sizeof(out)) == 0); ASSERT_STR_EQ(out, "candidate-overlap");
        ASSERT(dlx_git_out(landwt, new_content, out, sizeof(out)) == 0); ASSERT_STR_EQ(out, "candidate");
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}

static int dlx_equal_tree_before_merge_base(void)
{
    int failures = 0;
    TEST("land: unique equal tree before a second-parent merge base keeps conflicts") {
        struct dlx_rig rig; struct dlx_call c;
        char tree[80], mb[80], base[80], tip[80], refspec[160];
        const char *tree_args[] = {"rev-parse", "HEAD^{tree}", NULL};
        const char *main_branch[] = {"checkout", "-b", "corner-main", "origin/main", NULL};
        const char *main_commit[] = {"-c", "user.name=land", "-c", "user.email=land@z23.invalid",
            "commit-tree", tree, "-p", mb, "-m", "main returns to old tree", NULL};
        const char *push[] = {"push", "--quiet", "origin", refspec, NULL};
        const char *candidate_branch[] = {"checkout", "-b", "corner-candidate", rig.tip, NULL};
        const char *candidate_commit[] = {"-c", "user.name=land", "-c", "user.email=land@z23.invalid",
            "commit-tree", tree, "-p", rig.tip, "-p", mb, "-m", "candidate merge", NULL};
        dlx_isolate("equal_tree_before_merge_base");
        ASSERT(dlx_rig_make(&rig, "equal_before_mb_rig"));
        ASSERT(dlx_git_out(rig.clone, tree_args, tree, sizeof(tree)) == 0);
        ASSERT(dlx_git(rig.clone, main_branch) == 0);
        ASSERT(dlx_write_dep(rig.clone, "seed.txt", "main-change\n"));
        ASSERT(dlx_commit_tree(rig.clone, "shared merge base", mb));
        ASSERT(dlx_git_out(rig.clone, main_commit, base, sizeof(base)) == 0);
        (void)snprintf(refspec, sizeof(refspec), "%s:refs/heads/main", base);
        ASSERT(dlx_git(rig.clone, push) == 0 && dlx_git(rig.clone, candidate_branch) == 0);
        ASSERT(dlx_write_dep(rig.clone, "seed.txt", "candidate-change\n"));
        ASSERT(dlx_commit_tree(rig.clone, "candidate content", tip));
        ASSERT(dlx_git_out(rig.clone, tree_args, tree, sizeof(tree)) == 0);
        ASSERT(dlx_git_out(rig.clone, candidate_commit, tip, sizeof(tip)) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1); setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, tip); ASSERT(dlx_run(&c) && dlx_ok(&c)); dlx_end(&c);
        dlx_begin(&c, "step"); ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "conflict"); dlx_end(&c);
        dlx_restore(); PASS();
    }
_test_next:;
    dlx_restore(); return failures;
}


#if !defined(_WIN32)
extern int zcl_dev_land_rebase_pair_test(const char *wt, const char *tip,
                                         const char *onto, char *why,
                                         size_t why_cap);
extern void dl_unsigned_scratch_set(bool on);

static bool dlx_rebase_identity(const char *dir)
{
    const char *name[] = { "config", "user.name", "land", NULL };
    const char *mail[] = { "config", "user.email", "land@z23.invalid", NULL };
    return dlx_git(dir, name) == 0 && dlx_git(dir, mail) == 0;
}

static bool dlx_rebase_commit(const char *dir, const char *file, char out[64])
{
    char path[1200];
    const char *add[] = { "add", "-A", NULL };
    const char *commit[] = { "commit", "--quiet", "--no-verify",
                             "--no-gpg-sign", "-m", file, NULL };
    const char *head[] = { "rev-parse", "HEAD", NULL };
    if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, file) >= sizeof(path))
        return false;
    if (!dlx_write(path, file))
        return false;
    if (dlx_git(dir, add) != 0 || dlx_git(dir, commit) != 0)
        return false;
    return dlx_git_out(dir, head, out, 64) == 0 && strlen(out) == 40;
}

/* First commit, a child of it (onto), then a sibling tip. */
static bool dlx_rebase_siblings(const char *tag, char *dir, size_t cap,
                                char base[64], char onto[64], char tip[64])
{
    const char *init[] = { "init", "-q", NULL };
    const char *detach[] = { "checkout", "--quiet", "--detach", base, NULL };
    test_make_tmpdir(dir, cap, "dev_land_rebase_sign", tag);
    if (dlx_git(dir, init) != 0 || !dlx_rebase_identity(dir))
        return false;
    if (!dlx_rebase_commit(dir, "base", base))
        return false;
    if (!dlx_rebase_commit(dir, "onto", onto))
        return false;
    if (dlx_git(dir, detach) != 0)
        return false;
    return dlx_rebase_commit(dir, "tip", tip);
}

static bool dlx_gpg_fail(const char *dir)
{
    char path[1200];
    const char *fmt[] = { "config", "gpg.format", "openpgp", NULL };
    const char *prog[] = { "config", "gpg.program", path, NULL };
    const char *sign[] = { "config", "commit.gpgsign", "false", NULL };
    if ((size_t)snprintf(path, sizeof(path), "%s/gpg-fail", dir) >= sizeof(path))
        return false;
    if (!dlx_write(path, "#!/bin/sh\nexit 1\n") || chmod(path, 0755) != 0)
        return false;
    return dlx_git(dir, fmt) == 0 && dlx_git(dir, prog) == 0 &&
           dlx_git(dir, sign) == 0;
}

static bool dlx_head_is(const char *dir, const char *want)
{
    char head[64];
    const char *args[] = { "rev-parse", "HEAD", NULL };
    return dlx_git_out(dir, args, head, sizeof(head)) == 0 &&
           strcmp(head, want) == 0;
}

static bool dlx_mark_is(const char *dir, const char *fmt, const char *want)
{
    char out[80];
    const char *args[] = { "log", "-1", fmt, NULL };
    return dlx_git_out(dir, args, out, sizeof(out)) == 0 &&
           strcmp(out, want) == 0;
}

struct dlx_stack_rig {
    char wt[1200], land[1300], main[64], tip[64], cut[64], merge[64];
};

static bool dlx_stack_step(const char *wt, const char *path, const char *body,
                           const char *msg, char out[64])
{
    return dlx_write_dep(wt, path, body) && dlx_commit_tree(wt, msg, out);
}

static bool dlx_stack_switch(const char *wt, const char *branch, const char *start)
{
    const char *args[] = { "checkout", "--quiet", "-b", branch, start, NULL };
    return dlx_git(wt, args) == 0;
}

static bool dlx_stack_merge(const char *wt, const char *commit)
{
    const char *args[] = { "merge", "--quiet", "--no-ff", "--no-gpg-sign",
                           "-m", "merge fixture", commit, NULL };
    return dlx_git(wt, args) == 0;
}

static bool dlx_stack_init(struct dlx_stack_rig *r, int shape, char base[64],
                           char modified[64])
{
    char tag[32];
    const char *init[] = { "init", "--quiet", "--initial-branch=main", NULL };
    const char *base_f = "inc1\ninc2\ninc3\ninc4\n";
    const char *main_f = "inc1\ninc2x\ninc3x\ninc4\n";
    (void)snprintf(tag, sizeof(tag), "stack_rebase_%d", shape);
    test_make_tmpdir(r->wt, sizeof(r->wt), "dev_land_stack", tag);
    return dlx_git(r->wt, init) == 0 &&
        dlx_stack_step(r->wt, "f.c", base_f, "base", base) &&
        dlx_stack_step(r->wt, "f.c", main_f, "main context", modified);
}

static bool dlx_stack_cut_before_merge(struct dlx_stack_rig *r, int shape,
                                       const char *base, const char *modified)
{
    char ignored[64];
    const char *cut_f = "inc1\ninc2\ninc_new\ninc3\ninc4\n";
    const char *main_f = "inc1\ninc2x\ninc_new\ninc3x\ninc4\n";
    const char *checkout[] = { "checkout", "--quiet", "main", NULL };
    if (!dlx_stack_switch(r->wt, "parent", base) ||
        !dlx_stack_step(r->wt, "f.c", cut_f, "landed parent", r->cut) ||
        dlx_git(r->wt, checkout) != 0 ||
        !dlx_stack_step(r->wt, "f.c", main_f, "landed form", r->main))
        return false;
    if (!dlx_stack_switch(r->wt, "lane", shape == 0 ? base : r->cut))
        return false;
    if (shape == 0 &&
        (!dlx_stack_step(r->wt, "h.c", "own h\n", "lane h", ignored) ||
         !dlx_stack_merge(r->wt, r->cut)))
        return false;
    (void)modified;
    return dlx_stack_step(r->wt, "k.c", "own k\n", "lane k", r->tip);
}

static bool dlx_stack_cut_after_merge(struct dlx_stack_rig *r,
                                      const char *base, const char *modified)
{
    char ignored[64];
    const char *cut_f = "inc1\ninc2x\ninc_new\ninc3x\ninc4\n";
    const char *main_f = "inc1\ninc2xx\ninc_new\ninc3xx\ninc4\n";
    const char *checkout[] = { "checkout", "--quiet", "main", NULL };
    if (!dlx_stack_switch(r->wt, "lane", base) ||
        !dlx_stack_step(r->wt, "h.c", "own h\n", "lane h", ignored) ||
        !dlx_stack_merge(r->wt, modified) ||
        !dlx_stack_step(r->wt, "f.c", cut_f, "landed parent", r->cut) ||
        !dlx_stack_step(r->wt, "k.c", "own k\n", "lane k", ignored) ||
        !dlx_stack_step(r->wt, "k2.c", "own k2\n", "lane k2", r->tip) ||
        dlx_git(r->wt, checkout) != 0 ||
        !dlx_write_dep(r->wt, "h.c", "own h\n") ||
        !dlx_stack_step(r->wt, "f.c", cut_f, "landed form", ignored))
        return false;
    return dlx_stack_step(r->wt, "f.c", main_f, "main later", r->main);
}

static bool dlx_stack_fixture(struct dlx_stack_rig *r, int shape)
{
    char base[64], modified[64], path[1400], line[256];
    if (!dlx_stack_init(r, shape, base, modified) ||
        !(shape % 10 == 2 ? dlx_stack_cut_after_merge(r, base, modified) :
                       dlx_stack_cut_before_merge(r, shape % 10, base, modified)))
        return false;
    (void)snprintf(r->land, sizeof(r->land), "%s/land-fixture", r->wt);
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", r->land);
    (void)snprintf(line, sizeof(line), "{\"state\":\"landed\",\"tip\":\"%s\"}\n", r->cut);
    return dlx_mkdir_p(r->land) && dlx_write(path, line);
}

bool dlx_stack_precheck_fixture(int shape, char *wt, size_t wt_cap,
                                char main[64], char tip[64], char cut[64]);
bool dlx_stack_precheck_fixture(int shape, char *wt, size_t wt_cap,
                                char main[64], char tip[64], char cut[64])
{
    struct dlx_stack_rig r = {0};
    if (!dlx_stack_fixture(&r, shape + 10) ||
        snprintf(wt, wt_cap, "%s", r.wt) >= (int)wt_cap)
        return false;
    (void)snprintf(main, 64, "%s", r.main);
    (void)snprintf(tip, 64, "%s", r.tip);
    (void)snprintf(cut, 64, "%s", r.cut);
    return true;
}

int dlx_stack_history_fixture(int shape, bool queued, char *wt, size_t wt_cap,
                              char main[64], char tip[64], char cut[64]);
int dlx_stack_history_fixture(int shape, bool queued, char *wt, size_t wt_cap,
                              char main[64], char tip[64], char cut[64])
{
    static const char main_oid[] = "a31ab628ed01ffb759b254abaa022bfed83b3939";
    static const char cut_oid[] = "3871693c5cc32a4317c247c9cd9426621bcbef81";
    const char *tip_oid = shape ? "a3184c40064b" : "3312bcbaf1d440bc6c6faf3d8f3c79680137444d";
    char source[4096], root[1200], tag[64], out[8192];
    const char *rev[] = { "rev-parse", "--verify", tip_oid, NULL };
    const char *has_main[] = { "cat-file", "-e", main_oid, NULL };
    const char *has_cut[] = { "cat-file", "-e", cut_oid, NULL };
    if (!getcwd(source, sizeof(source))) return -1;
    if (dlx_git(source, has_main) != 0 || dlx_git(source, has_cut) != 0 ||
        dlx_git_out(source, rev, tip, 64) != 0) return 0;
    (void)snprintf(main, 64, "%s", main_oid);
    (void)snprintf(cut, 64, "%s", cut_oid);
    (void)snprintf(tag, sizeof(tag), "history_%d_%d", queued, shape);
    test_make_tmpdir(root, sizeof(root), "dev_land_stack", tag);
    if (snprintf(wt, wt_cap, "%s/clone", root) >= (int)wt_cap) return -1;
    const char *clone[] = { "git", "clone", "--shared", "--no-checkout",
                            "--quiet", source, wt, NULL };
    return zcl_spawn_capture(clone, out, sizeof(out), 120000) == 0 ? 1 : -1;
}

static int dlx_stack_history_case(int shape)
{
    int failures = 0;
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char main[64], tip[64], cut[64], why[512] = "", range[160], count[64];
    const char *count_args[] = { "rev-list", "--count", range, NULL };
    dlx_isolate(shape ? "stack_history_second" : "stack_history_first");
    int setup = dlx_stack_history_fixture(shape, false, d.wt, sizeof(d.wt),
                                          main, tip, cut);
    if (setup == 0) {
        printf("SKIP stack history %d: required Git objects unavailable\n", shape);
        dlx_restore();
        return 0;
    }
    TEST("land: real landed stack parent replays cleanly") {
        ASSERT_EQ(setup, 1);
        dlx_landdir(d.land, sizeof(d.land));
        char line[256];
        (void)snprintf(line, sizeof(line),
                       "{\"state\":\"landed\",\"tip\":\"%s\"}\n", cut);
        ASSERT(dlx_mkdir_p(d.land));
        ASSERT(dlx_write_dep(d.land, "outcomes.jsonl", line));
        (void)snprintf(row.tip, sizeof(row.tip), "%s", tip);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", d.wt);
        dl_unsigned_scratch_set(true);
        ASSERT_EQ(dl_rebase_pair(&d, &row, main, why, sizeof(why)), 1);
        (void)snprintf(range, sizeof(range), "%s..HEAD", main);
        ASSERT(dlx_git_out(d.wt, count_args, count, sizeof(count)) == 0);
        ASSERT_STR_EQ(count, "1");
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static int dlx_stack_rebase_case(int shape)
{
    int failures = 0;
    struct dlx_stack_rig r = {0};
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char why[512] = "", range[160], count[64], subject[128], paths[256], base_arg[96];
    char expected[80], actual[80];
    const char *count_args[] = { "rev-list", "--count", range, NULL };
    const char *subject_args[] = { "log", "-1", "--format=%s", NULL };
    const char *paths_args[] = { "diff", "--name-only", r.main, "HEAD", NULL };
    const char *tree_args[] = { "rev-parse", "HEAD^{tree}", NULL };
    const char *expect_args[] = { "merge-tree", "--write-tree", "--no-messages",
                                  base_arg, r.main, r.tip, NULL };
    dlx_isolate(shape == 0 ? "stack_merge_after" :
                shape == 1 ? "stack_linear" : "stack_merge_before");
    TEST("land: a landed stack parent is excluded from rebase") {
        ASSERT(dlx_stack_fixture(&r, shape));
        (void)snprintf(d.wt, sizeof(d.wt), "%s", r.wt);
        (void)snprintf(d.land, sizeof(d.land), "%s", r.land);
        (void)snprintf(row.tip, sizeof(row.tip), "%s", r.tip);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", r.wt);
        dl_unsigned_scratch_set(true);
        int rc = dl_rebase_pair(&d, &row, r.main, why, sizeof(why));
        if (rc != 1) fprintf(stderr, "stack shape=%d rebase rc=%d why=%s\n", shape, rc, why);
        ASSERT_EQ(rc, 1);
        ASSERT(row.stack_base[0] != '\0');
        (void)snprintf(base_arg, sizeof(base_arg), "--merge-base=%s", row.stack_base);
        ASSERT(dlx_git_out(r.wt, expect_args, expected, sizeof(expected)) == 0);
        ASSERT(dlx_git_out(r.wt, tree_args, actual, sizeof(actual)) == 0);
        ASSERT_STR_EQ(actual, expected);
        (void)snprintf(range, sizeof(range), "%s..HEAD", r.main);
        ASSERT(dlx_git_out(r.wt, count_args, count, sizeof(count)) == 0);
        ASSERT_STR_EQ(count, shape == 2 ? "2" : "1");
        ASSERT(dlx_git_out(r.wt, paths_args, paths, sizeof(paths)) == 0);
        ASSERT_STR_EQ(paths, shape == 0 ? "h.c\nk.c" :
                             shape == 1 ? "k.c" : "k.c\nk2.c");
        if (shape == 2) {
            ASSERT(dlx_git_out(r.wt, subject_args, subject, sizeof(subject)) == 0);
            ASSERT_STR_EQ(subject, "lane k2");
        }
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static int dlx_stack_ledger_control(int mode)
{
    int failures = 0;
    struct dlx_stack_rig r = {0};
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char why[512] = "", line[256];
    dlx_isolate("stack_ledger_control");
    TEST("land: non-landed, malformed, absent and duplicate stack tips keep old replay") {
        ASSERT(dlx_stack_fixture(&r, 1));
        const char *state = mode == 0 ? "failed" : "conflict";
        (void)snprintf(line, sizeof(line), "{\"state\":\"%s\",\"tip\":\"%s\"}\n", state, r.cut);
        if (mode == 2) (void)snprintf(line, sizeof(line), "{broken\n");
        if (mode != 3) ASSERT(dlx_write_dep(r.land, "outcomes.jsonl", line));
        (void)snprintf(d.wt, sizeof(d.wt), "%s", r.wt);
        if (mode != 3) (void)snprintf(d.land, sizeof(d.land), "%s", r.land);
        (void)snprintf(row.tip, sizeof(row.tip), "%s", mode == 4 ? r.cut : r.tip);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", r.wt);
        (void)snprintf(row.log_path, sizeof(row.log_path), "%s/attempt.log", r.land);
        if (mode == 4) {
            (void)snprintf(line, sizeof(line), "{\"state\":\"landed\",\"tip\":\"%s\"}\n", r.cut);
            ASSERT(dlx_write_dep(r.land, "outcomes.jsonl", line));
        }
        dl_unsigned_scratch_set(true);
        ASSERT_EQ(dl_rebase_pair(&d, &row, r.main, why, sizeof(why)), 0);
        ASSERT(strstr(why, "f.c") != NULL);
        ASSERT(!row.stack_base[0] && row.stack_cuts == 0);
        if (mode == 2) ASSERT(dlx_qp_file_has(row.log_path, "stack declined:"));
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static int dlx_stack_overlap_control(int shape)
{
    int failures = 0;
    struct dlx_stack_rig r = {0};
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char why[512] = "", changed[64];
    dlx_isolate("stack_real_overlap");
    TEST("land: a real overlap after a landed parent still conflicts") {
        ASSERT(dlx_stack_fixture(&r, shape));
        const char *checkout[] = { "checkout", "--quiet", "--detach", r.tip, NULL };
        const char *body = shape == 2 ? "inc1\nmine\ninc_new\ninc3x\ninc4\n" :
                                        "inc1\nmine\ninc_new\ninc3\ninc4\n";
        ASSERT(dlx_git(r.wt, checkout) == 0);
        ASSERT(dlx_stack_step(r.wt, "f.c", body, "real overlap", changed));
        (void)snprintf(d.wt, sizeof(d.wt), "%s", r.wt);
        (void)snprintf(d.land, sizeof(d.land), "%s", r.land);
        (void)snprintf(row.tip, sizeof(row.tip), "%s", changed);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", r.wt);
        dl_unsigned_scratch_set(true);
        ASSERT_EQ(dl_rebase_pair(&d, &row, r.main, why, sizeof(why)), 0);
        ASSERT(strstr(why, "f.c") != NULL);
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static bool dlx_stack_two_cuts(struct dlx_stack_rig *r, bool overlap)
{
    char second[64], ignored[64], rows[512];
    const char *checkout_cut[] = { "checkout", "--quiet", "--detach", r->cut, NULL };
    const char *checkout_main[] = { "checkout", "--quiet", "--detach", r->main, NULL };
    if (!dlx_stack_fixture(r, 1) ||
        !dlx_write_dep(r->wt, ".git/info/exclude", "land-fixture/\n") ||
        dlx_git(r->wt, checkout_cut) != 0)
        return false;
    const char *file = overlap ? "f.c" : "q.c";
    const char *body = overlap ? "inc1\nchanged\ninc_new\ninc3\ninc4\n" : "landed q\n";
    if (!dlx_stack_step(r->wt, file, body, "landed q", second) ||
        !dlx_stack_step(r->wt, "k.c", "own k\n", "lane k", r->tip) ||
        dlx_git(r->wt, checkout_main) != 0)
        return false;
    const char *main_body = overlap ? "inc1\nchanged\ninc_new\ninc3x\ninc4\n" : body;
    if (!dlx_stack_step(r->wt, file, main_body, "landed q form", ignored))
        return false;
    (void)snprintf(r->main, sizeof(r->main), "%s", ignored);
    (void)snprintf(rows, sizeof(rows),
        "{\"state\":\"landed\",\"tip\":\"%s\"}\n"
        "{\"state\":\"landed\",\"tip\":\"%s\"}\n", r->cut, second);
    return dlx_write_dep(r->land, "outcomes.jsonl", rows);
}

static bool dlx_stack_second_fold(const struct dlx_stack_rig *r, const char *base)
{
    char spec[96], content[128];
    if (snprintf(spec, sizeof(spec), "%s:q.c", base) >= (int)sizeof(spec))
        return false;
    const char *show[] = { "show", spec, NULL };
    return dlx_git_out(r->wt, show, content, sizeof(content)) == 0 &&
           strcmp(content, "landed q") == 0;
}

static int dlx_stack_multi_control(bool overlap)
{
    int failures = 0;
    struct dlx_stack_rig r = {0};
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char why[512] = "", range[160], count[64];
    const char *count_args[] = { "rev-list", "--count", range, NULL };
    dlx_isolate(overlap ? "stack_fold_conflict" : "stack_two_cuts");
    TEST("land: multiple landed cuts fold, or a conflicting fold declines") {
        ASSERT(dlx_stack_two_cuts(&r, overlap));
        (void)snprintf(d.wt, sizeof(d.wt), "%s", r.wt);
        (void)snprintf(d.land, sizeof(d.land), "%s", r.land);
        (void)snprintf(row.tip, sizeof(row.tip), "%s", r.tip);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", r.wt);
        (void)snprintf(row.log_path, sizeof(row.log_path), "%s/attempt.log", r.land);
        dl_unsigned_scratch_set(true);
        int rc = dl_rebase_pair(&d, &row, r.main, why, sizeof(why));
        ASSERT_EQ(rc, overlap ? 0 : 1);
        if (overlap) {
            ASSERT(!row.stack_base[0]);
            ASSERT(dlx_qp_file_has(row.log_path, "stack declined: stack fold conflicts"));
        } else {
            ASSERT_EQ(row.stack_cuts, 2);
            (void)snprintf(range, sizeof(range), "%s..HEAD", r.main);
            ASSERT(dlx_git_out(r.wt, count_args, count, sizeof(count)) == 0);
            ASSERT_STR_EQ(count, "1");
            ASSERT(dlx_stack_second_fold(&r, row.stack_base));
        }
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static bool dlx_stack_equal_main(struct dlx_stack_rig *r)
{
    char parent[64], ignored[64], spec[96];
    (void)snprintf(spec, sizeof(spec), "%s^", r->cut);
    const char *parent_args[] = { "rev-parse", spec, NULL };
    const char *checkout[] = { "checkout", "--quiet", "--detach", parent, NULL };
    const char *pick[] = { "cherry-pick", "--quiet", "--no-gpg-sign", r->cut, NULL };
    const char *head[] = { "rev-parse", "HEAD", NULL };
    return dlx_git_out(r->wt, parent_args, parent, sizeof(parent)) == 0 &&
        dlx_git(r->wt, checkout) == 0 &&
        dlx_stack_step(r->wt, "other.c", "other\n", "main other", ignored) &&
        dlx_git(r->wt, pick) == 0 &&
        dlx_git_out(r->wt, head, r->main, sizeof(r->main)) == 0;
}

bool dlx_stack_pc_equal_fixture(char *wt, size_t wt_cap, char main[64],
                                char tip[64], char cut[64]);
bool dlx_stack_pc_equal_fixture(char *wt, size_t wt_cap, char main[64],
                                char tip[64], char cut[64])
{
    struct dlx_stack_rig r = {0};
    if (!dlx_stack_fixture(&r, 11) ||
        !dlx_write_dep(r.wt, ".git/info/exclude", "land-fixture/\n") ||
        !dlx_stack_equal_main(&r) ||
        snprintf(wt, wt_cap, "%s", r.wt) >= (int)wt_cap)
        return false;
    (void)snprintf(main, 64, "%s", r.main);
    (void)snprintf(tip, 64, "%s", r.tip);
    (void)snprintf(cut, 64, "%s", r.cut);
    return true;
}

static int dlx_stack_equal_control(void)
{
    int failures = 0;
    struct dlx_stack_rig r = {0};
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char why[512] = "", with[80], without[80];
    char range[160], with_count[64], without_count[64];
    const char *tree[] = { "rev-parse", "HEAD^{tree}", NULL };
    const char *count_args[] = { "rev-list", "--count", range, NULL };
    dlx_isolate("stack_equal_patch");
    TEST("land: patch-equivalent parent has the same result with and without a cut") {
        ASSERT(dlx_stack_fixture(&r, 1));
        ASSERT(dlx_write_dep(r.wt, ".git/info/exclude", "land-fixture/\n"));
        ASSERT(dlx_stack_equal_main(&r));
        (void)snprintf(d.wt, sizeof(d.wt), "%s", r.wt);
        (void)snprintf(d.land, sizeof(d.land), "%s", r.land);
        (void)snprintf(row.tip, sizeof(row.tip), "%s", r.tip);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", r.wt);
        dl_unsigned_scratch_set(true);
        ASSERT_EQ(dl_rebase_pair(&d, &row, r.main, why, sizeof(why)), 1);
        ASSERT(dlx_git_out(r.wt, tree, with, sizeof(with)) == 0);
        (void)snprintf(range, sizeof(range), "%s..HEAD", r.main);
        ASSERT(dlx_git_out(r.wt, count_args, with_count, sizeof(with_count)) == 0);
        ASSERT_STR_EQ(with_count, "1");
        d.land[0] = '\0';
        ASSERT_EQ(dl_rebase_pair(&d, &row, r.main, why, sizeof(why)), 1);
        ASSERT(dlx_git_out(r.wt, tree, without, sizeof(without)) == 0);
        ASSERT_STR_EQ(with, without);
        ASSERT(dlx_git_out(r.wt, count_args, without_count, sizeof(without_count)) == 0);
        ASSERT_STR_EQ(without_count, "1");
        ASSERT_STR_EQ(with_count, without_count);
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static bool dlx_stack_window_init(struct dlx_stack_rig *r, char base[64], char window[64])
{
    char ignored[64];
    const char *init[] = { "init", "--quiet", "--initial-branch=main", NULL };
    const char *checkout[] = { "checkout", "--quiet", "main", NULL };
    test_make_tmpdir(r->wt, sizeof(r->wt), "dev_land_stack", "window");
    return dlx_git(r->wt, init) == 0 &&
        dlx_stack_step(r->wt, "f.c", "inc1\ninc2\ninc3\ninc4\n", "base", base) &&
        dlx_stack_switch(r->wt, "parent", base) &&
        dlx_stack_step(r->wt, "f.c", "inc1\ninc2\ninc_new\ninc3\ninc4\n", "parent", r->cut) &&
        dlx_git(r->wt, checkout) == 0 &&
        dlx_stack_step(r->wt, "w.c", "v1\n", "window", window) &&
        dlx_stack_step(r->wt, "f.c", "inc1\ninc2\ninc_new\ninc3\ninc4\n", "landed form", ignored) &&
        dlx_stack_step(r->wt, "w.c", "v1x\n", "main window", r->main);
}

static bool dlx_stack_window_fixture(struct dlx_stack_rig *r)
{
    char base[64], window[64], ignored[64], line[256], path[1400];
    if (!dlx_stack_window_init(r, base, window) ||
        !dlx_stack_switch(r->wt, "lane", base) ||
        !dlx_stack_step(r->wt, "h.c", "h\n", "lane h", ignored) ||
        !dlx_stack_merge(r->wt, r->cut) || !dlx_stack_merge(r->wt, window) ||
        !dlx_stack_step(r->wt, "k.c", "k\n", "lane k", r->tip))
        return false;
    (void)snprintf(r->land, sizeof(r->land), "%s/land-fixture", r->wt);
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", r->land);
    (void)snprintf(line, sizeof(line), "{\"state\":\"landed\",\"tip\":\"%s\"}\n", r->cut);
    return dlx_mkdir_p(r->land) && dlx_write(path, line);
}

bool dlx_stack_pc_window_fixture(char *wt, size_t wt_cap, char main[64],
                                 char tip[64], char cut[64]);
bool dlx_stack_pc_window_fixture(char *wt, size_t wt_cap, char main[64],
                                 char tip[64], char cut[64])
{
    struct dlx_stack_rig r = {0};
    if (!dlx_stack_window_fixture(&r) ||
        snprintf(wt, wt_cap, "%s", r.wt) >= (int)wt_cap)
        return false;
    (void)snprintf(main, 64, "%s", r.main);
    (void)snprintf(tip, 64, "%s", r.tip);
    (void)snprintf(cut, 64, "%s", r.cut);
    return true;
}

static int dlx_stack_window_control(void)
{
    int failures = 0;
    struct dlx_stack_rig r = {0};
    struct dl_dirs d = {0};
    struct dl_row row = {0};
    char why[512] = "", spec[96], paths[256], old[1024];
    char head_range[160], local_range[160], head_count[64], local_count[64];
    dlx_isolate("stack_window");
    TEST("land: stack base retains the main window that the cut alone lacks") {
        ASSERT(dlx_stack_window_fixture(&r));
        (void)snprintf(spec, sizeof(spec), "--merge-base=%s", r.cut);
        const char *old_args[] = { "merge-tree", "--write-tree", "--name-only",
                                   "--no-messages", spec, r.main, r.tip, NULL };
        ASSERT_EQ(dlx_git_out(r.wt, old_args, old, sizeof(old)), 1);
        ASSERT(strstr(old, "w.c") != NULL);
        (void)snprintf(d.wt, sizeof(d.wt), "%s", r.wt);
        (void)snprintf(d.land, sizeof(d.land), "%s", r.land);
        (void)snprintf(row.tip, sizeof(row.tip), "%s", r.tip);
        (void)snprintf(row.worktree, sizeof(row.worktree), "%s", r.wt);
        dl_unsigned_scratch_set(true);
        ASSERT_EQ(dl_rebase_pair(&d, &row, r.main, why, sizeof(why)), 1);
        const char *diff[] = { "diff", "--name-only", r.main, "HEAD", NULL };
        ASSERT(dlx_git_out(r.wt, diff, paths, sizeof(paths)) == 0);
        ASSERT_STR_EQ(paths, "h.c\nk.c");
        (void)snprintf(head_range, sizeof(head_range), "%s..HEAD", r.main);
        (void)snprintf(local_range, sizeof(local_range), "%s..%s", r.main, row.local);
        const char *head_count_args[] = { "rev-list", "--count", head_range, NULL };
        const char *local_count_args[] = { "rev-list", "--count", local_range, NULL };
        ASSERT(dlx_git_out(r.wt, head_count_args, head_count, sizeof(head_count)) == 0);
        ASSERT(dlx_git_out(r.wt, local_count_args, local_count, sizeof(local_count)) == 0);
        ASSERT_STR_EQ(head_count, "1");
        ASSERT_STR_EQ(local_count, "1");
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    dlx_restore();
    return failures;
}

static int dlx_stack_train_main(void)
{
    int failures = 0;
    struct dlx_rig rig;
    struct dlx_call call;
    char second[64], moved[64], intent[176];
    dlx_isolate("stack_train_main");
    TEST("land: a train on moved main binds its proof to the observed main") {
        ASSERT(dlx_rig_make(&rig, "stack_train_main_rig"));
        ASSERT(dlx_qp_branch(&rig, "stack-train-second", "second.c", "second\n",
                             NULL, NULL, second));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1));
        ASSERT(dlx_qp_submit(&rig, second, 2));
        ASSERT(dlx_qp_push_main(&rig, "moved.c", "main\n", moved));
        dlx_begin(&call, "step");
        ASSERT(dlx_run(&call) && dlx_ok(&call));
        ASSERT_STR_EQ(dlx_str(&call, "state"), "started");
        ASSERT_EQ(dlx_int(&call, "train_members"), 1);
        dlx_end(&call);
        ASSERT(dlx_status_json(&call));
        const struct json_value *flight = json_get(&call.reply.data, "in_flight");
        ASSERT_STR_EQ(dlx_jstr(flight, "base"), moved);
        (void)snprintf(intent, sizeof(intent), "%s@%s",
                       dlx_jstr(flight, "local"), moved);
        ASSERT_STR_EQ(dlx_jstr(flight, "proof_intent"), intent);
        dlx_end(&call);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

static int dlx_stack_writer_git(void *ctx, const char *const *args, char *out, size_t cap)
{
    return dl_git(ctx, args, out, cap, DL_GIT_TIMEOUT_MS);
}

static int dlx_stack_parent_bound(void)
{
    int failures = 0;
    char dir[1200], ids[33][64], text[32], tree[80], commit[80], parents[2048];
    const char *refs[33];
    const char *init[] = { "init", "--quiet", NULL };
    const char *tree_args[] = { "rev-parse", "HEAD^{tree}", NULL };
    const char *parent_args[] = { "show", "-s", "--format=%P", commit, NULL };
    dlx_isolate("stack_32_cuts");
    TEST("land: stack commit runner supports the full 32-cut parent bound") {
        test_make_tmpdir(dir, sizeof(dir), "dev_land_stack", "parents");
        ASSERT(dlx_git(dir, init) == 0);
        for (size_t i = 0; i < 33; i++) {
            (void)snprintf(text, sizeof(text), "line %zu\n", i);
            ASSERT(dlx_stack_step(dir, "f.c", text, "fixture", ids[i]));
            refs[i] = ids[i];
        }
        ASSERT(dlx_git_out(dir, tree_args, tree, sizeof(tree)) == 0);
        struct dl_stack_writer writer = { dlx_stack_writer_git, dir, false, true, NULL };
        ASSERT(dl_stack_write(&writer, tree, refs, 33, commit));
        ASSERT(dlx_git_out(dir, parent_args, parents, sizeof(parents)) == 0);
        size_t count = 1;
        for (const char *p = parents; *p; p++) count += *p == ' ';
        ASSERT_EQ(count, 33u);
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

int test_dev_land_rebase_signs(void)
{
    int failures = 0;
    char dir[1200], base[64], onto[64], tip[64], why[512];
    unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
    unsetenv("ZCL_LAND_PROOF_STUB");
    dl_unsigned_scratch_set(false);
    TEST("land: a replay signs, and a host that cannot sign leaves the tip") {
        ASSERT(dlx_rebase_siblings("keep", dir, sizeof(dir), base, onto, tip));
        ASSERT_EQ(zcl_dev_land_rebase_pair_test(dir, tip, base, why, sizeof(why)), 1);
        ASSERT(dlx_head_is(dir, tip));
        ASSERT(dlx_gpg_fail(dir));
        ASSERT_EQ(zcl_dev_land_rebase_pair_test(dir, tip, onto, why, sizeof(why)), 0);
        ASSERT(strstr(why, "could not sign the replay") != NULL);
        ASSERT(dlx_head_is(dir, tip));
        ASSERT(dlx_sign_arm(dir, "rebase_sign_key"));
        ASSERT_EQ(zcl_dev_land_rebase_pair_test(dir, tip, onto, why, sizeof(why)), 1);
        ASSERT(!dlx_head_is(dir, tip));
        ASSERT(dlx_mark_is(dir, "--format=%G?", "G"));
        ASSERT(dlx_mark_is(dir, "--format=%P", onto));
        ASSERT(dlx_rebase_siblings("unsigned", dir, sizeof(dir), base, onto, tip));
        dl_unsigned_scratch_set(true);
        ASSERT_EQ(zcl_dev_land_rebase_pair_test(dir, tip, onto, why, sizeof(why)), 1);
        ASSERT(!dlx_head_is(dir, tip));
        ASSERT(dlx_mark_is(dir, "--format=%G?", "N"));
        ASSERT(dlx_mark_is(dir, "--format=%P", onto));
        PASS();
    }
_test_next:;
    dl_unsigned_scratch_set(false);
    failures += dlx_stack_rebase_case(0);
    failures += dlx_stack_rebase_case(1);
    failures += dlx_stack_rebase_case(2);
    failures += dlx_stack_history_case(0);
    failures += dlx_stack_history_case(1);
    for (int mode = 0; mode < 5; mode++)
        failures += dlx_stack_ledger_control(mode);
    for (int shape = 0; shape < 3; shape++)
        failures += dlx_stack_overlap_control(shape);
    failures += dlx_stack_multi_control(false);
    failures += dlx_stack_multi_control(true);
    failures += dlx_stack_equal_control();
    failures += dlx_stack_window_control();
    failures += dlx_stack_train_main();
    failures += dlx_stack_parent_bound();
    return failures;
}
#endif

int test_dev_land_integrated_merge(bool signing_failure)
{
    int failures = 0;
    TEST("land: an integrated upstream merge preserves its resolved tree") {
        struct dlx_rig rig;
        struct dlx_call c;
        char tip[64], observed[64], landwt[1300], prepared[64], tree[64], base[64];
        const char *checkout[] = { "checkout", "--quiet", "keep-tip", NULL };
        const char *merge[] = { "-c", "user.name=land", "-c",
            "user.email=land@z23.invalid", "merge", "--quiet",
            "-s", "ours", "-m", "resolved integration",
            "origin/main", NULL };
        const char *head[] = { "rev-parse", "HEAD", NULL };
        const char *remote[] = { "rev-parse", "main", NULL };
        const char *ancestor[] = { "merge-base", "--is-ancestor",
            "origin/main", "HEAD", NULL };
        const char *resolved[] = { "show", "HEAD:change.txt", NULL };
        const char *tree_args[] = { "rev-parse", "HEAD^{tree}", NULL };
        const char *base_args[] = { "rev-parse", "origin/main", NULL };
        const char *parent_args[] = { "show", "-s", "--format=%P", "HEAD", NULL };
        const char *signature_args[] = { "log", "-1", "--format=%G?", NULL };
        const char *message_args[] = { "log", "-1", "--format=%B", NULL };
        dlx_isolate(signing_failure ? "merge_signfail" : "integratedmerge");
        ASSERT(dlx_rig_make(&rig, signing_failure ? "merge_signfail_rig" : "integratedmerge_rig"));
        ASSERT(dlx_generated_conflict(&rig, "change.txt", tip));
        ASSERT(dlx_sign_arm(rig.clone, signing_failure ? "merge_signfail_key" : "integratedmerge_sign"));
        ASSERT(dlx_git(rig.clone, checkout) == 0);
        /* Both parents changed the same source. This fixture's explicit
         * resolution keeps the submitted version, then integrates main. */
        ASSERT(dlx_git(rig.clone, merge) == 0);
        ASSERT(dlx_git(rig.clone, ancestor) == 0);
        ASSERT(dlx_git_out(rig.clone, head, tip, sizeof(tip)) == 0);
        ASSERT(dlx_git_out(rig.clone, tree_args, tree, sizeof(tree)) == 0);
        ASSERT(dlx_git_out(rig.clone, base_args, base, sizeof(base)) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
        dlx_submit(&c, &rig, tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        if (signing_failure) {
            const char *broken_signer[] = { "config", "gpg.ssh.program", "false", NULL };
            ASSERT(dlx_git(rig.clone, broken_signer) == 0);
        }
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        if (signing_failure) {
            ASSERT_STR_EQ(dlx_str(&c, "state"), "failed");
            ASSERT_STR_EQ(dlx_str(&c, "phase"), "rebase");
            ASSERT_STR_EQ(dlx_str(&c, "detail"),
                "cannot prepare a tree-preserving linear landing candidate");
            dlx_end(&c);
            ASSERT(dlx_git_out(rig.bare, remote, observed, sizeof(observed)) == 0);
            ASSERT_STR_EQ(observed, base);
            PASS();
            goto _test_next;
        }
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_STR_EQ(dlx_str(&c, "tip"), tip);
        dlx_end(&c);
        dlx_land_wt(landwt, sizeof(landwt));
        ASSERT(dlx_git_out(landwt, head, prepared, sizeof(prepared)) == 0);
        ASSERT(strcmp(prepared, tip) != 0);
        ASSERT(dlx_git_out(landwt, tree_args, observed, sizeof(observed)) == 0);
        ASSERT_STR_EQ(observed, tree);
        ASSERT(dlx_git_out(landwt, parent_args, observed, sizeof(observed)) == 0);
        ASSERT_STR_EQ(observed, base);
        ASSERT(dlx_git_out(landwt, signature_args, observed, sizeof(observed)) == 0);
        ASSERT_STR_EQ(observed, "G");
        char message[512], expected[512];
        (void)snprintf(expected, sizeof(expected),
            "Prepare integrated candidate for linear publication\n\n"
            "Original-Candidate: %s\nIntegrated-Base: %s\nSource-Tree: %s",
            tip, base, tree);
        ASSERT(dlx_git_out(landwt, message_args, message, sizeof(message)) == 0);
        ASSERT_STR_EQ(message, expected);
        ASSERT(dlx_git_out(landwt, resolved, observed, sizeof(observed)) == 0);
        ASSERT_STR_EQ(observed, "mine");
        /* The signed integrated candidate is established. Permit this
         * fixture's stubbed proof through the unsigned publication seam. */
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        dlx_end(&c);
        ASSERT(dlx_git_out(rig.bare, remote, observed, sizeof(observed)) == 0);
        ASSERT_STR_EQ(observed, prepared);
        dlx_restore();
        PASS();
    }
_test_next:;
    dlx_restore();
    return failures;
}

#if defined(__linux__)
struct dlx_fixture_calls { size_t count; char names[3][96]; };
static bool dlx_fixture_begin(void *context, const char *target)
{
    struct dlx_fixture_calls *calls = context;
    if (calls->count >= 3) return false;
    (void)snprintf(calls->names[calls->count++], 96, "%s", target);
    return true;
}
static bool dlx_fixture_refuse(void *context, const char *target)
{
    (void)context;
    (void)target;
    return false;
}
#endif

#if defined(__linux__)
static int dlx_fixture_preparation_test(void)
{
    int failures = 0;
    TEST("land: prepare cold rollback fixtures") {
        char fixtures[1024], donor[1024], log[1200], path[1200], body[128], why[512];
        size_t len = 0;
        struct dlx_fixture_calls calls = {0};
        test_make_tmpdir(fixtures, sizeof(fixtures), "dev_land", "cold_fixtures");
        test_make_tmpdir(donor, sizeof(donor), "dev_land", "fixture_donor");
        ASSERT(dlx_write_dep(fixtures, "Makefile",
            "build/hotswap/zcl_rollback_fixture_%.so:\n"
            "\tmkdir -p build/hotswap\n"
            "\techo $@ >> build/fixture.log\n"
            "\techo fixture > $@\n"));
        ASSERT(!zcl_dev_land_fixtures_prepare_observed(
            fixtures, NULL, why, sizeof(why), NULL, NULL, NULL));
        /* A donor can have been rebuilt for another branch. Its presence
         * must not suppress production from this candidate's Makefile. */
        ASSERT(dlx_write_dep(donor, "build/hotswap/zcl_rollback_fixture_a.so",
                             "different candidate\n"));
        ASSERT(zcl_dev_land_fixtures_prepare_observed(
            fixtures, donor, why, sizeof(why), NULL, &calls, dlx_fixture_begin));
        ASSERT(calls.count == 2);
        (void)snprintf(path, sizeof(path),
            "%s/build/hotswap/zcl_rollback_fixture_a.so", fixtures);
        /* dlx_slurp reads bytes, not a C string. Poison the unused tail so
         * string assertions cannot accidentally depend on zeroed stack data. */
        memset(body, 'x', sizeof(body));
        body[sizeof(body) - 1] = '\0';
        ASSERT(dlx_slurp(path, body, sizeof(body), &len));
        ASSERT(len < sizeof(body));
        body[len] = '\0';
        ASSERT_STR_EQ(body, "fixture\n");
        ASSERT_STR_EQ(calls.names[0], "build/hotswap/zcl_rollback_fixture_a.so");
        ASSERT_STR_EQ(calls.names[1], "build/hotswap/zcl_rollback_fixture_b.so");
        (void)snprintf(log, sizeof(log), "%s/build/fixture.log", fixtures);
        ASSERT(dlx_slurp(log, body, sizeof(body), &len));
        ASSERT(len < sizeof(body));
        body[len] = '\0';
        ASSERT(strstr(body, "zcl_rollback_fixture_a.so") != NULL);
        ASSERT(strstr(body, "zcl_rollback_fixture_b.so") != NULL);
        ASSERT(zcl_dev_land_fixtures_prepare_observed(
            fixtures, NULL, why, sizeof(why), NULL, &calls, dlx_fixture_begin));
        ASSERT(calls.count == 2);
        size_t warm_len = 0;
        ASSERT(dlx_slurp(log, body, sizeof(body), &warm_len));
        ASSERT(warm_len == len);
        (void)snprintf(path, sizeof(path),
            "%s/build/hotswap/zcl_rollback_fixture_a.so", fixtures);
        ASSERT(remove(path) == 0);
        ASSERT(zcl_dev_land_fixtures_prepare_observed(
            fixtures, donor, why, sizeof(why), NULL, &calls, dlx_fixture_begin));
        ASSERT(calls.count == 3);
        ASSERT_STR_EQ(calls.names[2], "build/hotswap/zcl_rollback_fixture_a.so");
        ASSERT(dlx_slurp(log, body, sizeof(body), &warm_len));
        ASSERT(warm_len > len);
        ASSERT(remove(path) == 0);
        ASSERT(dlx_write_dep(fixtures, "Makefile",
            "build/hotswap/zcl_rollback_fixture_%.so:\n\texit 1\n"));
        ASSERT(!zcl_dev_land_fixtures_prepare_observed(
            fixtures, donor, why, sizeof(why), NULL, NULL, NULL));
        ASSERT(dlx_write_dep(fixtures, "Makefile",
            "build/hotswap/zcl_rollback_fixture_%.so:\n\ttrue\n"));
        ASSERT(!zcl_dev_land_fixtures_prepare_observed(
            fixtures, donor, why, sizeof(why), NULL, NULL, NULL));
        ASSERT(strstr(why, "fixture not produced") != NULL);
        ASSERT(!zcl_dev_land_fixtures_prepare_observed(
            fixtures, donor, why, sizeof(why), NULL, NULL, dlx_fixture_refuse));
        ASSERT(strstr(why, "progress persistence refused") != NULL);
        ASSERT(symlink("missing", path) == 0);
        ASSERT(!zcl_dev_land_fixtures_prepare_observed(
            fixtures, donor, why, sizeof(why), NULL, NULL, NULL));
        ASSERT(strstr(why, "not a regular file") != NULL);
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* Exercise the proof-tools preparation adapter: a cold worktree triggers
 * exactly one docs-proof-tools build, a warm one builds nothing, and both
 * a make failure and a silent no-produce refuse by name. */
int test_dev_land_proof_tools_preparation(void)
{
    int failures = 0;
    TEST("land: proof tools preparation builds the missing checker tools "
        "exactly once") {
        char root[1024], path[1200], body[128], why[512];
        size_t len = 0;
        test_make_tmpdir(root, sizeof(root), "dev_land", "proof_tools");
        ASSERT(dlx_write_dep(root, "Makefile",
            "docs-proof-tools:\n"
            "\t@mkdir -p build/bin\n"
            "\t@cp prepared-tool build/bin/z23-lint\n"
            "\t@cp prepared-tool build/bin/z23-fleet-observe\n"
            "\t@cp prepared-tool build/bin/gen_capability_inventory\n"
            "\t@echo built >> build/proof-tools.log\n"));
        ASSERT(dlx_write_dep(root, "prepared-tool", "tool\n"));
        ASSERT(zcl_dev_land_proof_tools_prepare(root, why, sizeof(why)));
        ASSERT((size_t)snprintf(path, sizeof(path),
                                "%s/build/proof-tools.log", root) <
               sizeof(path));
        ASSERT(dlx_slurp(path, body, sizeof(body), &len));
        ASSERT(len == strlen("built\n"));
        ASSERT(memcmp(body, "built\n", len) == 0);
        /* Warm: every tool present, so no second make runs. */
        ASSERT(zcl_dev_land_proof_tools_prepare(root, why, sizeof(why)));
        ASSERT(dlx_slurp(path, body, sizeof(body), &len));
        ASSERT(len == strlen("built\n"));
        /* A failed make preserves the make failure as the reason. */
        ASSERT(dlx_write_dep(root, "Makefile",
            "docs-proof-tools:\n"
            "\t@echo 'FAIL: proof tools refused' >&2\n\t@exit 1\n"));
        (void)remove(path);
        (void)snprintf(path, sizeof(path), "%s/build/bin/z23-fleet-observe",
                       root);
        ASSERT(remove(path) == 0);
        ASSERT(!zcl_dev_land_proof_tools_prepare(root, why, sizeof(why)));
        ASSERT(strstr(why, "proof tools refused") != NULL);
        /* A make that succeeds without producing a member refuses with the
         * exact dependency the proof would later name. */
        ASSERT(dlx_write_dep(root, "Makefile",
            "docs-proof-tools:\n"
            "\t@mkdir -p build/bin\n"
            "\t@cp prepared-tool build/bin/z23-lint\n"
            "\t@cp prepared-tool build/bin/gen_capability_inventory\n"));
        ASSERT(!zcl_dev_land_proof_tools_prepare(root, why, sizeof(why)));
        ASSERT(strstr(why,
                      "proof_generation_dependency_unavailable:"
                      "build/bin/z23-fleet-observe") != NULL);
        PASS();
    } _test_next:;
#if defined(__linux__)
    failures += dlx_fixture_preparation_test();
#endif
    return failures;
}

static bool dlx_prepare_log_contains(const char *path, const char *text)
{
    size_t len;
    char *body = calloc(270000, 1);
    if (!body) return false;
    bool ok = dlx_slurp(path, body, 269999, &len) && strstr(body, text) != NULL;
    free(body);
    return ok;
}

static int dlx_prepare_actionable_output(void)
{
    int failures = 0;
    TEST("land: preparation triage prefers compiler and linker diagnostics") {
        char root[1024], why[512];
        static const char compiler[] =
            "test_zcode_dev_objects.c:11998:8: error: type example has incompatible definitions";
        test_make_tmpdir(root, sizeof(root), "dev_land", "prepare_triage");
        ASSERT(dlx_write_dep(root, "Makefile",
            "compiler:\n"
            "\t@printf '%s\\n' 'FAIL wrapper' "
            "'test_compile: PASS (error: synthetic)' "
            "'test_zcode_dev_objects.c:7:3: warning: quoted error: text' "
            "'test_zcode_dev_objects.c:11998:8: error: type example has incompatible definitions' >&2\n"
            "\t@exit 1\n"
            "note:\n"
            "\t@printf '%s\\n' 'test.c:4:2: note: previous error: synthetic' "
            "'test.c:9:2: error: actual failure' >&2\n"
            "\t@exit 1\n"
            "error_warning:\n"
            "\t@printf '%s\\n' 'test.c:4:2: error: warning: unsupported configuration' >&2\n"
            "\t@exit 1\n"
            "undefined:\n"
            "\t@printf '%s\\n' 'link.o: undefined reference to missing_symbol' >&2\n"
            "\t@exit 1\n"
            "multiple:\n"
            "\t@printf '%s\\n' 'link.o: multiple definition of duplicate_symbol' >&2\n"
            "\t@exit 1\n"
            "lld:\n"
            "\t@printf '%s\\n' 'ld.lld: error: duplicate symbol: duplicate_symbol' >&2\n"
            "\t@exit 1\n"
            "warning:\n"
            "\t@printf '%s\\n' 'test.c:2:1: warning: quoted error: text' "
            "'make: *** [Makefile:42: warning] Error 1' >&2\n"
            "\t@exit 1\n"
            "empty:\n\t@exit 1\n"));
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "compiler", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, compiler);
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "note", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, "test.c:9:2: error: actual failure");
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "error_warning", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, "test.c:4:2: error: warning: unsupported configuration");
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "undefined", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, "link.o: undefined reference to missing_symbol");
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "multiple", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, "link.o: multiple definition of duplicate_symbol");
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "lld", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, "ld.lld: error: duplicate symbol: duplicate_symbol");
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "warning", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT_STR_EQ(why, "make: *** [Makefile:42: warning] Error 1");
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "empty", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT(strstr(why, "empty] Error 1") != NULL);
        char small[15];
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "compiler", 10000, 60000,
            false, NULL, NULL, small, sizeof(small)) != 0);
        ASSERT_STR_EQ(small, "test_zcode_dev");
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_prepare_invalid_invocation(void)
{
    int failures = 0;
    TEST("land: invalid preparation invocations refuse before launching make") {
        char root[1024], log[1200], marker[1200], why[512];
        test_make_tmpdir(root, sizeof(root), "dev_land", "prepare_invalid");
        (void)snprintf(log, sizeof(log), "%s/attempt.log", root);
        (void)snprintf(marker, sizeof(marker), "%s/launched", root);
        ASSERT(dlx_write_dep(root, "Makefile", "invalid:\n\t@touch launched\n"));
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "-n", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT(access(marker, F_OK) != 0);
        ASSERT(strstr(why, "invalid make target") != NULL);
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "MODE=debug", 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT(access(marker, F_OK) != 0);
        ASSERT(strstr(why, "invalid make target") != NULL);
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "invalid", 10000, 60000,
            false, zcl_dev_land_prepare_log_for_test, log, why, 0) != 0);
        ASSERT(access(marker, F_OK) != 0);
        ASSERT(dlx_prepare_log_contains(log, "invalid diagnostic buffer"));
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "invalid", 0, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT(access(marker, F_OK) != 0);
        ASSERT(strstr(why, "invalid make budget") != NULL);
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "invalid", 10000, 0,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT(access(marker, F_OK) != 0);
        ASSERT(strstr(why, "invalid make budget") != NULL);
        char target[300];
        memset(target, 'x', sizeof(target) - 1);
        target[sizeof(target) - 1] = '\0';
        ASSERT(zcl_dev_land_prepare_make_for_test(root, target, 10000, 60000,
            false, NULL, NULL, why, sizeof(why)) != 0);
        ASSERT(strstr(why, "make target too long") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

struct dlx_prepare_begin_calls {
    size_t count;
    char names[6][96];
    bool refuse_compile;
};

static bool dlx_prepare_begin(void *context, const char *target)
{
    struct dlx_prepare_begin_calls *calls = context;
    if (calls->count >= sizeof(calls->names) / sizeof(calls->names[0]))
        return false;
    (void)snprintf(calls->names[calls->count++], 96, "%s", target);
    return !calls->refuse_compile || strcmp(target, "proof-compile-changed") != 0;
}

static int dlx_prepare_compile_gate(void)
{
    int failures = 0;
    TEST("land: strict compile failure refuses before proof plan production") {
        char root[1024], plan[1200], why[512];
        struct dlx_prepare_begin_calls calls = {0};
        test_make_tmpdir(root, sizeof(root), "dev_land", "prepare_compile");
        (void)snprintf(plan, sizeof(plan), "%s/build/dev-proof/plan.env", root);
        ASSERT(dlx_write_dep(root, "Makefile",
            "proof-compile-changed:\n"
            "\t@printf '%s\\n' 'FAIL wrapper' "
            "'test_zcode_dev_objects.c:11998:8: error: type example has incompatible definitions' >&2\n"
            "\t@exit 1\n"
            "build/dev-proof/plan.env:\n"
            "\t@mkdir -p build/dev-proof\n"
            "\t@echo must-not-run > build/dev-proof/plan.env\n"));
        ASSERT(!zcl_dev_land_restart_plan_prepare_observed(root, why, sizeof(why),
            NULL, &calls, dlx_prepare_begin));
        ASSERT_STR_EQ(why,
            "test_zcode_dev_objects.c:11998:8: error: type example has incompatible definitions");
        ASSERT(calls.count == 1);
        ASSERT_STR_EQ(calls.names[0], "proof-compile-changed");
        ASSERT(access(plan, F_OK) != 0);
        calls.refuse_compile = true;
        ASSERT(!zcl_dev_land_restart_plan_prepare_observed(root, why, sizeof(why),
            NULL, &calls, dlx_prepare_begin));
        ASSERT_STR_EQ(why, "preparation progress persistence refused");
        ASSERT(calls.count == 2);
        ASSERT_STR_EQ(calls.names[1], "proof-compile-changed");
        ASSERT(access(plan, F_OK) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_prepare_failed_output(void)
{
    int failures = 0;
    TEST("land: failed preparation appends child output to the attempt log") {
        char root[1024], log[1200], why[512];
        test_make_tmpdir(root, sizeof(root), "dev_land", "prepare_output");
        snprintf(log, sizeof(log), "%s/attempt.log", root);
        ASSERT(dlx_write_dep(root, "Makefile",
            "broken:\n\t@printf stdout-marker\n\t@printf stderr-marker >&2\n\t@exit 7\n"));
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "broken", 10000, 60000,
            false, zcl_dev_land_prepare_log_for_test, log, why, sizeof(why)) != 0);
        ASSERT(dlx_prepare_log_contains(log, "target=broken rc="));
        ASSERT(dlx_prepare_log_contains(log, "timed_out=0 elapsed_ms="));
        ASSERT(dlx_prepare_log_contains(log, "possibly_truncated=0"));
        ASSERT(dlx_prepare_log_contains(log, "stdout-markerstderr-marker"));
        ASSERT(dlx_prepare_log_contains(log, "\n--- preparation output end ---\n"));
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "allocation", 10000, 60000,
            true, zcl_dev_land_prepare_log_for_test, log, why, sizeof(why)) == -1);
        ASSERT(dlx_prepare_log_contains(log, "target=allocation rc=-1"));
        ASSERT(dlx_prepare_log_contains(log, "out of memory running make allocation"));
        PASS();
    } _test_next:;
    return failures;
}

static bool dlx_prepare_large_input(const char *root)
{
    char path[1200];
    snprintf(path, sizeof(path), "%s/large.txt", root);
    FILE *f = fopen(path, "w");
    if (!f) return false;
    bool ok = true;
    for (size_t i = 0; i < 300000; i++)
        if (fputc('x', f) == EOF) { ok = false; break; }
    return fclose(f) == 0 && ok;
}

static int dlx_prepare_bounded_output(void)
{
    int failures = 0;
    TEST("land: preparation reports saturated capture and real-child timeout") {
        char root[1024], log[1200], why[512];
        test_make_tmpdir(root, sizeof(root), "dev_land", "prepare_bound");
        snprintf(log, sizeof(log), "%s/attempt.log", root);
        ASSERT(dlx_prepare_large_input(root));
        ASSERT(dlx_write_dep(root, "Makefile",
            "large:\n\t@cat large.txt\n\t@exit 1\n"
            "slow:\n\t@printf before-timeout\n\t@sleep 20\n"));
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "large", 10000, 60000,
            false, zcl_dev_land_prepare_log_for_test, log, why, sizeof(why)) != 0);
        ASSERT(dlx_prepare_log_contains(log, "captured_bytes=262143 possibly_truncated=1"));
        ASSERT(strstr(why, "captured output truncated") != NULL);
        ASSERT(unlink(log) == 0);
        ASSERT(zcl_dev_land_prepare_make_for_test(root, "slow", 5000, 60000,
            false, zcl_dev_land_prepare_log_for_test, log, why, sizeof(why)) != 0);
        ASSERT(dlx_prepare_log_contains(log, "timed_out=1"));
        ASSERT(dlx_prepare_log_contains(log, "before-timeout"));
        ASSERT(strstr(why, "timed out"));
        PASS();
    } _test_next:;
    return failures;
}

extern bool zcl_dev_land_lint_snapshot_test(FILE *f, size_t size, char *detail, size_t cap);
static bool dlx_lint_growth_snapshot(void)
{
    FILE *f = tmpfile();
    if (!f) return false;
    bool ok = fputs("──── FAIL log: check-red ────────────────────────────\n"
                    "original prefix\n[check-red] FA", f) >= 0 && fflush(f) == 0;
    long size = ok ? ftell(f) : -1;
    ok = ok && size > 0 && fputs("IL late marker\nappended diagnostic\n", f) >= 0 && fflush(f) == 0;
    rewind(f);
    char detail[1024] = {0};
    ok = ok && zcl_dev_land_lint_snapshot_test(f, (size_t)size, detail, sizeof(detail)) &&
        strstr(detail, "original prefix") && strstr(detail, "[detail truncated]") &&
        !strstr(detail, "late marker") && !strstr(detail, "appended diagnostic");
    if (fclose(f) != 0) ok = false;
    return ok;
}

static void dlx_put_frame(FILE *f, const char *gate)
{
    (void)fprintf(f, "──── FAIL log: %s ", gate);
    for (int i = 0; i < 28; i++) (void)fputs("─", f);
    (void)fputc('\n', f);
}

static const char dlx_cause_line[] =
    "z23-lint run: cannot execute 'build/bin/repro-network-policy-selftest': "
    "No such file or directory\n";

static void dlx_put_preamble(FILE *f)
{
    (void)fputs("test_vendor_provenance: OK\n[vendor] vendor_lock_timeout: "
                "/cache/job/z23-vendor-lock/runtime.lock (Connection timed out)\n", f);
    for (int i = 0; i < 12; i++)
        (void)fprintf(f, "vendor_lock_selftest: legacy, symlink, permissions, environment PASS %d\n", i);
}

static bool dlx_lint_snapshot_of(FILE *f, char *detail, size_t cap)
{
    long size = ftell(f);
    rewind(f);
    return size > 0 && zcl_dev_land_lint_snapshot_test(f, (size_t)size, detail, cap);
}

/* The real cause follows a long passing preamble and must survive the cap. */
static bool dlx_lint_cause_survives(void)
{
    FILE *f = tmpfile();
    if (!f) return false;
    dlx_put_frame(f, "check-vendor-provenance");
    dlx_put_preamble(f);
    (void)fputs(dlx_cause_line, f);
    (void)fputs("make: *** [Makefile:7428: lint-land] Error 1\n", f);
    char detail[1024] = {0};
    bool ok = dlx_lint_snapshot_of(f, detail, sizeof(detail)) &&
        strncmp(detail, "FAIL check-vendor-provenance", 28) == 0 &&
        strstr(detail, "cannot execute") && strstr(detail, "No such file or directory") &&
        strlen(detail) < sizeof(detail);
    return fclose(f) == 0 && ok;
}

/* A cannot-execute line in a later gate's frame is not the first gate's cause. */
static bool dlx_lint_cause_stays_in_frame(void)
{
    FILE *f = tmpfile();
    if (!f) return false;
    dlx_put_frame(f, "check-first");
    dlx_put_preamble(f);
    dlx_put_frame(f, "check-second");
    (void)fputs(dlx_cause_line, f);
    char detail[1024] = {0};
    bool ok = dlx_lint_snapshot_of(f, detail, sizeof(detail)) &&
        strncmp(detail, "FAIL check-first", 16) == 0 &&
        !strstr(detail, "cannot execute") && !strstr(detail, "No such file or directory");
    return fclose(f) == 0 && ok;
}

/* Trimmed verbatim frames from landed-failure logs (seq 3384, 3383, 3237):
 * the selftests expected diagnostics precede the gates own verdict. */
static bool dlx_lint_selftest_verdict_of(const char *gate, const char *body,
                                         const char *verdict, const char *where)
{
    FILE *f = tmpfile();
    if (!f) return false;
    dlx_put_frame(f, gate);
    (void)fputs(body, f);
    char detail[250] = {0};
    bool ok = dlx_lint_snapshot_of(f, detail, sizeof(detail)) &&
        strstr(detail, verdict) && strstr(detail, where) &&
        !strstr(detail, "Permission denied") && !strstr(detail, "cannot read");
    return fclose(f) == 0 && ok;
}

static bool dlx_lint_selftest_verdict(void)
{
    static const char capclosure[] =
        "z23-lint: cannot open /h/capclosure-selftest.X/t/fixture_src/raw_user.c: Permission denied\n"
        "z23-lint: read failed: /h/capclosure-selftest.X/u: Is a directory\n"
        "== check_capability_closure selftest ==\n"
        "  selftest ok: A: undeclared strong-undefined reach to a classified symbol (rc=1)\n"
        "  selftest ok: Y4: two applicable arms of equal specificity are FATAL, never graded\n"
        "== selftest: PASS (31/31) ==\n"
        "check_capability_closure: 1 foreign object(s) under /h/wt/build/dev-obj/epochs/400d2ec002a5aaa8392d9250552f8d8ad754ce9a074f5dcdb15cec92c395d6ee\n"
        "  have no source in this tree (a failed candidate's leftovers);\n"
        "  not graded. First 5:\n    tools/package_verify_wallet_gui.o\n"
        "check_capability_closure: VIOLATION — undeclared reach: tools/dev/land_preflight.c uses CAP_FS_READ\n"
        "  with no module_capabilities.def row at all (declares CAP_NONE).\n"
        "check_capability_closure: FAIL — 2 violation(s)\n";
    static const char baretmp[] =
        "check-no-bare-tmp-fixture: UNPROVEN — cannot read /h/z23-lint-ntf-MPuVvf/case.c\n"
        "examined-files: 1\nscan-floor: 0\nexamined-files: 0\nscan-floor: 0\n"
        "check_no_bare_tmp_fixture selftest: OK\n"
        "check-no-bare-tmp-fixture: NEW/GROWN — tests/harness/src/test_app_launch.c now has 3 bare-tmp fixture site(s) (baseline 0)\n"
        "  tests/harness/src/test_app_launch.c:639\n";
    static const char outparam[] =
        "(expected diagnostics follow: two unreadable inputs)\n"
        "z23-lint: cannot open /nonexistent-outparam-init-selftest/x.c: No such file or directory\n"
        "z23-lint: read failed: .: Is a directory\n"
        "check_outparam_init_before_return --selftest: PASS\n"
        "check-outparam-init-before-return: 2 NEW out-parameter(s) whose\n"
        "  initialization sits BELOW a failure return:\n"
        "    ls_invoke(): struct zcl_command_reply *reply\n";
    static const char codeindex[] =
        "check-codeindex-coverage: SELFTEST PASS — clean and restored manifests are GREEN; tracked symlinks are excluded; one tracked missing regular file is RED\n"
        "check-codeindex-coverage: FAIL — 3 tracked file(s) have no row in the code index\n"
        "  docs/work/BOOT_IMAGE_SPIKE.md\n";
    static const char input_keys[] =
        "z23-lint: cannot open /h/cik-selftest/baseline.txt: Permission denied\n"
        "z23-lint: read failed: /h/cik-selftest/baseline.txt: Is a directory\n"
        "check-command-input-keys self-test: PASS (14 cases)\n\n"
        "check_command_input_keys: 2 input key(s) READ by a handler but NOT declared in the leaf's input_keys:\n"
        "  engine/composition/commands/fleet_board.def:176: fleet.wiki.list reads after\n";
    return dlx_lint_selftest_verdict_of("check-codeindex-coverage", codeindex,
               "3 tracked file(s)", "BOOT_IMAGE_SPIKE") &&
        dlx_lint_selftest_verdict_of("check-capability-closure", capclosure,
               "VIOLATION", "land_preflight.c") &&
        dlx_lint_selftest_verdict_of("check-no-bare-tmp-fixture", baretmp,
               "NEW/GROWN", "test_app_launch.c") &&
        dlx_lint_selftest_verdict_of("check-outparam-init-before-return", outparam,
               "NEW out-parameter", "initialization sits BELOW") &&
        dlx_lint_selftest_verdict_of("check-command-input-keys", input_keys,
               "NOT declared", "fleet_board.def:176");
}

static bool dlx_lint_selftest_guards(const char *marker)
{
    FILE *f = tmpfile();
    if (!f) return false;
    dlx_put_frame(f, "check-command-input-keys");
    (void)fputs("useful prefix\n", f);
    (void)fputs(marker, f);
    char detail[250] = {0};
    bool ok = dlx_lint_snapshot_of(f, detail, sizeof(detail)) &&
              strstr(detail, "useful prefix") != NULL;
    return fclose(f) == 0 && ok;
}

static bool dlx_lint_late_failure(const char *log)
{
    char detail[1024], dimension[64];
    const char *argv[] = {"/bin/sh", "-c",
        "printf '%s\\n' '──── FAIL log: check-red ────────────────────────────'; "
        "i=0; while [ \"$i\" -lt 50 ]; do printf 'PASS selftest preamble %s\\n' \"$i\"; i=$((i+1)); done; "
        "printf '%s\\n' '[check-other] FAIL wrong gate' '[check-red] FAIL — shell debt changed:' "
        "'ss tools/scripts/fixture.sh actual=0 baseline=3 (stale row)' "
        "'──── FAIL log: check-other ────────────────────────────' 'later frame contamination'; exit 7", NULL};
    int rc = zcl_dev_land_lint_test(argv, log, detail, sizeof(detail), dimension, sizeof(dimension), 0);
    return rc == 7 && !strcmp(dimension, "lint") && strstr(detail, "shell debt changed") &&
        strstr(detail, "actual=0 baseline=3 (stale row)") && !strstr(detail, "wrong gate") &&
        !strstr(detail, "PASS selftest") && !strstr(detail, "later frame contamination");
}

/* Exercise the actual preparation adapter with an existing stale plan. */
static int dlx_lint_failure_detail(void)
{
    int failures = 0;
    TEST("land: lint detail keeps the cannot-execute cause after a long passing preamble") {
        ASSERT(dlx_lint_cause_survives());
        ASSERT(dlx_lint_cause_stays_in_frame());
        ASSERT(dlx_lint_selftest_verdict());
        ASSERT(dlx_lint_selftest_guards("check-command-input-keys self-test: FAIL\nordinary later text\n"));
        ASSERT(dlx_lint_selftest_guards("check-command-input-keys self-test: PASS\n"));
        PASS();
    }
    TEST("land: lint failure detail retains the failed gate stderr body") {
        char root[1024], log[1200], detail[1024], line[512], dimension[64];
        test_make_tmpdir(root, sizeof(root), "dev_land", "lint_failure_body");
        (void)snprintf(log, sizeof(log), "%s/attempt.log", root);
        const char *argv[] = {"/bin/sh", "-c",
            "head -c 2100000 /dev/zero | tr '\\000' x; printf '──── FAIL log: check-continuation ────────────────────────────\\n'; "
            "printf 'PASS check-pass ──── FAIL log: check-fake ────────────────────────────\\nignored passing diagnostic\\nFAIL check-red\\n'; "
            "printf '%s\\000suffix\\n%s\\n' '──── FAIL log: check-binary ────────────────────────────' 'binary header fake body'; "
            "printf '%s\\n' '──── FAIL log: check-red ────────────────────────────' 'gate heading' 'actual diagnostic body' >&2; exit 7", NULL};
        ASSERT(zcl_dev_land_lint_test(argv, log, detail, sizeof(detail), dimension, sizeof(dimension), 0) == 7);
        ASSERT(strstr(detail, "actual diagnostic body") != NULL);
        ASSERT(strstr(detail, "ignored passing diagnostic") == NULL);
        ASSERT(strstr(detail, "binary header fake body") == NULL);
        FILE *f = fopen(log, "r");
        ASSERT(f != NULL);
        bool found = false;
        while (fgets(line, sizeof(line), f))
            if (strstr(line, "actual diagnostic body")) found = true;
        ASSERT(fclose(f) == 0);
        ASSERT(found);
        ASSERT(dlx_lint_late_failure(log));
        ASSERT(dlx_lint_growth_snapshot());
        const char *empty[] = {"/bin/sh", "-c", "printf '%s\\n' 'error: earlier generic' 'FAIL check-empty' >&2; exit 3", NULL};
        ASSERT(zcl_dev_land_lint_test(empty, log, detail, sizeof(detail), dimension, sizeof(dimension), 0) == 3);
        ASSERT(strstr(detail, "FAIL check-empty") != NULL);
        const char *long_body[] = {"/bin/sh", "-c",
            "printf '%s\\n' '──── FAIL log: check-long ────────────────────────────'; head -c 698 /dev/zero | tr '\\000' x; printf '€x\\n'; exit 4", NULL};
        ASSERT(zcl_dev_land_lint_test(long_body, log, detail, sizeof(detail), dimension, sizeof(dimension), 0) == 4);
        ASSERT(strstr(detail, "[detail truncated]") != NULL);
        ASSERT(zutf8_validate(detail));
        const char *mixed[] = {"/bin/sh", "-c",
            "printf '%s\\n' '──── FAIL log: check-vendor-provenance ────────────────────────────' '[vendor] vendor_lock_timeout: (Connection timed out)' 'vendor_lock_test: PASS' 'repro_network_policy_selftest: FAIL: unexpected output' >&2; exit 1", NULL};
        ASSERT(zcl_dev_land_lint_test(mixed, log, detail, sizeof(detail), dimension, sizeof(dimension), 0) == 1);
        ASSERT(strcmp(dimension, "lint") == 0);
        ASSERT(strstr(detail, "vendor_lock_timeout") != NULL);
        ASSERT(strstr(detail, "repro_network_policy_selftest: FAIL") != NULL);
        const char *load[] = {"/bin/sh", "-c", "echo 'Cannot allocate memory' >&2; exit 1", NULL};
        ASSERT(zcl_dev_land_lint_test(load, log, detail, sizeof(detail), dimension, sizeof(dimension), 0) == 1);
        ASSERT(strcmp(dimension, "host_load") == 0);
        const char *slow[] = {"/bin/sh", "-c", "while :; do sleep 1; done", NULL};
        ASSERT(zcl_dev_land_lint_test(slow, log, detail, sizeof(detail), dimension, sizeof(dimension), 50) == 124);
        ASSERT(strcmp(dimension, "host_load") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool dlx_progress_child_build(const char *root)
{
    static const char source[] =
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include <stdio.h>\n#include <time.h>\n#include <unistd.h>\n"
        "int main(void) {\n"
        "    FILE *ready = fopen(\"ready\", \"wb\");\n"
        "    if (!ready || fclose(ready)) return 2;\n"
        "    const struct timespec pause = { .tv_nsec = 10000000 };\n"
        "    for (int i = 0; i < 3000; i++) {\n"
        "        if (access(\"release\", F_OK) == 0) return 0;\n"
        "        nanosleep(&pause, 0);\n"
        "    }\n    return 3;\n}\n";
    char input[1400], binary[1400], output[2048];
    if (!dlx_write_dep(root, "blocked.c", source) ||
        !dlx_write_dep(root, "Makefile", ".PHONY: lint-land lint-preflight\n"
            "lint-land:\n\t./blocked\nlint-preflight:\n")) return false;
    snprintf(input, sizeof(input), "%s/blocked.c", root);
    snprintf(binary, sizeof(binary), "%s/blocked", root);
    const char *argv[] = { "cc", "-std=c23", "-Wall", "-Wextra", "-Werror",
        input, "-o", binary, NULL };
    return zcl_spawn_capture(argv, output, sizeof(output), 30000) == 0;
}

static bool dlx_progress_ready(const char *path)
{
    const struct timespec pause = { .tv_nsec = 10000000 };
    for (int i = 0; i < 1000; i++) {
        if (access(path, F_OK) == 0) return true;
        nanosleep(&pause, NULL); /* real-clock: a separate native child publishes readiness; the nominal 10 s polling bound may false-fail under scheduling stalls, then cleanup releases/reaps it. */
    }
    return false;
}

static bool dlx_progress_submit_fixture(const struct dlx_rig *rig)
{
    struct dlx_call call;
    dlx_submit(&call, rig, rig->tip);
    bool ran = dlx_run(&call);
    printf("[preparation fixture initial submit] code=%s evidence=%s\n",
           dlx_err_code(&call), dlx_err_evidence(&call));
    bool unsigned_refused = ran && !dlx_ok(&call) &&
        strcmp(dlx_err_code(&call), "TIP_UNSIGNED") == 0;
    dlx_end(&call);
    if (!unsigned_refused) return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    dlx_submit(&call, rig, rig->tip);
    bool ok = dlx_run(&call) && dlx_ok(&call);
    if (!ok) printf("[preparation fixture admitted submit] code=%s evidence=%s\n",
                    dlx_err_code(&call), dlx_err_evidence(&call));
    dlx_end(&call);
    return ok;
}

static int dlx_progress_blocked_status(void)
{
    int failures = 0, status = 0;
    pid_t child = -1;
    struct dl_row *rows = NULL;
    struct dlx_rig rig = {0};
    TEST("land: normal status observes prebuild while a real native lint child blocks") {
        struct dlx_call call;
        struct dl_dirs dirs = {0};
        char queue[4200], ready[1400];
        size_t count = 0;
        dlx_isolate("progress_blocked");
        ASSERT(dlx_rig_make(&rig, "progress_blocked_rig"));
        ASSERT(dlx_progress_submit_fixture(&rig));
        ASSERT(dlx_progress_child_build(rig.clone));
        dlx_landdir(dirs.land, sizeof(dirs.land));
        snprintf(dirs.wt, sizeof(dirs.wt), "%s", rig.clone);
        snprintf(queue, sizeof(queue), "%s/queue.jsonl", dirs.land);
        snprintf(ready, sizeof(ready), "%s/ready", rig.clone);
        ASSERT(dl_load_rows(queue, &rows, &count, NULL, 0) && count == 1);
        snprintf(rows[0].state, sizeof(rows[0].state), "inflight");
        snprintf(rows[0].phase, sizeof(rows[0].phase), "rebase");
        snprintf(rows[0].local, sizeof(rows[0].local), "%s", rig.tip);
        ASSERT(dlx_origin_main(&rig, rows[0].base));
        rows[0].started = 1;
        snprintf(rows[0].log_path, sizeof(rows[0].log_path), "%s/progress.log", rig.clone);
        ASSERT(dl_rewrite_rows(dirs.land, queue, rows, count));
        unsetenv("ZCL_LAND_PROOF_STUB");
        child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            struct dlx_call result;
            dlx_begin(&result, "step");
            bool stopped = zcl_dev_land_prepare_lint_for_test(&dirs, rows, &result.reply);
            dlx_end(&result);
            _exit(stopped ? 4 : 0);
        }
        ASSERT(dlx_progress_ready(ready));
        dlx_begin_status(&call);
        bool read_ok = dlx_run(&call) && dlx_ok(&call);
        const struct json_value *active = json_get(&call.reply.data, "in_flight");
        const char *phase = json_get_str(json_get(active, "phase"));
        const char *detail = json_get_str(json_get(active, "detail"));
        bool observed = read_ok && phase && detail &&
            strcmp(phase, "prebuild") == 0 &&
            strstr(detail, "target=lint-land") && strstr(detail, rig.tip) &&
            strstr(detail, rows[0].base);
        dlx_end(&call);
        ASSERT(observed);
        ASSERT(dlx_write_dep(rig.clone, "release", "release\n"));
        ASSERT(waitpid(child, &status, 0) == child);
        child = -1;
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    if (child > 0) {
        (void)dlx_write_dep(rig.clone, "release", "release\n");
        (void)waitpid(child, &status, 0);
    }
    free(rows);
    dlx_restore();
    return failures;
}

static bool dlx_progress_hold_observed;

static void dlx_progress_hold_other_reader(void)
{
    zcl_dev_land_train_prepare_hook_for_test(NULL);
    pid_t child = fork();
    if (child == 0) {
        struct dlx_call hold;
        dlx_begin(&hold, "hold");
        bool ok = json_push_kv_int(&hold.input, "seq", 1) &&
            dlx_run(&hold) && dlx_ok(&hold);
        dlx_end(&hold);
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    dlx_progress_hold_observed = child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int dlx_progress_hold_fallback(void)
{
    int failures = 0;
    struct dl_row *rows = NULL;
    TEST("land: concurrent hold invalidation survives stale train bind, solo fallback and commit") {
        struct dlx_rig rig;
        struct dlx_call call;
        char second[64], land[1200], queue[1400], group[768];
        size_t count = 0;
        dlx_isolate("progress_hold_fallback");
        ASSERT(dlx_rig_make(&rig, "progress_hold_fallback_rig"));
        ASSERT(dlx_qp_branch(&rig, "progress-second", "second.txt", "second\n",
                              NULL, NULL, second));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        setenv("ZCL_LAND_TRAIN_WIDTH", "2", 1);
        ASSERT(dlx_qp_submit(&rig, rig.tip, 1));
        ASSERT(dlx_qp_submit(&rig, second, 2));
        dlx_landdir(land, sizeof(land));
        snprintf(queue, sizeof(queue), "%s/queue.jsonl", land);
        ASSERT(dl_load_rows(queue, &rows, &count, NULL, 0) && count == 2);
        snprintf(group, sizeof(group), "1:%064d:1=%s,2=%s", 0, rig.tip, second);
        for (size_t i = 0; i < count; i++) {
            rows[i].train_solo = 1;
            snprintf(rows[i].train_group, sizeof(rows[i].train_group), "%s", group);
        }
        ASSERT(dl_rewrite_rows(land, queue, rows, count));
        free(rows); rows = NULL;
        dlx_progress_hold_observed = false;
        zcl_dev_land_train_prepare_hook_for_test(dlx_progress_hold_other_reader);
        dlx_begin(&call, "step");
        bool stepped = dlx_run(&call) && dlx_ok(&call);
        bool solo = strcmp(dlx_str(&call, "state"), "started") == 0 &&
            dlx_int(&call, "train_members") == -1;
        dlx_end(&call);
        ASSERT(stepped && solo && dlx_progress_hold_observed);
        ASSERT(dl_load_rows(queue, &rows, &count, NULL, 0) && count == 2);
        for (size_t i = 0; i < count; i++) {
            ASSERT(rows[i].train_solo == 1 && !rows[i].train_group[0]);
            ASSERT(!rows[i].train_commit[0]);
        }
        ASSERT(rows[0].publication_hold);
        ASSERT_STR_EQ(rows[0].local, rig.tip);
        ASSERT(!rows[1].proof_intent[0]);
        PASS();
    } _test_next:;
    zcl_dev_land_train_prepare_hook_for_test(NULL);
    free(rows);
    dlx_restore();
    return failures;
}

static int dlx_progress_merge_controls(void)
{
    int failures = 0;
    TEST("land: preparation merge preserves durable authority and refuses advanced rows") {
        struct dl_row durable = { .seq = 1, .attempt = 2, .started = 3,
            .publication_hold = true, .train_solo = 1 };
        snprintf(durable.tip, sizeof(durable.tip), "submitted");
        snprintf(durable.state, sizeof(durable.state), "inflight");
        snprintf(durable.phase, sizeof(durable.phase), "rebase");
        snprintf(durable.local, sizeof(durable.local), "durable-local");
        snprintf(durable.base, sizeof(durable.base), "durable-base");
        struct dl_row stale = durable;
        stale.publication_hold = false;
        stale.train_solo = 0;
        snprintf(stale.train_group, sizeof(stale.train_group), "invalidated-group");
        snprintf(stale.local, sizeof(stale.local), "tentative-stack");
        snprintf(stale.detail, sizeof(stale.detail), "target=lint-land");
        struct dl_row expected = durable;
        snprintf(expected.phase, sizeof(expected.phase), "prebuild");
        snprintf(expected.detail, sizeof(expected.detail), "%s", stale.detail);
        ASSERT(dl_progress_merge(&stale, &durable));
        ASSERT(memcmp(&stale, &expected, sizeof(stale)) == 0);
        /* A release is equally durable; the stale held copy cannot undo it. */
        durable.publication_hold = false;
        ASSERT(dl_progress_merge(&stale, &durable));
        ASSERT(!stale.publication_hold);
        durable.attempt++;
        ASSERT(!dl_progress_merge(&stale, &durable));
        durable.attempt--;
        snprintf(durable.phase, sizeof(durable.phase), "prove");
        ASSERT(!dl_progress_merge(&stale, &durable));
        snprintf(durable.phase, sizeof(durable.phase), "prebuild");
        snprintf(durable.state, sizeof(durable.state), "cancelled");
        ASSERT(!dl_progress_merge(&stale, &durable));
        PASS();
    } _test_next:;
    return failures;
}

static int dlx_progress_queue_controls(void)
{
    int failures = 0;
    struct dl_row *rows = NULL;
    TEST("land: progress persists only detail and leaves a newer attempt untouched") {
        struct dlx_rig rig;
        struct dlx_call call;
        struct dl_dirs dirs = {0};
        char path[4200], before[16384], after[16384];
        size_t count = 0, before_len = 0, after_len = 0;
        dlx_isolate("preparation_progress");
        ASSERT(dlx_rig_make(&rig, "preparation_progress_rig"));
        ASSERT(dlx_progress_submit_fixture(&rig));
        dlx_landdir(dirs.land, sizeof(dirs.land));
        snprintf(path, sizeof(path), "%s/queue.jsonl", dirs.land);
        ASSERT(dl_load_rows(path, &rows, &count, NULL, 0) && count == 1);
        snprintf(rows[0].state, sizeof(rows[0].state), "inflight");
        snprintf(rows[0].phase, sizeof(rows[0].phase), "rebase");
        rows[0].started = 1;
        rows[0].publication_hold = true;
        rows[0].train_solo = 1;
        ASSERT(dl_rewrite_rows(dirs.land, path, rows, count));
        struct dl_row head = rows[0], probe = head;
        snprintf(probe.local, sizeof(probe.local), "%s", rig.tip);
        ASSERT(dl_prepare_progress(&dirs, &head, &probe, "lint-land"));
        free(rows); rows = NULL;
        ASSERT(dl_load_rows(path, &rows, &count, NULL, 0) && count == 1);
        ASSERT_STR_EQ(rows[0].phase, "prebuild");
        ASSERT_STR_EQ(rows[0].local, head.local);
        ASSERT(rows[0].publication_hold && rows[0].train_solo == 1);
        ASSERT(strstr(rows[0].detail, "tentative stack") != NULL);
        rows[0].attempt++;
        ASSERT(dl_rewrite_rows(dirs.land, path, rows, count));
        ASSERT(dlx_slurp(path, before, sizeof(before), &before_len));
        unsetenv("ZCL_LAND_PROOF_STUB");
        dlx_begin(&call, "step");
        bool refused = zcl_dev_land_prepare_lint_for_test(&dirs, &head, &call.reply);
        bool queue_failure = strcmp(dlx_err_code(&call), "QUEUE_WRITE_FAILED") == 0;
        dlx_end(&call);
        ASSERT(refused && queue_failure);
        ASSERT_STR_EQ(head.dimension, "preparation_persist");
        ASSERT(strstr(head.detail, "child not started") != NULL);
        ASSERT(dlx_slurp(path, after, sizeof(after), &after_len));
        ASSERT_EQ(before_len, after_len);
        ASSERT(memcmp(before, after, before_len) == 0);
        PASS();
    } _test_next:;
    free(rows);
    dlx_restore();
    return failures;
}

int test_dev_land_final_plan_preparation(void)
{
    int failures = 0;
    failures += dlx_equal_tree_parser();
    failures += dlx_equal_tree_ancestry();
    failures += dlx_equal_tree_before_merge_base();
    failures += dlx_lint_failure_detail();
    failures += dlx_prepare_actionable_output();
    failures += dlx_prepare_invalid_invocation();
    failures += dlx_prepare_compile_gate();
    failures += dlx_prepare_failed_output();
    failures += dlx_prepare_bounded_output();
    failures += dlx_prepare_budget();
    failures += dlx_progress_merge_controls();
    failures += dlx_progress_queue_controls();
    failures += dlx_progress_blocked_status();
    failures += dlx_progress_hold_fallback();
    TEST("land: final preparation refreshes an existing plan and preserves make failures") {
        char root[1024], path[1200], body[128], why[512];
        struct dlx_prepare_begin_calls calls = {0};
        size_t len = 0;
        test_make_tmpdir(root, sizeof(root), "dev_land", "final_plan");
        ASSERT(dlx_write_dep(root, "Makefile",
            ".PHONY: FORCE proof-compile-changed\nFORCE:\n"
            "proof-compile-changed:\n"
            "\t@mkdir -p build\n"
            "\t@echo compile >> build/order.log\n"
            "build/dev-proof/plan.env: FORCE\n"
            "\t@mkdir -p build/dev-proof\n"
            "\t@cp prepared-input build/dev-proof/plan.env\n"
            "\t@echo plan >> build/order.log\n"));
        ASSERT(dlx_write_dep(root, "prepared-input", "generation-one\n"));
        ASSERT(zcl_dev_land_restart_plan_prepare_observed(root, why, sizeof(why),
            NULL, &calls, dlx_prepare_begin));
        ASSERT(dlx_write_dep(root, "prepared-input", "generation-two\n"));
        ASSERT(zcl_dev_land_restart_plan_prepare_observed(root, why, sizeof(why),
            NULL, &calls, dlx_prepare_begin));
        ASSERT(calls.count == 4);
        ASSERT_STR_EQ(calls.names[0], "proof-compile-changed");
        ASSERT_STR_EQ(calls.names[1], ZCL_DEV_PROOF_PLAN_REL);
        ASSERT_STR_EQ(calls.names[2], "proof-compile-changed");
        ASSERT_STR_EQ(calls.names[3], ZCL_DEV_PROOF_PLAN_REL);
        ASSERT((size_t)snprintf(path, sizeof(path), "%s/build/dev-proof/plan.env", root) < sizeof(path));
        ASSERT(dlx_slurp(path, body, sizeof(body), &len));
        ASSERT(len == strlen("generation-two\n"));
        ASSERT(memcmp(body, "generation-two\n", len) == 0);
        ASSERT((size_t)snprintf(path, sizeof(path), "%s/build/order.log", root) < sizeof(path));
        ASSERT(dlx_slurp(path, body, sizeof(body), &len));
        ASSERT(len == strlen("compile\nplan\ncompile\nplan\n"));
        ASSERT(memcmp(body, "compile\nplan\ncompile\nplan\n", len) == 0);
        ASSERT(dlx_write_dep(root, "Makefile",
            ".PHONY: FORCE proof-compile-changed\nFORCE:\n"
            "proof-compile-changed:\n"
            "\t@echo compile >> build/order.log\n"
            "build/dev-proof/plan.env: FORCE\n"
            "\t@echo 'FAIL: final preparation refused' >&2\n\t@exit 1\n"));
        ASSERT(!zcl_dev_land_restart_plan_prepare_observed(root, why, sizeof(why),
            NULL, &calls, dlx_prepare_begin));
        ASSERT(strstr(why, "final preparation refused") != NULL);
        ASSERT(calls.count == 6);
        ASSERT_STR_EQ(calls.names[4], "proof-compile-changed");
        ASSERT_STR_EQ(calls.names[5], ZCL_DEV_PROOF_PLAN_REL);
        ASSERT((size_t)snprintf(path, sizeof(path), "%s/build/dev-proof/plan.env", root) < sizeof(path));
        ASSERT(dlx_slurp(path, body, sizeof(body), &len));
        ASSERT(len == strlen("generation-two\n"));
        ASSERT(memcmp(body, "generation-two\n", len) == 0);
        PASS();
    } _test_next:;
    return failures;
}

int test_dev_land_explicit_main(void)
{
    int failures = 0;
    TEST("land: observes main even when configured fetch excludes it") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], stranger[64], main_now[64];
        dlx_isolate("main_refspec");
        ASSERT(dlx_rig_make(&rig, "main_refspec_rig"));
        ASSERT(dlx_origin_main(&rig, base));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        const char *branch[] = { "checkout", "--quiet", "-B", "side",
                                base, NULL };
        const char *push[] = { "push", "--quiet", "origin", "HEAD:main", NULL };
        const char *other[] = { "update-ref", "refs/heads/other", base, NULL };
        const char *cached[] = { "update-ref", "refs/remotes/origin/main",
                                base, NULL };
        const char *mapping[] = { "config", "--replace-all", "remote.origin.fetch",
                                 "refs/heads/other:refs/remotes/origin/other", NULL };
        ASSERT(dlx_git(rig.clone, branch) == 0);
        ASSERT(dlx_commit(rig.clone, "stranger.txt", "elsewhere\n", stranger));
        ASSERT(dlx_git(rig.clone, push) == 0);
        ASSERT(dlx_git(rig.bare, other) == 0);
        ASSERT(dlx_git(rig.clone, cached) == 0);
        ASSERT(dlx_git(rig.clone, mapping) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "rebased");
        ASSERT(strstr(dlx_str(&c, "detail"), "successor queued") != NULL);
        ASSERT_EQ(dlx_int(&c, "attempt"), 2);
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, main_now));
        ASSERT_STR_EQ(main_now, stranger);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

/* The candidate edits change.txt. A newer main that edits that same file
 * makes the in-flight proof's base older than the edit. The row is queued
 * again with the proof binding cleared, and it is not landed. */
int test_dev_land_stale_file_retests(void)
{
    int failures = 0;
    TEST("land: a file edited after the tested base is retested before landing") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], newer[64];
        dlx_isolate("stale_file");
        ASSERT(dlx_rig_make(&rig, "stale_file_rig"));
        ASSERT(dlx_origin_main(&rig, base));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        const char *branch[] = { "checkout", "--quiet", "-B", "side",
                                base, NULL };
        const char *push[] = { "push", "--quiet", "origin", "HEAD:main", NULL };
        ASSERT(dlx_git(rig.clone, branch) == 0);
        ASSERT(dlx_commit(rig.clone, "change.txt", "newer than the proof\n",
                          newer));
        ASSERT(dlx_git(rig.clone, push) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "rebased");
        ASSERT(strstr(dlx_str(&c, "detail"), "successor queued") != NULL);
        ASSERT_STR_EQ(dlx_str(&c, "proof_intent"), "");
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") != 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

int test_dev_land_missing_main(void)
{
    int failures = 0;
    TEST("land: missing remote main blocks despite a cached tracking ref") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], main_now[64];
        dlx_isolate("missing_main");
        ASSERT(dlx_rig_make(&rig, "missing_main_rig"));
        ASSERT(dlx_origin_main(&rig, base));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        const char *remove_main[] = { "update-ref", "-d", "refs/heads/main", NULL };
        const char *restore_main[] = { "update-ref", "refs/heads/main", base, NULL };
        ASSERT(dlx_git(rig.bare, remove_main) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT_STR_EQ(dlx_err_code(&c), "REMOTE_OBSERVATION_UNAVAILABLE");
        ASSERT(dlx_refusal_serializes(&c));
        ASSERT(c.reply.error.retryable);
        ASSERT(!c.reply.error.human_action_required);
        ASSERT(!c.reply.error.mutated);
        dlx_end(&c);
        ASSERT(!dlx_origin_main(&rig, main_now));
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        const struct json_value *row = json_get(&c.reply.data, "in_flight");
        ASSERT(row && row->type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(row, "attempt")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(row, "phase")), "prove");
        dlx_end(&c);
        ASSERT(dlx_git(rig.bare, restore_main) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        dlx_end(&c);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_land_initial_remote_missing(void)
{
    int failures = 0;
    TEST("land: unavailable remote before initial proof remains retryable") {
        struct dlx_rig rig;
        struct dlx_call c;
        char offline[700];
        dlx_isolate("initial_remote_missing");
        ASSERT(dlx_rig_make(&rig, "initial_remote_missing_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        (void)snprintf(offline, sizeof(offline), "%s.offline", rig.bare);
        ASSERT(rename(rig.bare, offline) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT_STR_EQ(dlx_err_code(&c), "REMOTE_OBSERVATION_UNAVAILABLE");
        ASSERT(c.reply.error.retryable);
        ASSERT(!c.reply.error.human_action_required);
        ASSERT(c.reply.error.mutated);
        dlx_end(&c);
        ASSERT(rename(offline, rig.bare) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        ASSERT_EQ(dlx_int(&c, "attempt"), 1);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_land_final_observation_missing(void)
{
    int failures = 0;
    TEST("land: second remote observation failure preserves the proven pair") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], main_now[64], upload_pack[700];
        char landdir[1200], queue_path[1240], calls_path[740], calls[16];
        char queue_before[16384], queue_after[16384];
        size_t before_len, after_len, calls_len;
        dlx_isolate("prepush_remote_missing");
        ASSERT(dlx_rig_make(&rig, "prepush_remote_missing_rig"));
        ASSERT(dlx_origin_main(&rig, base));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        (void)snprintf(upload_pack, sizeof(upload_pack), "%s.upload-pack", rig.bare);
        ASSERT(dlx_write(upload_pack,
            "#!/bin/sh\n"
            "calls=${0}.calls\n"
            "count=0\n"
            "if test -f \"$calls\"; then read -r count < \"$calls\" || exit 70; fi\n"
            "count=$((count + 1))\n"
            "printf '%s\\n' \"$count\" > \"$calls\" || exit 70\n"
            "test \"$count\" -ne 2 || exit 75\n"
            "exec git-upload-pack \"$@\"\n"));
        ASSERT(chmod(upload_pack, 0700) == 0);
        const char *intercept[] = { "config", "remote.origin.uploadpack",
                                   upload_pack, NULL };
        const char *restore[] = { "config", "--unset", "remote.origin.uploadpack", NULL };
        ASSERT(dlx_git(rig.clone, intercept) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_landdir(landdir, sizeof(landdir));
        (void)snprintf(queue_path, sizeof(queue_path), "%s/queue.jsonl", landdir);
        ASSERT(dlx_slurp(queue_path, queue_before, sizeof(queue_before), &before_len));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT_STR_EQ(dlx_err_code(&c), "REMOTE_OBSERVATION_UNAVAILABLE");
        ASSERT(c.reply.error.retryable);
        ASSERT(!c.reply.error.human_action_required);
        ASSERT(!c.reply.error.mutated);
        dlx_end(&c);
        (void)snprintf(calls_path, sizeof(calls_path), "%s.calls", upload_pack);
        ASSERT(dlx_slurp(calls_path, calls, sizeof(calls), &calls_len));
        ASSERT_EQ(calls_len, 2);
        ASSERT(memcmp(calls, "2\n", 2) == 0);
        ASSERT(dlx_slurp(queue_path, queue_after, sizeof(queue_after), &after_len));
        ASSERT_EQ(after_len, before_len);
        ASSERT(memcmp(queue_before, queue_after, before_len) == 0);
        ASSERT(dlx_origin_main(&rig, main_now));
        ASSERT_STR_EQ(main_now, base);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        const struct json_value *row = json_get(&c.reply.data, "in_flight");
        ASSERT(row && row->type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(row, "attempt")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(row, "phase")), "prove");
        ASSERT_STR_EQ(json_get_str(json_get(row, "base")), base);
        dlx_end(&c);
        ASSERT(dlx_git(rig.clone, restore) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        ASSERT_EQ(dlx_int(&c, "attempt"), 1);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_land_lost_persistence(void)
{
    int failures = 0;
    TEST("land: a queue-commit failure after a real push is reported, "
        "not silently claimed, and the row self-heals") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], hook[1400], script[1600], before[64], after[64];
        dlx_isolate("persistfail");
        ASSERT(dlx_rig_make(&rig, "persistfail_rig"));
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
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_landdir(landdir, sizeof(landdir));
        /* Lose the outcome write only after the exact push pair has been
         * durably prepared. Git's pre-push hook runs after that checkpoint. */
        ASSERT((size_t)snprintf(hook, sizeof(hook), "%s/pre-push",
                                g_dlx_hooks_ok) < sizeof(hook));
        ASSERT((size_t)snprintf(script, sizeof(script),
            "#!/bin/sh\nchmod 0500 '%s'\n", landdir) < sizeof(script));
        ASSERT(dlx_write(hook, script) && chmod(hook, 0755) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        ASSERT(strcmp(dlx_str(&c, "persist"), "failed") == 0);
        dlx_end(&c);
        /* The push already happened for real: origin/main moved even
         * though the queue could not record it. */
        ASSERT(dlx_origin_main(&rig, after));
        ASSERT(strcmp(after, before) != 0);
        ASSERT(chmod(landdir, 0700) == 0);
        /* A cached origin/main still contains the pushed commit when the
         * remote disappears. It cannot establish a fresh observation:
         * retain the inflight row, then reconcile after access returns. */
        char offline[700];
        (void)snprintf(offline, sizeof(offline), "%s.offline", rig.bare);
        ASSERT(rename(rig.bare, offline) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT(strcmp(dlx_err_code(&c), "REMOTE_OBSERVATION_UNAVAILABLE") == 0);
        ASSERT(c.reply.error.retryable);
        dlx_end(&c);
        dlx_begin_status(&c);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(json_get(&c.reply.data, "in_flight") != NULL);
        dlx_end(&c);
        ASSERT(rename(offline, rig.bare) == 0);
        /* Recoverable: a later step finds the tip is already an ancestor
         * of origin/main and records it landed without pushing again. */
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "landed") == 0);
        ASSERT(dlx_str(&c, "persist")[0] == '\0');
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        ASSERT(strcmp(dlx_str(&c, "state"), "empty") == 0);
        dlx_end(&c);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

/* A finished proof is separate from the landing verdict. Kill a step after
 * it observes PASS, before it can push or persist a phase change. The next
 * process must consume the same exact row and finish once. The test-only
 * proof stub supplies PASS; this tests landing recovery, not proof validity. */
int test_dev_land_after_proof_restart(void)
{
    int failures = 0;
    TEST("land: death after proof PASS before verdict preserves the row for restart") {
        struct dlx_rig rig;
        struct dlx_call c;
        char base[64], remote[64], landdir[1200], qpath[1400];
        char before[8192], after[8192];
        size_t before_len = 0, after_len = 0;
        int child_status = 0;
        dlx_isolate("after_proof_restart");
        ASSERT(dlx_rig_make(&rig, "after_proof_restart_rig"));
        ASSERT(dlx_origin_main(&rig, base));
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "running", 1) == 0);
        ASSERT(setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1) == 0);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        dlx_landdir(landdir, sizeof(landdir));
        ASSERT(snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", landdir) <
               (int)sizeof(qpath));
        ASSERT(dlx_slurp(qpath, before, sizeof(before), &before_len));
        ASSERT(setenv("ZCL_LAND_PROOF_STUB", "pass", 1) == 0);
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            struct dlx_call cc;
            (void)setenv("ZCL_LAND_TEST_DIE_AFTER_PROOF", "1", 1);
            dlx_begin(&cc, "step");
            (void)dlx_run(&cc);
            _exit(90);
        }
        ASSERT(waitpid(child, &child_status, 0) == child);
        ASSERT(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 82);
        ASSERT(dlx_origin_main(&rig, remote));
        ASSERT_STR_EQ(remote, base);
        ASSERT(dlx_slurp(qpath, after, sizeof(after), &after_len));
        ASSERT_EQ(after_len, before_len);
        ASSERT(memcmp(after, before, before_len) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, remote));
        ASSERT_STR_EQ(remote, rig.tip);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "empty");
        dlx_end(&c);
        dlx_restore();
        PASS();
    } _test_next:;
    return failures;
}

static bool dlx_mail_outcome_found(const char *tip);

int test_dev_land_terminal_replay(void)
{
    int failures = 0;
    TEST("land: failed outcome append keeps the pushed row reclaimable") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], qpath[1400], maildir[1400];
        char opath[1400], queue[8192], outcome[8192];
        char remote[64];
        size_t queue_len, outcome_len;
        dlx_isolate("outcome_append_failure");
        ASSERT(dlx_rig_make(&rig, "outcome_append_failure_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        dlx_landdir(landdir, sizeof(landdir));
        ASSERT(snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", landdir) <
               (int)sizeof(qpath));
        ASSERT(snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir) <
               (int)sizeof(opath));
        ASSERT(snprintf(maildir, sizeof(maildir), "%s/../mail", landdir) <
               (int)sizeof(maildir));
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        setenv("ZCL_LAND_TEST_REFUSE_OUTCOME_APPEND", "1", 1);
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        ASSERT_STR_EQ(dlx_str(&c, "persist"), "failed");
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, remote));
        ASSERT_STR_EQ(remote, rig.tip);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT(queue_len > 0);
        unsetenv("ZCL_LAND_TEST_REFUSE_OUTCOME_APPEND");
        unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
        ASSERT(dlx_write(maildir, "not a mail directory"));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        ASSERT_STR_EQ(dlx_str(&c, "persist"), "failed");
        dlx_end(&c);
        ASSERT(dlx_slurp(opath, outcome, sizeof(outcome), &outcome_len));
        ASSERT(outcome_len > 0);
        /* The landed outcome carries the landing instant; ts is the submit time. */
        ASSERT(strstr(outcome, "\"state\":\"landed\"") != NULL);
        ASSERT(strstr(outcome, "\"landed_at\":") != NULL);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT(queue_len > 0);
        ASSERT(unlink(maildir) == 0 && mkdir(maildir, 0700) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        dlx_end(&c);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT_EQ(queue_len, 0);
        char again[8192];
        size_t again_len;
        ASSERT(dlx_slurp(opath, again, sizeof(again), &again_len));
        ASSERT_EQ(again_len, outcome_len);
        ASSERT(memcmp(again, outcome, outcome_len) == 0);
        ASSERT(dlx_mail_outcome_found(rig.tip));
        dlx_restore();
        PASS();
    }

    TEST("land: death after outcome append replays once without another push") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], opath[1400], qpath[1400], before[8192];
        char after[8192], queue[8192], remote[64];
        size_t before_len, after_len, queue_len;
        int child_status = 0;
        dlx_isolate("outcome_replay_death");
        ASSERT(dlx_rig_make(&rig, "outcome_replay_death_rig"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        dlx_end(&c);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "started");
        dlx_end(&c);
        dlx_landdir(landdir, sizeof(landdir));
        ASSERT(snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir) <
               (int)sizeof(opath));
        ASSERT(snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", landdir) <
               (int)sizeof(qpath));
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            struct dlx_call cc;
            (void)setenv("ZCL_LAND_TEST_DIE_AFTER_OUTCOME", "1", 1);
            (void)setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1);
            dlx_begin(&cc, "step");
            (void)dlx_run(&cc);
            _exit(90);
        }
        ASSERT(waitpid(child, &child_status, 0) == child);
        ASSERT(WIFEXITED(child_status) && WEXITSTATUS(child_status) == 81);
        ASSERT(dlx_origin_main(&rig, remote));
        ASSERT_STR_EQ(remote, rig.tip);
        ASSERT(dlx_slurp(opath, before, sizeof(before), &before_len));
        ASSERT(before_len > 0);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT(queue_len > 0);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "TERMINAL_REPLAY_PENDING");
        dlx_end(&c);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT(queue_len > 0);
        /* A terminal receipt for the same request but another proof base
         * cannot authorize replay or silently replace the candidate. */
        char bad_pair[sizeof(before)];
        ASSERT(before_len + 1 < sizeof(bad_pair));
        memcpy(bad_pair, before, before_len);
        bad_pair[before_len] = '\0';
        char *base = strstr(bad_pair, "\"base\":\"");
        ASSERT(base != NULL);
        base += strlen("\"base\":\"");
        ASSERT(strlen(base) >= 40);
        base[0] = base[0] == 'a' ? 'b' : 'a';
        ASSERT(dlx_write(opath, bad_pair));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_READ_FAILED");
        dlx_end(&c);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT(queue_len > 0);
        before[before_len] = '\0';
        ASSERT(dlx_write(opath, before));
        /* A second terminal claim for this exact request is not a
         * "latest wins" verdict. Preserve the queue and name the conflict. */
        char conflicting[sizeof(before) * 2];
        ASSERT(before_len * 2 + 1 < sizeof(conflicting));
        memcpy(conflicting, before, before_len);
        memcpy(conflicting + before_len, before, before_len);
        conflicting[before_len * 2] = '\0';
        char *state = strstr(conflicting + before_len, "\"state\":\"landed\"");
        ASSERT(state != NULL);
        memcpy(state + strlen("\"state\":\""), "failed", 6);
        ASSERT(dlx_write(opath, conflicting));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c));
        ASSERT_STR_EQ(dlx_err_code(&c), "QUEUE_READ_FAILED");
        dlx_end(&c);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT(queue_len > 0);
        before[before_len] = '\0';
        ASSERT(dlx_write(opath, before));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        dlx_end(&c);
        ASSERT(dlx_slurp(opath, after, sizeof(after), &after_len));
        ASSERT_EQ(after_len, before_len);
        ASSERT(memcmp(after, before, before_len) == 0);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT_EQ(queue_len, 0);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_EQ(dlx_int(&c, "seq"), 2);
        dlx_end(&c);
        unsetenv("ZCL_LAND_ALLOW_UNSIGNED");
        dlx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

/* ── the objectives snapshot (native_dev_land_objectives.c) ──────────────
 *
 * Every landed outcome appends one line to <land>/objectives.jsonl, written
 * from the same outcome path that appends outcomes.jsonl and posts the mail
 * note. The checks below read the producer's catalog rather than a copy of
 * it, so a new objective row cannot leave this test behind. */

static const char *dlx_snap_str(const struct json_value *v)
{
    const char *s = v ? json_get_str(v) : NULL;
    return s ? s : "";
}

static bool dlx_snapshot_bad(const char *what, const char *id)
{
    printf("[objectives snapshot: %s %s] ", what, id);
    return false;
}

static const struct json_value *dlx_snapshot_row(const struct json_value *rows,
                                                 const char *id)
{
    for (size_t i = 0; rows && i < rows->num_children; i++)
        if (strcmp(dlx_snap_str(json_get(&rows->children[i], "id")), id) == 0)
            return &rows->children[i];
    return NULL;
}

/* One row's value fields: a number with its verdict and no reason, or null
 * with null verdict and a reason. */
static bool dlx_snapshot_value_ok(const struct json_value *r,
                                  const struct zcl_objective_row *cat)
{
    const struct json_value *value = json_get(r, "value");
    const struct json_value *met = json_get(r, "met");
    bool has_reason = dlx_snap_str(json_get(r, "reason"))[0] != '\0';
    if (value && value->type == JSON_INT) {
        int64_t v = json_get_int(value);
        bool want = strcmp(cat->direction, "max") == 0 ? v >= cat->target
                                                        : v <= cat->target;
        return met && met->type == JSON_BOOL && json_get_bool(met) == want &&
               !has_reason;
    }
    return value && value->type == JSON_NULL && met &&
           met->type == JSON_NULL && has_reason;
}

/* Every catalog row, in catalog order, with the catalog's own target and
 * direction. */
static bool dlx_snapshot_rows_ok(const struct json_value *rows)
{
    const struct zcl_objective_row *catalog;
    size_t n = zcl_objectives_catalog(&catalog);
    if (!rows || rows->type != JSON_ARR || rows->num_children != n)
        return dlx_snapshot_bad("row count", "");
    for (size_t i = 0; i < n; i++) {
        const struct json_value *r = &rows->children[i];
        if (strcmp(dlx_snap_str(json_get(r, "id")), catalog[i].id) != 0 ||
            json_get_int(json_get(r, "target")) != catalog[i].target ||
            strcmp(dlx_snap_str(json_get(r, "direction")),
                   catalog[i].direction) != 0)
            return dlx_snapshot_bad("catalog mismatch", catalog[i].id);
        if (!dlx_snapshot_value_ok(r, &catalog[i]))
            return dlx_snapshot_bad("value fields", catalog[i].id);
    }
    return true;
}

/* The snapshot names the landed outcome row: its seq, tip and landing instant. */
static bool dlx_snapshot_header_ok(const struct json_value *doc,
                                   const struct json_value *row)
{
    int64_t ts = json_get_int(json_get(doc, "ts"));
    return strcmp(dlx_snap_str(json_get(doc, "schema")),
                  "zcl.objectives_snapshot.v1") == 0 &&
           strcmp(dlx_snap_str(json_get(row, "state")), "landed") == 0 &&
           json_get_int(json_get(doc, "seq")) ==
               json_get_int(json_get(row, "seq")) &&
           strcmp(dlx_snap_str(json_get(doc, "tip")),
                  dlx_snap_str(json_get(row, "tip"))) == 0 &&
           ts > 0 && ts == json_get_int(json_get(row, "landed_at"));
}

/* Read from this queue's own outcomes.jsonl, which holds the one landed row. */
static bool dlx_snapshot_outcomes_ok(const struct json_value *rows)
{
    const struct json_value *today =
        dlx_snapshot_row(rows, "landed_rows_today");
    const struct json_value *rate =
        dlx_snapshot_row(rows, "land_success_rate_7d");
    /* Daily commit throughput is not an objective; acceptance rate remains. */
    bool ok = !today && rate &&
              json_get_int(json_get(rate, "value")) == 100 &&
              json_get_bool(json_get(rate, "met"));
    return ok ? true : dlx_snapshot_bad("outcomes readers", "accepted landing rate");
}

/* The paths the lander hands the producer, named by its own reasons: the
 * landing worktree's proof attempts, lint families and complexity baseline,
 * never the working directory's. */
static bool dlx_snapshot_wired_ok(const struct json_value *rows,
                                  const char *landdir)
{
    static const struct {
        const char *id;
        const char *tail;
    } wired[] = {
        {"proof_lint_wall_s", "/wt/.cache/zcl-dev-proof/attempts"},
        {"lint_families_over_ceiling", "/wt/tools/lint/lintc"},
        {"functions_over_complexity_cap",
         "/wt/tools/lint/cyclomatic_complexity_baseline.txt"},
    };
    char want[1700];
    for (size_t i = 0; i < sizeof(wired) / sizeof(wired[0]); i++) {
        const struct json_value *r = dlx_snapshot_row(rows, wired[i].id);
        (void)snprintf(want, sizeof(want), "%s%s", landdir, wired[i].tail);
        if (!r || !strstr(dlx_snap_str(json_get(r, "reason")), want))
            return dlx_snapshot_bad("producer path", wired[i].id);
    }
    return true;
}

/* `snap` is exactly one newline-terminated line that parses as a snapshot of
 * the landed outcome row in `outcome`. */
static bool dlx_snapshot_matches(const char *snap, size_t snap_len,
                                 const char *outcome, size_t outcome_len,
                                 const char *landdir)
{
    struct json_value doc, row;
    const struct json_value *rows;
    bool ok = snap_len > 1 && snap[snap_len - 1] == '\n' &&
              memchr(snap, '\n', snap_len) == snap + snap_len - 1;
    json_init(&doc);
    json_init(&row);
    ok = ok && json_read(&doc, snap, snap_len - 1) &&
         json_read(&row, outcome, outcome_len) &&
         dlx_snapshot_header_ok(&doc, &row);
    if (!ok)
        (void)dlx_snapshot_bad("header", "does not match the outcome row");
    rows = json_get(&doc, "objectives");
    ok = ok && dlx_snapshot_rows_ok(rows) && dlx_snapshot_outcomes_ok(rows) &&
         dlx_snapshot_wired_ok(rows, landdir);
    json_free(&row);
    json_free(&doc);
    return ok;
}

/* The first step starts a held proof; the land state is ready after it. */
static bool dlx_snapshot_start(struct dlx_rig *rig, const char *tag,
                               char *landdir, size_t cap)
{
    struct dlx_call c;
    char rigtag[64];
    bool ok;
    dlx_isolate(tag);
    (void)snprintf(rigtag, sizeof(rigtag), "%s_rig", tag);
    if (!dlx_rig_make(rig, rigtag))
        return false;
    setenv("ZCL_LAND_PROOF_STUB", "running", 1);
    setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
    dlx_submit(&c, rig, rig->tip);
    ok = dlx_run(&c) && dlx_ok(&c);
    dlx_end(&c);
    dlx_begin(&c, "step");
    ok = ok && dlx_run(&c) && dlx_ok(&c) &&
         strcmp(dlx_str(&c, "state"), "started") == 0;
    dlx_end(&c);
    dlx_landdir(landdir, cap);
    return ok;
}

int test_dev_land_objectives_snapshot(void)
{
    int failures = 0;
    TEST("land: a landed outcome appends one objectives snapshot, once across a mail retry") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], opath[1400], spath[1400], maildir[1400];
        char outcome[8192], snap[16384], again[16384];
        size_t outcome_len, snap_len, again_len;
        ASSERT(dlx_snapshot_start(&rig, "objectives_snapshot", landdir,
                                  sizeof(landdir)));
        ASSERT(snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir) <
               (int)sizeof(opath));
        ASSERT(snprintf(spath, sizeof(spath), "%s/objectives.jsonl", landdir) <
               (int)sizeof(spath));
        ASSERT(snprintf(maildir, sizeof(maildir), "%s/../mail", landdir) <
               (int)sizeof(maildir));
        ASSERT(access(spath, F_OK) != 0);
        /* The mail post fails after the outcome is durable, so the next two
         * steps replay the recorded row: none may sense it again. */
        ASSERT(dlx_write(maildir, "not a mail directory"));
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        ASSERT_STR_EQ(dlx_str(&c, "persist"), "failed");
        dlx_end(&c);
        ASSERT(dlx_slurp(opath, outcome, sizeof(outcome), &outcome_len));
        ASSERT(dlx_slurp(spath, snap, sizeof(snap), &snap_len));
        ASSERT(dlx_snapshot_matches(snap, snap_len, outcome, outcome_len,
                                    landdir));
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "persist"), "failed");
        dlx_end(&c);
        ASSERT(unlink(maildir) == 0 && mkdir(maildir, 0700) == 0);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        ASSERT_STR_EQ(dlx_str(&c, "persist"), "");
        dlx_end(&c);
        ASSERT(dlx_slurp(spath, again, sizeof(again), &again_len));
        ASSERT_EQ(again_len, snap_len);
        ASSERT(memcmp(again, snap, snap_len) == 0);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_land_objectives_append_blocked(void)
{
    int failures = 0;
    TEST("land: a snapshot that cannot be appended is logged and the landing stands") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], opath[1400], spath[1400], qpath[1400];
        char logpath[1400], remote[64], outcome[8192], queue[8192];
        char log[65536];
        size_t outcome_len, queue_len, log_len;
        struct stat st;
        ASSERT(dlx_snapshot_start(&rig, "objectives_blocked", landdir,
                                  sizeof(landdir)));
        ASSERT(snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir) <
               (int)sizeof(opath));
        ASSERT(snprintf(spath, sizeof(spath), "%s/objectives.jsonl", landdir) <
               (int)sizeof(spath));
        ASSERT(snprintf(qpath, sizeof(qpath), "%s/queue.jsonl", landdir) <
               (int)sizeof(qpath));
        ASSERT(snprintf(logpath, sizeof(logpath), "%s/logs/land-1-a1.log",
                        landdir) < (int)sizeof(logpath));
        /* A directory where the snapshot file belongs: open() cannot append. */
        ASSERT(mkdir(spath, 0700) == 0);
        setenv("ZCL_LAND_PROOF_STUB", "pass", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "landed");
        ASSERT_STR_EQ(dlx_str(&c, "persist"), "");
        dlx_end(&c);
        ASSERT(dlx_origin_main(&rig, remote));
        ASSERT_STR_EQ(remote, rig.tip);
        ASSERT(dlx_slurp(opath, outcome, sizeof(outcome), &outcome_len));
        ASSERT(strstr(outcome, "\"state\":\"landed\"") != NULL);
        ASSERT(dlx_slurp(qpath, queue, sizeof(queue), &queue_len));
        ASSERT_EQ(queue_len, 0);
        ASSERT(stat(spath, &st) == 0 && S_ISDIR(st.st_mode));
        ASSERT(dlx_slurp(logpath, log, sizeof(log) - 1, &log_len));
        log[log_len] = '\0';
        ASSERT(strstr(log, "objectives snapshot not recorded for seq 1: "
                           "cannot append the snapshot line") != NULL);
        ASSERT(strstr(log, spath) != NULL);
        dlx_restore();
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_land_objectives_failed_outcome(void)
{
    int failures = 0;
    TEST("land: a failed outcome appends no objectives snapshot") {
        struct dlx_rig rig;
        struct dlx_call c;
        char landdir[1200], opath[1400], spath[1400], outcome[8192];
        size_t outcome_len;
        ASSERT(dlx_snapshot_start(&rig, "objectives_failed", landdir,
                                  sizeof(landdir)));
        ASSERT(snprintf(opath, sizeof(opath), "%s/outcomes.jsonl", landdir) <
               (int)sizeof(opath));
        ASSERT(snprintf(spath, sizeof(spath), "%s/objectives.jsonl", landdir) <
               (int)sizeof(spath));
        setenv("ZCL_LAND_PROOF_STUB", "fail", 1);
        dlx_begin(&c, "step");
        ASSERT(dlx_run(&c) && dlx_ok(&c));
        ASSERT_STR_EQ(dlx_str(&c, "state"), "failed");
        dlx_end(&c);
        ASSERT(dlx_slurp(opath, outcome, sizeof(outcome), &outcome_len));
        ASSERT(strstr(outcome, "\"state\":\"failed\"") != NULL);
        ASSERT(access(spath, F_OK) != 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

pid_t dlx_wait_child(pid_t child, int *status)
{
    pid_t waited;
    do { waited = waitpid(child, status, 0); } while (waited < 0 && errno == EINTR);
    return waited;
}

/* A publisher killed mid-push by the remote's post-receive hook leaves its
 * Git descendants running: the orphaned `git push` still reads the remote's
 * report and then updates the landing worktree's refs/remotes/origin/main.
 * A recovery step that starts before they exit races that ref update — its
 * own fetch cannot lock the ref, and the lander correctly answers
 * REMOTE_OBSERVATION_UNAVAILABLE (retryable) — so the case would be judging
 * scheduling, not recovery. The publisher child calls setsid() first, so
 * every process it started stays in its session; after reaping it, wait
 * until that session has no member left: exactly when its work has ended.
 * The group watchdog bounds a descendant that never exits. */
pid_t dlx_wait_publisher(pid_t publisher, int *status)
{
    pid_t waited = dlx_wait_child(publisher, status);
    while (waited == publisher &&
           zcl_devloop_process_session_members(publisher, 0) > 0) {
        struct timespec pause = { 0, 10 * 1000 * 1000L };
        (void)nanosleep(&pause, NULL); /* real-clock: other processes' exit */
    }
    return waited;
}

bool dlx_resume_after_death(void)
{
    struct dlx_call c;
    (void)alarm(30);
    for (unsigned retry = 0; retry < 100; ++retry) {
        dlx_begin(&c, "step");
        bool ran = dlx_run(&c);
        bool ok = ran && dlx_ok(&c) &&
            strcmp(dlx_str(&c, "state"), "landed") == 0;
        bool busy = ran && strcmp(dlx_err_code(&c), "STEP_BUSY") == 0;
        dlx_end(&c);
        if (!busy) return ok;
        struct timespec pause = { 0, 10 * 1000 * 1000L };
        (void)nanosleep(&pause, NULL); /* real-clock: STEP_BUSY is another process's flock; no fake-clock seam reaches its release. */
    }
    return false;
}

/* ── land outcomes stay visible in agent mail ────────────────────────────
 *
 * The land leaf reports queued/phase/outcome rows through the mail leaf so
 * agents learn results by pulling. A raw append once wrote rows the mail
 * parser could not read (no to/body, kind outside the mail set, land-queue
 * seq colliding with the outbox seq space): every pull skipped them while
 * the global cursor stood still. This test drives a real submit and pulls
 * the outcome back by tip. */

struct dlx_mail_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void dlx_mail_begin(struct dlx_mail_call *m)
{
    json_init(&m->input);
    json_set_object(&m->input);
    memset(&m->request, 0, sizeof(m->request));
    m->request.input = &m->input;
    m->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), "dev.agent.mail",
                                  NULL);
    zcl_command_reply_init(&m->reply, "zcl.agent_mail.v1");
}

static void dlx_mail_end(struct dlx_mail_call *m)
{
    zcl_command_reply_free(&m->reply);
    json_free(&m->input);
}

static bool dlx_mail_ok(const struct dlx_mail_call *m)
{
    return m->request.spec != NULL &&
        m->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static bool dlx_mail_post(const char *to, const char *kind, const char *body,
                          const char *ref, const char *from)
{
    struct dlx_mail_call m;
    bool ok;
    dlx_mail_begin(&m);
    ok = json_push_kv_str(&m.input, "action", "post") &&
         json_push_kv_str(&m.input, "to", to) &&
         json_push_kv_str(&m.input, "kind", kind) &&
         json_push_kv_str(&m.input, "body", body) &&
         json_push_kv_str(&m.input, "ref", ref) &&
         json_push_kv_str(&m.input, "from", from);
    if (ok)
        zcl_native_handle_dev_agent_mail(&m.request, &m.reply);
    ok = ok && dlx_mail_ok(&m);
    dlx_mail_end(&m);
    return ok;
}

static bool dlx_mail_str_eq(const struct json_value *obj, const char *key,
                            const char *want)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_STR && json_get_str(v) &&
        strcmp(json_get_str(v), want) == 0;
}

/* One pulled row is the wanted land note; records its seq. */
static bool dlx_mail_row_match(const struct json_value *row, const char *from,
                               const char *kind, const char *ref,
                               long long *seq)
{
    const struct json_value *v;
    if (!dlx_mail_str_eq(row, "from", from))
        return false;
    if (!dlx_mail_str_eq(row, "kind", kind))
        return false;
    if (!dlx_mail_str_eq(row, "ref", ref))
        return false;
    v = json_get(row, "seq");
    if (v && v->type == JSON_INT)
        *seq = json_get_int(v);
    return true;
}

/* One page's rows into the match accumulator. */
static void dlx_mail_page_scan(const struct json_value *rows, const char *from,
                               const char *kind, const char *ref,
                               long long *seq, bool *found)
{
    size_t n;
    if (!rows || rows->type != JSON_ARR)
        return;
    n = rows->num_children;
    for (size_t i = 0; i < n; i++) {
        if (dlx_mail_row_match(&rows->children[i], from, kind, ref, seq))
            *found = true;
    }
}

/* The token resuming the next page into *more. False when a further page
 * exists but its token does not fit: fail closed instead of re-reading
 * one page. */
static bool dlx_mail_advance(const struct zcl_command_reply *reply,
                             bool *more, char *since, size_t cap)
{
    const struct json_value *tok, *tr;
    tr = json_get(&reply->data, "truncated");
    *more = tr && tr->type == JSON_BOOL && json_get_bool(tr);
    if (!*more)
        return true;
    tok = json_get(&reply->data, "next_since");
    if (!tok || tok->type != JSON_STR || !json_get_str(tok) ||
        strlen(json_get_str(tok)) >= cap)
        return false;
    (void)snprintf(since, cap, "%s", json_get_str(tok));
    return true;
}

/* One pull page at `since`: sums its skipped count, scans its rows, and
 * advances the cursor. */
struct dlx_mail_page {
    bool ok;
    bool more;
    long long skipped;
};

static void dlx_mail_page(struct dlx_mail_page *pg, const char *since,
                          const char *from, const char *kind, const char *ref,
                          long long *seq, bool *found, char *next, size_t cap)
{
    struct dlx_mail_call m;
    const struct json_value *rows, *sk;
    pg->ok = false;
    pg->more = false;
    pg->skipped = 0;
    dlx_mail_begin(&m);
    pg->ok = json_push_kv_str(&m.input, "action", "pull") &&
             json_push_kv_str(&m.input, "since", since);
    if (pg->ok)
        zcl_native_handle_dev_agent_mail(&m.request, &m.reply);
    pg->ok = pg->ok && dlx_mail_ok(&m);
    if (!pg->ok) {
        dlx_mail_end(&m);
        return;
    }
    sk = json_get(&m.reply.data, "skipped");
    if (sk && sk->type == JSON_INT)
        pg->skipped = json_get_int(sk);
    rows = json_get(&m.reply.data, "rows");
    dlx_mail_page_scan(rows, from, kind, ref, seq, found);
    pg->ok = dlx_mail_advance(&m.reply, &pg->more, next, cap);
    dlx_mail_end(&m);
}

/* Drain every pull page following next_since. Sets *found when one row
 * matches from/kind/ref, *seq to that row's seq, and *skipped to the summed
 * skipped count across pages. */
static bool dlx_mail_find(const char *from, const char *kind, const char *ref,
                          long long *seq, long long *skipped, bool *found)
{
    char since[4096] = "0";
    char next[4096] = "0";
    *found = false;
    *skipped = 0;
    for (int page = 0; page < 64; page++) {
        struct dlx_mail_page pg;
        dlx_mail_page(&pg, since, from, kind, ref, seq, found, next,
                      sizeof(next));
        if (!pg.ok)
            return false;
        *skipped += pg.skipped;
        if (!pg.more)
            return true;
        (void)snprintf(since, sizeof(since), "%s", next);
    }
    return false;
}

static bool dlx_mail_outcome_found(const char *tip)
{
    long long seq = -1, skipped = -1;
    bool found = false;
    return dlx_mail_find("dev.land", "note", tip, &seq, &skipped, &found) &&
           found && seq > 0 && skipped == 0;
}

int test_dev_land_outcome_visible_in_mail(void)
{
    int failures = 0;
    TEST("land: a submitted outcome posts through the mail leaf and pulls back by tip") {
        struct dlx_rig rig;
        struct dlx_call c;
        long long seq = -1, skipped = -1;
        bool found = false;
        dlx_isolate("mailvisible");
        ASSERT(dlx_rig_make(&rig, "mailvisible_rig"));
        /* The mail dir pre-exists on every real host (receiver/steer
         * activity); establish it here through the mail leaf itself, the
         * way production does. */
        ASSERT(dlx_mail_post("*", "note", "seed", "seed", "test"));
        setenv("ZCL_LAND_PROOF_STUB", "running", 1);
        setenv("ZCL_LAND_ALLOW_UNSIGNED", "1", 1);
        dlx_submit(&c, &rig, rig.tip);
        ASSERT(dlx_run(&c));
        ASSERT(dlx_ok(&c));
        dlx_end(&c);
        ASSERT(dlx_mail_find("dev.land", "note", rig.tip, &seq, &skipped,
                             &found));
        ASSERT(found);
        /* Mail-allocated seq after the seed row, never the land queue's
         * own seq 1 colliding with the outbox seq space. */
        ASSERT_EQ(seq, 2);
        /* Nothing in the store is skipped as malformed: every row parses. */
        ASSERT_EQ(skipped, 0);
        dlx_restore();
        PASS();
    }
_test_next:;
    return failures;
}

#endif /* !defined(_WIN32) */
