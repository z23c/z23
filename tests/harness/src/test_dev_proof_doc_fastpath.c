/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Prove fail-closed docs and assets admission on real Git commits. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "dev_proof.h"
#include "base/safe_alloc.h"
#include "dev_proof_doc_fastpath.h"
#include "devloop.h"
#include "util/spawn.h"

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>

#define DDF_FIXTURE_PATH (PATH_MAX - 128)

enum ddf_change_kind {
    DDF_REGULAR,
    DDF_EXECUTABLE,
    DDF_SYMLINK,
    DDF_DELETE,
};

struct ddf_fixture {
    char root[DDF_FIXTURE_PATH];
    char base[65];
    char local[65];
    char reason[256];
};

static bool ddf_git(const char *root, char *out, size_t cap,
                    const char *const args[])
{
    const char *argv[24] = {
        "/usr/bin/git", "-C", root, "-c", "user.name=Fixture",
        "-c", "user.email=fixture@example.invalid", "-c",
        "commit.gpgsign=false",
    };
    size_t used = 9;
    for (size_t i = 0; args[i]; ++i) {
        if (used + 1 >= sizeof(argv) / sizeof(argv[0])) return false;
        argv[used++] = args[i];
    }
    argv[used] = NULL;
    unsigned char bytes[256];
    void *capture = out ? (void *)out : (void *)bytes;
    size_t capture_cap = out ? cap : sizeof(bytes);
    if (!capture_cap) return false;
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(
        argv, capture, capture_cap, 30000, &observed);
    if (!result.ok) {
        fprintf(stderr, "doc fastpath fixture git: %s\n", result.message);
        return false;
    }
    if (observed.output_len >= capture_cap) return false;
    char *text = capture;
    text[observed.output_len] = 0;
    while (observed.output_len &&
           (text[observed.output_len - 1] == '\n' ||
            text[observed.output_len - 1] == '\r'))
        text[--observed.output_len] = 0;
    return true;
}

static bool ddf_full_path(char *out, size_t cap, const char *root,
                          const char *relative)
{
    int n = snprintf(out, cap, "%s/%s", root, relative);
    return n > 0 && (size_t)n < cap;
}

static bool ddf_parents(const char *path)
{
    char copy[PATH_MAX];
    if (strlen(path) >= sizeof(copy)) return false;
    memcpy(copy, path, strlen(path) + 1);
    for (char *p = copy + 1; *p; ++p) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(copy, 0700) != 0 && errno != EEXIST) return false;
        *p = '/';
    }
    return true;
}

static bool ddf_write(const char *root, const char *relative,
                      const void *bytes, size_t len)
{
    char path[PATH_MAX];
    if (!ddf_full_path(path, sizeof(path), root, relative) ||
        !ddf_parents(path)) return false;
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fwrite(bytes, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool ddf_commit(const struct ddf_fixture *fixture, const char *message,
                       char oid[65])
{
    return ddf_git(fixture->root, NULL, 0,
                   (const char *const[]){"add", "-A", NULL}) &&
           ddf_git(fixture->root, NULL, 0,
                   (const char *const[]){
                       "commit", "--allow-empty", "-q", "-m", message, NULL,
                   }) &&
           ddf_git(fixture->root, oid, 65,
                   (const char *const[]){"rev-parse", "HEAD", NULL}) &&
           strlen(oid) == 40;
}

static bool ddf_open(struct ddf_fixture *fixture, const char *tag,
                     const char *path, const void *before, size_t before_len,
                     const char *reference_path, const char *reference)
{
    memset(fixture, 0, sizeof(*fixture));
    test_make_tmpdir(fixture->root, sizeof(fixture->root),
                     "dev_proof_doc_fastpath", tag);
    if (!ddf_git(fixture->root, NULL, 0,
                 (const char *const[]){"init", "-q", "-b", "main", NULL}))
        return false;
    if (before && !ddf_write(fixture->root, path, before, before_len))
        return false;
    if (reference_path &&
        !ddf_write(fixture->root, reference_path, reference, strlen(reference)))
        return false;
    return ddf_commit(fixture, "base", fixture->base);
}

static bool ddf_change(struct ddf_fixture *fixture, const char *path,
                       const void *after, size_t after_len,
                       enum ddf_change_kind kind)
{
    char full[PATH_MAX];
    if (!ddf_full_path(full, sizeof(full), fixture->root, path) ||
        !ddf_parents(full)) return false;
    if (kind == DDF_DELETE) {
        if (unlink(full) != 0) return false;
    } else if (kind == DDF_SYMLINK) {
        if (symlink(after, full) != 0) return false;
    } else {
        if (!ddf_write(fixture->root, path, after, after_len)) return false;
        if (kind == DDF_EXECUTABLE && chmod(full, 0755) != 0) return false;
    }
    return ddf_commit(fixture, "local", fixture->local);
}

static bool ddf_admit(struct ddf_fixture *fixture, const char *base,
                      const char *local)
{
    return zcl_dev_proof_doc_fastpath_diff_admit(
        fixture->root, base, local, fixture->reason, sizeof(fixture->reason));
}

static bool ddf_target(bool diff, bool docs, bool universal, bool consensus,
                       bool sealed, size_t tests, const char *expected)
{
    const char *target = zcl_dev_proof_doc_fastpath_lint_target(
        diff, docs, universal, consensus, sealed, tests);
    return strcmp(target, expected) == 0 &&
        zcl_dev_proof_test_lint_targets_are_full(target) ==
            (strcmp(expected, "lint") == 0);
}

static bool ddf_lint_argv(const char *logs, const char *target)
{
    const char *argv[PROOF_LINT_ARGV_CAP];
    char timing[PATH_MAX];
    if (!zcl_dev_proof_lint_argv_prepare(logs, "-j2", timing, sizeof(timing),
                                        argv, PROOF_LINT_ARGV_CAP, target))
        return false;
    bool full = zcl_dev_proof_test_lint_targets_are_full(target);
    if (!strcmp(target, "lint-land"))
        return full && !strcmp(argv[6], "ZCL_PROOF_FULL_LINT=1") &&
               !strcmp(argv[7], target) && !argv[8];
    if (!strcmp(target, ZCL_DEV_PROOF_COMMONS_LINT))
        return !full && !strcmp(argv[6], target) && !argv[7];
    return strcmp(argv[0], "env") == 0 &&
        (!full || strcmp(argv[1], "ZCL_LINT_TU_CACHE=0") == 0) &&
        strcmp(argv[full ? 6 : 5], target) == 0 &&
        argv[full ? 7 : 6] == NULL;
}

static bool ddf_base_observe(void *ctx, const char *root, const char *base,
                             char source_id[65])
{
    (void)ctx;
    char head[65], why[256];
    struct dev_source_record source = {0};
    if (!ddf_git(root, head, sizeof(head),
                 (const char *const[]){"rev-parse", "HEAD", NULL}) ||
        strcmp(head, base) != 0)
        return false;
    if (!zcl_dev_source_identity_capture(root, &source, why, sizeof(why))) {
        fprintf(stderr, "docs fastpath fixture source capture: %s\n", why);
        return false;
    }
    memcpy(source_id, source.source_id, sizeof(source.source_id));
    return true;
}

static bool ddf_copy_source_identity(const char *root)
{
    char path[PATH_MAX];
    if (!ddf_full_path(path, sizeof(path), root, "tools/dev/source-identity.sh") ||
        !ddf_parents(path))
        return false;
    const char *argv[] = {"cp", "tools/dev/source-identity.sh", path, NULL};
    unsigned char output[1024];
    struct zcl_spawn_binary_observation observed = {0};
    return zcl_spawn_capture_binary(argv, output, sizeof(output), 30000,
                                   &observed).ok && chmod(path, 0755) == 0;
}

static bool ddf_producer_fixture(struct ddf_fixture *fixture, char root[PATH_MAX],
                                  char producer[65], char candidate[65])
{
    static const char path[] = "docs/assets/fastpath-fixture.jpg";
    static const char ignore[] = "/.codeindex/\n";
    return ddf_open(fixture, "producer", path, "a", 1, NULL, NULL) &&
        realpath(fixture->root, root) &&
        ddf_copy_source_identity(root) &&
        ddf_write(root, ".gitignore", ignore, sizeof(ignore) - 1) &&
        ddf_commit(fixture, "source identity helper", fixture->base) &&
        ddf_base_observe(NULL, root, fixture->base, producer) &&
        ddf_change(fixture, path, "b", 1, DDF_REGULAR) &&
        ddf_base_observe(NULL, root, fixture->local, candidate);
}

static bool ddf_producer_case(void)
{
    struct ddf_fixture fixture;
    char producer[65], base[65], candidate[65], root[PATH_MAX];
    bool ok = ddf_producer_fixture(&fixture, root, producer, candidate);
    bool diff = ok && ddf_admit(&fixture, fixture.base, fixture.local);
    if (ok && !diff) fprintf(stderr, "docs fastpath fixture diff: %s\n", fixture.reason);
    bool planned = diff &&
        zcl_dev_proof_doc_fastpath_preplan(root, fixture.base, fixture.local) &&
        !zcl_dev_proof_doc_fastpath_preplan(root, fixture.local, fixture.base);
    bool observed = planned &&
        zcl_dev_proof_doc_fastpath_base_observe(root, root,
            fixture.base, ddf_base_observe, NULL, base);
    bool matched = false;
    if (observed) {
        matched = zcl_dev_proof_doc_fastpath_base_matches(diff, base, producer) &&
            !zcl_dev_proof_doc_fastpath_base_matches(diff, base, candidate);
    }
    bool lint_argv = matched && ddf_lint_argv(root, ZCL_DEV_PROOF_DOC_LINT) &&
                    ddf_lint_argv(root, "lint-land") &&
                    ddf_lint_argv(root, ZCL_DEV_PROOF_COMMONS_LINT) &&
                    ddf_lint_argv(root, "lint");
    if (!lint_argv)
        fprintf(stderr, "docs fastpath fixture: setup=%d plan=%d base=%d match=%d\n",
                ok, planned, observed, matched);
    (void)test_rm_rf_recursive(fixture.root);
    return lint_argv;
}

static bool ddf_admit_case(const char *tag, const char *path,
                           const void *before, size_t before_len,
                           const void *after, size_t after_len,
                           enum ddf_change_kind kind)
{
    struct ddf_fixture fixture;
    bool ok = ddf_open(&fixture, tag, path, before, before_len, NULL, NULL);
    if (ok) ok = ddf_change(&fixture, path, after, after_len, kind);
    bool admitted = ok && ddf_admit(&fixture, fixture.base, fixture.local);
    bool clear_reason = admitted && !fixture.reason[0];
    bool empty_refused = admitted &&
        !ddf_admit(&fixture, fixture.base, fixture.base) &&
        !strcmp(fixture.reason, "diff_entry_count_refused");
    if (!admitted || !clear_reason || !empty_refused)
        fprintf(stderr, "doc fastpath admission %s failed: %s\n", tag,
                fixture.reason);
    (void)test_rm_rf_recursive(fixture.root);
    return admitted && clear_reason && empty_refused;
}

static bool ddf_refusal_case(const char *tag, const char *path,
                             enum ddf_change_kind kind,
                             const char *expected_reason)
{
    static const char after[] = "local\n";
    struct ddf_fixture fixture;
    bool ok = ddf_open(&fixture, tag, path, NULL, 0, NULL, NULL);
    const void *change = kind == DDF_SYMLINK ? (const void *)"target.md" : after;
    size_t change_len = kind == DDF_SYMLINK ? 0 : sizeof(after) - 1;
    if (ok) ok = ddf_change(&fixture, path, change, change_len, kind);
    bool diff = ok && ddf_admit(&fixture, fixture.base, fixture.local);
    const char *source = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    bool refused = ok && !diff &&
                   !zcl_dev_proof_doc_fastpath_base_matches(diff, source, source) &&
                   ddf_target(diff, true, false, false, false, 0, "lint") &&
                   strstr(fixture.reason, expected_reason) != NULL;
    if (!refused)
        fprintf(stderr, "doc fastpath refusal %s failed: %s\n", tag,
                fixture.reason);
    (void)test_rm_rf_recursive(fixture.root);
    return refused;
}

static bool ddf_reference_case(const char *tag, const char *reference_path,
                               const char *reference)
{
    static const char path[] = "docs/foo.md";
    static const char before[] = "base\n";
    static const char after[] = "local\n";
    struct ddf_fixture fixture;
    bool ok = ddf_open(&fixture, tag, path, before, sizeof(before) - 1,
                       reference_path, reference);
    if (ok) ok = ddf_change(&fixture, path, after, sizeof(after) - 1,
                            DDF_REGULAR);
    bool diff = ok && ddf_admit(&fixture, fixture.base, fixture.local);
    const char *source = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    bool refused = ok && !diff &&
                   !zcl_dev_proof_doc_fastpath_base_matches(diff, source, source) &&
                   ddf_target(diff, true, false, false, false, 0, "lint") &&
                   !strcmp(fixture.reason, "code_reference:docs/foo.md");
    if (!refused)
        fprintf(stderr, "doc fastpath reference %s failed: %s\n", tag,
                fixture.reason);
    (void)test_rm_rf_recursive(fixture.root);
    return refused;
}

static bool ddf_too_many_refused(void)
{
    static const char text[] = "asset\n";
    struct ddf_fixture fixture;
    bool ok = ddf_open(&fixture, "too_many", "unused", NULL, 0, NULL, NULL);
    for (size_t i = 0; ok && i < 65; ++i) {
        char path[64];
        int n = snprintf(path, sizeof(path), "docs/asset_%02zu.txt", i);
        ok = n > 0 && (size_t)n < sizeof(path) &&
             ddf_write(fixture.root, path, text, sizeof(text) - 1);
    }
    if (ok) ok = ddf_commit(&fixture, "local", fixture.local);
    bool refused = ok && !ddf_admit(&fixture, fixture.base, fixture.local) &&
                   !strcmp(fixture.reason, "diff_entry_count_refused");
    if (!refused)
        fprintf(stderr, "doc fastpath entry limit failed: %s\n", fixture.reason);
    (void)test_rm_rf_recursive(fixture.root);
    return refused;
}

#define DDF_PACKAGES "contexts/commons/packages/"
#define DDF_FOO DDF_PACKAGES "zfoo/src/zfoo.c"
#define DDF_MATH DDF_PACKAGES "zmath/src/zmath.c"

static bool ddf_select(const struct ddf_fixture *f, const struct zcl_dev_proof_changed_set *set,
                       struct zcl_devloop_plan *plan, const char *expected)
{
    const char *target = zcl_dev_proof_lint_target(f->root, f->base, f->local,
                                                   set, false, plan, 1);
    if (strcmp(target, expected))
        fprintf(stderr, "Commons lint: expected %s, got %s\n", expected, target);
    return !strcmp(target, expected);
}

static bool ddf_train_selection(const struct ddf_fixture *f,
                                const struct zcl_dev_proof_changed_set *set,
                                size_t rows, bool admit)
{
    if (set->count != rows) return false;
    if (!admit) return set->structural_path && !set->fresh_count;
    /* Compare against the first complete package in Git path order. */
    struct zcl_dev_proof_changed_set one = *set;
    one.count = one.current_count = one.fresh_count = 7;
    char selector[8192], baseline[8192], gated[PROOF_HOST_GATED_MAX];
    uint32_t selected = 0, expected = 0;
    bool universal = true;
    bool ok = set->fresh_count == rows && !set->structural_path &&
        zcl_dev_proof_test_changed_set_selector(&one, f->root, baseline, sizeof(baseline),
            &expected, &universal, gated, sizeof(gated)) && !universal &&
        zcl_dev_proof_test_changed_set_selector(set, f->root, selector, sizeof(selector),
            &selected, &universal, gated, sizeof(gated));
    fprintf(stderr, "Commons train rows=%zu fresh=%zu universal=%d groups=%u single=%u\n",
            rows, set->fresh_count, universal, (unsigned)selected, (unsigned)expected);
    return ok && !universal && selected == expected && !strcmp(selector, baseline) &&
        strstr(selector, "test_commons_package_tests") && strstr(selector, "test_zcode_verify");
}

static bool ddf_commons_plan(const struct ddf_fixture *f, bool admit, size_t rows)
{
    char scratch[PATH_MAX], why[256] = {0};
    struct zcl_dev_proof_changed_set set = {0};
    struct zcl_devloop_plan *plan = zcl_calloc(1, sizeof(*plan), "commons test plan");
    bool ok = plan && ddf_full_path(scratch, sizeof(scratch), f->root, "diff") &&
        zcl_dev_proof_changed_set_capture(f->root, f->base, f->local, scratch,
                                          NULL, &set, why, sizeof(why));
    if (!ok) fprintf(stderr, "Commons capture: %s\n", why);
    if (ok && rows) ok = ddf_train_selection(f, &set, rows, admit);
    if (ok) ok = ddf_select(f, &set, plan, admit ? "lint-commons-proof" : "lint-land");
    if (ok && admit) {
        plan->closure_universal = true;
        ok = ddf_select(f, &set, plan, "lint-land");
        plan->closure_universal = false;
        plan->consensus_risk = true;
        ok = ok && ddf_select(f, &set, plan, "lint-land");
        plan->consensus_risk = false;
        plan->sealed_core = true;
        ok = ok && ddf_select(f, &set, plan, "lint-land");
        plan->sealed_core = false;
        plan->docs_only = true;
        ok = ok && !strcmp(zcl_dev_proof_lint_target(f->root, f->base, f->local,
                              NULL, true, plan, 0), "lint-docs-proof");
    }
    free(plan);
    zcl_dev_proof_changed_set_release(&set);
    return ok;
}

static bool ddf_commons_case(const char *path, const char *content,
                             enum ddf_change_kind kind, bool mixed, bool admit)
{
    struct ddf_fixture f;
    bool ok = ddf_open(&f, "commons", DDF_MATH, "old\n", 4, NULL, NULL) &&
        (!mixed || ddf_write(f.root, "Makefile", "all:\n", 5)) &&
        ddf_change(&f, path, content, strlen(content), kind) &&
        ddf_commons_plan(&f, admit, 0);
    (void)test_rm_rf_recursive(f.root);
    return ok;
}

static bool ddf_write_packages(const char *root, size_t rows)
{
    static const char *const files[] = {
        "LICENSE", "README.md", "app/main.c", "include/z%02u/z%02u.h",
        "src/z%02u.c", "tests/test_z%02u.c", "zcode-package.json",
    };
    for (unsigned i = 0; rows; i++) {
        for (size_t j = 0; rows && j < sizeof(files) / sizeof(*files); j++, rows--) {
            char path[128], tail[64], text[64];
            int n = snprintf(tail, sizeof(tail), files[j], i, i);
            if (n < 0 || (size_t)n >= sizeof(tail)) return false;
            n = snprintf(path, sizeof(path), DDF_PACKAGES "z%02u/%s", i, tail);
            if (n < 0 || (size_t)n >= sizeof(path)) return false;
            n = snprintf(text, sizeof(text), "#include \"z%02u/z%02u.h\"\n", i, i);
            if (n <= 0 || (size_t)n >= sizeof(text) ||
                !ddf_write(root, path, text, j == 4 ? (size_t)n : 0)) return false;
        }
    }
    return true;
}

static bool ddf_commons_wave(void)
{
    struct ddf_fixture f;
    bool ok = ddf_open(&f, "wave", DDF_MATH, "old\n", 4, NULL, NULL) &&
        ddf_write_packages(f.root, 1050) && ddf_commit(&f, "wave", f.local) &&
        ddf_commons_plan(&f, true, 1050);
    ok = ok && ddf_write_packages(f.root, 2049) && ddf_commit(&f, "overflow", f.local) &&
        ddf_commons_plan(&f, false, 2049);
    (void)test_rm_rf_recursive(f.root);
    /* The same wave must fall back when just one non-source file is executable. */
    if (!ok) return false;
    ok = ddf_open(&f, "mode", DDF_MATH, "old\n", 4, NULL, NULL) &&
        ddf_write_packages(f.root, 154) && ddf_commit(&f, "wave", f.local) &&
        ddf_commons_plan(&f, true, 0) &&
        ddf_change(&f, DDF_PACKAGES "z21/README.md", "", 0, DDF_EXECUTABLE) &&
        ddf_commons_plan(&f, false, 0);
    (void)test_rm_rf_recursive(f.root);
    return ok;
}

static bool ddf_commons_capture_fresh(const struct ddf_fixture *f, bool want_fresh)
{
    char scratch[PATH_MAX], why[256] = {0};
    struct zcl_dev_proof_changed_set set = {0};
    bool ok = ddf_full_path(scratch, sizeof(scratch), f->root, "diff") &&
        zcl_dev_proof_changed_set_capture(f->root, f->base, f->local, scratch,
                                          NULL, &set, why, sizeof(why));
    if (ok)
        ok = want_fresh ? (set.fresh_count == set.count && !set.structural_path)
                        : (set.structural_path != NULL && set.fresh_count == 0);
    zcl_dev_proof_changed_set_release(&set);
    return ok;
}

static bool ddf_commons_refuse_inc(const char *tag, const char *outside,
                                   const char *added)
{
    struct ddf_fixture f;
    bool ok = ddf_open(&f, tag, DDF_MATH, "old\n", 4, "engine/inc.c", outside) &&
        ddf_change(&f, added, "int x;\n", 7, DDF_REGULAR) &&
        ddf_commons_capture_fresh(&f, false);
    (void)test_rm_rf_recursive(f.root);
    return ok;
}

static bool ddf_commons_slashed_leaf(void)
{
    struct ddf_fixture f;
    /* Unrelated slashed path in Makefile must NOT force universal proof on src/sha3.c. */
    bool ok = ddf_open(&f, "slash_ok", DDF_MATH, "old\n", 4,
                       "Makefile", "SRC = platform/modules/sha3/src/sha3.c\n") &&
        ddf_change(&f, DDF_PACKAGES "zcell/src/sha3.c", "int f(void){return 1;}\n", 23,
                   DDF_REGULAR) &&
        ddf_commons_capture_fresh(&f, true);
    (void)test_rm_rf_recursive(f.root);
    if (!ok) return false;
    /* Canonical single-file package also hits lint-commons-proof despite slashed path match. */
    ok = ddf_open(&f, "slash_lint", DDF_MATH, "old\n", 4,
                  "Makefile", "SRC = platform/modules/foo/src/zcell.c\n") &&
        ddf_change(&f, DDF_PACKAGES "zcell/src/zcell.c", "int f(void){return 1;}\n", 23,
                   DDF_REGULAR) &&
        ddf_commons_plan(&f, true, 0);
    (void)test_rm_rf_recursive(f.root);
    if (!ok) return false;
    /* Bare, relative, and canonical <pkg>/<hdr>.h includes outside packages/ must refuse. */
    return ddf_commons_refuse_inc("quote_ref", "#include \"sha3.c\"\n",
                                  DDF_PACKAGES "zcell/src/sha3.c") &&
           ddf_commons_refuse_inc("angle_ref", "#include <internal.h>\n",
                                  DDF_PACKAGES "zcell/src/internal.h") &&
           ddf_commons_refuse_inc("dot_ref", "#include \"./sha3.c\"\n",
                                  DDF_PACKAGES "zcell/src/sha3.c") &&
           ddf_commons_refuse_inc("rel_ref", "#include \"src/sha3.c\"\n",
                                  DDF_PACKAGES "zcell/src/sha3.c") &&
           ddf_commons_refuse_inc("pkg_q_ref", "#include \"zcell/zcell.h\"\n",
                                  DDF_PACKAGES "zcell/include/zcell/zcell.h") &&
           ddf_commons_refuse_inc("pkg_a_ref", "#include <zcell/zcell.h>\n",
                                  DDF_PACKAGES "zcell/include/zcell/zcell.h") &&
           ddf_commons_refuse_inc("nested_ref", "#if __has_include(<zcell/sub/a.h>)\n#endif\n",
                                  DDF_PACKAGES "zcell/include/zcell/sub/a.h");
}

static int ddf_test_commons(void)
{
    int failures = 0;
    TEST("Commons proof requires only fresh isolated non-executable additions") {
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        bool ok = ddf_commons_wave() && ddf_commons_slashed_leaf() &&
            ddf_commons_case(DDF_FOO, "#include <locale.h>\n", DDF_REGULAR, false, true) &&
            ddf_commons_case(DDF_FOO, "#include <stdint.h>\n", DDF_REGULAR, false, true) &&
            ddf_commons_case(DDF_MATH, "new\n", DDF_REGULAR, false, false) &&
            ddf_commons_case(DDF_MATH, "", DDF_DELETE, false, false) &&
            ddf_commons_case(DDF_PACKAGES "zmath/README.md", "new\n", DDF_REGULAR, false, false) &&
            ddf_commons_case(DDF_FOO, "new\n", DDF_REGULAR, true, false) &&
            ddf_commons_case(DDF_FOO, "main.c", DDF_SYMLINK, false, false) &&
            ddf_commons_case(DDF_FOO, "new\n", DDF_EXECUTABLE, false, false) &&
            ddf_commons_case(DDF_FOO, "#include \"../../zmath/src/zmath.c\"\n", DDF_REGULAR, false, false) &&
            ddf_commons_case(DDF_FOO, "#include HEADER\n", DDF_REGULAR, false, false);
        ASSERT(unsetenv("ZCL_DEVLOOP_TEST_PROCESS") == 0);
        ASSERT(ok);
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_plan(void)
{
    int failures = 0;
    TEST("docs fastpath plan requires docs-only zero-test impact") {
        ASSERT(zcl_dev_proof_doc_fastpath_plan_admit(
            true, false, false, false, 0));
        ASSERT(!zcl_dev_proof_doc_fastpath_plan_admit(
            false, false, false, false, 0));
        ASSERT(!zcl_dev_proof_doc_fastpath_plan_admit(
            true, true, false, false, 0));
        ASSERT(!zcl_dev_proof_doc_fastpath_plan_admit(
            true, false, true, false, 0));
        ASSERT(!zcl_dev_proof_doc_fastpath_plan_admit(
            true, false, false, true, 0));
        ASSERT(!zcl_dev_proof_doc_fastpath_plan_admit(
            true, false, false, false, 1));
        ASSERT(ddf_target(true, true, false, false, false, 0, "lint-docs-proof"));
        ASSERT(ddf_target(false, true, false, false, false, 0, "lint"));
        ASSERT(ddf_target(true, false, false, false, false, 0, "lint"));
        ASSERT(ddf_target(true, true, true, false, false, 0, "lint"));
        ASSERT(ddf_target(true, true, false, true, false, 0, "lint"));
        ASSERT(ddf_target(true, true, false, false, true, 0, "lint"));
        ASSERT(ddf_target(true, true, false, false, false, 1, "lint"));
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_base_producer(void)
{
    int failures = 0;
    TEST("docs fastpath qualifies the observed base source only") {
        ASSERT(setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        bool qualified = ddf_producer_case();
        ASSERT(unsetenv("ZCL_DEVLOOP_TEST_PROCESS") == 0);
        ASSERT(qualified);
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_regular_admissions(void)
{
    static const char md_before[] = "# Base\n";
    static const char md_after[] = "# Local\n";
    static const unsigned char jpg_before[] = {0xff, 0xd8, 0xff, 0xd9};
    static const unsigned char jpg_after[] = {0xff, 0xd8, 0xff, 0xe0, 0xd9};
    static const char txt[] = "text\n";
    int failures = 0;
    TEST("docs fastpath admits unreferenced regular docs and assets") {
        ASSERT(ddf_admit_case("markdown", "docs/guide.md",
            md_before, sizeof(md_before) - 1,
            md_after, sizeof(md_after) - 1, DDF_REGULAR));
        ASSERT(ddf_admit_case("jpeg", "docs/image.jpg",
            jpg_before, sizeof(jpg_before), jpg_after, sizeof(jpg_after),
            DDF_REGULAR));
        ASSERT(ddf_admit_case("addition", "docs/new.txt",
            NULL, 0, txt, sizeof(txt) - 1, DDF_REGULAR));
        ASSERT(ddf_admit_case("deletion", "docs/old.txt",
            txt, sizeof(txt) - 1, NULL, 0, DDF_DELETE));
        ASSERT(ddf_admit_case("github", ".github/CONTRIBUTING.md",
            md_before, sizeof(md_before) - 1,
            md_after, sizeof(md_after) - 1, DDF_REGULAR));
        ASSERT(ddf_admit_case("readme", "README.md",
            md_before, sizeof(md_before) - 1,
            md_after, sizeof(md_after) - 1, DDF_REGULAR));
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_path_refusals(void)
{
    static const struct {
        const char *tag;
        const char *path;
    } cases[] = {
        {"chtml", "docs/view.chtml"},
        {"ccss", "docs/site.ccss"},
        {"shell", "docs/install.sh"},
        {"source", "docs/embedded.c"},
        {"cards", "docs/work/cards.jsonl"},
        {"workflow", ".github/workflows/ci.yml"},
    };
    int failures = 0;
    TEST("docs fastpath refuses denied paths and extensions") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
            ASSERT(ddf_refusal_case(cases[i].tag, cases[i].path,
                                    DDF_REGULAR, "path_hard_denied"));
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_mode_refusals(void)
{
    int failures = 0;
    TEST("docs fastpath refuses executable and symlink modes") {
        ASSERT(ddf_refusal_case("executable", "docs/run.sh",
            DDF_EXECUTABLE, "diff_mode_or_status_refused"));
        ASSERT(ddf_refusal_case("symlink", "docs/link.md",
            DDF_SYMLINK, "diff_mode_or_status_refused"));
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_reference_refusals(void)
{
    int failures = 0;
    TEST("docs fastpath refuses code, build and test references") {
        ASSERT(ddf_reference_case("embed", "src/embed.c",
            "#embed \"docs/foo.md\"\n"));
        ASSERT(ddf_reference_case("basename", "src/embed.c",
            "#embed \"foo.md\"\n"));
        ASSERT(ddf_reference_case("test-open", "tests/read.c",
            "void *f(void) { return fopen(\"docs/foo.md\", \"r\"); }\n"));
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_entry_limit(void)
{
    int failures = 0;
    TEST("docs fastpath refuses more than 64 changed entries") {
        ASSERT(ddf_too_many_refused());
        PASS();
    }
_test_next:;
    return failures;
}

static int ddf_test_generation_checkout_lease(void)
{
    int failures = 0;
    struct ddf_fixture fixture;
    TEST("proof checkout renews an idle generation before precheck") {
        char generation[PATH_MAX];
        struct stat before, after;
        const struct timespec idle[2] = {{.tv_sec = 1}, {.tv_sec = 1}};
        ASSERT(ddf_open(&fixture, "checkout_lease", NULL, NULL, 0, NULL, NULL));
        ASSERT(ddf_full_path(generation, sizeof(generation), fixture.root,
                             ".z23p/0123456789abcdef0123456789abcdef"));
        ASSERT(ddf_git(fixture.root, NULL, 0, (const char *const[]){
            "worktree", "add", "--detach", generation, fixture.base, NULL,
        }));
        ASSERT(utimensat(AT_FDCWD, generation, idle, AT_SYMLINK_NOFOLLOW) == 0);
        ASSERT(stat(generation, &before) == 0 && before.st_mtime == 1);
        ASSERT(zcl_dev_proof_test_generation_checkout(
            fixture.root, generation, fixture.base, fixture.reason,
            sizeof(fixture.reason)));
        ASSERT(stat(generation, &after) == 0);
        ASSERT(after.st_ino == before.st_ino && after.st_mtime > before.st_mtime);
        ASSERT(test_rm_rf_recursive(fixture.root) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static const uint8_t k_cfp_zero32[32] = {0};

static bool cfp_write_pkg_meta(const char *root, const char *pkg)
{
    char p_json[256], p_hdr[256], p_rdm[256], c_json[256];
    int n0 = snprintf(p_json, sizeof(p_json),
                      "contexts/commons/packages/%s/zcode-package.json", pkg);
    int n1 = snprintf(p_hdr, sizeof(p_hdr),
                      "contexts/commons/packages/%s/include/%s/%s.h", pkg, pkg, pkg);
    int n2 = snprintf(p_rdm, sizeof(p_rdm),
                      "contexts/commons/packages/%s/README.md", pkg);
    int nc = snprintf(c_json, sizeof(c_json),
                      "{\"name\":\"%s\",\"include\":\"include/%s/\","
                      "\"dependencies\":[]}\n", pkg, pkg);
    bool fit = n0 > 0 && (size_t)n0 < sizeof(p_json) &&
               n1 > 0 && (size_t)n1 < sizeof(p_hdr) &&
               n2 > 0 && (size_t)n2 < sizeof(p_rdm) &&
               nc > 0 && (size_t)nc < sizeof(c_json);
    if (!fit) return false;
    static const char hdr[] = "int fn(void);\n";
    static const char rdm[] = "# pkg\n";
    return ddf_write(root, p_json, c_json, (size_t)nc) &&
           ddf_write(root, p_hdr, hdr, sizeof(hdr) - 1) &&
           ddf_write(root, p_rdm, rdm, sizeof(rdm) - 1);
}

static bool cfp_write_pkg(const char *root, const char *pkg, const char *body)
{
    char p_src[256], p_tst[256], c_src[256], c_tst[256];
    int n0 = snprintf(p_src, sizeof(p_src),
                      "contexts/commons/packages/%s/src/%s.c", pkg, pkg);
    int n1 = snprintf(p_tst, sizeof(p_tst),
                      "contexts/commons/packages/%s/tests/test_%s.c", pkg, pkg);
    int n2 = snprintf(c_src, sizeof(c_src),
                      "#include \"%s/%s.h\"\nint %s_fn(void) { return %s; }\n",
                      pkg, pkg, pkg, body);
    int n3 = snprintf(c_tst, sizeof(c_tst),
                      "#include \"%s/%s.h\"\nint main(void) { return %s_fn(); }\n",
                      pkg, pkg, pkg);
    bool fit = n0 > 0 && (size_t)n0 < sizeof(p_src) &&
               n1 > 0 && (size_t)n1 < sizeof(p_tst) &&
               n2 > 0 && (size_t)n2 < sizeof(c_src) &&
               n3 > 0 && (size_t)n3 < sizeof(c_tst);
    if (!fit) return false;
    return cfp_write_pkg_meta(root, pkg) &&
           ddf_write(root, p_src, c_src, (size_t)n2) &&
           ddf_write(root, p_tst, c_tst, (size_t)n3);
}

static bool cfp_single_report_ok(const struct zcl_commons_fastpath_report *r1,
                                 const struct zcl_commons_fastpath_report *r2)
{
    if (r1->pkg_count != 1 || strcmp(r1->pkgs[0].name, "zdemo") != 0)
        return false;
    if (r1->pkgs[0].file_count != 5 || r1->has_external_consumers)
        return false;
    if (memcmp(r1->pkgs[0].content_root, k_cfp_zero32, 32) == 0 ||
        memcmp(r1->cone_root, k_cfp_zero32, 32) == 0)
        return false;
    return memcmp(r1, r2, sizeof(*r1)) == 0 &&
           zcl_dev_proof_commons_fastpath_plan_admit(r1, false, false, false);
}

static bool cfp_verify_mutation(struct ddf_fixture *fx,
                                const struct zcl_commons_fastpath_report *r1,
                                const uint8_t bsid[32], const uint8_t proot[32],
                                const uint8_t k1[32])
{
    struct zcl_commons_fastpath_report r3 = {0};
    uint8_t k3[32];
    char local2[65] = {0};
    if (!cfp_write_pkg(fx->root, "zdemo", "2") ||
        !ddf_commit(fx, "mutate zdemo", local2))
        return false;
    if (!zcl_dev_proof_commons_fastpath_diff_admit(
            fx->root, fx->local, local2, &r3, fx->reason, sizeof(fx->reason)))
        return false;
    if (!zcl_dev_proof_commons_fastpath_key(&r3, bsid, proot, k3))
        return false;
    return memcmp(r1->pkgs[0].content_root, r3.pkgs[0].content_root, 32) != 0 &&
           memcmp(r1->cone_root, r3.cone_root, 32) != 0 &&
           memcmp(k1, k3, 32) != 0;
}

static bool cfp_single_and_mutate_case(void)
{
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_single", "README.md", "# root\n", 7, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo", "1") &&
              ddf_commit(&fx, "add zdemo", fx.local);
    struct zcl_commons_fastpath_report r1 = {0}, r2 = {0};
    uint8_t bsid[32], proot[32], k1[32], k2[32];
    memset(bsid, 0x11, sizeof(bsid));
    memset(proot, 0x22, sizeof(proot));
    if (ok) ok = zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r1, fx.reason, sizeof(fx.reason));
    if (ok) ok = ddf_write(fx.root,
        "contexts/commons/packages/zdemo/src/zdemo.c", "dirty uncommitted\n", 18);
    if (ok) ok = zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r2, fx.reason, sizeof(fx.reason));
    if (ok) ok = cfp_single_report_ok(&r1, &r2);
    if (ok) ok = zcl_dev_proof_commons_fastpath_key(&r1, bsid, proot, k1) &&
                 zcl_dev_proof_commons_fastpath_key(&r2, bsid, proot, k2) &&
                 memcmp(k1, k2, 32) == 0;
    if (ok) ok = cfp_verify_mutation(&fx, &r1, bsid, proot, k1);
    if (!ok) fprintf(stderr, "cfp single/mutate failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return ok;
}

static bool cfp_multi_report_ok(const struct zcl_commons_fastpath_report *r1,
                                const struct zcl_commons_fastpath_report *r2)
{
    if (r1->pkg_count != 3 || r1->has_external_consumers) return false;
    if (strcmp(r1->pkgs[0].name, "zalpha") != 0 ||
        strcmp(r1->pkgs[1].name, "zbeta") != 0 ||
        strcmp(r1->pkgs[2].name, "zgamma") != 0)
        return false;
    return memcmp(r1->cone_root, k_cfp_zero32, 32) != 0 &&
           memcmp(r1, r2, sizeof(*r1)) == 0;
}

static bool cfp_multi_pkg_case(void)
{
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_multi", "README.md", "# root\n", 7, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zgamma", "3") &&
              cfp_write_pkg(fx.root, "zalpha", "1") &&
              cfp_write_pkg(fx.root, "zbeta", "2") &&
              ddf_commit(&fx, "add three pkgs", fx.local);
    struct zcl_commons_fastpath_report r1 = {0}, r2 = {0};
    if (ok) ok = zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r1, fx.reason, sizeof(fx.reason));
    if (ok) ok = zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r2, fx.reason, sizeof(fx.reason));
    if (ok) ok = cfp_multi_report_ok(&r1, &r2);
    if (!ok) fprintf(stderr, "cfp multi failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return ok;
}

static bool cfp_refuse_case(const char *tag, const char *path,
                            enum ddf_change_kind kind, const char *expected)
{
    static const char body[] = "content\n";
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, tag, "README.md", "# root\n", 7, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo", "1");
    const void *data = kind == DDF_SYMLINK ? (const void *)"zdemo.h" : body;
    size_t len = kind == DDF_SYMLINK ? 0 : sizeof(body) - 1;
    if (ok) ok = ddf_change(&fx, path, data, len, kind);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool refused = ok && !adm && memcmp(r.cone_root, k_cfp_zero32, 32) == 0 &&
                   strstr(fx.reason, expected) != NULL;
    if (!refused)
        fprintf(stderr, "cfp refusal %s failed (got '%s', want '%s')\n",
                tag, fx.reason, expected);
    (void)test_rm_rf_recursive(fx.root);
    return refused;
}

static bool cfp_consumer_case(const char *tag, const char *consumer_path,
                              const char *consumer_text)
{
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, tag, consumer_path, consumer_text,
                       strlen(consumer_text), NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo", "1") &&
              ddf_commit(&fx, "add zdemo", fx.local);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool refused = ok && !adm && r.has_external_consumers &&
                   memcmp(r.cone_root, k_cfp_zero32, 32) == 0 &&
                   strcmp(fx.reason, "external_consumer:zdemo") == 0 &&
                   !zcl_dev_proof_commons_fastpath_plan_admit(
                       &r, false, false, false);
    if (!refused)
        fprintf(stderr, "cfp consumer %s failed: reason='%s' ext=%d\n",
                tag, fx.reason, r.has_external_consumers);
    (void)test_rm_rf_recursive(fx.root);
    return refused;
}

static bool cfp_delete_all_refused_case(void)
{
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_del_all",
                       "contexts/commons/packages/zdemo/README.md",
                       "# zdemo\n", 8, NULL, NULL) &&
              ddf_change(&fx, "contexts/commons/packages/zdemo/README.md",
                         NULL, 0, DDF_DELETE);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool refused = ok && !adm && memcmp(r.cone_root, k_cfp_zero32, 32) == 0 &&
                   strcmp(fx.reason, "commons_pkg_empty:zdemo") == 0;
    if (!refused)
        fprintf(stderr, "cfp delete-all failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return refused;
}

static bool cfp_nonblocking_siblings_case(void)
{
    static const char corpus[] = "{\"package\":\"zdemo\",\"status\":\"ok\"}\n";
    static const char app_src[] = "int main(void) { return 0; }\n";
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_nonblock",
                       "contexts/commons/corpus/report.json",
                       corpus, sizeof(corpus) - 1, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo2", "9") &&
              cfp_write_pkg(fx.root, "zdemo", "1") &&
              ddf_write(fx.root, "contexts/commons/packages/zdemo/app/main.c",
                        app_src, sizeof(app_src) - 1) &&
              ddf_commit(&fx, "base with zdemo2, corpus, app", fx.base) &&
              ddf_change(&fx, "contexts/commons/packages/zdemo/src/zdemo.c",
                         "#include \"zdemo/zdemo.h\"\nint zdemo_fn(void){return 2;}\n",
                         55, DDF_REGULAR);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool valid = adm && r.pkg_count == 1 && !r.has_external_consumers &&
                 r.pkgs[0].file_count == 6 &&
                 memcmp(r.cone_root, k_cfp_zero32, 32) != 0;
    if (!valid)
        fprintf(stderr, "cfp nonblocking siblings failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return valid;
}

static bool cfp_has_deps_refused_case(void)
{
    static const char dep_manifest[] =
        "{\"name\":\"zdemo\",\"dependencies\":[\"zsha256\"]}\n";
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_has_deps", "README.md", "# root\n", 7, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo", "1") &&
              ddf_write(fx.root, "contexts/commons/packages/zdemo/zcode-package.json",
                        dep_manifest, sizeof(dep_manifest) - 1) &&
              ddf_commit(&fx, "zdemo with deps", fx.local);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool refused = ok && !adm && memcmp(r.cone_root, k_cfp_zero32, 32) == 0 &&
                   strcmp(fx.reason, "commons_pkg_has_deps:zdemo") == 0;
    if (!refused)
        fprintf(stderr, "cfp has_deps failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return refused;
}

static bool cfp_missing_manifest_refused_case(void)
{
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_no_manifest", "README.md", "# root\n", 7, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo", "1") &&
              ddf_commit(&fx, "base zdemo", fx.base) &&
              ddf_change(&fx, "contexts/commons/packages/zdemo/zcode-package.json",
                         NULL, 0, DDF_DELETE);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool refused = ok && !adm && memcmp(r.cone_root, k_cfp_zero32, 32) == 0 &&
                   strcmp(fx.reason, "commons_pkg_missing_manifest:zdemo") == 0;
    if (!refused)
        fprintf(stderr, "cfp missing manifest failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return refused;
}

static bool cfp_preexisting_forbidden_tree_case(void)
{
    struct ddf_fixture fx;
    bool ok = ddf_open(&fx, "cfp_preexist_mk", "README.md", "# root\n", 7, NULL, NULL) &&
              cfp_write_pkg(fx.root, "zdemo", "1") &&
              ddf_write(fx.root, "contexts/commons/packages/zdemo/Makefile",
                        "all:\n\ttrue\n", 11) &&
              ddf_commit(&fx, "base with forbidden Makefile", fx.base) &&
              ddf_change(&fx, "contexts/commons/packages/zdemo/README.md",
                         "# updated\n", 10, DDF_REGULAR);
    struct zcl_commons_fastpath_report r = {0};
    bool adm = ok && zcl_dev_proof_commons_fastpath_diff_admit(
        fx.root, fx.base, fx.local, &r, fx.reason, sizeof(fx.reason));
    bool refused = ok && !adm && memcmp(r.cone_root, k_cfp_zero32, 32) == 0 &&
                   strcmp(fx.reason, "commons_tree_entry_refused:zdemo") == 0;
    if (!refused)
        fprintf(stderr, "cfp preexisting Makefile failed: %s\n", fx.reason);
    (void)test_rm_rf_recursive(fx.root);
    return refused;
}

static int cfp_test_admissions(void)
{
    int failures = 0;
    TEST("commons fastpath admits single/multi packages and tracks mutations") {
        ASSERT(cfp_single_and_mutate_case());
        ASSERT(cfp_multi_pkg_case());
        ASSERT(cfp_nonblocking_siblings_case());
        ASSERT(cfp_delete_all_refused_case());
        ASSERT(cfp_has_deps_refused_case());
        ASSERT(cfp_missing_manifest_refused_case());
        ASSERT(cfp_preexisting_forbidden_tree_case());
        PASS();
    }
_test_next:;
    return failures;
}

static int cfp_test_refusals(void)
{
    static const struct {
        const char *tag;
        const char *path;
        enum ddf_change_kind kind;
        const char *expected;
    } cases[] = {
        {"cfp_makefile", "Makefile", DDF_REGULAR, "commons_path_refused:Makefile"},
        {"cfp_pkg_mk", "contexts/commons/packages/zdemo/Makefile",
            DDF_REGULAR, "commons_path_refused:"},
        {"cfp_core", "core/consensus.c", DDF_REGULAR, "commons_path_refused:core/"},
        {"cfp_tools", "tools/dev/x.c", DDF_REGULAR, "commons_path_refused:tools/"},
        {"cfp_apps", "apps/demo/main.c", DDF_REGULAR, "commons_path_refused:apps/"},
        {"cfp_sh", "contexts/commons/packages/zdemo/src/run.sh",
            DDF_REGULAR, "commons_path_refused:"},
        {"cfp_py", "contexts/commons/packages/zdemo/src/x.py",
            DDF_REGULAR, "commons_path_refused:"},
        {"cfp_other_inc", "contexts/commons/packages/zdemo/include/otherpkg/a.h",
            DDF_REGULAR, "commons_path_refused:"},
        {"cfp_nested", "contexts/commons/packages/zdemo/src/sub/a.c",
            DDF_REGULAR, "commons_path_refused:"},
        {"cfp_dotfile", "contexts/commons/packages/zdemo/src/.hidden.c",
            DDF_REGULAR, "commons_path_refused:"},
        {"cfp_symlink", "contexts/commons/packages/zdemo/include/zdemo/link.h",
            DDF_SYMLINK, "diff_mode_or_status_refused"},
        {"cfp_exec", "contexts/commons/packages/zdemo/src/exec.c",
            DDF_EXECUTABLE, "diff_mode_or_status_refused"},
    };
    int failures = 0;
    TEST("commons fastpath refuses non-commons, forbidden paths and modes") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            ASSERT(cfp_refuse_case(cases[i].tag, cases[i].path,
                                   cases[i].kind, cases[i].expected));
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int cfp_test_consumers(void)
{
    int failures = 0;
    TEST("commons fastpath refuses packages with external reverse consumers") {
        ASSERT(cfp_consumer_case("cfp_ext_app", "apps/skycombat/main.c",
            "#include \"zdemo/zdemo.h\"\nint main(void){return 0;}\n"));
        ASSERT(cfp_consumer_case("cfp_ext_pkg",
            "contexts/commons/packages/zother/src/zother.c",
            "#include \"zdemo/zdemo.h\"\n"));
        ASSERT(cfp_consumer_case("cfp_ext_mk", "Makefile",
            "SRCS += contexts/commons/packages/zdemo/src/zdemo.c\n"));
        ASSERT(cfp_consumer_case("cfp_ext_gui_apps", "Makefile",
            "GUI_APPS := zhello ball zdemo\n"));
        ASSERT(cfp_consumer_case("cfp_ext_dep_json",
            "contexts/commons/packages/zother/zcode-package.json",
            "{\"name\":\"zother\",\"dependencies\":[\"zdemo\"]}\n"));
        PASS();
    }
_test_next:;
    return failures;
}

static int cfp_test_plan_and_key(void)
{
    int failures = 0;
    TEST("commons fastpath plan_admit and key fail closed on invalid inputs") {
        struct zcl_commons_fastpath_report r = {0};
        uint8_t bsid[32], proot[32], zero[32] = {0}, out[32], sentinel[32];
        memset(bsid, 0x33, sizeof(bsid));
        memset(proot, 0x44, sizeof(proot));
        memset(sentinel, 0xA5, sizeof(sentinel));
        memcpy(out, sentinel, sizeof(out));
        r.pkg_count = 1;
        memcpy(r.pkgs[0].name, "zdemo", 6);
        memset(r.cone_root, 0x55, sizeof(r.cone_root));
        ASSERT(zcl_dev_proof_commons_fastpath_plan_admit(&r, false, false, false));
        ASSERT(!zcl_dev_proof_commons_fastpath_plan_admit(NULL, false, false, false));
        ASSERT(!zcl_dev_proof_commons_fastpath_plan_admit(&r, true, false, false));
        ASSERT(!zcl_dev_proof_commons_fastpath_plan_admit(&r, false, true, false));
        ASSERT(!zcl_dev_proof_commons_fastpath_plan_admit(&r, false, false, true));
        r.has_external_consumers = true;
        ASSERT(!zcl_dev_proof_commons_fastpath_plan_admit(&r, false, false, false));
        ASSERT(!zcl_dev_proof_commons_fastpath_key(&r, bsid, proot, out));
        ASSERT(memcmp(out, sentinel, sizeof(out)) == 0);
        r.has_external_consumers = false;
        memset(r.cone_root, 0, sizeof(r.cone_root));
        ASSERT(!zcl_dev_proof_commons_fastpath_plan_admit(&r, false, false, false));
        ASSERT(!zcl_dev_proof_commons_fastpath_key(&r, bsid, proot, out));
        memset(r.cone_root, 0x55, sizeof(r.cone_root));
        ASSERT(!zcl_dev_proof_commons_fastpath_key(&r, zero, proot, out));
        ASSERT(!zcl_dev_proof_commons_fastpath_key(&r, bsid, zero, out));
        ASSERT(!zcl_dev_proof_commons_fastpath_key(&r, bsid, proot, NULL));
        ASSERT(memcmp(out, sentinel, sizeof(out)) == 0);
        ASSERT(zcl_dev_proof_commons_fastpath_key(&r, bsid, proot, out));
        ASSERT(memcmp(out, k_cfp_zero32, 32) != 0);
        PASS();
    }
_test_next:;
    return failures;
}
#endif

int test_dev_proof_doc_fastpath(void);
int test_dev_proof_doc_fastpath(void)
{
#if defined(_WIN32)
    char reason[64];
    struct zcl_commons_fastpath_report report;
    const char oid[] = "0000000000000000000000000000000000000000";
    if (zcl_dev_proof_doc_fastpath_diff_admit(
            ".", oid, oid, reason, sizeof(reason))) return 1;
    if (strcmp(reason, "unsupported_win32") != 0) return 1;
    if (zcl_dev_proof_commons_fastpath_diff_admit(
            ".", oid, oid, &report, reason, sizeof(reason))) return 1;
    return strcmp(reason, "unsupported_win32") != 0;
#else
    int failures = ddf_test_plan();
    failures += ddf_test_commons();
    failures += ddf_test_base_producer();
    failures += ddf_test_regular_admissions();
    failures += ddf_test_path_refusals();
    failures += ddf_test_mode_refusals();
    failures += ddf_test_reference_refusals();
    failures += ddf_test_entry_limit();
    failures += ddf_test_generation_checkout_lease();
    failures += cfp_test_admissions();
    failures += cfp_test_refusals();
    failures += cfp_test_consumers();
    failures += cfp_test_plan_and_key();
    return failures;
#endif
}
