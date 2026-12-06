/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Prove fail-closed docs and assets admission on real Git commits. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "dev_proof.h"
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
#endif

int test_dev_proof_doc_fastpath(void);
int test_dev_proof_doc_fastpath(void)
{
#if defined(_WIN32)
    char reason[64];
    const char oid[] = "0000000000000000000000000000000000000000";
    if (zcl_dev_proof_doc_fastpath_diff_admit(
            ".", oid, oid, reason, sizeof(reason))) return 1;
    return strcmp(reason, "unsupported_win32") != 0;
#else
    int failures = ddf_test_plan();
    failures += ddf_test_base_producer();
    failures += ddf_test_regular_admissions();
    failures += ddf_test_path_refusals();
    failures += ddf_test_mode_refusals();
    failures += ddf_test_reference_refusals();
    failures += ddf_test_entry_limit();
    failures += ddf_test_generation_checkout_lease();
    return failures;
#endif
}
