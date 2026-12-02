/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: `z23-lint precheck` (tools/lint/lintc/precheck.c) names the gates
 *          a tree newly breaks. It runs against a fixture gate table, so this
 *          test binary never links the real gates. Fixtures are throwaway
 *          trees and git repositories under test-tmp/.
 * NOT proven here: the real gates' behaviour in either tree. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"

#include "lint/lintc/lintc.h"
#include "lint/lintc/lintc_commands.h"
#include "lint/lintc/precheck_base.h"
#include "util/spawn.h"
#include "platform/os_proc.h"

#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utime.h>

#if !defined(_WIN32)



/* precheck runs against a fixture gate table, so this test binary never links
 * the real gates. check-no-python fails while a .py file sits in the cwd;
 * check-clean always passes. */
static int lsel_pc_no_python_run(int argc, char **argv)
{
    DIR *d;
    struct dirent *e;
    int found = 0;
    (void)argc;
    (void)argv;
    d = opendir(".");
    if (!d)
        return 2;
    while ((e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n > 3 && strcmp(e->d_name + n - 3, ".py") == 0)
            found = 1;
    }
    closedir(d);
    return found;
}

static int lsel_pc_clean_run(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return 0;
}

/* Refuses any extra argument like a real gate does (gate_flag_registry.c:771):
 * a gate run as `z23-lint GATE` gets argc 0, so precheck must pass argc 0 too
 * or this gate fails in both trees and nothing is reported NEW. */
static int lsel_pc_argv_run(int argc, char **argv)
{
    if (argc != 0)
        return 2;
    return lsel_pc_no_python_run(argc, argv);
}

/* Fails while <cic_repo_root>/MARKER exists. A gate that resolves its root
 * from the executable would see the same tree in both runs. */
static int lsel_pc_root_marker_run(int argc, char **argv)
{
    char root[PATH_MAX], marker[PATH_MAX + 8];
    (void)argc;
    (void)argv;
    if (cic_repo_root(root, sizeof root) != 0)
        return 2;
    (void)snprintf(marker, sizeof marker, "%s/MARKER", root);
    return access(marker, F_OK) == 0;
}

/* Appends one line to $LSEL_PC_COUNT per run: counts how often it executes. */
static int lsel_pc_count_run(int argc, char **argv)
{
    const char *path = getenv("LSEL_PC_COUNT");
    FILE *f = path ? fopen(path, "a") : NULL;
    (void)argc;
    (void)argv;
    if (!f)
        return 2;
    (void)fputs("x\n", f);
    return fclose(f) != 0;
}

/* Fail like check-no-python and say why: a blank line, then the message the
 * report must keep as first_line, then a second line it must drop. */
static int lsel_pc_noisy_run(int argc, char **argv)
{
    int rc = lsel_pc_no_python_run(argc, argv);
    if (rc != 0)
        (void)fputs("\n   boom: first line\nsecond line\n", stderr);
    return rc;
}

/* Fail with the words that mean this tree lacks a build, on the second line. */
static int lsel_pc_unbuilt_run(int argc, char **argv)
{
    int rc = lsel_pc_no_python_run(argc, argv);
    if (rc != 0)
        (void)fputs("note\nz23-lint: cannot execute a child: x is missing\n",
                    stderr);
    return rc;
}

/* Fail with one 300-byte line. */
static int lsel_pc_long_run(int argc, char **argv)
{
    char line[302];
    int rc = lsel_pc_no_python_run(argc, argv);
    if (rc != 0) {
        memset(line, 'x', 300);
        line[300] = '\n';
        line[301] = '\0';
        (void)fputs(line, stderr);
    }
    return rc;
}

static const struct lint_gate k_lsel_pc_gates[] = {
    { "check-no-python", lsel_pc_no_python_run, NULL, LINT_PRECHECK_HEAVY },
    { "check-clean", lsel_pc_clean_run, NULL, 0 },
    { "check-argv-no-python", lsel_pc_argv_run, NULL, 0 },
    { "check-root-marker", lsel_pc_root_marker_run, NULL, 0 },
    { "check-count", lsel_pc_count_run, NULL, 0 },
    { "check-noisy", lsel_pc_noisy_run, NULL, 0 },
    { "check-unbuilt", lsel_pc_unbuilt_run, NULL, 0 },
    { "check-long", lsel_pc_long_run, NULL, 0 },
};

const struct lint_gate *lint_gate_table(size_t *n)
{
    *n = sizeof(k_lsel_pc_gates) / sizeof(k_lsel_pc_gates[0]);
    return k_lsel_pc_gates;
}

struct lsel_pc_fx {
    char root[PATH_MAX];
    char dirty[PATH_MAX];
    char clean[PATH_MAX];
    char out[PATH_MAX];
    char cwd[PATH_MAX];
};

static bool lsel_pc_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    return fputs(text, f) >= 0 && fclose(f) == 0;
}

/* test-tmp/lintpc_XXXXXX/{dirty,clean}: only dirty holds a .py file. */
static bool lsel_pc_plant(struct lsel_pc_fx *fx)
{
    char py[PATH_MAX * 2];
    memset(fx, 0, sizeof(*fx));
    if (!test_mkdtemp(fx->root, sizeof(fx->root), "lintpc"))
        return false;
    (void)snprintf(fx->dirty, sizeof(fx->dirty), "%s/dirty", fx->root);
    (void)snprintf(fx->clean, sizeof(fx->clean), "%s/clean", fx->root);
    (void)snprintf(fx->out, sizeof(fx->out), "%s/out.txt", fx->root);
    (void)snprintf(py, sizeof(py), "%s/tool.py", fx->dirty);
    return getcwd(fx->cwd, sizeof(fx->cwd)) != NULL
        && mkdir(fx->dirty, 0755) == 0 && mkdir(fx->clean, 0755) == 0
        && lsel_pc_file(py, "x = 1\n");
}

/* Runs lint_precheck_main with cwd = tree and its stdout captured into out. */
static int lsel_pc_run(const struct lsel_pc_fx *fx, const char *tree,
                       char **argv, int argc, char *out, size_t cap)
{
    int rc = 2, saved = -1, fd = -1;
    FILE *f;
    if (chdir(tree) != 0)
        return 2;
    fflush(stdout);
    saved = dup(STDOUT_FILENO);
    fd = open(fx->out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (saved >= 0 && fd >= 0 && dup2(fd, STDOUT_FILENO) >= 0) {
        rc = lint_precheck_main(argc, argv);
        fflush(stdout);
        (void)dup2(saved, STDOUT_FILENO);
    }
    if (fd >= 0)
        close(fd);
    if (saved >= 0)
        close(saved);
    out[0] = '\0';
    /* Every later case resolves paths from the original cwd. */
    if (chdir(fx->cwd) != 0)
        return 2;
    f = fopen(fx->out, "r");
    if (f) {
        size_t got = fread(out, 1, cap - 1, f);
        out[got] = '\0';
        fclose(f);
    }
    return rc;
}

static int test_lsel_precheck(void)
{
    int failures = 0;
    TEST_CASE("lint_selection: precheck names the gate a tree newly breaks, exit 1") {
        struct lsel_pc_fx fx;
        char base_arg[PATH_MAX + 16], out[512];
        ASSERT(lsel_pc_plant(&fx));
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        char *argv[] = { base_arg, (char *)"--gates=check-no-python" };
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, argv, 2, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-no-python rc=1\n") != NULL);
        ASSERT(strstr(out, "precheck: 1 new failure(s) of 1 gates\n") != NULL);
        ASSERT_EQ(lsel_pc_run(&fx, fx.clean, argv, 2, out, sizeof(out)), 0);
        ASSERT(strstr(out, "NEW ") == NULL);
        ASSERT(strstr(out, "precheck: 0 new failure(s) of 1 gates\n") != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

/* Witness for the argv convention: check-argv-no-python fails on any extra
 * argument. Before the fix precheck passed argc 1, so it failed in both trees
 * and printed nothing; after the fix it reports NEW here and not in clean. */
static int test_lsel_precheck_argv(void)
{
    int failures = 0;
    TEST_CASE("lint_selection: precheck runs a gate with the plain CLI argv (argc 0)") {
        struct lsel_pc_fx fx;
        char base_arg[PATH_MAX + 16], out[512];
        ASSERT(lsel_pc_plant(&fx));
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        char *argv[] = { base_arg, (char *)"--gates=check-argv-no-python" };
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, argv, 2, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-argv-no-python rc=1\n") != NULL);
        ASSERT(strstr(out, "precheck: 1 new failure(s) of 1 gates\n") != NULL);
        ASSERT_EQ(lsel_pc_run(&fx, fx.clean, argv, 2, out, sizeof(out)), 0);
        ASSERT(strstr(out, "NEW ") == NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

/* Witness for the root override: check-root-marker asks cic_repo_root, which
 * used to answer from the executable path, so both runs saw one tree and the
 * gate could never be NEW. */
static int test_lsel_precheck_repo_root(void)
{
    int failures = 0;
    TEST_CASE("lint_selection: precheck points cic_repo_root at each tree it lints") {
        struct lsel_pc_fx fx;
        char base_arg[PATH_MAX + 16], out[512], path[PATH_MAX * 2];
        char root[PATH_MAX], want[PATH_MAX], argv0[PATH_MAX * 2];
        const char *saved_argv0 = g_lint_argv0;
        ASSERT(lsel_pc_plant(&fx));
        (void)snprintf(path, sizeof(path), "%s/MARKER", fx.dirty);
        ASSERT(lsel_pc_file(path, "x\n"));
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        char *argv[] = { base_arg, (char *)"--gates=check-root-marker" };
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, argv, 2, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-root-marker rc=1\n") != NULL);
        ASSERT_EQ(lsel_pc_run(&fx, fx.clean, argv, 2, out, sizeof(out)), 0);
        ASSERT(strstr(out, "NEW ") == NULL);
        /* Unset: the root still comes from the executable path. */
        (void)snprintf(path, sizeof(path), "%s/exe", fx.root);
        ASSERT(mkdir(path, 0755) == 0);
        (void)snprintf(path, sizeof(path), "%s/exe/build", fx.root);
        ASSERT(mkdir(path, 0755) == 0);
        (void)snprintf(path, sizeof(path), "%s/exe/build/bin", fx.root);
        ASSERT(mkdir(path, 0755) == 0);
        (void)snprintf(argv0, sizeof(argv0), "%s/z23-lint", path);
        ASSERT(realpath(fx.root, want) != NULL);
        (void)snprintf(want + strlen(want), sizeof(want) - strlen(want), "/exe");
        ASSERT_EQ(unsetenv("ZCL_LINT_REPO_ROOT"), 0);
        g_lint_argv0 = argv0;
        ASSERT_EQ(cic_repo_root(root, sizeof(root)), 0);
        g_lint_argv0 = saved_argv0;
        ASSERT_STR_EQ(root, want);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lsel_precheck_usage(void)
{
    int failures = 0;
    TEST_CASE("lint_selection: precheck refuses a bad option as a usage error") {
        struct lsel_pc_fx fx;
        char base_arg[PATH_MAX + 16], out[512];
        ASSERT(lsel_pc_plant(&fx));
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        char *argv[] = { base_arg, (char *)"--jobs=0" };
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, argv, 2, out, sizeof(out)), 2);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

/* A git repo at <root>/repo with one commit; the cache lives in <root>/cache. */
static bool lsel_pc_git_repo(const struct lsel_pc_fx *fx, char *repo, size_t cap)
{
    char cache[PATH_MAX + 8], f[PATH_MAX + 16];
    const char *init[] = { "init", "-q", NULL };
    (void)snprintf(repo, cap, "%s/repo", fx->root);
    (void)snprintf(cache, sizeof(cache), "%s/cache", fx->root);
    (void)snprintf(f, sizeof(f), "%s/a.txt", repo);
    return mkdir(repo, 0755) == 0 && setenv("ZCL_PRECHECK_CACHE", cache, 1) == 0
        && precheck_base_git(repo, init, NULL, 0) == 0
        && lsel_pc_file(f, "a\n");
}

static bool lsel_pc_commit(const char *repo)
{
    const char *add[] = { "add", "-A", NULL };
    const char *ci[] = { "-c", "user.name=t", "-c", "user.email=t@t", "-c",
                         "commit.gpgsign=false", "commit", "-q", "-m", "c",
                         NULL };
    return precheck_base_git(repo, add, NULL, 0) == 0
        && precheck_base_git(repo, ci, NULL, 0) == 0;
}

static size_t lsel_pc_file_size(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? (size_t)st.st_size : 0;
}

/* The per-clone cache subdirectory precheck made under <root>/cache. */
static const char *lsel_pc_key(const char *root)
{
    static char key[64];
    char dir[PATH_MAX + 8];
    struct dirent *e;
    DIR *d;
    key[0] = '\0';
    (void)snprintf(dir, sizeof(dir), "%s/cache", root);
    d = opendir(dir);
    while (d && (e = readdir(d)) != NULL) {
        if (e->d_name[0] != '.' && strlen(e->d_name) == 16) {
            (void)snprintf(key, sizeof(key), "%s", e->d_name);
            break;
        }
    }
    if (d)
        closedir(d);
    return key;
}

static int test_lsel_precheck_no_origin(void)
{
    int failures = 0;
    TEST_CASE("lint_selection: precheck without --base needs origin/main, exit 3 (base unavailable)") {
        struct lsel_pc_fx fx;
        char repo[PATH_MAX], out[512];
        char *argv[] = { (char *)"--gates=check-clean" };
        ASSERT(lsel_pc_plant(&fx));
        ASSERT(lsel_pc_git_repo(&fx, repo, sizeof(repo)) && lsel_pc_commit(repo));
        ASSERT_EQ(lsel_pc_run(&fx, repo, argv, 1, out, sizeof(out)), 3);
        /* --skip-if-no-base: lint-fast passes with a skip line instead. */
        char *soft[] = { (char *)"--gates=check-clean", (char *)"--skip-if-no-base" };
        ASSERT_EQ(lsel_pc_run(&fx, repo, soft, 2, out, sizeof(out)), 0);
        ASSERT(strstr(out, "lint-fast: precheck skipped: origin/main not found") != NULL);
        ASSERT(strstr(out, "NEW ") == NULL);
        /* A usage error still fails under --skip-if-no-base. */
        char *bad[] = { (char *)"--skip-if-no-base", (char *)"--jobs=0" };
        ASSERT_EQ(lsel_pc_run(&fx, repo, bad, 2, out, sizeof(out)), 2);
        (void)unsetenv("ZCL_PRECHECK_CACHE");
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static bool lsel_pc_image_copy(const char *source, const char *target, int marker)
{
    const char *argv[] = {"cp", source, target, NULL};
    char output[256]; struct zcl_spawn_evidence evidence = {0};
    if (zcl_spawn_capture_evidence(argv, output, sizeof output, 30000, &evidence) != 0)
        return false;
    FILE *file = fopen(target, "ab");
    if (!file) return false;
    bool ok = fputc(marker, file) != EOF;
    if (fclose(file) != 0) ok = false;
    return ok && chmod(target, 0700) == 0;
}

static bool lsel_pc_image_time(const char *path, long value)
{
    struct utimbuf times = {.actime = value, .modtime = value};
    return utime(path, &times) == 0;
}

static int lsel_pc_native_image(const struct lsel_pc_fx *fx, const char *repo)
{
    char output[4096];
    if (chdir(repo) != 0) return -1;
    /* The valid native image is a sibling of the fixture repository. */
    const char *argv[] = {"../lint-image", "precheck", "--gates=check-no-python", "--jobs=1", "--json", NULL};
    struct zcl_spawn_evidence evidence = {0};
    int rc = zcl_spawn_capture_evidence(argv, output, sizeof output, 30000, &evidence);
    if (chdir(fx->cwd) != 0) return -1;
    return evidence.exit_observed && !evidence.timed_out ? rc : -1;
}

static int lsel_pc_image_cache_count(const char *root)
{
    char path[PATH_MAX + 80];
    snprintf(path, sizeof path, "%s/cache/%s", root, lsel_pc_key(root));
    DIR *dir = opendir(path);
    if (!dir) return -1;
    int count = 0; struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        size_t n = strlen(entry->d_name);
        if (n > 16 && !strncmp(entry->d_name, "base-native-", 12) &&
            !strcmp(entry->d_name + n - 4, ".txt")) count++;
    }
    return closedir(dir) == 0 ? count : -1;
}

static int test_lsel_precheck_image_identity(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: native executable bytes key reuse, not size or mtime") {
        char tag[PRECHECK_BASE_TAG_CAP], tiny[8];
        ASSERT(precheck_base_binary_tag(tiny, sizeof tiny) == NULL && !tiny[0]);
        ASSERT(precheck_base_binary_tag(tag, sizeof tag) != NULL);
        if (os_proc_self_exe_identity() != OS_PROC_IMAGE_IDENTITY_RUNNING_IMAGE) {
            ASSERT(!strncmp(tag, "unknown-", 8));
        } else {
            struct lsel_pc_fx fx; char repo[PATH_MAX], image[PATH_MAX + 16], binary[PATH_MAX], sha[80];
            ASSERT(!strncmp(tag, "sha256-v1-", 10) && strlen(tag) == 74);
            ASSERT(realpath("build/bin/z23-lint", binary) != NULL);
            ASSERT(lsel_pc_plant(&fx));
            ASSERT(lsel_pc_git_repo(&fx, repo, sizeof repo) && lsel_pc_commit(repo));
            const char *head[] = {"rev-parse", "HEAD", NULL};
            ASSERT_EQ(precheck_base_git(repo, head, sha, sizeof sha), 0);
            const char *ref[] = {"update-ref", "refs/remotes/origin/main", sha, NULL};
            ASSERT_EQ(precheck_base_git(repo, ref, NULL, 0), 0);
            snprintf(image, sizeof image, "%s/lint-image", fx.root);
            /* Appended non-loaded ELF data preserves a valid native executable. */
            ASSERT(lsel_pc_image_copy(binary, image, 'A') && lsel_pc_image_time(image, 1700000000));
            size_t size = lsel_pc_file_size(image);
            ASSERT_EQ(lsel_pc_native_image(&fx, repo), 0);
            ASSERT_EQ(lsel_pc_image_cache_count(fx.root), 1);
            ASSERT(lsel_pc_image_time(image, 1700000001));
            ASSERT_EQ(lsel_pc_native_image(&fx, repo), 0);
            ASSERT_EQ(lsel_pc_image_cache_count(fx.root), 1);
            ASSERT(lsel_pc_image_copy(binary, image, 'B') && lsel_pc_image_time(image, 1700000001));
            ASSERT_EQ(lsel_pc_file_size(image), size);
            ASSERT_EQ(lsel_pc_native_image(&fx, repo), 0);
            ASSERT_EQ(lsel_pc_image_cache_count(fx.root), 2);
            unsetenv("ZCL_PRECHECK_CACHE"); test_rm_rf_recursive(fx.root);
        }
        PASS();
    } TEST_END
    return failures;
}

static bool lsel_pc_unverified_results(const char *path)
{
    const char *record = "check-no-python 7\n", *names[] = {"check-no-python"};
    struct precheck_base base = {.cache_results = false};
    snprintf(base.results, sizeof base.results, "%s", path);
    if (!lsel_pc_file(path, record)) return false;
    int result = 123, values[] = {0};
    return precheck_base_lookup(&base, names[0], &result) == 1 && result == 123 &&
        precheck_base_store(&base, names, values, 1) == 0 &&
        lsel_pc_file_size(path) == strlen(record);
}

static int test_lsel_precheck_image_read_failures(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: incomplete or unreadable image bytes cannot produce a digest") {
        FILE *file = tmpfile(); char digest[65];
        ASSERT(file != NULL && fputs("abc", file) >= 0 && fflush(file) == 0);
        rewind(file);
        ASSERT(precheck_base_digest_stream(file, 3, digest));
        ASSERT_STR_EQ(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        rewind(file); ASSERT(!precheck_base_digest_stream(file, 4, digest) && !digest[0]);
        rewind(file); ASSERT(!precheck_base_digest_stream(file, 2, digest) && !digest[0]);
        rewind(file); ASSERT(!precheck_base_digest_stream(file, 0, digest) && !digest[0]);
        ASSERT(!precheck_base_digest_stream(file, UINT64_MAX, digest) && !digest[0]);
        ASSERT(!precheck_base_digest_stream(NULL, 3, digest) && !digest[0]);
        fclose(file);
        struct lsel_pc_fx fx; char path[PATH_MAX + 16];
        ASSERT(lsel_pc_plant(&fx));
        snprintf(path, sizeof path, "%s/write-only", fx.root);
        file = fopen(path, "w");
        ASSERT(file != NULL && fputs("abc", file) >= 0 && fflush(file) == 0);
        ASSERT(!precheck_base_digest_stream(file, 3, digest) && !digest[0]);
        fclose(file);
        ASSERT(lsel_pc_unverified_results(path));
        test_rm_rf_recursive(fx.root);
        PASS();
    } TEST_END
    return failures;
}

static int test_lsel_precheck_auto_base(void)
{
    int failures = 0;
    TEST_CASE("lint_selection: precheck auto base is the merge-base and its results are cached") {
        struct lsel_pc_fx fx;
        char repo[PATH_MAX], out[512], cnt[PATH_MAX + 16], res[PATH_MAX * 2];
        char sha[72], text[64] = "", tag[PRECHECK_BASE_TAG_CAP];
        const char *head[] = { "rev-parse", "HEAD", NULL };
        char *argv[] = { (char *)"--gates=check-no-python,check-count" };
        ASSERT(lsel_pc_plant(&fx));
        ASSERT(lsel_pc_git_repo(&fx, repo, sizeof(repo)) && lsel_pc_commit(repo));
        ASSERT_EQ(precheck_base_git(repo, head, sha, sizeof(sha)), 0);
        const char *ref[] = { "update-ref", "refs/remotes/origin/main", sha, NULL };
        ASSERT_EQ(precheck_base_git(repo, ref, NULL, 0), 0);
        (void)snprintf(res, sizeof(res), "%s/tool.py", repo);
        ASSERT(lsel_pc_file(res, "x = 1\n") && lsel_pc_commit(repo));
        (void)snprintf(cnt, sizeof(cnt), "%s/count.txt", fx.root);
        ASSERT_EQ(setenv("LSEL_PC_COUNT", cnt, 1), 0);
        /* HEAD has tool.py, the merge-base does not: NEW only if the base is it. */
        ASSERT_EQ(lsel_pc_run(&fx, repo, argv, 1, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-no-python rc=1\n") != NULL);
        ASSERT_EQ(lsel_pc_file_size(cnt), 4U);
        (void)snprintf(res, sizeof(res), "%s/cache/%s/base-native-%s-%s.txt", fx.root, lsel_pc_key(fx.root), sha,
                       precheck_base_binary_tag(tag, sizeof(tag)));
        FILE *f = fopen(res, "r");
        bool reusable = !strncmp(tag, "sha256-v1-", 10);
        ASSERT((f != NULL) == reusable);
        if (f) {
            ASSERT(fread(text, 1, sizeof(text) - 1, f) > 0);
            fclose(f);
            ASSERT(strstr(text, "check-no-python 0\n") != NULL);
        }
        /* Second call: the cached base rcs are used, only the tree here reruns. */
        ASSERT_EQ(lsel_pc_run(&fx, repo, argv, 1, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-no-python rc=1\n") != NULL);
        ASSERT_EQ(lsel_pc_file_size(cnt), reusable ? 6U : 8U);
        /* The cached base tree outliving its git metadata (a worktree prune)
         * must heal, not turn every later precheck into a skip. */
        (void)snprintf(res, sizeof(res), "%s/.git/worktrees", repo);
        test_rm_rf_recursive(res);
        ASSERT_EQ(lsel_pc_run(&fx, repo, argv, 1, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-no-python rc=1\n") != NULL);
        ASSERT(strstr(out, "cannot check out the base tree") == NULL);
        (void)unsetenv("LSEL_PC_COUNT");
        (void)unsetenv("ZCL_PRECHECK_CACHE");
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}


/* Runs precheck with --base=clean over the given extra options (cwd = dirty
 * or clean) and returns its exit code with stdout in out. */
static int lsel_pc_opt_run(const struct lsel_pc_fx *fx, const char *tree,
                           const char *opt1, const char *opt2, char *out,
                           size_t cap)
{
    char base_arg[PATH_MAX + 16];
    char *argv[3] = { base_arg, (char *)opt1, (char *)opt2 };
    (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx->clean);
    return lsel_pc_run(fx, tree, argv, opt2 ? 3 : 2, out, cap);
}

static int test_lsel_precheck_first_line(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: --json keeps the first non-empty line of a failing gate, 200 bytes at most") {
        struct lsel_pc_fx fx;
        char out[2048], want[320];
        ASSERT(lsel_pc_plant(&fx));
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty, "--gates=check-noisy",
                                  "--json", out, sizeof(out)), 1);
        ASSERT(strstr(out, "\"first_line\":\"boom: first line\"}") != NULL);
        ASSERT(strstr(out, "second line") == NULL);
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty, "--gates=check-long",
                                  "--json", out, sizeof(out)), 1);
        want[0] = ':';
        want[1] = '"';
        memset(want + 2, 'x', 200);
        (void)snprintf(want + 202, sizeof(want) - 202, "\"}");
        ASSERT(strstr(out, want) != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lsel_precheck_unbuilt(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: a lane failure that needs a missing build is UNBUILT, not NEW, exit 0") {
        struct lsel_pc_fx fx;
        char out[1024];
        ASSERT(lsel_pc_plant(&fx));
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty, "--gates=check-unbuilt",
                                  NULL, out, sizeof(out)), 0);
        ASSERT(strstr(out, "UNBUILT check-unbuilt\n") != NULL);
        ASSERT(strstr(out, "NEW ") == NULL);
        ASSERT(strstr(out, "precheck: 0 new failure(s) of 1 gates\n") != NULL);
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty,
                                  "--gates=check-unbuilt", "--json", out,
                                  sizeof(out)), 0);
        ASSERT(strstr(out, "\"verdict\":\"UNBUILT\"") != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lsel_precheck_skip(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: --skip leaves a gate out of both trees and the count; an unknown name is a usage error") {
        struct lsel_pc_fx fx;
        char out[1024];
        ASSERT(lsel_pc_plant(&fx));
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty,
                                  "--gates=check-no-python,check-clean",
                                  "--skip=check-no-python", out,
                                  sizeof(out)), 0);
        ASSERT(strstr(out, "NEW ") == NULL);
        ASSERT(strstr(out, "precheck: 0 new failure(s) of 1 gates\n") != NULL);
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty, "--gates=check-clean",
                                  "--skip=check-nope", out, sizeof(out)), 2);
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty, "--gates=check-clean",
                                  "--skip-heavy", out, sizeof(out)), 0);
        ASSERT(strstr(out, "precheck: 0 new failure(s) of 1 gates\n") != NULL);
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty,
                                  "--gates=check-no-python,check-argv-no-python",
                                  "--skip-heavy", out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-argv-no-python") != NULL);
        ASSERT(strstr(out, "NEW check-no-python") == NULL);
        ASSERT_EQ(lsel_pc_opt_run(&fx, fx.dirty, "--gates=check-no-python",
                                  NULL, out, sizeof(out)), 1);
        ASSERT(strstr(out, "NEW check-no-python") != NULL);
        char base_arg[PATH_MAX + 16];
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        char *union_args[] = {base_arg, (char *)"--gates=check-no-python,check-argv-no-python,check-clean",
                              (char *)"--skip-heavy", (char *)"--skip=check-argv-no-python"};
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, union_args, 4, out, sizeof(out)), 0);
        ASSERT(strstr(out, "precheck: 0 new failure(s) of 1 gates\n") != NULL);
        union_args[3] = (char *)"--skip=check-nope";
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, union_args, 4, out, sizeof(out)), 2);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lsel_precheck_real_registry(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: compiled registry skips heavy and runs ordinary gates") {
        struct lsel_pc_fx fx;
        char binary[PATH_MAX], base_arg[PATH_MAX + 16], out[4096];
        ASSERT(realpath("build/bin/z23-lint", binary) != NULL);
        ASSERT(lsel_pc_plant(&fx));
        const char *init[] = {"init", "-q", NULL};
        const char *add[] = {"add", "tool.py", NULL};
        ASSERT_EQ(precheck_base_git(fx.clean, init, NULL, 0), 0);
        ASSERT_EQ(precheck_base_git(fx.dirty, init, NULL, 0), 0);
        ASSERT_EQ(precheck_base_git(fx.dirty, add, NULL, 0), 0);
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        const char *argv[] = {binary, "precheck", base_arg, "--jobs=1",
            "--gates=check-windows-acceptance,check-no-python", "--skip-heavy",
            "--json", NULL};
        struct zcl_spawn_evidence evidence = {0};
        ASSERT_EQ(chdir(fx.dirty), 0);
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 30000, &evidence);
        ASSERT_EQ(chdir(fx.cwd), 0);
        ASSERT_EQ(rc, 1);
        ASSERT(evidence.exit_observed && !evidence.timed_out &&
               !evidence.stdout_truncated && evidence.stdout_complete);
        ASSERT(strstr(out, "\"gate\":\"check-windows-acceptance\",\"lane_rc\":-1,\"base_rc\":-1,\"verdict\":\"SKIPPED\"") != NULL);
        ASSERT(strstr(out, "\"gate\":\"check-no-python\",\"lane_rc\":1,\"base_rc\":0,\"verdict\":\"NEW\"") != NULL);
        const char *command[] = {binary, "--gate-command", "check-windows-acceptance", NULL};
        evidence = (struct zcl_spawn_evidence){0};
        ASSERT_EQ(zcl_spawn_capture_evidence(command, out, sizeof(out), 5000, &evidence), 0);
        ASSERT(evidence.exit_observed && !evidence.timed_out &&
               !evidence.stdout_truncated && evidence.stdout_complete);
        ASSERT(strstr(out, "check-windows-acceptance --selftest && ") != NULL);
        ASSERT(strstr(out, "&& ./build/bin/z23-lint check-windows-acceptance") != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lsel_precheck_json(void)
{
    int failures = 0;
    TEST_CASE("lint_precheck: --json prints one object per gate and a summary") {
        struct lsel_pc_fx fx;
        char base_arg[PATH_MAX + 16], out[2048];
        ASSERT(lsel_pc_plant(&fx));
        (void)snprintf(base_arg, sizeof(base_arg), "--base=%s", fx.clean);
        char *argv[] = { base_arg, (char *)"--json", (char *)"--skip=check-count",
            (char *)"--gates=check-no-python,check-clean,check-count" };
        ASSERT_EQ(lsel_pc_run(&fx, fx.dirty, argv, 4, out, sizeof(out)), 1);
        ASSERT(strstr(out, "{\"gate\":\"check-no-python\",\"lane_rc\":1,"
                           "\"base_rc\":0,\"verdict\":\"NEW\","
                           "\"first_line\":\"\"}\n") != NULL);
        ASSERT(strstr(out, "{\"gate\":\"check-clean\",\"lane_rc\":0,"
                           "\"base_rc\":0,\"verdict\":\"PASS\","
                           "\"first_line\":\"\"}\n") != NULL);
        ASSERT(strstr(out, "{\"gate\":\"check-count\",\"lane_rc\":-1,"
                           "\"base_rc\":-1,\"verdict\":\"SKIPPED\","
                           "\"first_line\":\"\"}\n") != NULL);
        ASSERT(strstr(out, "{\"summary\":{\"gates\":2,\"new\":1,\"unbuilt\":0,"
                           "\"skipped\":1}}\n") != NULL);
        ASSERT(strstr(out, "NEW check") == NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

int test_lint_precheck(void)
{
    int failures = 0;
    failures += test_lsel_precheck();
    failures += test_lsel_precheck_usage();
    failures += test_lsel_precheck_no_origin();
    failures += test_lsel_precheck_auto_base();
    failures += test_lsel_precheck_image_identity();
    failures += test_lsel_precheck_image_read_failures();
    failures += test_lsel_precheck_argv();
    failures += test_lsel_precheck_repo_root();
    failures += test_lsel_precheck_first_line();
    failures += test_lsel_precheck_unbuilt();
    failures += test_lsel_precheck_skip();
    failures += test_lsel_precheck_real_registry();
    failures += test_lsel_precheck_json();
    return failures;
}

#else

int test_lint_precheck(void)
{
    printf("lint_precheck: SKIP — precheck forks gate children and drives "
           "POSIX Git; not built on Windows\n");
    return 0;
}

#endif
