/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Prove engine policies reach the exact-executable proof child. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "dev_proof_budget.h"
#include "dev_proof_rootless_engine.h"
#include "devloop.h"
#include "test/windows_compat.h"
#if defined(__linux__) || defined(__APPLE__)
#include "test/fixture_environment.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

/* UCRT has no setenv/unsetenv. _putenv_s copies, and an empty value drops it. */
static int dpr_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v) == 0 ? 0 : -1;
#else
    return setenv(k, v, 1);
#endif
}

static int dpr_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "") == 0 ? 0 : -1;
#else
    return unsetenv(k);
#endif
}

/* mkdtemp(3) is POSIX-only. Windows fills the same trailing XXXXXX
 * template and creates it with _mkdir, which fails if the name exists.
 * POSIX returns mkdtemp(templ) unchanged. */
static char *dpr_mkdtemp(char *templ)
{
#if defined(_WIN32)
    static unsigned seq;
    static const char digits[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t len;
    if (!templ) {
        errno = EINVAL;
        return NULL;
    }
    len = strlen(templ);
    if (len < 6u || memcmp(templ + (len - 6u), "XXXXXX", 6u) != 0) {
        errno = EINVAL;
        return NULL;
    }
    for (int attempt = 0; attempt < 64; attempt++) {
        unsigned v = (unsigned)_getpid() * 747796405u + seq * 2891336453u;
        seq++;
        for (int i = 0; i < 6; i++) {
            templ[len - 6u + (size_t)i] = digits[v % 36u];
            v /= 36u;
        }
        if (_mkdir(templ) == 0) return templ;
        if (errno != EEXIST) return NULL;
    }
    errno = EEXIST;
    return NULL;
#else
    return mkdtemp(templ);
#endif
}

static bool engine_save_env(struct fixture_env saved[], const char *const names[],
                            size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (fixture_env_save(&saved[i], names[i])) continue;
        for (size_t j = 0; j < i; ++j) (void)fixture_env_restore(&saved[j]);
        return false;
    }
    return true;
}

static int check_armed(void)
{
    static const char *const names[] = {
        "ZCL_DEV_PROOF_ROOTLESS", "ZCL_DEV_PROOF_WARM_STORE", "ZCL_DEV_PROOF_VERDICT_MMR"
    };
    struct fixture_env saved[3] = {0};
    int failures = 0;
    if (!engine_save_env(saved, names, 3)) return 1;
    TEST("each rootless engine opt-in independently arms confinement") {
        for (size_t i = 0; i < 3; ++i) ASSERT_EQ(dpr_unsetenv(names[i]), 0);
        ASSERT(!zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_setenv(names[0], "1"), 0);
        ASSERT(zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_unsetenv(names[0]), 0);
        ASSERT_EQ(dpr_setenv(names[1], "/fixture/warm"), 0);
        ASSERT(zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_unsetenv(names[1]), 0);
        ASSERT_EQ(dpr_setenv(names[2], "/fixture/mmr"), 0);
        ASSERT(zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_unsetenv(names[2]), 0);
        ASSERT_EQ(dpr_setenv(names[0], "0"), 0);
        ASSERT(!zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_setenv(names[0], "true"), 0);
        ASSERT(!zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_unsetenv(names[0]), 0);
        ASSERT_EQ(dpr_setenv(names[1], ""), 0);
        ASSERT(!zcl_dev_rootless_confinement_armed());
        ASSERT_EQ(dpr_setenv(names[2], ""), 0);
        ASSERT(!zcl_dev_rootless_confinement_armed());
        PASS();
    }
_test_next:;
    for (size_t i = 0; i < 3; ++i) (void)fixture_env_restore(&saved[i]);
    return failures;
}

enum engine_dir { GENERATION, LOGS, SCRATCH, STATE, ENGINE_DIR_COUNT };
static bool path_under_shm(const char *path)
{
    return strncmp(path, "/dev/shm", 8) == 0 && (path[8] == '\0' || path[8] == '/');
}

static bool engine_non_shm_dir(const char *candidate, char out[PATH_MAX])
{
    return candidate && candidate[0] && realpath(candidate, out) && !path_under_shm(out);
}

/* /dev/shm is intentionally writable in engine policies, and dev_proof's
 * test runner can stage cwd under /dev/shm/z23p. Keep protected fixture
 * state outside /dev/shm even when cwd is on /dev/shm. */
static bool engine_make_tmpdir(char *base, size_t cap)
{
    char cwd[PATH_MAX], root[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) && engine_non_shm_dir(cwd, root) &&
        (mkdir("test-tmp", 0700) == 0 || errno == EEXIST)) {
        int n = snprintf(base, cap, "%s/test-tmp/dev_proof_rootless_engine_XXXXXX", root);
        if (n >= 0 && (size_t)n < cap && dpr_mkdtemp(base) != NULL) return true;
    }
    if (!engine_non_shm_dir(getenv("TMPDIR"), root) && !engine_non_shm_dir(P_tmpdir, root))
        return false;
    int n = snprintf(base, cap, "%s/z23_dev_proof_rootless_engine_XXXXXX", root);
    if (n < 0 || (size_t)n >= cap) { base[0] = 0; return false; }
    return dpr_mkdtemp(base) != NULL;
}

struct engine_fixture {
    char base[PATH_MAX];
    char dir[ENGINE_DIR_COUNT][PATH_MAX + 32];
    char file[ENGINE_DIR_COUNT][PATH_MAX + 64];
    char protected_dir[3][PATH_MAX + 64];
    char protected_file[3][PATH_MAX + 80];
};

static bool engine_fixture_open(struct engine_fixture *fx, const char *base)
{
    static const char *const names[] = { "generation", "logs", "scratch", "state" };
    if (!realpath(base, fx->base)) return false;
    for (size_t i = 0; i < ENGINE_DIR_COUNT; ++i) {
        snprintf(fx->dir[i], sizeof(fx->dir[i]), "%s/%s", fx->base, names[i]);
        snprintf(fx->file[i], sizeof(fx->file[i]), "%s/probe", fx->dir[i]);
        if (mkdir(fx->dir[i], 0700) != 0) return false;
    }
    static const char *const protected_names[] = { "signer", "warm", "vmmr" };
    for (size_t i = 0; i < 3; ++i) {
        snprintf(fx->protected_dir[i], sizeof(fx->protected_dir[i]), "%s/%s",
                 fx->dir[STATE], protected_names[i]);
        snprintf(fx->protected_file[i], sizeof(fx->protected_file[i]), "%s/probe",
                 fx->protected_dir[i]);
        if (mkdir(fx->protected_dir[i], 0700) != 0) return false;
        int fd = open(fx->protected_file[i], O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0) return false;
        ssize_t n = write(fd, "secret", 6);
        if (close(fd) != 0 || n != 6) return false;
    }
    return true;
}

static bool engine_policy(const struct engine_fixture *fx,
                          struct zcl_dev_rootless_engine_policy *out,
                          char *why, size_t cap)
{
    return zcl_dev_rootless_build_policy(fx->dir[GENERATION], fx->dir[LOGS],
                                         fx->dir[SCRATCH], fx->dir[STATE],
                                         out, why, cap);
}

static int check_policy(void)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST("engine policy rejects protected-state overlap and invalid roots") {
        struct engine_fixture fx;
        struct zcl_dev_rootless_engine_policy policy;
        char why[256];
        ASSERT(engine_make_tmpdir(base, sizeof(base)));
        ASSERT(engine_fixture_open(&fx, base));
        ASSERT(engine_policy(&fx, &policy, why, sizeof(why)));
        ASSERT(policy.policy.allow_exec);
        ASSERT_EQ(strcmp(policy.policy.scratch_rw_dir, fx.dir[SCRATCH]), 0);
        ASSERT(!zcl_dev_rootless_build_policy("", fx.dir[LOGS],
                    fx.dir[SCRATCH], fx.dir[STATE], &policy, why, sizeof(why)));
        ASSERT(why[0]);
        ASSERT(!zcl_dev_rootless_build_policy(fx.dir[GENERATION], fx.dir[LOGS],
                    fx.dir[STATE], fx.dir[STATE], &policy, why, sizeof(why)));
        ASSERT(why[0]);
        ASSERT(!zcl_dev_rootless_build_policy(fx.base, fx.dir[LOGS],
                    fx.dir[SCRATCH], fx.dir[STATE], &policy, why, sizeof(why)));
        ASSERT(why[0]);
        ASSERT(!zcl_dev_rootless_build_policy("missing-relative-generation", fx.dir[LOGS],
                    fx.dir[SCRATCH], fx.dir[STATE], &policy, why, sizeof(why)));
        ASSERT(why[0]);
        PASS();
    }
_test_next:;
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}

static int check_exact_child_refusal(void)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    int executable = -1;
    TEST("exact confined launch fails closed when setup is unavailable") {
        struct engine_fixture fx;
        struct zcl_dev_rootless_engine_policy policy;
        struct zcl_dev_proof_step step = {0};
        const struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(5000, 1000);
        const char *argv[] = {"/bin/sh", "-c", "printf ran > \"$1\"", "sh",
                              fx.file[GENERATION], NULL};
        char why[256], log[PATH_MAX + 64];
        ASSERT(engine_make_tmpdir(base, sizeof(base)));
        ASSERT(engine_fixture_open(&fx, base));
        ASSERT(engine_policy(&fx, &policy, why, sizeof(why)));
        snprintf(log, sizeof(log), "%s/child.log", fx.dir[LOGS]);
        executable = open("/bin/sh", O_RDONLY);
        ASSERT(executable > STDERR_FILENO);
#if defined(__linux__)
        policy.policy.scratch_rw_dir = fx.file[SCRATCH];
#endif
        bool started = zcl_dev_proof_step_start_exact_confined(&step,
            fx.dir[GENERATION], log, argv, &budget, executable, &policy.policy);
#if defined(__APPLE__)
        int launch_errno = errno;
        if (started) (void)zcl_dev_proof_steps_wait(&step, 1);
        ASSERT(!started);
        ASSERT_EQ(launch_errno, ENOTSUP);
        ASSERT(access(log, F_OK) != 0 && errno == ENOENT);
#else
        ASSERT(started);
        ASSERT_EQ(zcl_dev_proof_steps_wait(&step, 1), 0u);
        ASSERT_EQ(step.report.rc, 126);
#endif
        ASSERT(access(fx.file[GENERATION], F_OK) != 0 && errno == ENOENT);
        PASS();
    }
_test_next:;
    if (executable >= 0) close(executable);
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}

#if defined(__linux__)
static int check_child_temp(void)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST("confined source identity temp files stay outside the generation") {
        struct engine_fixture fx;
        struct zcl_dev_rootless_engine_policy policy;
        char why[256], temp[PATH_MAX + 64], log[PATH_MAX + 64], nested[PATH_MAX + 64];
        ASSERT(engine_make_tmpdir(base, sizeof(base)));
        ASSERT(engine_fixture_open(&fx, base));
        snprintf(temp, sizeof(temp), "%s/tmp", fx.dir[LOGS]);
        snprintf(log, sizeof(log), "%s/child.log", fx.dir[LOGS]);
        ASSERT(zcl_dev_rootless_build_policy(fx.dir[GENERATION], fx.dir[LOGS],
            fx.dir[GENERATION], fx.dir[STATE], &policy, why, sizeof(why)));
        ASSERT_EQ(strcmp(policy.policy.scratch_rw_dir, temp), 0);
        struct stat st;
        ASSERT(lstat(temp, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0700);
        if (zcl_dev_proof_rootless_available()) {
            const char *argv[] = {"/bin/sh", "-ec",
                "test \"$TMPDIR\" = \"$1\"\n"
                "work=$(mktemp -d \"$TMPDIR/zcl-source-identity.XXXXXX\")\n"
                "printf tags > \"$work/index-tags\"\n"
                "test -z \"$(ls -A)\"\n"
                "printf build > \"$2\"\n",
                "sh", temp, fx.file[GENERATION], NULL};
            struct zcl_dev_proof_step step = {0};
            const struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(5000, 1000);
            ASSERT(zcl_dev_proof_step_start_confined(&step, fx.dir[GENERATION],
                log, argv, &budget, &policy.policy));
            ASSERT_EQ(zcl_dev_proof_steps_wait(&step, 1), 1u);
            ASSERT_EQ(step.report.rc, 0);
            ASSERT(access(fx.file[GENERATION], F_OK) == 0);
        }
        snprintf(nested, sizeof(nested), "%s/nested", fx.dir[GENERATION]);
        ASSERT_EQ(mkdir(nested, 0700), 0);
        ASSERT(zcl_dev_rootless_build_policy(fx.dir[GENERATION], fx.dir[LOGS],
            nested, fx.dir[STATE], &policy, why, sizeof(why)));
        ASSERT_EQ(strcmp(policy.policy.scratch_rw_dir, temp), 0);
        PASS();
    }
_test_next:;
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}

static bool engine_denials_logged(const char *log, size_t expected)
{
    char output[16384];
    int fd = open(log, O_RDONLY);
    if (fd < 0) return false;
    ssize_t n = read(fd, output, sizeof(output) - 1);
    int closed = close(fd);
    if (n < 0 || closed != 0) return false;
    output[n] = 0;
    size_t count = 0;
    for (const char *p = output; (p = strstr(p, "Permission denied")); ++p) ++count;
    if (count != expected) fprintf(stderr, "%s", output);
    return count == expected;
}

/* Same four length checks the ZCC_DIR case used inline, in the same order.
 * The first failure still aborts that case. */
static int zcc_child_path_buffers(const struct engine_fixture *fx,
                                  char *log, size_t log_cap,
                                  char *expected, size_t expected_cap,
                                  char *denied, size_t denied_cap,
                                  char *probe, size_t probe_cap)
{
    int failures = 0;
    int n = snprintf(log, log_cap, "%s/zcc.log", fx->dir[LOGS]);
    ASSERT(n > 0 && (size_t)n < log_cap);
    n = snprintf(expected, expected_cap, "%s/zcc", fx->dir[SCRATCH]);
    ASSERT(n > 0 && (size_t)n < expected_cap);
    n = snprintf(denied, denied_cap, "%s/zcc.denied", fx->dir[STATE]);
    ASSERT(n > 0 && (size_t)n < denied_cap);
    n = snprintf(probe, probe_cap, "%s/vendor/probe", expected);
    ASSERT(n > 0 && (size_t)n < probe_cap);
    return 0;
_test_next:;
    return failures;
}

/* Rootless live blocker: the worker's ZCC_DIR names protected proof state
 * (<state>/zcc.<pair>), so a confined child's vendor build died creating
 * $ZCC_DIR/vendor there. The confined child must see its compile cache
 * inside the writable scratch while protected state stays denied as
 * permission denials, and the parent's variable must survive the child. */
static int check_child_zcc_dir(void)
{
    static const char *const names[] = {"ZCC_DIR"};
    struct fixture_env saved[1] = {0};
    if (!engine_save_env(saved, names, 1)) return 1;
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST("confined child ZCC_DIR lands in the scratch and protected state stays denied") {
        struct engine_fixture fx;
        struct zcl_dev_rootless_engine_policy policy;
        char why[256], log[PATH_MAX + 64], expected[PATH_MAX + 64];
        char denied[PATH_MAX + 64], probe[PATH_MAX + 96];
        ASSERT(engine_make_tmpdir(base, sizeof(base)));
        ASSERT(engine_fixture_open(&fx, base));
        ASSERT(engine_policy(&fx, &policy, why, sizeof(why)));
        ASSERT_EQ(strcmp(policy.policy.scratch_rw_dir, fx.dir[SCRATCH]), 0);
        failures += zcc_child_path_buffers(&fx, log, sizeof(log),
                                           expected, sizeof(expected),
                                           denied, sizeof(denied),
                                           probe, sizeof(probe));
        if (failures) goto _test_next;
        ASSERT_EQ(dpr_setenv("ZCC_DIR", denied), 0);
        if (zcl_dev_proof_rootless_available()) {
            const char *argv[] = {"/bin/sh", "-ec",
                "LC_ALL=C; export LC_ALL\n"
                "test \"$ZCC_DIR\" = \"$1\" || exit 20\n"
                "mkdir -p \"$ZCC_DIR/vendor\" || exit 21\n"
                "printf hit > \"$ZCC_DIR/vendor/probe\" || exit 22\n"
                "if mkdir -p \"$2/vendor\"; then exit 23; fi\n"
                "if (: > \"$2\"); then exit 24; fi\n",
                "sh", expected, denied, NULL};
            struct zcl_dev_proof_step step = {0};
            const struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(5000, 1000);
            ASSERT(zcl_dev_proof_step_start_confined(&step, fx.dir[GENERATION],
                log, argv, &budget, &policy.policy));
            ASSERT_EQ(zcl_dev_proof_steps_wait(&step, 1), 1u);
            ASSERT_EQ(step.report.rc, 0);
            ASSERT(strcmp(getenv("ZCC_DIR"), denied) == 0);
            struct stat st;
            ASSERT(stat(expected, &st) == 0 && S_ISDIR(st.st_mode) &&
                   (st.st_mode & 0777) == 0700);
            ASSERT(stat(probe, &st) == 0 && st.st_size == 3);
            ASSERT(access(denied, F_OK) != 0 && errno == ENOENT);
            /* The protected-state probes must be refused as permission
             * denials, the same reason adjacent tests count, not some
             * other error: EACCES is the confinement speaking. */
            ASSERT(engine_denials_logged(log, 2u));
        }
        PASS();
    }
_test_next:;
    /* Checked, not discarded: a cleanup that silently leaks fixture state
     * or leaves ZCC_DIR pointed at the fixture must fail the group. The
     * rm helper already prints its own refusal with the errno. */
    if (base[0] && test_rm_rf_recursive(base) != 0) failures++;
    if (!fixture_env_restore(&saved[0])) {
        printf("FAIL at %s:%d (cleanup): restoring ZCC_DIR failed\n",
               __FILE__, __LINE__);
        failures++;
    }
    return failures;
}

static bool landing_makefile(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    int written = fputs("dev-proof-producer:\n"
                        "\tgit rev-parse --show-toplevel >/dev/null\n"
                        "\tgit ls-files --error-unmatch tracked >/dev/null\n"
                        "\ttest \"$$(git -C vendor/tor rev-parse --show-toplevel)\" = \"$$PWD/vendor/tor\"\n"
                        "\tgit -C vendor/tor ls-files --error-unmatch tracked >/dev/null\n"
                        "\tmkdir -p build/bin\n"
                        "\tprintf producer > build/bin/z23-dev\n", f);
    return fclose(f) == 0 && written >= 0;
}

static bool landing_protected_files(const char *const files[], size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        int fd = open(files[i], O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0 || close(fd) != 0) return false;
    }
    return true;
}

static bool landing_rejects_warm_log(const char *root, const char *logs,
                                    const char *state)
{
    struct zcl_dev_rootless_engine_policy policy;
    char why[256];
    return dpr_setenv("ZCL_DEV_PROOF_WARM_STORE", logs) == 0 &&
        !zcl_dev_rootless_build_policy(root, logs, root, state, &policy, why, sizeof(why));
}

/* Directory leaves the original-plan case creates. Same paths, same order.
 * The first failed check still aborts that case. */
enum {
    Z23, STATE_DIR, LAND, WT, CACHE, PROOF, LOGS_DIR, WARM, VMMR, DIR_COUNT
};

static int landing_make_tree(bool production_state, const char *base,
                             char dirs[][PATH_MAX + 80])
{
    int failures = 0;
    const char *const leaves[] = {
        "z23", production_state ? "dev" : "state",
        "land", "wt", ".cache", "zcl-dev-proof", "logs", "warm", "vmmr",
    };
    const int parents[] = {-1, production_state ? Z23 : -1, STATE_DIR,
                           LAND, WT, CACHE, PROOF, -1, -1};
    for (size_t i = 0; i < DIR_COUNT; ++i) {
        const char *parent = parents[i] < 0 ? base : dirs[parents[i]];
        int n = snprintf(dirs[i], sizeof(dirs[i]), "%s/%s", parent, leaves[i]);
        ASSERT(n > 0 && (size_t)n < sizeof(dirs[i]));
        if (i < WT || i > LOGS_DIR) ASSERT_EQ(mkdir(dirs[i], 0700), 0);
    }
    return 0;
_test_next:;
    return failures;
}

static int check_landing_original_plan(bool production_state)
{
    static const char *const names[] = {
        "ZCL_DEV_PROOF_ROOTLESS", "ZCL_DEV_PROOF_WARM_STORE", "ZCL_DEV_PROOF_VERDICT_MMR",
        "XDG_STATE_HOME",
        "ZCL_DEVLOOP_TEST_PROCESS", "HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL",
        "ZCL_TEST_FREEBSD_RELEASE_DISK",
    };
    struct fixture_env saved[sizeof(names) / sizeof(names[0])] = {0};
    if (!engine_save_env(saved, names, sizeof(names) / sizeof(names[0]))) return 1;
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST(production_state ? "landing original-plan resolves platform state with checkout-local proof state" :
         "landing original-plan builds in land/wt and Landlock denies protected writes") {
        ASSERT(engine_make_tmpdir(base, sizeof(base)));
        char dirs[DIR_COUNT][PATH_MAX + 80], log[PATH_MAX + 100];
        failures += landing_make_tree(production_state, base, dirs);
        if (failures) goto _test_next;
        char queue[PATH_MAX + 100], lock[PATH_MAX + 100], source[PATH_MAX + 100];
        char warm[PATH_MAX + 100], vmmr[PATH_MAX + 100], gitdir[PATH_MAX + 16];
        char home[PATH_MAX + 16], config[PATH_MAX + 40], disk[PATH_MAX + 40];
        char index[PATH_MAX + 80];
        snprintf(queue, sizeof(queue), "%s/queue.tsv", dirs[LAND]);
        snprintf(lock, sizeof(lock), "%s/step.lock", dirs[LAND]);
        snprintf(source, sizeof(source), "%s/Makefile", dirs[WT]);
        snprintf(warm, sizeof(warm), "%s/probe", dirs[WARM]);
        snprintf(vmmr, sizeof(vmmr), "%s/probe", dirs[VMMR]);
        snprintf(gitdir, sizeof(gitdir), "%s/metadata", base);
        const char *git[] = {"/bin/sh", "-ec",
            "mkdir \"$2\"; git -C \"$2\" init -q\n"
            "touch \"$2/tracked\"; git -C \"$2\" add tracked\n"
            "git -C \"$2\" -c user.name=Fixture -c user.email=fixture@example.invalid commit -qm fixture\n"
            "git -C \"$2\" worktree add -q --detach \"$1\"\n"
            "cd \"$1\"; mkdir -p .cache/zcl-dev-proof/logs\n"
            "mkdir -p vendor/tor \"$2/.git/worktrees/wt/modules/vendor\"\n"
            "git -C vendor/tor init -q --separate-git-dir \"$2/.git/worktrees/wt/modules/vendor/tor\"\n"
            "relative=$(realpath --relative-to=vendor/tor \"$2/.git/worktrees/wt/modules/vendor/tor\")\n"
            "printf 'gitdir: %s\\n' \"$relative\" > vendor/tor/.git\n"
            "touch vendor/tor/tracked; git -C vendor/tor add tracked\n"
            "mkdir -p \"$3/.config/git\"\n"
            "printf '[safe]\\n directory = %s\\n' \"$1\" > \"$3/.gitconfig\"\n"
            "cp \"$3/.gitconfig\" \"$3/.config/git/config\"\n",
            "sh", dirs[WT], gitdir, home, NULL};
        struct zcl_devloop_process_result init = {0};
        snprintf(home, sizeof(home), "%s/home", base);
        snprintf(config, sizeof(config), "%s/.config", home);
        snprintf(disk, sizeof(disk), "%s/disk.raw", home);
        snprintf(index, sizeof(index), "%s/.git/worktrees/wt/index", gitdir);
        ASSERT_EQ(dpr_setenv(names[4], "1"), 0);
        ASSERT(zcl_devloop_process_run(dirs[LAND], git, 5000, &init));
        if (init.exit_code) fprintf(stderr, "%s", init.output);
        ASSERT_EQ(init.exit_code, 0);
        ASSERT_EQ(dpr_setenv("HOME", home), 0);
        ASSERT_EQ(dpr_setenv("XDG_CONFIG_HOME", config), 0);
        ASSERT_EQ(dpr_unsetenv("GIT_CONFIG_GLOBAL"), 0);
        const char *const files[] = {queue, lock, warm, vmmr, disk};
        ASSERT(landing_protected_files(files, sizeof(files) / sizeof(files[0])));
        ASSERT(landing_makefile(source));
        ASSERT_EQ(dpr_setenv(names[0], "1"), 0);
        ASSERT_EQ(dpr_setenv(names[2], dirs[VMMR]), 0);
        if (production_state) ASSERT_EQ(dpr_setenv(names[3], base), 0);
        ASSERT_EQ(dpr_setenv("ZCL_TEST_FREEBSD_RELEASE_DISK", disk), 0);
        const char *state = dirs[production_state ? PROOF : STATE_DIR];
        ASSERT(landing_rejects_warm_log(gitdir, dirs[LOGS_DIR], state));
        ASSERT_EQ(dpr_setenv(names[1], dirs[WARM]), 0);
        const char *argv[] = {"/bin/sh", "-c",
            "LC_ALL=C; export LC_ALL\n"
            "case $TMPDIR in \"$PWD\"|\"$PWD\"/*) exit 29;; esac\n"
            "temp=$(mktemp \"$TMPDIR/original-plan.XXXXXX\") && rm \"$temp\" || exit 29\n"
            "make --no-print-directory dev-proof-producer || exit 20\n"
            "cat \"$1\" >/dev/null || exit 22\n"
            "cat /proc/self/stat /proc/stat /proc/meminfo >/dev/null || exit 24\n"
            "for device in zero random urandom; do\n"
            "head -c 1 \"/dev/$device\" >/dev/null || exit 25\n"
            "done\n"
            "if [ -d /sys ]; then\n"
            "ls /sys >/dev/null || exit 26\n"
            "if (: > /sys/z23-rootless-write-probe); then exit 27; fi\n"
            "fi\n"
            "if (: < \"$HOME/.gitconfig\") || (: < \"$XDG_CONFIG_HOME/git/config\"); then exit 23; fi\n"
            "if (: > \"$HOME/.gitconfig\") || (: > /proc/self/comm); then exit 28; fi\n"
            "for protected do\n"
            "if (printf bad > \"$protected\"); then exit 21; fi\n"
            "done\n",
            "sh", disk, queue, lock, "../drive.lock", "../slots", "../../signer",
            "../../proof-signer", warm, vmmr, "Makefile", ".git", index,
            ".cache/zcl-dev-proof/logs/other.log", NULL};
        snprintf(log, sizeof(log), "%s/original-plan.log", dirs[LOGS_DIR]);
        const struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(5000, 1000);
        struct zcl_dev_proof_step_report report;
        int rc = zcl_dev_rootless_run_watched(dirs[WT], log, argv, &budget, &report,
            dirs[LOGS_DIR], dirs[WT], state);
        ASSERT(engine_denials_logged(log, 17u + (access("/sys", F_OK) == 0)));
        ASSERT_EQ(rc, 0);
        ASSERT_EQ(report.rc, 0);
        ASSERT(getenv("GIT_CONFIG_GLOBAL") == NULL);
        PASS();
    }
_test_next:;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        (void)fixture_env_restore(&saved[i]);
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}

static int check_exact_child(bool wrapper)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    int executable = -1;
    static const char *const names[] = {"ZCL_DEV_PROOF_WARM_STORE", "ZCL_DEV_PROOF_VERDICT_MMR"};
    struct fixture_env saved[2] = {0};
    if (!engine_save_env(saved, names, 2)) return 1;
    TEST(wrapper ? "engine wrapper dispatch installs exact child confinement" :
                   "exact engine child writes private roots and kernel denies verifier state") {
        struct engine_fixture fx;
        struct zcl_dev_rootless_engine_policy policy;
        struct zcl_dev_proof_step step = {0};
        const struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(5000, 1000);
        char why[256], log[PATH_MAX + 64];
        ASSERT(engine_make_tmpdir(base, sizeof(base)));
        ASSERT(engine_fixture_open(&fx, base));
        ASSERT_EQ(dpr_setenv("ZCL_DEV_PROOF_WARM_STORE", fx.protected_dir[1]), 0);
        ASSERT_EQ(dpr_setenv("ZCL_DEV_PROOF_VERDICT_MMR", fx.protected_dir[2]), 0);
        ASSERT(engine_policy(&fx, &policy, why, sizeof(why)));
        snprintf(log, sizeof(log), "%s/child.log", fx.dir[LOGS]);
        executable = open("/bin/sh", O_RDONLY);
        ASSERT(executable >= 0);
        const char *argv[] = {"/bin/sh", "-c",
            "LC_ALL=C; export LC_ALL\n"
            "printf generation > \"$1\" && printf log > \"$2\" && "
            "printf scratch > \"$3\" || exit 20\n"
            "shift 3\n"
            "for protected do\n"
            "if (: < \"$protected\"); then exit 21; fi\n"
            "if (: > \"$protected\"); then exit 22; fi\n"
            "if (: > \"$protected.new\"); then exit 23; fi\n"
            "done\n",
            "sh", fx.file[GENERATION], fx.file[LOGS], fx.file[SCRATCH],
            fx.protected_file[0], fx.protected_file[1], fx.protected_file[2], NULL};
        bool started;
        if (wrapper)
            started = zcl_dev_rootless_step_start_exact(&step, fx.dir[GENERATION],
                log, argv, &budget, executable, fx.dir[LOGS], fx.dir[SCRATCH], fx.dir[STATE]);
        else
            started = zcl_dev_proof_step_start_exact_confined(&step, fx.dir[GENERATION],
                log, argv, &budget, executable, &policy.policy);
        ASSERT(started);
        ASSERT_EQ(zcl_dev_proof_steps_wait(&step, 1), 1u);
        ASSERT(step.finished);
        ASSERT_EQ(step.report.rc, 0);
        struct stat st;
        for (size_t i = 0; i < 3; ++i) {
            char fresh[PATH_MAX + 96];
            ASSERT(stat(fx.protected_file[i], &st) == 0 && st.st_size == 6);
            snprintf(fresh, sizeof(fresh), "%s.new", fx.protected_file[i]);
            ASSERT(access(fresh, F_OK) != 0);
        }
        ASSERT(engine_denials_logged(log, 9));
        for (size_t i = 0; i < STATE; ++i) ASSERT(access(fx.file[i], F_OK) == 0);
        PASS();
    }
_test_next:;
    if (executable >= 0) close(executable);
    for (size_t i = 0; i < 2; ++i) (void)fixture_env_restore(&saved[i]);
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}
#endif

static int engine_checks_with_private_state(void)
{
    static const char *const names[] = {"XDG_STATE_HOME", "HOME"};
    struct fixture_env saved[2] = {0};
    if (!engine_save_env(saved, names, 2)) return 1;
    char base[PATH_MAX] = "", z23[PATH_MAX + 16], dev[PATH_MAX + 32], home[PATH_MAX + 16];
    int failures = 1;
    if (engine_make_tmpdir(base, sizeof(base))) {
        snprintf(z23, sizeof(z23), "%s/z23", base);
        snprintf(dev, sizeof(dev), "%s/dev", z23);
        snprintf(home, sizeof(home), "%s/home", base);
        if (mkdir(z23, 0700) == 0 && mkdir(dev, 0700) == 0 &&
            mkdir(home, 0700) == 0 && dpr_setenv("HOME", home) == 0 &&
            dpr_setenv("XDG_STATE_HOME", base) == 0) {
            failures = check_armed() + check_policy() + check_exact_child_refusal();
#if defined(__linux__)
            failures += check_child_temp();
            failures += check_child_zcc_dir();
            failures += check_exact_child(false);
            failures += check_exact_child(true);
            failures += check_landing_original_plan(false);
            failures += check_landing_original_plan(true);
#endif
        }
    }
    for (size_t i = 0; i < 2; ++i) (void)fixture_env_restore(&saved[i]);
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}
#endif

int test_dev_proof_rootless_engine(void)
{
#if defined(__linux__) || defined(__APPLE__)
    return engine_checks_with_private_state();
#else
    return 0;
#endif
}
