/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: `z23-lint run` (tools/lint/lintc/run_*.c), the C23 lint driver, on
 *          fixture gates: pass, fail (rc and log), silent fail, killed, a
 *          && chain, and a rendezvous pair that only passes when two gates
 *          really run at once. Also the shell-free command parser, the
 *          check_*.sh wrapper rewrite, the compiled gate table, the
 *          serial and long-pole ordering, and the artifacts it leaves.
 *          check-core-seal's pipe reaches EOF and keeps core_seal's rc.
 * Vendor dispatch uses the real table with fixture programs; the actual
 * vendor gates and Make wiring are not exercised here.
 * The production long-pole list (lr_poles) goes through the real scheduler
 * on recording commands: list order beats argv order, and a worker per pole
 * has every pole running at t=0. The real binary refuses a path it cannot
 * hold whole, and an inventory pregeneration whose stdout it cannot park. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"

#if !defined(_WIN32)

#include "lint/lintc/run_priv.h"
#include "lint/lintc/lintc.h"
#include "lint/lintc/precheck_base.h"

#include <limits.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

struct lrun_fx {
    char root[PATH_MAX];
    bool overlap_epoch;
    bool tor_selftest_only;
};

static bool lrun_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    return fputs(text, f) >= 0 && fclose(f) == 0;
}

static bool lrun_read(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    size_t n;
    if (!f)
        return false;
    n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    (void)fclose(f);
    return true;
}

#define LRUN_RV "sh -c 'touch %s/%s; i=0; while [ ! -e %s/%s ] && [ $i -lt 15 ]; " \
    "do sleep 0.1; i=$((i+1)); done; [ -e %s/%s ]'"

static int lrun_simple(const char *gate, char *cmd, size_t cap)
{
    if (strcmp(gate, "check-fx-pass") == 0)
        return snprintf(cmd, cap, "true") < 0;
    if (strcmp(gate, "check-fx-cpu") == 0)
        return snprintf(cmd, cap, "sh -c '(i=0; while [ $i -lt 10000 ]; do i=$((i+1)); done) & wait'") < 0;
    return -1;
}

/* Fixture gate -> command. Names: check-fx-<kind>; check-fx-ord-<tag> appends
 * <tag> to <root>/order; the rendezvous pair waits for each other's file. */
static int lrun_resolve(void *ctx, const char *gate, char *cmd, size_t cap)
{
    const struct lrun_fx *fx = ctx;
    const char *r = fx->root;
    if (strcmp(gate, "check-capability-inventory-generated") == 0)
        return lrun_resolve(ctx, "check-fx-ord-generator", cmd, cap);
    if (strcmp(gate, "check-vendor-provenance") == 0) {
        static struct lr_table t;
        if (lr_table_load(&t) != 0)
            return 1;
        const struct lr_table_row *row = lr_table_find(&t, gate);
        if (!row)
            return 1;
        int n = snprintf(cmd, cap, "%s", row->cmd);
        return n < 0 || (size_t)n >= cap;
    }
    int simple = lrun_simple(gate, cmd, cap);
    if (simple >= 0) return simple;
    if (strcmp(gate, "check-fx-fail") == 0)
        return snprintf(cmd, cap, "sh -c 'echo boom-diagnosis; exit 3'") < 0;
    if (strcmp(gate, "check-fx-silent") == 0)
        return snprintf(cmd, cap, "false") < 0;
    if (strcmp(gate, "check-fx-crash") == 0)
        return snprintf(cmd, cap, "sh -c 'kill -KILL $$'") < 0;
    if (strcmp(gate, "check-fx-chain") == 0)
        return snprintf(cmd, cap, "true && sh -c 'exit 5' && sh -c 'echo ran > %s/never'", r) < 0;
    if (strcmp(gate, "check-fx-noexec") == 0)
        return snprintf(cmd, cap, "/nonexistent/lrun-fixture-binary") < 0;
    if (strcmp(gate, "check-fx-rv-a") == 0)
        return snprintf(cmd, cap, LRUN_RV, r, "ra", r, "rb", r, "rb") < 0;
    if (strcmp(gate, "check-fx-rv-b") == 0)
        return snprintf(cmd, cap, LRUN_RV, r, "rb", r, "ra", r, "ra") < 0;
    if (strncmp(gate, "check-fx-ord-", 13) == 0)
        return snprintf(cmd, cap, "sh -c 'echo %s >> %s/order'", gate + 13, r) < 0;
    return 1;
}

static bool lrun_vendor_setup(const char *root)
{
    static const char *dirs[] = {"build", "build/bin", "tools", "tools/scripts",
                                 "vendor", "vendor/patches", "vendor/provenance",
                                 "fakebin"};
    static const char *programs[] = {"build/bin/z23-lint", "tools/scripts/test_vendor_provenance.sh",
        "tools/scripts/build_vendor_offline_selftest.sh", "build/bin/repro-network-policy-selftest",
        "fakebin/sha256sum"};
    static const char script[] = "#!/bin/sh\n"
        "printf '%s %s\\n' \"$0\" \"$*\" >> trace\n"
        "case $* in check-tor-provenance) [ ! -f fail-tor ] || exit 8;; esac\n"
        "case $0 in *build_vendor_offline_selftest.sh) [ ! -f fail-offline ] || exit 7;; esac\n"
        "case $0 in *sha256sum) [ \"$1\" = --check ] || printf 'fixture  -\\n';; esac\n";
    char path[PATH_MAX + 128];
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        (void)snprintf(path, sizeof path, "%s/%s", root, dirs[i]);
        if (mkdir(path, 0700) != 0) return false;
    }
    for (size_t i = 0; i < sizeof programs / sizeof programs[0]; i++) {
        (void)snprintf(path, sizeof path, "%s/%s", root, programs[i]);
        if (!lrun_write(path, script) || chmod(path, 0700) != 0) return false;
    }
    (void)snprintf(path, sizeof path, "%s/vendor/patches/tor-dynhost-stream-shutdown.patch", root);
    if (!lrun_write(path, "fixture\n")) return false;
    (void)snprintf(path, sizeof path, "%s/vendor/provenance/tor.manifest", root);
    return lrun_write(path, "build_time_patch_sha256=fixture\n");
}

static bool lrun_plant(struct lrun_fx *fx);

static bool lrun_epoch_file(const char *root, const char *rel, const char *body,
                            bool executable)
{
    char path[PATH_MAX + 128];
    int n = snprintf(path, sizeof path, "%s/%s", root, rel);
    return n > 0 && (size_t)n < sizeof path && lrun_write(path, body) &&
           (!executable || chmod(path, 0700) == 0);
}

static bool lrun_epoch_setup(const char *root)
{
    static const char *const inputs[] = {
        "tools/dev/publish-build-alias.sh", "tools/dev/build-epoch-lock-wait.sh",
        "tools/dev/compile-epoch-object.sh", "tools/dev/build-epoch-session.sh",
        "tools/dev/build-epoch-open-file-identity.sh", "tools/dev/process-start-token.sh",
        "tools/dev/source-identity.sh", "tools/dev/make_depfile_scope_selftest.c",
        "tools/dev/make_depfile_scope_process.h", "Makefile",
    };
    static const char build_probe[] = "#!/bin/sh\necho run >> build.trace\n"
        "[ \"$(cat tools/dev/source_identity_batch.c)\" = good ]\n";
    static const char dep_probe[] = "#!/bin/sh\necho run >> dep.trace\n"
        "[ -z \"${MAKEFILES:-}\" ]\n";
    static const char key_tool[] = "#!/bin/sh\nprintf '%064d\\n' 0\n";
    char driver[16384], lint[PATH_MAX], target[PATH_MAX + 64], dir[PATH_MAX + 32];
    if (!lrun_read("tools/dev/build-epoch-integrity-cached.sh", driver, sizeof driver) ||
        !realpath("build/bin/z23-lint", lint)) return false;
    const char *dirs[] = {"tools", "tools/dev", "build", "build/bin"};
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        (void)snprintf(dir, sizeof dir, "%s/%s", root, dirs[i]);
        if (mkdir(dir, 0700) != 0) return false;
    }
    for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; i++)
        if (!lrun_epoch_file(root, inputs[i], "fixture\n", false)) return false;
    (void)snprintf(target, sizeof target, "%s/build/bin/z23-lint", root);
    return symlink(lint, target) == 0 &&
        lrun_epoch_file(root, "tools/dev/build-epoch-integrity-cached.sh", driver, true) &&
        lrun_epoch_file(root, "tools/dev/build-epoch-key.sh", key_tool, true) &&
        lrun_epoch_file(root, "tools/dev/build-epoch-selftest.sh", build_probe, true) &&
        lrun_epoch_file(root, "build/bin/depfile-scope-launch", dep_probe, true) &&
        lrun_epoch_file(root, "tools/dev/source_identity_batch.c", "good\n", false) &&
        lrun_epoch_file(root, "poison.mk", "$(error fixture poison)\n", false);
}

static int lrun_epoch_driver(const char *root, bool poison)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        char cache[PATH_MAX + 32], makefiles[PATH_MAX + 32];
        (void)snprintf(cache, sizeof cache, "%s/cache", root);
        (void)snprintf(makefiles, sizeof makefiles, "%s/poison.mk", root);
        if (chdir(root) != 0 || setenv("ZCL_BUILD_EPOCH_CACHE_DIR", cache, 1) != 0 ||
            (poison ? setenv("MAKEFILES", makefiles, 1) : unsetenv("MAKEFILES")) != 0)
            _exit(127);
        execlp("bash", "bash", "tools/dev/build-epoch-integrity-cached.sh", (char *)NULL);
        _exit(127);
    }
    int status = 0;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    return got == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static size_t lrun_epoch_calls(const char *root, const char *name)
{
    char path[PATH_MAX + 64], data[256];
    (void)snprintf(path, sizeof path, "%s/%s", root, name);
    if (!lrun_read(path, data, sizeof data)) return 0;
    size_t count = 0;
    for (const char *p = data; *p; p++) if (*p == '\n') count++;
    return count;
}

static bool lrun_epoch_fixture(void)
{
    struct lrun_fx fx;
    if (!lrun_plant(&fx)) return false;
    bool setup = lrun_epoch_setup(fx.root);
    int rc[4] = {-1, -1, -1, -1};
    if (setup) {
        rc[0] = lrun_epoch_driver(fx.root, false);
        rc[1] = lrun_epoch_driver(fx.root, false);
        bool changed = lrun_epoch_file(fx.root, "tools/dev/source_identity_batch.c", "bad\n", false);
        if (changed) rc[2] = lrun_epoch_driver(fx.root, false);
        changed = lrun_epoch_file(fx.root, "tools/dev/source_identity_batch.c", "good\n", false);
        if (changed) rc[3] = lrun_epoch_driver(fx.root, true);
    }
    size_t build_calls = lrun_epoch_calls(fx.root, "build.trace");
    size_t dep_calls = lrun_epoch_calls(fx.root, "dep.trace");
    bool ok = setup && rc[0] == 0 && rc[1] == 0 && rc[2] == 1 && rc[3] == 1 &&
              build_calls == 4 && dep_calls == 4;
    if (!ok)
        fprintf(stderr, "epoch driver fixture setup=%d rc=%d,%d,%d,%d probe_calls=%zu,%zu\n",
                setup, rc[0], rc[1], rc[2], rc[3], build_calls, dep_calls);
    (void)test_rm_rf_recursive(fx.root);
    return ok;
}

static int test_lrun_epoch_driver(void)
{
    int failures = 0;
    TEST_CASE("lint_run: epoch probes rerun and refuse changed hidden inputs") {
        ASSERT(lrun_epoch_fixture());
    } TEST_END
    return failures;
}

struct lrun_cfg {
    int jobs;
    const char *pro, *epi, *poles;
};

/* Run GATES, each resolved through RESOLVE, under CFG; capture both streams. */
static int lrun_go_resolving(struct lrun_fx *fx, lr_resolve_fn resolve, const struct lrun_cfg *c,
                   char *const *gates, int n, char *out, char *err, size_t cap, const char *prereq)
{
    char state[PATH_MAX + 16];
    FILE *fo = tmpfile(), *fe = tmpfile();
    int rc;
    size_t k;
    (void)snprintf(state, sizeof state, "%s/state", fx->root);
    struct lr_opts o = { c->jobs, state, NULL, NULL, 75, false, fo, fe, resolve, fx,
                         c->pro, c->epi, c->poles, fx->overlap_epoch, NULL };
    rc = lr_execute_with_prerequisite(&o, gates, n, prereq);
    rewind(fo);
    rewind(fe);
    k = fread(out, 1, cap - 1, fo);
    out[k] = '\0';
    k = fread(err, 1, cap - 1, fe);
    err[k] = '\0';
    (void)fclose(fo);
    (void)fclose(fe);
    return rc;
}

/* Run GATES under the fixture resolver; capture both streams. */
static int lrun_go_prereq(struct lrun_fx *fx, const struct lrun_cfg *c, char *const *gates,
                          int n, char *out, char *err, size_t cap, const char *prereq)
{ return lrun_go_resolving(fx, lrun_resolve, c, gates, n, out, err, cap, prereq); }
static int lrun_go(struct lrun_fx *fx, const struct lrun_cfg *c, char *const *gates,
                   int n, char *out, char *err, size_t cap)
{ return lrun_go_prereq(fx, c, gates, n, out, err, cap, NULL); }

static bool lrun_plant(struct lrun_fx *fx)
{
    memset(fx, 0, sizeof *fx);
    return test_mkdtemp(fx->root, sizeof fx->root, "lintrun") != NULL;
}

static int lrun_vendor_resolve(void *ctx, const char *gate, char *cmd, size_t cap)
{
    const struct lrun_fx *fx = ctx;
    if (strcmp(gate, "check-tor-provenance") != 0)
        return lrun_resolve(ctx, gate, cmd, cap);
    int n = snprintf(cmd, cap, "./build/bin/z23-lint check-tor-provenance --selftest%s",
                     fx->tor_selftest_only ? "" : " && ./build/bin/z23-lint check-tor-provenance");
    return n < 0 || (size_t)n >= cap;
}

static int lrun_vendor_go(struct lrun_fx *fx, bool paired)
{
    pid_t pid = fork();
    int status;
    if (pid < 0) return -1;
    if (pid == 0) {
        char path[PATH_MAX + 32], out[4096], err[4096];
        char *gates[] = {(char *)"check-vendor-provenance", (char *)"check-tor-provenance"};
        struct lrun_cfg c = {1, "", "", ""};
        (void)snprintf(path, sizeof path, "%s/fakebin:/usr/bin:/bin", fx->root);
        if (chdir(fx->root) != 0 || setenv("PATH", path, 1) != 0) _exit(99);
        _exit(lrun_go_resolving(fx, lrun_vendor_resolve, &c, gates, paired ? 2 : 1,
                                out, err, sizeof out, NULL));
    }
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return -1;
    return WEXITSTATUS(status);
}

static bool lrun_foreign_ready(pid_t pid)
{
    siginfo_t info = {0};
    int rc;
    do { rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOWAIT); }
    while (rc < 0 && errno == EINTR);
    return rc == 0 && info.si_pid == pid && info.si_code == CLD_EXITED && info.si_status == 37;
}

static bool lrun_foreign_wait(pid_t pid)
{
    int status = 0;
    pid_t got;
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    return got == pid && WIFEXITED(status) && WEXITSTATUS(status) == 37;
}

static bool lrun_owned_verdicts(const char *out, const struct lrun_fx *fx)
{
    char path[PATH_MAX + 32], data[8192];
    (void)snprintf(path, sizeof path, "%s/state/last-run.json", fx->root);
    return strstr(out, "PASS check-fx-rv-a ") && strstr(out, "PASS check-fx-rv-b ") &&
           lrun_read(path, data, sizeof data) && strstr(data, "\"name\":\"check-fx-rv-a\"") &&
           strstr(data, "\"name\":\"check-fx-rv-b\"");
}

static void lrun_reap_fixture_children(void)
{
    int status;
    pid_t got;
    do {
        got = waitpid(-1, &status, 0);
    } while (got > 0 || (got < 0 && errno == EINTR));
}

/* This process owns only the fixture's foreign child and lint workers. */
static int lrun_foreign_worker(void)
{
    struct lrun_fx fx;
    if (!lrun_plant(&fx)) return 1;
    pid_t foreign = fork();
    if (foreign == 0) _exit(37);
    bool ready = foreign > 0 && lrun_foreign_ready(foreign);
    char out[8192] = "", err[8192] = "";
    char *gates[] = {(char *)"check-fx-rv-a", (char *)"check-fx-rv-b"};
    struct lrun_cfg c = {2, "", "", ""};
    int rc = ready ? lrun_go(&fx, &c, gates, 2, out, err, sizeof out) : -1;
    bool owned = foreign > 0 && lrun_foreign_wait(foreign);
    bool verdicts = lrun_owned_verdicts(out, &fx);
    lrun_reap_fixture_children();
    if (!ready || !owned || rc != 0 || !verdicts)
        fprintf(stderr, "lint foreign child: ready=%d owner_wait=%d rc=%d verdicts=%d\n%s\n%s\n",
                ready, owned, rc, verdicts, out, err);
    (void)test_rm_rf_recursive(fx.root);
    return ready && owned && rc == 0 && verdicts ? 0 : 1;
}

static int test_lrun_foreign_child(void)
{
    int failures = 0;
    TEST_CASE("lint_run: unrelated waitable child remains owned and all verdicts appear") {
        pid_t worker = fork();
        if (worker == 0) {
            _exit(lrun_foreign_worker());
        }
        int status = 0;
        pid_t got = -1;
        if (worker > 0)
            do { got = waitpid(worker, &status, 0); } while (got < 0 && errno == EINTR);
        ASSERT(worker > 0 && got == worker && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    } TEST_END
    return failures;
}

static int lrun_wait_error_worker(void)
{
    struct lrun_fx fx;
    if (!lrun_plant(&fx)) return 1;
    struct sigaction ignored = {0}, saved;
    ignored.sa_handler = SIG_IGN;
    if (sigemptyset(&ignored.sa_mask) != 0 || sigaction(SIGCHLD, &ignored, &saved) != 0) {
        (void)test_rm_rf_recursive(fx.root);
        return 1;
    }
    char out[8192] = "", err[8192] = "";
    char *gates[] = {(char *)"check-fx-pass", (char *)"check-fx-rv-a"};
    struct lrun_cfg c = {2, "", "", ""};
    int rc = lrun_go(&fx, &c, gates, 2, out, err, sizeof out);
    int status;
    pid_t got;
    do { got = waitpid(-1, &status, WNOHANG); } while (got < 0 && errno == EINTR);
    int wait_error = errno;
    bool quiescent = got == -1 && wait_error == ECHILD;
    bool restored = sigaction(SIGCHLD, &saved, NULL) == 0;
    lrun_reap_fixture_children();
    if (rc != 1 || !quiescent || !restored)
        fprintf(stderr, "lint wait error: rc=%d quiescent=%d waitpid=%ld errno=%d restored=%d\n%s\n%s\n",
                rc, quiescent, (long)got, wait_error, restored, out, err);
    (void)test_rm_rf_recursive(fx.root);
    return rc == 1 && quiescent && restored ? 0 : 1;
}

static int test_lrun_wait_error_drain(void)
{
    int failures = 0;
    TEST_CASE("lint_run: wait failure drains remaining workers") {
        pid_t worker = fork();
        if (worker == 0) _exit(lrun_wait_error_worker());
        int status = 0;
        pid_t got = -1;
        if (worker > 0)
            do { got = waitpid(worker, &status, 0); } while (got < 0 && errno == EINTR);
        ASSERT(worker > 0 && got == worker && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    } TEST_END
    return failures;
}

static int test_lrun_verdicts(void)
{
    int failures = 0;
    TEST_CASE("lint_run: PASS/FAIL lines, rc, timing table, banner and FAIL logs") {
        struct lrun_fx fx;
        char out[8192], err[8192], p[PATH_MAX + 64], body[64];
        char *gates[] = { (char *)"check-fx-pass", (char *)"check-fx-fail",
                          (char *)"check-fx-silent", (char *)"check-fx-crash" };
        struct lrun_cfg c = { 2, "", "", "" };
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &c, gates, 4, out, err, sizeof out), 1);
        ASSERT(strstr(out, "PASS check-fx-pass ") != NULL);
        ASSERT(strstr(out, " ms\n") != NULL);
        ASSERT(strstr(out, "FAIL check-fx-fail ") != NULL);
        ASSERT(strstr(out, " ms (rc=3)\n") != NULL);
        ASSERT(strstr(out, " ms (rc=1)\n") != NULL);
        ASSERT(strstr(out, " ms (rc=137)\n") != NULL);
        ASSERT(strstr(out, "\xe2\x94\x80\xe2\x94\x80 lint timing: 4 gates, wall ") != NULL);
        ASSERT(strstr(out, " ms, jobs 2 \xe2\x94\x80\xe2\x94\x80\n") != NULL);
        ASSERT(strstr(err, "\xe2\x95\x90\xe2\x95\x90 LINT: 3 of 4 gates FAILED \xe2\x95\x90\xe2\x95\x90\n") != NULL);
        ASSERT(strstr(err, "  \xe2\x9c\x97 check-fx-fail\n") != NULL);
        ASSERT(strstr(err, "FAIL log: check-fx-fail ") != NULL);
        ASSERT(strstr(err, "boom-diagnosis\n") != NULL);
        ASSERT(strstr(err, "(this gate produced NO output at all)") != NULL);
        ASSERT(strstr(err, "step killed by signal 9") != NULL);
        /* artifacts the doc-claims gate and the fleet readers use */
        (void)snprintf(p, sizeof p, "%s/check-fx-fail.rc", getenv("ZCL_LINT_GATES_DIR_X"));
        ASSERT(lrun_read(p, body, sizeof body));
        ASSERT_STR_EQ(body, "3\n");
        (void)snprintf(p, sizeof p, "%s/state/last-run.json", fx.root);
        ASSERT(lrun_read(p, out, sizeof out));
        ASSERT(strstr(out, "\"schema\":\"zcl.lint_timing.v1\"") != NULL);
        ASSERT(strstr(out, "\"failed_count\":3") != NULL);
        ASSERT(strstr(out, "\"name\":\"check-fx-fail\",\"ms\":") != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_cpu(void)
{
    int failures = 0;
    TEST_CASE("lint_run: checked worker CPU is attributed to its gate") {
        struct lrun_fx fx;
        struct lrun_cfg c = { 2, "", "", "" };
        char out[8192], err[8192], path[PATH_MAX + 64];
        char *gates[] = {(char *)"check-fx-pass", (char *)"check-fx-cpu"};
        int64_t value = -1;
        ASSERT(lr_cpu_time(1, 123, &value));
        ASSERT_EQ(value, 1000123);
        ASSERT(lr_cpu_time(0, 0, &value));
        ASSERT_EQ(value, 0);
        ASSERT(!lr_cpu_time(-1, 0, &value));
        ASSERT(!lr_cpu_time(0, -1, &value));
        ASSERT(!lr_cpu_time(0, 1000000, &value));
        ASSERT(!lr_cpu_time(INT64_MAX, 0, &value));
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &c, gates, 2, out, err, sizeof out), 0);
        (void)snprintf(path, sizeof path, "%s/state/last-run.json", fx.root);
        ASSERT(lrun_read(path, out, sizeof out));
        char *row = strstr(out, "\"name\":\"check-fx-cpu\"");
        ASSERT(row != NULL);
        char *end = strchr(row, '}');
        ASSERT(end != NULL);
        *end = '\0';
#if defined(__linux__)
        ASSERT(strstr(row, "\"cpu_valid\":true") != NULL);
        char *user = strstr(row, "\"cpu_user_us\":");
        ASSERT(user != NULL);
        ASSERT(strtoll(user + strlen("\"cpu_user_us\":"), NULL, 10) > 0);
#else
        ASSERT(strstr(row, "\"cpu_valid\":false,\"cpu_user_us\":null,\"cpu_system_us\":null") != NULL);
#endif
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_cpu_unknown(void)
{
    int failures = 0;
    TEST_CASE("lint_run: unavailable CPU reports null even with nonzero slots") {
        struct lrun_fx fx;
        static struct lr_run run;
        char path[PATH_MAX + 64], body[4096];
        ASSERT(lrun_plant(&fx));
        (void)snprintf(path, sizeof path, "%s/state", fx.root);
        ASSERT_EQ(mkdir(path, 0700), 0);
        FILE *out = tmpfile();
        FILE *err = tmpfile();
        ASSERT(out != NULL && err != NULL);
        struct lr_opts opts = {.jobs = 1, .state_dir = path, .out = out, .err = err};
        memset(&run, 0, sizeof run);
        run.o = &opts;
        run.n = 1;
        (void)snprintf(run.g[0].name, sizeof run.g[0].name, "check-fx-unknown");
        run.g[0].have_rc = true;
        run.g[0].cpu_user_us = 42;
        run.g[0].cpu_system_us = 99;
        ASSERT_EQ(lr_report(&run, 0), 0);
        (void)snprintf(path, sizeof path, "%s/state/last-run.json", fx.root);
        ASSERT(lrun_read(path, body, sizeof body));
        ASSERT(strstr(body, "\"cpu_valid\":false,\"cpu_user_us\":null,\"cpu_system_us\":null") != NULL);
        (void)fclose(out);
        (void)fclose(err);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static size_t lrun_count_lines(const char *s)
{
    size_t n = 0;
    for (; *s; s++)
        n += (*s == '\n');
    return n;
}

/* The persistent catch ledger: `z23-lint run` appends one
 * zcl.lint_gate_catches.v1 line per EXECUTED gate to
 * <state>/gate-catches.jsonl beside last-run.json (run_report.c). A
 * catch is rc != 0; a pass appends its rc:0 line but never counts as a
 * catch. A gate killed by a signal carries its 128+signal rc the way the
 * timing row does, so it is a recorded catch too. */
static int test_lrun_catch_ledger(void)
{
    int failures = 0;
    TEST_CASE("lint_run: each run appends one gate-catches line per executed gate") {
        struct lrun_fx fx;
        char out[4096], err[4096], p[PATH_MAX + 64], body[4096];
        char *gates[] = { (char *)"check-fx-pass", (char *)"check-fx-fail",
                          (char *)"check-fx-crash" };
        struct lrun_cfg c = { 2, "", "", "" };
        ASSERT(lrun_plant(&fx));
        (void)snprintf(p, sizeof p, "%s/state/gate-catches.jsonl", fx.root);
        ASSERT_EQ(lrun_go(&fx, &c, gates, 3, out, err, sizeof out), 1);
        ASSERT(lrun_read(p, body, sizeof body));
        ASSERT(strstr(body, "{\"ts\":\"") != NULL);
        ASSERT(strstr(body, "\"gate\":\"check-fx-fail\",\"rc\":3,\"ms\":") != NULL);
        ASSERT(strstr(body, "\"gate\":\"check-fx-pass\",\"rc\":0,\"ms\":") != NULL);
        ASSERT(strstr(body, "\"gate\":\"check-fx-crash\",\"rc\":137,\"ms\":") != NULL);
        ASSERT_EQ((int64_t)lrun_count_lines(body), 3);
        /* a second run APPENDS: the snapshot is overwritten, the ledger is not */
        ASSERT_EQ(lrun_go(&fx, &c, gates, 3, out, err, sizeof out), 1);
        ASSERT(lrun_read(p, body, sizeof body));
        ASSERT_EQ((int64_t)lrun_count_lines(body), 6);
        test_rm_rf_recursive(fx.root);
    } TEST_END;
    return failures;
}

/* A gate blocked by a failed prerequisite never ran, so it has no ledger
 * line: only executed gates are recorded, exactly as last-run.json's
 * gates array records them. */
static int test_lrun_catch_ledger_blocked(void)
{
    int failures = 0;
    TEST_CASE("lint_run: a blocked reader adds no gate-catches line") {
        struct lrun_fx fx;
        char out[4096], err[4096], p[PATH_MAX + 64], body[4096];
        char *gates[] = { (char *)"check-fx-fail", (char *)"check-fx-ord-reader" };
        struct lrun_cfg c = { 2, "", "", "" };
        ASSERT(lrun_plant(&fx));
        (void)snprintf(p, sizeof p, "%s/state/gate-catches.jsonl", fx.root);
        ASSERT_EQ(lrun_go_prereq(&fx, &c, gates, 2, out, err, sizeof out, gates[0]), 1);
        ASSERT(lrun_read(p, body, sizeof body));
        ASSERT(strstr(body, "\"gate\":\"check-fx-fail\",\"rc\":3") != NULL);
        ASSERT(strstr(body, "check-fx-ord-reader") == NULL);
        ASSERT_EQ((int64_t)lrun_count_lines(body), 1);
        test_rm_rf_recursive(fx.root);
    } TEST_END;
    return failures;
}

static int test_lrun_green(void)
{
    int failures = 0;
    TEST_CASE("lint_run: every gate green is exit 0 with no banner") {
        struct lrun_fx fx;
        char out[4096], err[4096];
        char *gates[] = { (char *)"check-fx-pass" };
        struct lrun_cfg c = { 4, "", "", "" };
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &c, gates, 1, out, err, sizeof out), 0);
        ASSERT(strstr(out, "PASS check-fx-pass ") != NULL);
        ASSERT(strstr(err, "FAILED") == NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_chain(void)
{
    int failures = 0;
    TEST_CASE("lint_run: && stops at the first failing step; a missing binary is rc 127") {
        struct lrun_fx fx;
        char out[4096], err[4096], p[PATH_MAX + 16];
        char *gates[] = { (char *)"check-fx-chain", (char *)"check-fx-noexec" };
        struct lrun_cfg c = { 2, "", "", "" };
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &c, gates, 2, out, err, sizeof out), 1);
        ASSERT(strstr(out, "FAIL check-fx-chain") != NULL);
        ASSERT(strstr(out, " ms (rc=5)\n") != NULL);
        ASSERT(strstr(out, " ms (rc=127)\n") != NULL);
        (void)snprintf(p, sizeof p, "%s/never", fx.root);
        ASSERT(access(p, F_OK) != 0);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_parallel(void)
{
    int failures = 0;
    TEST_CASE("lint_run: --jobs 2 runs two gates at once; --jobs 1 does not") {
        struct lrun_fx fx;
        char out[4096], err[4096];
        char *gates[] = { (char *)"check-fx-rv-a", (char *)"check-fx-rv-b" };
        struct lrun_cfg two = { 2, "", "", "" }, one = { 1, "", "", "" };
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &two, gates, 2, out, err, sizeof out), 0);
        ASSERT(strstr(out, "PASS check-fx-rv-a") != NULL);
        ASSERT(strstr(out, "PASS check-fx-rv-b") != NULL);
        test_rm_rf_recursive(fx.root);
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &one, gates, 2, out, err, sizeof out), 1);
        ASSERT(strstr(out, "FAIL check-fx-rv-a") != NULL);
        ASSERT(strstr(out, "PASS check-fx-rv-b") != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_refill(void)
{
    int failures = 0;
    TEST_CASE("lint_run: a completed later worker frees a slot") {
        struct lrun_fx fx;
        char out[4096] = "", err[4096] = "";
        char *gates[] = {(char *)"check-fx-rv-a", (char *)"check-fx-pass",
                         (char *)"check-fx-rv-b"};
        struct lrun_cfg c = {2, "", "", ""};
        bool planted = lrun_plant(&fx);
        int rc = planted ? lrun_go(&fx, &c, gates, 3, out, err, sizeof out) : -1;
        bool ok = planted && rc == 0 && strstr(out, "PASS check-fx-rv-a") &&
                  strstr(out, "PASS check-fx-pass") && strstr(out, "PASS check-fx-rv-b");
        if (planted) (void)test_rm_rf_recursive(fx.root);
        ASSERT(ok);
    } TEST_END
    return failures;
}

static int test_lrun_order(void)
{
    int failures = 0;
    TEST_CASE("lint_run: serial prologue first, long poles first, serial epilogue last") {
        struct lrun_fx fx;
        char out[4096], err[4096], p[PATH_MAX + 16], order[256];
        char *gates[] = { (char *)"check-fx-ord-b", (char *)"check-fx-ord-epi",
                          (char *)"check-fx-ord-a", (char *)"check-fx-ord-pole",
                          (char *)"check-fx-ord-pro" };
        struct lrun_cfg c = { 1, " check-fx-ord-pro ", " check-fx-ord-epi ",
                              " check-fx-ord-pole " };
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &c, gates, 5, out, err, sizeof out), 0);
        (void)snprintf(p, sizeof p, "%s/order", fx.root);
        ASSERT(lrun_read(p, order, sizeof order));
        ASSERT_STR_EQ(order, "pro\npole\nb\na\nepi\n");
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

/* ── the production schedule ─────────────────────────────────────────────
 * `z23-lint run` orders its pool by lr_poles (run_drive.c). The harness
 * links the driver but not run_main.c, so the cases below drive the real
 * list through the real scheduler on recording commands. */

extern const char lr_poles[];

enum { LRUN_POLES_MAX = 64 };

/* lr_poles split once into its names, in list order; *N is their count. */
static const char *const *lrun_pole_names(int *n)
{
    static const char *names[LRUN_POLES_MAX];
    static char list[4096];
    static int count = -1;
    if (count < 0) {
        char *save = NULL;
        count = 0;
        if ((size_t)snprintf(list, sizeof list, "%s", lr_poles) < sizeof list) {
            for (char *t = strtok_r(list, " \t\n", &save); t && count < LRUN_POLES_MAX;
                 t = strtok_r(NULL, " \t\n", &save))
                names[count++] = t;
        }
    }
    *n = count;
    return names;
}

/* Lines of OUT that open with PREFIX. */
static int lrun_lines_with(const char *out, const char *prefix)
{
    int count = 0;
    for (const char *s = out; s; ) {
        const char *eol = strchr(s, '\n');
        count += strncmp(s, prefix, strlen(prefix)) == 0;
        s = eol ? eol + 1 : NULL;
    }
    return count;
}

/* Verdict lines on a driver's stdout: a run that reached its pool prints them. */
static int lrun_verdicts(const char *out)
{
    return lrun_lines_with(out, "PASS ") + lrun_lines_with(out, "FAIL ");
}

/* With two slots the epoch worker must stay live while both sweeps use the
 * other slot in turn. Only the parent writes .rc, after it reaps a worker. */
static int lrun_epoch_resolve(void *ctx, const char *gate, char *cmd, size_t cap)
{
    (void)ctx;
    const char *body = "exit 0";
    if (!strcmp(gate, "check-git-hooks-installed"))
        body = "test -f check-capability-inventory-generated.rc";
    else if (!strcmp(gate, "check-build-epoch-integrity"))
        body = "test -f check-git-hooks-installed.rc || exit 4; i=0; "
               "while [ $i -lt 100 ]; do "
               "if [ -f check-windows-cross-syntax.rc ] && [ -f check-clang-portability.rc ]; "
               "then exit 7; fi; sleep 0.05; i=$((i+1)); done; exit 5";
    else if (!strcmp(gate, "check-windows-cross-syntax"))
        body = "test -f check-git-hooks-installed.rc";
    else if (!strcmp(gate, "check-clang-portability"))
        body = "test -f check-windows-cross-syntax.rc";
    else if (!strcmp(gate, "check-fx-after"))
        body = "test -f check-build-epoch-integrity.rc";
    else if (!strcmp(gate, "check-fx-epi"))
        body = "test -f check-fx-after.rc";
    return snprintf(cmd, cap, "sh -c 'cd \"$ZCL_LINT_GATES_DIR_X\" || exit 2; %s'", body) < 0;
}

static int test_lrun_epoch_overlap(void)
{
    int failures = 0;
    TEST_CASE("lint_run: epoch overlaps only syntax sweeps and retains its failure") {
        struct lrun_fx fx;
        char out[4096], err[4096];
        char *gates[] = { (char *)"check-fx-after", (char *)"check-build-epoch-integrity",
                          (char *)"check-fx-epi", (char *)"check-clang-portability",
                          (char *)"check-git-hooks-installed", (char *)"check-windows-cross-syntax",
                          (char *)"check-capability-inventory-generated" };
        struct lrun_cfg c = { 2, "check-build-epoch-integrity check-git-hooks-installed",
                              "check-fx-epi", lr_poles };
        ASSERT(lrun_plant(&fx));
        fx.overlap_epoch = true;
        int rc = lrun_go_resolving(&fx, lrun_epoch_resolve, &c, gates, 7, out, err,
                                   sizeof out, gates[6]);
        (void)test_rm_rf_recursive(fx.root);
        ASSERT_EQ(rc, 1);
        ASSERT_EQ(lrun_verdicts(out), 7);
        ASSERT_EQ(lrun_lines_with(out, "PASS "), 6);
        ASSERT(strstr(out, "FAIL check-build-epoch-integrity") && strstr(out, "(rc=7)"));
    } TEST_END
    return failures;
}

/* A production pole appends its own name to <root>/order, so one --jobs 1
 * run records the dispatch order. Any other gate stays on the fixture
 * resolver. */
static int lrun_pole_resolve(void *ctx, const char *gate, char *cmd, size_t cap)
{
    int n;
    const char *const *poles = lrun_pole_names(&n);
    for (int i = 0; i < n; i++) {
        if (strcmp(poles[i], gate) == 0)
            return snprintf(cmd, cap, "sh -c 'echo %s >> %s/order'", gate,
                            ((const struct lrun_fx *)ctx)->root) < 0;
    }
    return lrun_resolve(ctx, gate, cmd, cap);
}

/* Every measured long gate marks <root>/up and then waits, boundedly, until
 * all of them are running at once: it passes only when the pool had a
 * worker free for every one of them at the same moment. A fast gate holds
 * its worker on the same mark, so it cannot finish early and hand the
 * worker to a long gate the pool had left waiting. */
#define LRUN_WAIT "i=0; while [ $(ls $d | wc -l) -lt %d ] && [ $i -lt 200 ]; " \
    "do sleep 0.1; i=$((i+1)); done; [ $(ls $d | wc -l) -eq %d ]"
#define LRUN_UP "sh -c 'd=%s/up; touch $d/%s; " LRUN_WAIT "'"
#define LRUN_HOLD "sh -c 'd=%s/up; " LRUN_WAIT " && echo %s >> %s/order'"

/* The sixteen parallel gates r1 land proofs 2dc78e1a93 and 8365dbd0d5 measured
 * slowest, longest first: written out so the t=0 case does not lean on the
 * list it is judging. */
static const char *const lrun_measured[] = {
    "check-windows-cross-syntax", "check-clang-portability", "check-windows-acceptance",
    "check-object-reproducible", "check-z23-release-install", "check-vcs-no-sha1",
    "check-standalone-tools-link", "check-host-gc-selftest", "check-riscv64-universal",
    "check-doc-claims", "check-shell-host-assumptions", "check-no-adx-overclaim",
    "check-retrieval-historical-evidence", "check-dev-linker-threads",
    "check-vendor-provenance", "check-ship-remote-transaction",
};
enum { LRUN_MEASURED_N = sizeof lrun_measured / sizeof lrun_measured[0] };

static bool lrun_is_measured(const char *gate)
{
    for (int i = 0; i < LRUN_MEASURED_N; i++) {
        if (strcmp(lrun_measured[i], gate) == 0)
            return true;
    }
    return false;
}

static int lrun_t0_resolve(void *ctx, const char *gate, char *cmd, size_t cap)
{
    const struct lrun_fx *fx = ctx;
    if (lrun_is_measured(gate))
        return snprintf(cmd, cap, LRUN_UP, fx->root, gate, LRUN_MEASURED_N, LRUN_MEASURED_N) < 0;
    if (strncmp(gate, "check-fx-ord-", 13) == 0)
        return snprintf(cmd, cap, LRUN_HOLD, fx->root, LRUN_MEASURED_N, LRUN_MEASURED_N,
                        gate + 13, fx->root) < 0;
    return lrun_pole_resolve(ctx, gate, cmd, cap);
}

struct lrun_trace {
    int rc, n, passed;
    char order[8192];
};

/* One run of GATES through the production list, RESOLVE at JOBS workers:
 * its exit status, its PASS lines and the order it dispatched in. */
static void lrun_trace_run(struct lrun_fx *fx, lr_resolve_fn resolve, int jobs,
                           char *const *gates, int n, struct lrun_trace *t)
{
    static char out[1 << 15], err[1 << 15];
    char p[PATH_MAX + 16];
    struct lrun_cfg c = { jobs, "", "", lr_poles };
    t->n = n;
    t->order[0] = '\0';
    t->rc = lrun_go_resolving(fx, resolve, &c, gates, n, out, err, sizeof out, NULL);
    t->passed = lrun_lines_with(out, "PASS ");
    (void)snprintf(p, sizeof p, "%s/order", fx->root);
    (void)lrun_read(p, t->order, sizeof t->order);
}

/* argv: a fast gate that is no pole, every production pole from last to
 * first (the longest one last of all), then one more fast gate. */
static int lrun_late_argv(char **gates)
{
    int np, n = 0;
    const char *const *poles = lrun_pole_names(&np);
    gates[n++] = (char *)"check-fx-ord-zfirst";
    for (int i = np - 1; i >= 0; i--)
        gates[n++] = (char *)poles[i];
    gates[n++] = (char *)"check-fx-ord-zlast";
    return n;
}

/* The measured parallel order of r1 land proofs 2dc78e1a93 and 8365dbd0d5: the
 * pin the production list is kept to. Re-rank the list and this pin together. */
#define LRUN_POLE_ORDER \
    "check-windows-cross-syntax\ncheck-clang-portability\ncheck-windows-acceptance\n" \
    "check-object-reproducible\ncheck-z23-release-install\ncheck-vcs-no-sha1\n" \
    "check-standalone-tools-link\ncheck-host-gc-selftest\ncheck-riscv64-universal\n" \
    "check-doc-claims\ncheck-shell-host-assumptions\ncheck-no-adx-overclaim\n" \
    "check-retrieval-historical-evidence\ncheck-dev-linker-threads\n" \
    "check-vendor-provenance\ncheck-ship-remote-transaction\n" \
    "check-zcode-package-standalone\ncheck-capability-closure\n" \
    "check-tor-provenance\ncheck-zcc-cache\ncheck-windows-platform-seam\n"

static int test_lrun_production_order(void)
{
    int failures = 0;
    TEST_CASE("lint_run: the production long poles dispatch longest-first wherever argv lists them") {
        struct lrun_fx fx;
        struct lrun_trace t;
        char *gates[LRUN_POLES_MAX + 2];
        int n;
        ASSERT(lrun_plant(&fx));
        n = lrun_late_argv(gates);
        lrun_trace_run(&fx, lrun_pole_resolve, 1, gates, n, &t);
        (void)test_rm_rf_recursive(fx.root);
        ASSERT_STR_EQ(t.order, LRUN_POLE_ORDER "zfirst\nzlast\n");
        ASSERT_EQ(t.n, 23);
        ASSERT_EQ(t.rc, 0);
        ASSERT_EQ(t.passed, t.n);
    } TEST_END
    return failures;
}

static int test_lrun_production_t0(void)
{
    int failures = 0;
    TEST_CASE("lint_run: a worker per measured long pole has every one of them running at t=0") {
        struct lrun_fx fx;
        struct lrun_trace t;
        char *gates[LRUN_MEASURED_N + 2];
        char p[PATH_MAX + 16];
        int n, markers = 0;
        ASSERT(lrun_plant(&fx));
        (void)snprintf(p, sizeof p, "%s/up", fx.root);
        ASSERT_EQ(mkdir(p, 0700), 0);
        /* a fast gate first on argv, the long gates from last to first (the
         * longest one last of all), then one more fast gate */
        n = 0;
        gates[n++] = (char *)"check-fx-ord-zfirst";
        for (int i = LRUN_MEASURED_N - 1; i >= 0; i--)
            gates[n++] = (char *)lrun_measured[i];
        gates[n++] = (char *)"check-fx-ord-zlast";
        /* one worker per long gate: the two fast gates wait for one to end */
        lrun_trace_run(&fx, lrun_t0_resolve, LRUN_MEASURED_N, gates, n, &t);
        for (int i = 0; i < LRUN_MEASURED_N; i++) {
            (void)snprintf(p, sizeof p, "%s/up/%s", fx.root, lrun_measured[i]);
            markers += access(p, F_OK) == 0;
        }
        (void)test_rm_rf_recursive(fx.root);
        ASSERT_EQ(t.n, 18);
        ASSERT_EQ(t.rc, 0);
        ASSERT_EQ(t.passed, t.n);
        ASSERT_EQ(markers, LRUN_MEASURED_N);
        /* both fast gates ran, each once. They start together when the long
         * gates end, so their two lines may land in either order. */
        ASSERT_EQ(lrun_lines_with(t.order, "zfirst"), 1);
        ASSERT_EQ(lrun_lines_with(t.order, "zlast"), 1);
    } TEST_END
    return failures;
}

/* DST takes PREFIX and then COUNT copies of FILL, cut short only by CAP. */
static void lrun_name_of(char *dst, size_t cap, const char *prefix, char fill, int count)
{
    size_t at = (size_t)snprintf(dst, cap, "%s", prefix);
    if (at + (size_t)count >= cap)
        count = (int)(cap - at - 1);
    (void)memset(dst + at, fill, (size_t)count);
    dst[at + (size_t)count] = '\0';
}

static int test_lrun_pole_list_limits(void)
{
    int failures = 0;
    TEST_CASE("lint_run: a long-pole list is read to its last name and names one gate once") {
        struct lrun_fx fx;
        static char list[2048], want[2048], names[24][64];
        static char huge[LR_NAME + 16], long_gate[LR_NAME + 16];
        char *gates[24], *one[1], *again[1] = { (char *)"check-fx-ord-a" };
        char prefix[32], out[8192], err[8192], p[PATH_MAX + 16], order[4096];
        struct lrun_cfg plain = { 1, "", "", "" };
        struct lrun_cfg twice = { 1, "", "", " check-fx-ord-p1 check-fx-ord-p1 " };
        struct lrun_cfg whole, oversized;
        int rc;
        ASSERT(lrun_plant(&fx));
        /* 24 names of 45 bytes: the list outgrows the LR_PATH buffer the
         * scheduler used to copy it into, so its tail was never ordered. */
        list[0] = want[0] = '\0';
        for (int i = 0; i < 24; i++) {
            (void)snprintf(prefix, sizeof prefix, "check-fx-ord-p%02d-", i);
            lrun_name_of(names[i], sizeof names[i], prefix, 'a', 28);
            (void)snprintf(list + strlen(list), sizeof list - strlen(list), " %s", names[i]);
            (void)snprintf(want + strlen(want), sizeof want - strlen(want), "%s\n", names[i] + 13);
            gates[23 - i] = names[i];
        }
        whole = (struct lrun_cfg){ 1, "", "", list };
        rc = lrun_go(&fx, &whole, gates, 24, out, err, sizeof out);
        (void)snprintf(p, sizeof p, "%s/order", fx.root);
        (void)lrun_read(p, order, sizeof order);
        (void)test_rm_rf_recursive(fx.root);
        ASSERT_EQ(rc, 0);
        ASSERT_STR_EQ(order, want);
        /* a name twice is refused before anything runs, requested or not */
        rc = lrun_go(&fx, &twice, again, 1, out, err, sizeof err);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(err, "long-pole list names 'check-fx-ord-p1' twice") != NULL);
        ASSERT(access(fx.root, F_OK) != 0);
        /* a pole longer than any gate name could be is refused with that reason */
        lrun_name_of(huge, sizeof huge, " check-fx-", 'x', LR_NAME);
        (void)snprintf(huge + strlen(huge), sizeof huge - strlen(huge), " ");
        oversized = (struct lrun_cfg){ 1, "", "", huge };
        rc = lrun_go(&fx, &oversized, again, 1, out, err, sizeof err);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(err, "long-pole list names '") != NULL);
        ASSERT(strstr(err, "', which is longer than a gate name") != NULL);
        /* so is a requested gate whose name cannot be held whole */
        lrun_name_of(long_gate, sizeof long_gate, "check-fx-ord-", 'x', LR_NAME);
        one[0] = long_gate;
        rc = lrun_go(&fx, &plain, one, 1, out, err, sizeof err);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(err, "gate name '") != NULL);
        ASSERT(strstr(err, "' is longer than ") != NULL);
    } TEST_END
    return failures;
}

/* The child of lrun_run_binary; it never returns. DIR is its working
 * directory (NULL: this one). CLOSED, when above 0, is the standard stream
 * left closed for the whole run. */
static void lrun_run_child(const char *dir, char *const *args, char *const *env, int closed,
                           FILE *fo, FILE *fe)
{
    static char bin[PATH_MAX];
    char *argv[16];
    size_t n = 0;
    int ofd = fileno(fo), efd = fileno(fe);
    if (!realpath("build/bin/z23-lint", bin) || (dir && chdir(dir) != 0) ||
        dup2(ofd, STDOUT_FILENO) < 0 || dup2(efd, STDERR_FILENO) < 0 ||
        dup2(STDERR_FILENO, STDIN_FILENO) < 0)
        _exit(125);
    (void)close(ofd);
    (void)close(efd);
    if (closed > 0)
        (void)close(closed);
    for (char *const *e = env; *e; e++)
        (void)putenv(*e);
    argv[n++] = (char *)"z23-lint";
    argv[n++] = (char *)"run";
    for (char *const *a = args; *a && n < 15; a++)
        argv[n++] = *a;
    argv[n] = NULL;
    execv(bin, argv);
    _exit(127);
}

/* The real `z23-lint run ARGS` (NULL-terminated) from DIR, with ENV (a
 * NULL-terminated NAME=value list) in place and both streams captured.
 * CLOSED names a standard stream to leave closed (STDOUT_FILENO or
 * STDERR_FILENO; 0 for none). The exit status, or -1 when the binary could
 * not be run; *OUT and *ERR belong to the next call. */
static int lrun_run_binary(const char *dir, char *const *args, char *const *env, int closed,
                           const char **out, const char **err)
{
    static char captured[2][1 << 16];
    FILE *stream[2] = { tmpfile(), tmpfile() };
    int status = 0;
    pid_t pid, got = 0;
    if (!stream[0] || !stream[1]) {
        if (stream[0]) (void)fclose(stream[0]);
        if (stream[1]) (void)fclose(stream[1]);
        return -1;
    }
    (void)fflush(NULL);
    pid = fork();
    if (pid == 0)
        lrun_run_child(dir, args, env, closed, stream[0], stream[1]);
    if (pid > 0)
        do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    for (int i = 0; i < 2; i++) {
        rewind(stream[i]);
        size_t k = fread(captured[i], 1, sizeof captured[i] - 1, stream[i]);
        captured[i][k] = '\0';
        (void)fclose(stream[i]);
    }
    *out = captured[0];
    *err = captured[1];
    return got == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int test_lrun_land_prologue(void)
{
    int failures = 0;
    TEST_CASE("lint_run: land runs each gate once and a red KPI never starts the pole") {
        struct lrun_fx fx;
        const char *out, *err;
        char path[PATH_MAX + 32], order[256];
        char *args[] = {"--land-prologue", "--jobs", "4", "check-windows-acceptance",
                        "check-kpi-floor", "check-raw-malloc", NULL};
        char *env[] = {"ZCL_LINT_INVENTORY_TOOL=true", "ZCL_LINT_TIMING_DIR=state", NULL};
        ASSERT(lrun_plant(&fx));
        (void)snprintf(path, sizeof path, "%s/build/bin", fx.root);
        ASSERT_EQ(lr_mkdir_p(path), 0);
        ASSERT(lrun_epoch_file(fx.root, "build/bin/z23-lint",
            "#!/bin/sh\n"
            "echo \"$1 $2\" >> order\n"
            "[ \"$1\" != check-kpi-floor ] || [ ! -f fail ]\n", true));
        ASSERT_EQ(lrun_run_binary(fx.root, args, env, 0, &out, &err), 0);
        (void)snprintf(path, sizeof path, "%s/order", fx.root);
        ASSERT(lrun_read(path, order, sizeof order));
        ASSERT(strstr(order, "check-kpi-floor --selftest\n") && strstr(order, "check-kpi-floor \n"));
        ASSERT(strstr(order, "check-raw-malloc --selftest\n") && strstr(order, "check-raw-malloc \n"));
        const char *pole = strstr(order, "check-windows-acceptance");
        ASSERT(pole && !strcmp(pole, "check-windows-acceptance --selftest\ncheck-windows-acceptance \n"));
        ASSERT_EQ((int64_t)lrun_count_lines(order), 6);
        ASSERT(lrun_write(path, ""));
        ASSERT(lrun_epoch_file(fx.root, "fail", "", false));
        ASSERT_EQ(lrun_run_binary(fx.root, args, env, 0, &out, &err), 1);
        ASSERT(strstr(err, "check-windows-acceptance (not run: prerequisite failed)"));
        ASSERT(lrun_read(path, order, sizeof order));
        ASSERT(strstr(order, "check-kpi-floor") && !strstr(order, "check-windows-acceptance"));
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_run_refuses_long_paths(void)
{
    int failures = 0;
    TEST_CASE("lint_run: z23-lint run refuses a timing dir, bin dir or inventory tool "
              "it cannot hold whole") {
        static char timing[PATH_MAX * 2], tool[LR_PATH * 2], arg[LR_PATH * 2];
        char *only[] = { (char *)"check-fx-never-runs", NULL };
        char *with_arg[] = { arg, (char *)"check-fx-never-runs", NULL };
        char *timing_env[] = { timing, (char *)"ZCL_LINT_INVENTORY_TOOL=", NULL };
        char *tool_env[] = { tool, (char *)"ZCL_LINT_TIMING_DIR=", NULL };
        char *plain_env[] = { (char *)"ZCL_LINT_TIMING_DIR=", (char *)"ZCL_LINT_INVENTORY_TOOL=", NULL };
        const char *out = "", *err = "";
        struct lrun_fx fx;
        char p[PATH_MAX + 16];
        int rc;
        ASSERT(lrun_plant(&fx));
        lrun_name_of(timing, sizeof timing, "ZCL_LINT_TIMING_DIR=", 't', 6000);
        lrun_name_of(tool, sizeof tool, "ZCL_LINT_INVENTORY_TOOL=", 'i', 4000);
        lrun_name_of(arg, sizeof arg, "--bin-dir=", 'b', 4000);
        rc = lrun_run_binary(fx.root, only, timing_env, 0, &out, &err);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(err, "z23-lint run: ZCL_LINT_TIMING_DIR is longer than") != NULL);
        ASSERT_EQ(lrun_verdicts(out), 0);
        rc = lrun_run_binary(fx.root, with_arg, plain_env, 0, &out, &err);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(err, "z23-lint run: --bin-dir is longer than") != NULL);
        ASSERT_EQ(lrun_verdicts(out), 0);
        rc = lrun_run_binary(fx.root, only, tool_env, 0, &out, &err);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(err, "z23-lint run: ZCL_LINT_INVENTORY_TOOL is longer than") != NULL);
        ASSERT_EQ(lrun_verdicts(out), 0);
        /* a refusal leaves no run behind: not even the default artifact directory */
        (void)snprintf(p, sizeof p, "%s/.cache", fx.root);
        ASSERT(access(p, F_OK) != 0);
        (void)test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

#if defined(__linux__)
/* The inventory pregeneration path of the real driver, from an empty
 * directory: with no inventory tool named it would fall back to `make`,
 * which there has no makefile to read. CLOSED is the standard stream the
 * binary runs without (0: none). */
static int lrun_pregen_run(struct lrun_fx *fx, int closed, const char **out, const char **err)
{
    static char state[PATH_MAX + 64];
    char *env[] = { state, (char *)"ZCL_LINT_INVENTORY_TOOL=", NULL };
    char *args[] = { (char *)"check-capability-inventory-generated", NULL };
    (void)snprintf(state, sizeof state, "ZCL_LINT_TIMING_DIR=%s/state", fx->root);
    return lrun_run_binary(fx->root, args, env, closed, out, err);
}
#endif

static int test_lrun_run_park_failure(void)
{
    int failures = 0;
#if defined(__linux__)
    TEST_CASE("lint_run: inventory pregeneration fails closed when it cannot park stdout") {
        struct lrun_fx fx;
        const char *out = "", *err = "";
        char p[PATH_MAX + 16];
        int rc, quiet;
        /* stdout closed: there is nothing to park */
        ASSERT(lrun_plant(&fx));
        rc = lrun_pregen_run(&fx, STDOUT_FILENO, &out, &err);
        (void)snprintf(p, sizeof p, "%s/state", fx.root);
        quiet = access(p, F_OK) != 0;
        (void)test_rm_rf_recursive(fx.root);
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(err, "z23-lint run: cannot park stdout") != NULL);
        ASSERT(strstr(err, "akefile") == NULL);
        ASSERT(quiet);
        /* stderr closed: the saved stdout would take its descriptor, and the
         * generator's output would pass for the driver's own verdict lines */
        ASSERT(lrun_plant(&fx));
        rc = lrun_pregen_run(&fx, STDERR_FILENO, &out, &err);
        (void)snprintf(p, sizeof p, "%s/state", fx.root);
        quiet = access(p, F_OK) != 0;
        (void)test_rm_rf_recursive(fx.root);
        ASSERT_EQ(rc, 1);
        ASSERT_EQ(lrun_verdicts(out), 0);
        /* stderr cannot carry it, so the refusal itself is what stdout holds */
        ASSERT(strstr(out, "z23-lint run: cannot park stdout for inventory generation: stderr is closed") != NULL);
        ASSERT(strstr(out, "akefile") == NULL);
        ASSERT(quiet);
    } TEST_END
#else
    printf("lint_run: SKIP \xe2\x80\x94 the closed-stream pregeneration case is proven on Linux only\n");
#endif
    return failures;
}

static int test_lrun_inventory_prerequisite(void)
{
    int failures = 0;
    TEST_CASE("lint_run: selected inventory prerequisite runs once before readers") {
        struct lrun_fx fx; char out[4096], err[4096], p[PATH_MAX + 16], order[256];
        char *gates[] = {(char *)"check-fx-ord-reader", (char *)"check-capability-inventory-generated"};
        char *duplicate[] = {(char *)"check-capability-inventory-generated", (char *)"check-capability-inventory-generated"};
        struct lrun_cfg c = {2, "", "", ""};
        ASSERT(lrun_plant(&fx));
        ASSERT(lr_inventory_prerequisite("build/bin/gen_capability_inventory", "build/bin", gates, 2));
        ASSERT(!lr_inventory_prerequisite(NULL, "build/bin", gates, 2));
        ASSERT(!lr_inventory_prerequisite("other/gen_capability_inventory", "build/bin", gates, 2));
        ASSERT(!lr_inventory_prerequisite("build/bin/gen_capability_inventory", "build/bin", duplicate, 2));
        ASSERT(!lr_inventory_prerequisite("build/bin/gen_capability_inventory", "build/bin", gates, 1));
        ASSERT_EQ(lrun_go_prereq(&fx, &c, gates, 2, out, err, sizeof out, gates[1]), 0);
        (void)snprintf(p, sizeof p, "%s/order", fx.root);
        ASSERT(lrun_read(p, order, sizeof order)); ASSERT_STR_EQ(order, "generator\nreader\n");
        ASSERT(strstr(out, "PASS check-capability-inventory-generated") != NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}
static int test_lrun_prerequisite_failure(void)
{
    int failures = 0;
    TEST_CASE("lint_run: failed prerequisite reports blocked readers without running them") {
        struct lrun_fx fx; char out[4096], err[4096], p[PATH_MAX + 32], body[4096];
        char *gates[] = {(char *)"check-fx-fail", (char *)"check-fx-ord-reader"};
        struct lrun_cfg c = {2, "", "", ""};
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go_prereq(&fx, &c, gates, 2, out, err, sizeof out, gates[0]), 1);
        ASSERT(strstr(out, "FAIL check-fx-fail") != NULL);
        ASSERT(strstr(err, "check-fx-ord-reader (not run: prerequisite failed)") != NULL);
        (void)snprintf(p, sizeof p, "%s/order", fx.root); ASSERT(access(p, F_OK) != 0);
        (void)snprintf(p, sizeof p, "%s/state/last-run.json", fx.root);
        ASSERT(lrun_read(p, body, sizeof body));
        ASSERT(strstr(body, "\"gate_count\":2") && strstr(body, "\"blocked_count\":1") &&
            strstr(body, "\"blocked\":[\"check-fx-ord-reader\"]"));
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_unknown(void)
{
    int failures = 0;
    TEST_CASE("lint_run: a gate with no command is exit 2 and nothing runs") {
        struct lrun_fx fx;
        char out[4096], err[4096], p[PATH_MAX + 16];
        char *gates[] = { (char *)"check-fx-ord-x", (char *)"check-fx-nosuch" };
        struct lrun_cfg c = { 2, "", "", "" };
        ASSERT(lrun_plant(&fx));
        ASSERT_EQ(lrun_go(&fx, &c, gates, 2, out, err, sizeof out), 2);
        ASSERT(strstr(err, "gate 'check-fx-nosuch' has no invocation-table entry") != NULL);
        (void)snprintf(p, sizeof p, "%s/order", fx.root);
        ASSERT(access(p, F_OK) != 0);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_parse(void)
{
    int failures = 0;
    TEST_CASE("lint_run: the parser reads quotes, $VAR, NAME=v and && with no shell") {
        static struct lr_plan p;
        char err[LR_ERR];
        ASSERT_EQ(setenv("LRUN_FX_DIR", "/fx", 1), 0);
        ASSERT_EQ(lr_parse_command("A=1 B=\"x y\" prog --opt 'q r $z' \"$LRUN_FX_DIR/z\" && other ${LRUN_FX_DIR}",
                                   NULL, &p, err, sizeof err), 0);
        ASSERT_EQ(p.nsteps, 2);
        ASSERT_EQ(p.steps[0].nenv, 2);
        ASSERT_STR_EQ(p.steps[0].env[1], "B=x y");
        ASSERT_EQ(p.steps[0].argc, 4);
        ASSERT_STR_EQ(p.steps[0].argv[2], "q r $z");
        ASSERT_STR_EQ(p.steps[0].argv[3], "/fx/z");
        ASSERT_STR_EQ(p.steps[1].argv[1], "/fx");
    } TEST_END
    return failures;
}

static int test_lrun_refuse(void)
{
    int failures = 0;
    TEST_CASE("lint_run: shell syntax the parser cannot honour is refused") {
        static struct lr_plan p;
        char err[LR_ERR];
        ASSERT(lr_parse_command("a | b", NULL, &p, err, sizeof err) != 0);
        ASSERT(lr_parse_command("a; b", NULL, &p, err, sizeof err) != 0);
        ASSERT(lr_parse_command("a > f", NULL, &p, err, sizeof err) != 0);
        ASSERT(lr_parse_command("echo $(x)", NULL, &p, err, sizeof err) != 0);
        ASSERT(lr_parse_command("a &&", NULL, &p, err, sizeof err) != 0);
        ASSERT(lr_parse_command("'open", NULL, &p, err, sizeof err) != 0);
        ASSERT(lr_parse_command("   ", NULL, &p, err, sizeof err) != 0);
        ASSERT(strlen(err) > 0);
    } TEST_END
    return failures;
}

static int test_lrun_wrapper(void)
{
    int failures = 0;
    TEST_CASE("lint_run: a check_*.sh wrapper that only execs z23-lint runs z23-lint directly") {
        static struct lr_plan p;
        struct lrun_fx fx;
        char err[LR_ERR], dir[PATH_MAX + 32], pure[PATH_MAX + 64], impure[PATH_MAX + 64];
        char cmd[PATH_MAX * 2 + 64];
        ASSERT(lrun_plant(&fx));
        (void)snprintf(dir, sizeof dir, "%s/tools", fx.root);
        ASSERT_EQ(mkdir(dir, 0755), 0);
        (void)snprintf(dir, sizeof dir, "%s/tools/scripts", fx.root);
        ASSERT_EQ(mkdir(dir, 0755), 0);
        (void)snprintf(pure, sizeof pure, "%s/check_pure.sh", dir);
        (void)snprintf(impure, sizeof impure, "%s/check_impure.sh", dir);
        ASSERT(lrun_write(pure, "#!/bin/sh\n# note\n\nexec \"$(dirname \"$0\")/../../build/bin/z23-lint\" check-fx-wrapped \"$@\"\n"));
        ASSERT(lrun_write(impure, "#!/bin/sh\necho extra\nexec \"$(dirname \"$0\")/../../build/bin/z23-lint\" check-fx-wrapped \"$@\"\n"));
        (void)snprintf(cmd, sizeof cmd, "%s --selftest && bash %s", pure, pure);
        ASSERT_EQ(lr_parse_command(cmd, "build/bin/z23-lint", &p, err, sizeof err), 0);
        ASSERT_STR_EQ(p.steps[0].argv[0], "build/bin/z23-lint");
        ASSERT_STR_EQ(p.steps[0].argv[1], "check-fx-wrapped");
        ASSERT_STR_EQ(p.steps[0].argv[2], "--selftest");
        ASSERT_EQ(p.steps[0].argc, 3);
        ASSERT_STR_EQ(p.steps[1].argv[0], "build/bin/z23-lint");
        ASSERT_EQ(p.steps[1].argc, 2);
        (void)snprintf(cmd, sizeof cmd, "%s --selftest", impure);
        ASSERT_EQ(lr_parse_command(cmd, "build/bin/z23-lint", &p, err, sizeof err), 0);
        ASSERT_STR_EQ(p.steps[0].argv[0], impure);
        ASSERT_EQ(lr_parse_command(cmd, NULL, &p, err, sizeof err), 0);
        ASSERT_STR_EQ(p.steps[0].argv[0], impure);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_table(void)
{
    int failures = 0;
    TEST_CASE("lint_run: the compiled gate_commands.def table loads, one row per name") {
        static struct lr_table t;
        const struct lr_table_row *row;
        ASSERT_EQ(lr_table_load(&t), 0);
        ASSERT(t.n > 80);
        row = lr_table_find(&t, "check-toolchain");
        ASSERT(row != NULL);
        ASSERT_STR_EQ(row->cmd,
            "./tools/dev/check-toolchain.sh --selftest && ./tools/dev/check-toolchain.sh");
        row = lr_table_find(&t, "check-core-seal");
        ASSERT(row != NULL);
        ASSERT_STR_EQ(row->cmd, LR_CORE_SEAL);
        row = lr_table_find(&t, "check-observability-pairing");
        ASSERT(row != NULL);
        ASSERT_STR_EQ(row->cmd, "\"$ZCL_LINT_BIN_DIR/check_observability_pairing\"");
        ASSERT(lr_table_find(&t, "check-no-such-gate") == NULL);
        for (int i = 0; i < t.n; i++)
            for (int j = i + 1; j < t.n; j++)
                ASSERT(strcmp(t.rows[i].name, t.rows[j].name) != 0);
    } TEST_END
    return failures;
}

static int test_lrun_paired_provenance(void)
{
    int failures = 0;
    TEST_CASE("lint_run: paired provenance runs Tor once and refuses a failed live check") {
        struct lrun_fx fx;
        char path[PATH_MAX + 128], trace[4096];
        ASSERT(lrun_plant(&fx));
        ASSERT(lrun_vendor_setup(fx.root));
        (void)snprintf(path, sizeof path, "%s/trace", fx.root);
        ASSERT_EQ(lrun_vendor_go(&fx, true), 0);
        ASSERT(lrun_read(path, trace, sizeof trace));
        ASSERT(strstr(trace, "check-tor-provenance --selftest\n"));
        const char *live = strstr(trace, "check-tor-provenance\n");
        ASSERT(live && !strstr(live + 1, "check-tor-provenance\n"));
        ASSERT(strstr(trace, "vendor/freebsd-sh/SHA256SUMS"));
        (void)snprintf(path, sizeof path, "%s/fail-tor", fx.root);
        ASSERT(lrun_write(path, "fail\n"));
        ASSERT_EQ(lrun_vendor_go(&fx, true), 1);
        /* A noncanonical Tor command cannot replace the vendor's live step. */
        fx.tor_selftest_only = true;
        ASSERT_EQ(lrun_vendor_go(&fx, true), 1);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_vendor(void)
{
    int failures = 0;
    TEST_CASE("lint_run: vendor gate dispatches all provenance checks and refuses failures") {
        struct lrun_fx fx;
        char path[PATH_MAX + 128], trace[4096];
        ASSERT(lrun_plant(&fx));
        ASSERT(lrun_vendor_setup(fx.root));
        (void)snprintf(path, sizeof path, "%s/fail-offline", fx.root);
        ASSERT(lrun_write(path, "fail\n"));
        ASSERT_EQ(lrun_vendor_go(&fx, false), 1);
        ASSERT_EQ(unlink(path), 0);
        (void)snprintf(path, sizeof path, "%s/trace", fx.root);
        ASSERT(lrun_read(path, trace, sizeof trace));
        ASSERT(strstr(trace, "build_vendor_offline_selftest.sh") != NULL);
        ASSERT(strstr(trace, "repro-network-policy-selftest") == NULL);
        ASSERT(strstr(trace, "check-tor-provenance") == NULL);
        ASSERT(lrun_write(path, ""));
        ASSERT_EQ(lrun_vendor_go(&fx, false), 0);
        ASSERT(lrun_read(path, trace, sizeof trace));
        ASSERT(strstr(trace, "test_vendor_provenance.sh") != NULL);
        ASSERT(strstr(trace, "build_vendor_offline_selftest.sh") != NULL);
        ASSERT(strstr(trace, "repro-network-policy-selftest") != NULL);
        ASSERT(strstr(trace, "vendor/rgfw/SHA256SUMS") != NULL);
        ASSERT(strstr(trace, "vendor/qrcodegen/SHA256SUMS") != NULL);
        ASSERT(strstr(trace, "vendor/typography/SHA256SUMS") != NULL);
        ASSERT(strstr(trace, "vendor/x11/SHA256SUMS") != NULL);
        ASSERT(strstr(trace, "vendor/freebsd-sh/SHA256SUMS") != NULL);
        ASSERT(strstr(trace, "check-tor-provenance") != NULL);
        ASSERT(lrun_write(path, ""));
        (void)snprintf(path, sizeof path, "%s/vendor/provenance/tor.manifest", fx.root);
        ASSERT(lrun_write(path, "build_time_patch_sha256=wrong\n"));
        ASSERT_EQ(lrun_vendor_go(&fx, false), 1);
        (void)snprintf(path, sizeof path, "%s/trace", fx.root);
        ASSERT(lrun_read(path, trace, sizeof trace));
        ASSERT(strstr(trace, "check-tor-provenance") == NULL);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int lrun_seal_in_dir(const char *root, const char *bin)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (chdir(root) != 0) _exit(99);
        (void)alarm(30);
        _exit(lr_core_seal(bin));
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* check-core-seal's in-process pipe: a stub core_seal that, like the real
 * one, reads stdin to EOF must see EOF once git ls-files exits. A pipe end
 * leaked into the reader would hang it; alarm turns that hang into a kill. */
static int test_lrun_seal(void)
{
    int failures = 0;
    TEST_CASE("lint_run: check-core-seal feeds git ls-files to core_seal, which sees EOF, and keeps its rc") {
        struct lrun_fx fx;
        char bin[PATH_MAX + 8], stub[PATH_MAX + 24], in[PATH_MAX + 16], text[PATH_MAX + 96];
        static char got[1 << 16];
        int st = 0;
        ASSERT(lrun_plant(&fx));
        (void)snprintf(bin, sizeof bin, "%s/bin", fx.root);
        ASSERT_EQ(mkdir(bin, 0755), 0);
        (void)snprintf(stub, sizeof stub, "%s/core_seal", bin);
        (void)snprintf(in, sizeof in, "%s/seal-in", fx.root);
        (void)snprintf(text, sizeof text, "#!/bin/sh\ncat > '%s'\nexit 7\n", in);
        ASSERT(lrun_write(stub, text));
        ASSERT_EQ(chmod(stub, 0755), 0);
        (void)fflush(NULL);
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) {
            (void)alarm(30);
            _exit(lr_core_seal(bin));
        }
        ASSERT_EQ(waitpid(pid, &st, 0), pid);
        ASSERT(WIFEXITED(st));            /* a leaked write end ends in SIGALRM */
        ASSERT_EQ(WEXITSTATUS(st), 7);    /* core_seal's rc is the gate's rc */
        ASSERT(lrun_read(in, got, sizeof got));
        ASSERT(strstr(got, "core/MANIFEST.sha3") != NULL);
        char token[PATH_MAX + 32], target[PATH_MAX + 32];
        (void)snprintf(token, sizeof token, "%s/.core-unseal-token", fx.root);
        (void)snprintf(target, sizeof target, "%s/token-target", fx.root);
        ASSERT_EQ(mkdir(token, 0700), 0);
        ASSERT_EQ(lrun_seal_in_dir(fx.root, bin), 7);
        ASSERT_EQ(rmdir(token), 0);
        ASSERT_EQ(mkfifo(token, 0600), 0);
        ASSERT_EQ(lrun_seal_in_dir(fx.root, bin), 7);
        ASSERT_EQ(unlink(token), 0);
        ASSERT(lrun_write(target, "owner token\n"));
        ASSERT_EQ(symlink(target, token), 0);
        ASSERT_EQ(lrun_seal_in_dir(fx.root, bin), 0);
        test_rm_rf_recursive(fx.root);
    } TEST_END
    return failures;
}

static int test_lrun_fast_names(void)
{
    int failures = 0;
    TEST_CASE("lint_run: one source diff snapshot selects only unchanged gate sources") {
        ASSERT_EQ(lint_fast_gate_narrow_names("check-no-api-keys", 1, ""), 1);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-no-api-keys", 1,
                    "tools/lint/lintc/gate_git_scan_a.c\n"), 0);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-no-api-keys", 1,
                    "tools/lint/lintc/gate_git_scan_a.c.extra\n"), 1);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-no-api-keys", 1,
                    "x/tools/lint/lintc/gate_git_scan_a.c\n"), 1);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-sqlite-step-row", 1,
                    "tools/lint/lintc/gate_sqlite_step_row_priv.h\n"), 0);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-not-registered", 1, ""), 0);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-no-api-keys", 0, ""), 0);
        ASSERT_EQ(lint_fast_gate_narrow_names("check-no-api-keys", 1, NULL), 0);
        const char *version[] = { "--version", NULL };
        char text[128], tiny[4];
        ASSERT_EQ(precheck_base_git(NULL, version, text, sizeof text), 0);
        ASSERT_EQ(precheck_base_git(NULL, version, tiny, sizeof tiny), -1);
        PASS();
    } TEST_END
    return failures;
}

/* The actual public tool must use the platform's checked build-job cap. */
static void lrun_build_jobs_child(FILE *capture, const char *cap, bool extra)
{
    int nullfd = open("/dev/null", O_WRONLY);
    if (nullfd < 0 || dup2(fileno(capture), STDOUT_FILENO) < 0 ||
        dup2(nullfd, STDERR_FILENO) < 0 || setenv("ZCL_BUILD_MAX_JOBS", cap, 1) != 0)
        _exit(125);
    close(nullfd);
    if (extra) execl("build/bin/z23-lint", "z23-lint", "build-jobs", "extra", (char *)NULL);
    else execl("build/bin/z23-lint", "z23-lint", "build-jobs", (char *)NULL);
    _exit(125);
}

static int lrun_build_jobs(const char *cap, bool extra, char *out, size_t size)
{
    FILE *capture = tmpfile();
    if (!capture || size < 2) { if (capture) fclose(capture); return -1; }
    pid_t pid = fork();
    if (pid == 0) lrun_build_jobs_child(capture, cap, extra);
    if (pid < 0) { fclose(capture); return -1; }
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    int result = -1;
    if (waited == pid && WIFEXITED(status) && fseek(capture, 0, SEEK_SET) == 0) {
        size_t n = fread(out, 1, size - 1, capture);
        out[n] = '\0';
        if (!ferror(capture) && feof(capture)) result = WEXITSTATUS(status);
    }
    fclose(capture);
    return result;
}

static int test_lrun_build_jobs(void)
{
    int failures = 0;
    TEST_CASE("lint_run: build-jobs respects the native cap and refuses invalid inputs") {
        char out[128];
        ASSERT_EQ(lrun_build_jobs("1", false, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "-j1\n");
        const char *invalid[] = {"", "0", "bad", "4294967296"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            ASSERT(lrun_build_jobs(invalid[i], false, out, sizeof(out)) > 0);
            ASSERT_STR_EQ(out, "");
        }
        ASSERT(lrun_build_jobs("1", true, out, sizeof(out)) > 0);
        ASSERT_STR_EQ(out, "");
    } TEST_END
    return failures;
}

static int lrun_long_path_selftest(const char *gate)
{
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        const char *path = getenv("PATH");
        if (!path) _exit(125);
        static const char entry[] = ":/__z23_missing_tool_dir__";
        size_t original = strlen(path), padding = 96 * (sizeof(entry) - 1);
        if (original > SIZE_MAX - padding - 1) _exit(125);
        char *long_path = malloc(original + padding + 1);
        if (!long_path) _exit(125);
        memcpy(long_path, path, original);
        for (size_t i = 0; i < padding; i += sizeof(entry) - 1)
            memcpy(long_path + original + i, entry, sizeof(entry) - 1);
        long_path[original + padding] = '\0';
        if (setenv("PATH", long_path, 1)) _exit(125);
        free(long_path);
        const char *lint = "build/bin/z23-lint";
        execl(lint, lint, gate, "--selftest", (char *)NULL);
        _exit(127);
    }
    int status;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    return waited == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static int test_lrun_inherited_path(void)
{
    int failures = 0;
    TEST_CASE("lint_run: scanner and fake-tool stamps accept a long inherited PATH") {
        int scanner = lrun_long_path_selftest("check-scanner-immunity");
        int stamp = lrun_long_path_selftest("check-standalone-tools-link");
        ASSERT_EQ(scanner, 0);
        ASSERT_EQ(stamp, 0);
    } TEST_END
    return failures;
}

static int test_lrun_bounds(void)
{
    struct lr_plan plan;
    char err[LR_ERR], guard = 'x';
    char name[LR_NAME + 1];
    char command[LR_NAME + 16];
    int failures = 0;
    TEST_CASE("lint command diagnostic bounds and variable name limits") {
        ASSERT_EQ(lr_parse_command("true", NULL, &plan, &guard, 0), 1);
        ASSERT_EQ(guard, 'x');
        ASSERT_EQ(lr_parse_command("true", NULL, &plan, NULL, 0), 1);
        ASSERT_EQ(lr_parse_command("true", NULL, &plan, NULL, 1), 1);
        ASSERT_EQ(lr_parse_command("true", NULL, &plan, &guard, 1), 0);
        ASSERT_EQ(guard, '\0');
        ASSERT_EQ(lr_parse_command("|", NULL, &plan, &guard, 1), 1);
        ASSERT_EQ(guard, '\0');
        memset(name, 'A', LR_NAME - 1);
        name[LR_NAME - 1] = '\0';
        ASSERT_EQ(setenv(name, "sentinel", 1), 0);
        ASSERT(snprintf(command, sizeof command, "echo $%s", name) > 0);
        ASSERT_EQ(lr_parse_command(command, NULL, &plan, err, sizeof err), 0);
        ASSERT(strcmp(plan.steps[0].argv[1], "sentinel") == 0);
        ASSERT(snprintf(command, sizeof command, "echo ${%s}", name) > 0);
        ASSERT_EQ(lr_parse_command(command, NULL, &plan, err, sizeof err), 0);
        ASSERT_EQ(unsetenv(name), 0);
        name[LR_NAME - 1] = 'A';
        name[LR_NAME] = '\0';
        ASSERT(snprintf(command, sizeof command, "echo $%s", name) > 0);
        ASSERT_EQ(lr_parse_command(command, NULL, &plan, err, sizeof err), 1);
        ASSERT(strstr(err, "name exceeds the limit") != NULL);
        ASSERT(snprintf(command, sizeof command, "echo ${%s}", name) > 0);
        ASSERT_EQ(lr_parse_command(command, NULL, &plan, err, sizeof err), 1);
        ASSERT(strstr(err, "name exceeds the limit") != NULL);
    } TEST_END
    return failures;
}

int test_lint_run(void)
{
    int failures = 0;
    failures += test_lrun_bounds();
    failures += test_lrun_inherited_path();
    failures += test_lrun_fast_names();
    failures += test_lrun_build_jobs();
    failures += test_lrun_seal();
    failures += test_lrun_verdicts();
    failures += test_lrun_cpu();
    failures += test_lrun_cpu_unknown();
    failures += test_lrun_catch_ledger();
    failures += test_lrun_catch_ledger_blocked();
    failures += test_lrun_green();
    failures += test_lrun_chain();
    failures += test_lrun_parallel();
    failures += test_lrun_foreign_child();
    failures += test_lrun_wait_error_drain();
    failures += test_lrun_refill();
    failures += test_lrun_order();
    failures += test_lrun_epoch_overlap();
    failures += test_lrun_production_order();
    failures += test_lrun_production_t0();
    failures += test_lrun_pole_list_limits();
    failures += test_lrun_land_prologue();
    failures += test_lrun_run_refuses_long_paths();
    failures += test_lrun_run_park_failure();
    failures += test_lrun_inventory_prerequisite();
    failures += test_lrun_prerequisite_failure();
    failures += test_lrun_unknown();
    failures += test_lrun_parse();
    failures += test_lrun_refuse();
    failures += test_lrun_wrapper();
    failures += test_lrun_table();
    failures += test_lrun_vendor();
    failures += test_lrun_paired_provenance();
    failures += test_lrun_epoch_driver();
    return failures;
}

#else

int test_lint_run(void)
{
    printf("lint_run: SKIP — the driver forks gate workers; not built on Windows\n");
    return 0;
}

#endif
