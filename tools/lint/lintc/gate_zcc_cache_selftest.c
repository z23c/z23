/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: selftest of compile observations and the check-zcc-cache helpers:
 * child capture and exit/signal codes, env set/unset in the child, log line
 * counting and LOOKUP matching, first-occurrence sed, recursive artifact
 * find and byte compare.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lintc_host.h"
#include <time.h>
#include <unistd.h>
#include "lintc_text.h"
#include "lintc.h"
#include "gate_zcc_cache_priv.h"

int zc_find_zcc(void);

static int zs_fail(const char *what)
{
    fprintf(stderr, "check_zcc_cache: selftest FAIL: %s\n", what);
    return 1;
}

static int zs_child(void)
{
    char out[ZC_LINE];
    struct zc_cmd c = { .argv = ZC_ARGV("sh", "-c", "printf '%s' \"$ZS_A\"; exit 3"),
        .env = ZC_ENV("ZS_A=seen", "HOME"), .out = out, .cap = sizeof out };
    if (zc_run(&c) != 3 || strcmp(out, "seen") != 0)
        return zs_fail("child capture or exit code");
    struct zc_cmd k = { .argv = ZC_ARGV("sh", "-c", "kill -KILL $$") };
    if (zc_run(&k) != 137)
        return zs_fail("signal exit code");
    struct zc_cmd tiny = { .argv = ZC_ARGV("sh", "-c", "printf 0123456789abcdef"),
                           .out = out, .cap = 5 };
    if (zc_run(&tiny) != 0 || strcmp(out, "0123") != 0)
        return zs_fail("truncating capture must not block the child");
    return 0;
}

static int zs_wait_owner(void)
{
    const pid_t selectors[] = {-1, 0};
    for (size_t i = 0; i < sizeof selectors / sizeof selectors[0]; i++) {
        struct zc_cmd c = { .argv = ZC_ARGV("sh", "-c", "exit 0") };
        pid_t child = zc_start(&c);
        if (child <= 0)
            return zs_fail("wait ownership fixture spawn");
        int refused = zc_wait(selectors[i]);
        int owned = zc_wait(child);
        if (refused != -1 || owned != 0)
            return zs_fail("invalid child PID consumed another child's result");
    }
    return 0;
}

static int zs_files(void)
{
    char found[ZC_PATH];
    const char *log = zcw("zcc.log");
    if (zc_put("zcc.log", "MISS a\nLOOKUP reason=bin-integrity key=0123456789abcdef"
               "0123456789abcdef0123456789abcdef0123456789abcdef x\nHIT b\n") ||
        zc_put("obj/ab/k.bin", "x") || zc_put("t.txt", "alpha beta\nbeta\n"))
        return zs_fail("fixture write");
    if (zc_lines(log) != 3)
        return zs_fail("line count");
    if (!zc_lookup_after(log, 1, "bin-integrity") || zc_lookup_after(log, 2, "bin-integrity") ||
        zc_lookup_after(log, 0, "bin-invalid"))
        return zs_fail("LOOKUP matching");
    if (!zc_find_suffix(zcw("obj"), ".bin", found, sizeof found) ||
        zc_find_suffix(zcw("obj"), ".dep", found, sizeof found))
        return zs_fail("recursive artifact find");
    return 0;
}

static int zs_text(void)
{
    const char *log = zcw("zcc.log");
    if (zc_sed_first(zcw("t.txt"), zcw("u.txt"), "beta", "BETA") ||
        !lct_file_has(zcw("u.txt"), "alpha BETA") || zc_same(zcw("t.txt"), zcw("u.txt")))
        return zs_fail("sed first occurrence");
    if (zc_copy(zcw("t.txt"), zcw("v.txt"), 1) || !zc_same(zcw("t.txt"), zcw("v.txt")))
        return zs_fail("copy");
    if (!zc_line_with_prefix(log, "HIT ") || zc_line_with_prefix(log, "WAIT "))
        return zs_fail("line prefix");
    return 0;
}

static int zs_catalog_self_entry(void)
{
    char *paths[] = { "tools/dev/zcc-bootstrap-inputs.list" };
    struct lint_changed catalog = { paths, 1, 1 };
    char cwd[ZC_PATH];
    if (csr_mkdirs(zcw("catalog-test/tools/dev")) != 0 ||
        zc_put("catalog-test/tools/dev/zcc-bootstrap-inputs.list",
               "platform/modules/sha3/src/sha3.c\n") != 0 ||
        !getcwd(cwd, sizeof cwd) || chdir(zcw("catalog-test")) != 0)
        return zs_fail("catalog self-entry fixture setup");
    int relevant = zc_changed_relevant(&catalog);
    if (chdir(cwd) != 0)
        return zs_fail("catalog self-entry fixture restore");
    return relevant ? 0 : zs_fail("removing the catalog self-entry hid its own edit");
}

static int zs_changed_selection(void)
{
    char *doc_paths[] = { "docs/README.md" };
    char *sha_paths[] = { "platform/modules/sha3/src/sha3.c" };
    char *gate_paths[] = { "tools/lint/lintc/gate_zcc_cache_core.c" };
    struct lint_changed docs = { doc_paths, 1, 1 };
    struct lint_changed sha = { sha_paths, 1, 1 };
    struct lint_changed gate = { gate_paths, 1, 1 };
    struct lint_changed empty = { NULL, 0, 1 };
    struct lint_changed wide = { NULL, 0, 0 };
    if (zc_changed_relevant(&docs) || zc_changed_relevant(&empty))
        return zs_fail("unrelated or empty selection ran the cache suite");
    if (!zc_changed_relevant(&sha) || !zc_changed_relevant(&gate) ||
        !zc_changed_relevant(&wide))
        return zs_fail("a cache dependency did not force the full suite");
    return zs_catalog_self_entry();
}

static int zs_pg_slow(void)
{
    struct timespec ts = { 0, 20000000L };
    nanosleep(&ts, NULL);
    fputs("out0\n", stdout);
    return 0;
}

static int zs_pg_softfail(void)
{
    fputs("out1\n", stdout);
    zc_fail("soft-a");
    zc_fail("soft-b");
    return 0;
}

static int zs_pg_fast(void)
{
    fputs("out2\n", stdout);
    return 0;
}

static int zs_pg_fatal(void)
{
    fputs("fatal1\n", stdout);
    return 3;
}

static int zs_pg_after_fatal(void)
{
    fputs("after2\n", stdout);
    return 1;
}

static int zs_pg_interrupt(void)
{
    if (kill(getppid(), SIGTERM) != 0)
        return 1;
    for (;;)
        pause();
}

static int zs_capture_groups(const struct zc_group *gs, size_t n,
                             const char *out_file, const char *err_file,
                             int *failures_out)
{
    int saved_out = dup(STDOUT_FILENO), saved_err = dup(STDERR_FILENO);
    int fd_out = open(out_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    int fd_err = open(err_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (saved_out < 0 || saved_err < 0 || fd_out < 0 || fd_err < 0) {
        if (saved_out >= 0) close(saved_out);
        if (saved_err >= 0) close(saved_err);
        if (fd_out >= 0) close(fd_out);
        if (fd_err >= 0) close(fd_err);
        return -1;
    }
    fflush(NULL);
    dup2(fd_out, STDOUT_FILENO);
    dup2(fd_err, STDERR_FILENO);
    close(fd_out);
    close(fd_err);
    zc.failures = 0;
    zc.overflow = 0;
    int rc = zc_run_groups_parallel(gs, n, n);
    fflush(NULL);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out);
    close(saved_err);
    *failures_out = zc.failures;
    zc.failures = 0;
    zc.overflow = 0;
    return rc;
}

static int zs_read_small(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    buf[n] = '\0';
    fclose(f);
    return 0;
}

static int zs_observation_line(const char *ledger, const char *cc)
{
    char line[ZC_OUT], expected[ZC_OUT];
    int n = snprintf(expected, sizeof expected,
        "{\"schema\":\"zcl.zcc_compile_obs.v1\",\"cwd\":\"%s\",\"compiler\":\"%s\","
        "\"object\":\"observation.o\",\"depfile\":\"observation.d\","
        "\"source\":\"observation.c\",\"keep_system_deps\":true,"
        "\"argv\":[\"%s\",\"-c\",\"-MD\",\"-o\",\"observation.o\","
        "\"-DOBS=\\\"a\\\\\\\\q\\\"\",\"observation.c\"]}\n", zc.work, cc, cc);
    if (ovf(n, sizeof expected) || zc_lines(ledger) != 1 ||
        zs_read_small(ledger, line, sizeof line) != 0 || strcmp(line, expected) != 0)
        return zs_fail("exact compile observation JSONL");
    return 0;
}

static int zs_observe_compile(const char *cc, const char *ledger_env)
{
    struct zc_cmd cmd = {
        .cwd = zc.work,
        .argv = ZC_ARGV(zc.zcc, cc, "-c", "-MD", "-o", "observation.o",
                        "-DOBS=\"a\\\\q\"", "observation.c"),
        .env = ZC_ENV(zc_zd("observe-cache"), zcf("ZCC_LOG=%s", zcw("observe.log")),
                      ledger_env, "ZCC_KEEP_SYSTEM_DEPS=1", "ZCC_DISABLE",
                      "ZCC_AUDIT", "ZCC_STRICT", "ZCC_VERIFIED")
    };
    return zc_run(&cmd);
}

static int zs_observation_warm(const char *cc, const char *ledger, const char *enabled)
{
    const char *log = zcw("observe.log");
    if (zs_observe_compile(cc, "ZCC_OBSERVE_LEDGER") ||
        !zc_disp_in(log, "HIT", "ledger disabled for warm compile") ||
        zs_observation_line(ledger, cc))
        return zs_fail("unset ledger changed the cache key or appended");
    if (zs_observe_compile(cc, enabled) || !zc_disp_in(log, "HIT", "observed cache hit") ||
        zc_lines(ledger) != 2)
        return zs_fail("cache hit did not append one observation");
    return 0;
}

static int zs_observation_symlink(const char *cc, const char *ledger)
{
    const char *link = zcw("ledger-link");
    if (symlink(ledger, link) != 0 ||
        zs_observe_compile(cc, zcf("ZCC_OBSERVE_LEDGER=%s", link)) ||
        zc_lines(ledger) != 2)
        return zs_fail("symlink ledger was followed or failed the compile");
    puts("check_zcc_cache: compile observation ledger OK (cold, warm, unset, symlink)");
    return 0;
}

static int zs_observations(void)
{
    lint_host_info un;
    if (lint_host_read(&un) == 0 && strncmp(un.sysname, "MINGW", 5) == 0)
        return 0;
    char cc[ZC_PATH];
    const char *configured = getenv("CC");
    if (!configured || !zc_which(configured, cc, sizeof cc))
        if (!zc_which("cc", cc, sizeof cc))
            return zs_fail("compile observation compiler");
    if (!getcwd(zc.root, sizeof zc.root) || zc_find_zcc() ||
        zc_put("observation.c", "#include <stddef.h>\nsize_t observation(void) { return 7; }\n"))
        return zs_fail("compile observation fixture setup");
    const char *ledger = zcw("ledger.jsonl");
    const char *enabled = zcf("ZCC_OBSERVE_LEDGER=%s", ledger);
    if (zs_observe_compile(cc, enabled) ||
        !zc_disp_in(zcw("observe.log"), "MISS", "observed compile") ||
        zs_observation_line(ledger, cc))
        return zs_fail("cold compile observation");
    return zs_observation_warm(cc, ledger, enabled) || zs_observation_symlink(cc, ledger);
}

static int zs_parallel_partial_and_foreign(void)
{
    char huge[ZC_PATH];
    memset(huge, 'x', sizeof huge - 1);
    huge[sizeof huge - 1] = '\0';
    struct zc_group partial_soft[] = {
        { "ps0", 10, 0, { zs_pg_softfail, NULL, NULL, NULL } },
        { "ps1", 1,  0, { zs_pg_fast, NULL, NULL, NULL } },
        { huge,  5,  0, { zs_pg_fast, NULL, NULL, NULL } },
    };
    struct zc_group partial_fatal[] = {
        { "pf0", 10, 0, { zs_pg_fatal, NULL, NULL, NULL } },
        { "pf1", 1,  0, { zs_pg_fast, NULL, NULL, NULL } },
        { huge,  5,  0, { zs_pg_fast, NULL, NULL, NULL } },
    };
    char buf[512];
    int fails = 0;
    struct zc_cmd fc = { .argv = ZC_ARGV("sh", "-c", "exit 0") };
    pid_t foreign = zc_start(&fc);
    if (foreign <= 0)
        return zs_fail("parallel foreign child spawn");
    int rc = zs_capture_groups(partial_soft, 3, zcw("pg-psoft.out"),
                               zcw("pg-psoft.err"), &fails);
    int foreign_rc = zc_wait(foreign);
    if (foreign_rc != 0)
        return zs_fail("parallel pool reaped an unrelated foreign child");
    if (rc != 2 || fails != 2 ||
        zs_read_small(zcw("pg-psoft.out"), buf, sizeof buf) != 0 ||
        strcmp(buf, "out1\n") != 0 ||
        !lct_file_has(zcw("pg-psoft.err"), "soft-a"))
        return zs_fail("partial spawn failure lost earlier worker diagnostics");
    rc = zs_capture_groups(partial_fatal, 3, zcw("pg-pfatal.out"),
                           zcw("pg-pfatal.err"), &fails);
    if (rc != 3 ||
        zs_read_small(zcw("pg-pfatal.out"), buf, sizeof buf) != 0 ||
        strcmp(buf, "fatal1\n") != 0)
        return zs_fail("partial spawn failure hid earlier fatal precedence");
    return 0;
}

static int zs_parallel_signal(void)
{
    static const struct zc_group gs[] = {
        { "sig", 1, 0, { zs_pg_interrupt, NULL, NULL, NULL } },
    };
    int fails = 0;
    int rc = zs_capture_groups(gs, 1, zcw("pg-signal.out"),
                               zcw("pg-signal.err"), &fails);
    if (rc != 128 + SIGTERM)
        return zs_fail("parallel signal did not kill and reap its worker");
    return 0;
}

static int zs_parallel_groups(void)
{
    static const struct zc_group order_gs[] = {
        { "p0", 1,  0, { zs_pg_slow, NULL, NULL, NULL } },
        { "p1", 5,  0, { zs_pg_softfail, NULL, NULL, NULL } },
        { "p2", 10, 0, { zs_pg_fast, NULL, NULL, NULL } },
    };
    static const struct zc_group stop_gs[] = {
        { "s0", 1,  0, { zs_pg_slow, NULL, NULL, NULL } },
        { "s1", 5,  0, { zs_pg_fatal, NULL, NULL, NULL } },
        { "s2", 10, 0, { zs_pg_after_fatal, NULL, NULL, NULL } },
    };
    char buf[512];
    int fails = 0;
    int rc = zs_capture_groups(order_gs, 3, zcw("pg-order.out"), zcw("pg-order.err"), &fails);
    if (rc != 0 || fails != 2 ||
        zs_read_small(zcw("pg-order.out"), buf, sizeof buf) != 0 ||
        strcmp(buf, "out0\nout1\nout2\n") != 0 ||
        !lct_file_has(zcw("pg-order.err"), "soft-a") ||
        !lct_file_has(zcw("pg-order.err"), "soft-b"))
        return zs_fail("parallel group replay order or failure count");
    rc = zs_capture_groups(stop_gs, 3, zcw("pg-stop.out"), zcw("pg-stop.err"), &fails);
    if (rc != 3 ||
        zs_read_small(zcw("pg-stop.out"), buf, sizeof buf) != 0 ||
        strcmp(buf, "out0\nfatal1\n") != 0)
        return zs_fail("parallel group fatal early-stop precedence");
    return zs_parallel_partial_and_foreign() || zs_parallel_signal();
}

int check_zcc_cache_selftest(void)
{
    int rc;
    memset(&zc, 0, sizeof zc);
    if (zc_mkwork("zcl-zcc-selftest.XXXXXX"))
        return zs_fail("scratch directory");
    rc = zs_child() || zs_wait_owner() || zs_files() || zs_text() ||
         zs_changed_selection() || zc_boot_status_selftest() ||
         zs_parallel_groups() || zs_observations();
    rap_rm_rf(zc.work);
    if (rc == 0)
        puts("check_zcc_cache: selftest OK (child ownership, capture, exit and signal codes, "
             "env set/unset, log counting, LOOKUP matching, sed, find, copy, changed-input selection, "
             "bootstrap status, parallel groups)");
    return rc;
}
